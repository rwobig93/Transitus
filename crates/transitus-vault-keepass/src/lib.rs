//! A KeePass database (KDB, KDBX3 or KDBX4 file) as a read-only [`CredentialSource`].
//!
//! KDBX encrypts the whole payload, so the vault's decrypt-on-demand rule cannot hold inside
//! it: an unlocked source keeps the parsed database and the composite key until it locks.
//! That exposes no more than holding the password, which decrypts the file anyway. Locking
//! drops both; the key zeroizes itself and the database wipes what the keepass crate leaves
//! readable.
//!
//! The file is re-parsed from the held key whenever its length or modification time changes,
//! since KeePassXC can save it while the source is unlocked. Slow work (file reads, the KDF)
//! runs without the state lock held, so [`CredentialSource::lock`] never waits on it; an
//! unlock or reload that finishes after a lock is discarded.

#![warn(clippy::unwrap_used, clippy::expect_used)]

mod database;
mod file;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
mod header;

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use keepass::DatabaseKey;
use keepass::db::{EntryId, Value, fields};
use transitus_core::logging::Secret;
use transitus_core::model::{SourceConfig, SourceKind as ConfigKind};
use transitus_vault::{
    CredentialSource, CustomField, EntryKind, ExternalDetails, ExternalItem, ExternalKind,
    ExternalSecret, SourceError, SourceId, SourceKind, SourceState, SourceUnlock,
};
use uuid::Uuid;

use crate::database::OpenDatabase;
pub use crate::database::PARSER_THREAD;
use crate::file::{FileRole, Stamp};
pub use crate::file::{MAX_DATABASE_BYTES, MAX_KEY_FILE_BYTES};

/// A KeePass database file, optionally opened with a key file next to (or instead of) a
/// password.
pub struct KeePassSource {
    id: SourceId,
    database: PathBuf,
    key_file: Option<PathBuf>,
    state: Mutex<State>,
    /// Serialises reloads so concurrent fetches after a save parse the file once.
    reload: Mutex<()>,
}

#[derive(Default)]
struct State {
    open: Option<Unlocked>,
    /// Advances on every lock, so a parse that started before a lock is never committed.
    epoch: u64,
}

struct Unlocked {
    database: OpenDatabase,
    /// `DatabaseKey` zeroizes on drop; it is never printed (its derived `Debug` would show
    /// the key file bytes).
    key: DatabaseKey,
    stamp: Stamp,
}

impl KeePassSource {
    /// A locked source for the database at `database`, opened with the password given to
    /// [`CredentialSource::unlock`] and/or the key file at `key_file`.
    pub fn new(id: SourceId, database: impl Into<PathBuf>, key_file: Option<PathBuf>) -> Self {
        Self {
            id,
            database: database.into(),
            key_file,
            state: Mutex::default(),
            reload: Mutex::default(),
        }
    }

    /// The source a configuration describes; `None` when it is not a KeePass source.
    pub fn from_config(config: &SourceConfig) -> Option<Self> {
        match &config.kind {
            ConfigKind::KeePass { database, key_file } => Some(Self::new(
                SourceId(config.id),
                database.clone(),
                key_file.clone(),
            )),
            ConfigKind::BitwardenCli { .. } => None,
        }
    }

    pub fn database_path(&self) -> &Path {
        &self.database
    }

    pub fn key_file_path(&self) -> Option<&Path> {
        self.key_file.as_deref()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The composite key: the password when one is given, plus the key file when one is
    /// configured. [`SourceError::BadUnlock`] when that leaves no key at all.
    fn key(&self, secret: SourceUnlock) -> Result<DatabaseKey, SourceError> {
        let mut key = DatabaseKey::new();
        if let SourceUnlock::Password(password) = &secret {
            key = key.with_password(password.expose_secret());
        }
        drop(secret);
        if let Some(path) = &self.key_file {
            let (bytes, _) = FileRole::KeyFile.read(path)?;
            key = key.with_keyfile(&mut bytes.as_slice()).map_err(|_| {
                SourceError::Unavailable("the KeePass key file could not be read".to_owned())
            })?;
        }
        if key.is_empty() {
            return Err(SourceError::BadUnlock);
        }
        Ok(key)
    }

    /// Reads and parses the database file with `key`.
    fn load(&self, key: &DatabaseKey) -> Result<(OpenDatabase, Stamp), SourceError> {
        let (data, stamp) = FileRole::Database.read(&self.database)?;
        let database = OpenDatabase::parse(data, key.clone())?;
        Ok((database, stamp))
    }

    /// Installs a parse result unless the source locked since `epoch`. The replaced
    /// database is dropped after the state lock is released.
    fn commit(&self, epoch: u64, unlocked: Unlocked) -> Result<(), SourceError> {
        let previous = {
            let mut state = self.state();
            if state.epoch != epoch {
                return Err(SourceError::Locked);
            }
            state.open.replace(unlocked)
        };
        drop(previous);
        Ok(())
    }

    /// Locks unless the source already locked (and maybe unlocked again) since `epoch`.
    fn lock_since(&self, epoch: u64) {
        let previous = {
            let mut state = self.state();
            if state.epoch != epoch {
                return;
            }
            state.epoch = state.epoch.wrapping_add(1);
            state.open.take()
        };
        drop(previous);
    }

    /// Re-parses the database when the file changed since it was read. The held state is
    /// kept when the file cannot be read now (it may be mid-save); a file that no longer
    /// opens with the held key (its password was changed) locks the source, so the next
    /// unlock asks for the new one.
    fn refresh(&self) -> Result<(), SourceError> {
        let _reload = self.reload.lock().unwrap_or_else(PoisonError::into_inner);
        let (held, epoch) = {
            let state = self.state();
            let open = state.open.as_ref().ok_or(SourceError::Locked)?;
            (open.stamp, state.epoch)
        };
        if FileRole::Database.check(&self.database)? == held {
            return Ok(());
        }
        let key = {
            let state = self.state();
            match state.open.as_ref() {
                Some(open) if state.epoch == epoch => open.key.clone(),
                _ => return Err(SourceError::Locked),
            }
        };
        match self.load(&key) {
            Ok((database, stamp)) => {
                tracing::debug!(source = %self.id, "KeePass database changed on disk; reloaded");
                self.commit(
                    epoch,
                    Unlocked {
                        database,
                        key,
                        stamp,
                    },
                )
            }
            Err(SourceError::BadUnlock) => {
                tracing::info!(
                    source = %self.id,
                    "KeePass database no longer opens with the held key; source locked"
                );
                self.lock_since(epoch);
                Err(SourceError::Locked)
            }
            Err(error) => Err(error),
        }
    }
}

impl fmt::Debug for KeePassSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeePassSource")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl CredentialSource for KeePassSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn kind(&self) -> SourceKind {
        SourceKind::KeePass
    }

    /// Unlocked while a parsed database is held; otherwise `Unavailable` when the database
    /// or key file is missing, not a regular file or over its cap, else `Locked`.
    fn state(&self) -> SourceState {
        if self.state().open.is_some() {
            return SourceState::Unlocked;
        }
        let files = FileRole::Database.check(&self.database).and_then(|_| {
            self.key_file
                .as_deref()
                .map_or(Ok(()), |path| FileRole::KeyFile.check(path).map(drop))
        });
        match files {
            Ok(()) => SourceState::Locked,
            Err(SourceError::Unavailable(reason)) => SourceState::Unavailable(reason),
            Err(_) => SourceState::Locked,
        }
    }

    fn unlock(&self, secret: SourceUnlock) -> Result<(), SourceError> {
        let epoch = self.state().epoch;
        let key = self.key(secret)?;
        let (database, stamp) = self.load(&key)?;
        self.commit(
            epoch,
            Unlocked {
                database,
                key,
                stamp,
            },
        )
    }

    fn lock(&self) {
        let previous = {
            let mut state = self.state();
            state.epoch = state.epoch.wrapping_add(1);
            state.open.take()
        };
        drop(previous);
    }

    /// Entries in the recycle bin are returned like any other.
    fn fetch(&self, item: Uuid, expects: ExternalKind) -> Result<ExternalSecret, SourceError> {
        self.refresh()?;
        let state = self.state();
        let open = state.open.as_ref().ok_or(SourceError::Locked)?;
        let entry = open
            .database
            .entry(EntryId::from_uuid(item))
            .ok_or(SourceError::NotFound)?;
        let kind = match expects {
            ExternalKind::Password => {
                let password = entry.get_password().ok_or(SourceError::WrongKind)?;
                EntryKind::Password(Secret::new(password.to_owned()))
            }
        };
        let username = entry
            .get_username()
            .filter(|name| !name.is_empty())
            .map(|name| Secret::new(name.to_owned()));
        let details = details_of(&entry.fields);
        Ok(ExternalSecret {
            username,
            kind,
            host: details.host,
            fields: details.fields,
        })
    }

    /// Case-insensitive substring match on title and username (an empty query matches every
    /// entry), ordered by title then id.
    fn browse(&self, query: &str, limit: usize) -> Result<Vec<ExternalItem>, SourceError> {
        self.refresh()?;
        let needle = query.trim().to_lowercase();
        let mut items: Vec<(String, ExternalItem)> = {
            let state = self.state();
            let open = state.open.as_ref().ok_or(SourceError::Locked)?;
            open.database
                .iter_all_entries()
                .filter_map(|entry| {
                    let title = entry.get_title().unwrap_or_default();
                    let username = entry.get_username().filter(|name| !name.is_empty());
                    let folded = title.to_lowercase();
                    let hit = needle.is_empty()
                        || folded.contains(&needle)
                        || username.is_some_and(|name| name.to_lowercase().contains(&needle));
                    hit.then(|| {
                        let details = details_of(&entry.fields);
                        let item = ExternalItem {
                            id: entry.id().uuid(),
                            title: title.to_owned(),
                            username: username.map(str::to_owned),
                            host: details.host,
                            fields: details.fields,
                        };
                        (folded, item)
                    })
                })
                .collect()
        };
        items.sort_by(|(a, x), (b, y)| a.cmp(b).then(x.id.cmp(&y.id)));
        Ok(items
            .into_iter()
            .take(limit)
            .map(|(_, item)| item)
            .collect())
    }
}

/// Fields that hold the entry's own data or a one-time-password seed rather than a custom
/// field.
const RESERVED_FIELDS: [&str; 6] = [
    fields::TITLE,
    fields::USERNAME,
    fields::PASSWORD,
    fields::URL,
    fields::NOTES,
    "otp",
];

/// The host and custom fields of an entry. A protected value is never read: it is skipped
/// before its text is touched.
fn details_of(entry_fields: &HashMap<String, Value<String>>) -> ExternalDetails {
    let host = match entry_fields.get(fields::URL) {
        Some(Value::Unprotected(url)) => Some(url.as_str()),
        _ => None,
    };
    let mut custom: Vec<CustomField> = entry_fields
        .iter()
        .filter(|(name, _)| !RESERVED_FIELDS.iter().any(|r| r.eq_ignore_ascii_case(name)))
        .filter_map(|(name, value)| match value {
            Value::Unprotected(text) => Some(CustomField::new(name.as_str(), text.as_str())),
            Value::Protected(_) => None,
        })
        .collect();
    custom.sort_by(|a, b| a.name.cmp(&b.name));
    ExternalDetails::collect(host, custom)
}
