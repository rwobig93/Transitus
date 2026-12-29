//! Typed, one-file-per-entity TOML stores built on
//! [`super::atomic_write::AtomicWriter`], [`super::backup::BackupRotator`],
//! [`super::lock::FileLock`] and [`super::migration::Migrator`]: a
//! [`TypedStore<T>`] holds many entities under `<kind>/<uuid>.toml`, and a
//! [`SingletonStore<T>`] holds exactly one entity at a fixed file name (used
//! by the `UserSettings`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use super::atomic_write::{AtomicWriteError, AtomicWriter};
use super::backup::BackupRotator;
use super::file_stamp::FileStamp;
use super::lock::{FileLock, LockError};
use super::migration::{MigrationError, Migrator};
use super::toml_problem::TomlProblem;

/// A store's write lock is only ever held for the duration of one save,
/// delete, purge or update (see [`super::lock`]); a stuck lock past this
/// timeout means another process is genuinely wedged, not just mid-write.
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// A serializable type carrying the `schema_version` convention.
/// Implemented for every stored type in `storage.rs` rather than in
/// `model/`, which stays pure data per its module docs.
pub trait Versioned: Serialize + DeserializeOwned + Clone {
    /// Current schema version this type's Rust definition matches.
    const SCHEMA_VERSION: u32;
    fn schema_version(&self) -> u32;
}

/// A [`Versioned`] type with a stable id, stored one file per entity under
/// its own kind directory (e.g. `sessions/`, `profiles/color/`).
pub trait StoredEntity: Versioned {
    type Id: Copy + Eq + std::hash::Hash + Send + 'static;
    /// Directory name (relative to the store root) entities of this type
    /// live under; may contain `/` for nested kinds (e.g. `profiles/color`).
    const KIND_DIR: &'static str;

    fn id(&self) -> Self::Id;
    fn id_uuid(id: Self::Id) -> Uuid;
    fn id_from_uuid(uuid: Uuid) -> Self::Id;

    /// The steps that bring an older file of this type up to [`Versioned::SCHEMA_VERSION`] as
    /// it loads; every [`TypedStore`] of the type applies them, whoever opens it.
    fn migrator() -> Migrator<Self> {
        Migrator::new()
    }
}

/// The result of a successful load: either the primary file parsed cleanly,
/// or it was corrupt and the newest valid backup was used instead. Callers
/// that care should surface [`Loaded::FromBackup`] as a warning; storage
/// itself already logs one via `tracing::warn!`.
#[derive(Debug, Clone)]
pub enum Loaded<T> {
    Fresh(T),
    FromBackup { value: T, backup_path: PathBuf },
}

impl<T> Loaded<T> {
    pub fn value(&self) -> &T {
        match self {
            Loaded::Fresh(value) | Loaded::FromBackup { value, .. } => value,
        }
    }

    pub fn into_value(self) -> T {
        match self {
            Loaded::Fresh(value) | Loaded::FromBackup { value, .. } => value,
        }
    }

    pub fn used_backup(&self) -> bool {
        matches!(self, Loaded::FromBackup { .. })
    }

    /// Applies a fallible conversion to the value, keeping whether it came
    /// from a backup.
    pub fn try_map<U, E>(self, f: impl FnOnce(T) -> Result<U, E>) -> Result<Loaded<U>, E> {
        Ok(match self {
            Loaded::Fresh(value) => Loaded::Fresh(f(value)?),
            Loaded::FromBackup { value, backup_path } => Loaded::FromBackup {
                value: f(value)?,
                backup_path,
            },
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// No file exists for the requested id/name - distinct from a failed
    /// load, not an error condition callers need to treat as corruption.
    #[error("no entity found for `{0}`")]
    NotFound(String),
    /// The primary file and every backup failed to load.
    #[error("failed to load `{path}`, and no backup could be loaded either: {last_error}")]
    CorruptNoBackup { path: PathBuf, last_error: String },
    /// The file, or a backup newer than every readable one, has a later format. Nothing older
    /// is loaded in its place.
    #[error(
        "`{path}` was written by a newer version of Transitus (format {found}, this version \
         reads up to {supported}); update Transitus to use it"
    )]
    NewerVersion {
        path: PathBuf,
        found: u32,
        supported: u32,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Write(#[from] AtomicWriteError),
    #[error("failed to rotate backup: {0}")]
    Backup(#[source] io::Error),
    #[error("failed to serialize value as TOML: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The value ships with the app and has no file to write.
    #[error("a built-in profile cannot be written")]
    BuiltIn,
    /// The value is provided by the administrator's policy and has no file to write.
    #[error("a profile provided by your administrator cannot be written")]
    Managed,
    /// The file has a later format, so it is left as it is.
    #[error(
        "`{path}` was written by a newer version of Transitus (format {found}, this version \
         reads up to {supported}); update Transitus to use it"
    )]
    NewerVersion {
        path: PathBuf,
        found: u32,
        supported: u32,
    },
}

#[derive(Debug, thiserror::Error)]
enum ParseFailure {
    #[error("failed to read file: {0}")]
    Io(#[from] io::Error),
    #[error("failed to parse TOML: {0}")]
    Toml(TomlProblem),
    #[error("file has no `schema_version` field")]
    MissingSchemaVersion,
    #[error("file's schema_version {0} is not a valid version number")]
    InvalidSchemaVersion(i64),
    #[error("file's schema_version {0} is newer than this build supports ({1})")]
    FutureSchema(u32, u32),
    #[error(transparent)]
    Migration(#[from] MigrationError),
    #[error("migrated value does not match the target type: {0}")]
    Deserialize(TomlProblem),
}

fn parse_with_migration<T: Versioned>(
    raw: &str,
    migrator: &Migrator<T>,
) -> Result<T, ParseFailure> {
    let value: toml::Value =
        toml::from_str(raw).map_err(|err| ParseFailure::Toml(TomlProblem::syntax(&err, raw)))?;
    let stored_version = match &value {
        toml::Value::Table(table) => table
            .get("schema_version")
            .and_then(toml::Value::as_integer),
        _ => None,
    }
    .ok_or(ParseFailure::MissingSchemaVersion)?;
    let stored_version = u32::try_from(stored_version)
        .map_err(|_| ParseFailure::InvalidSchemaVersion(stored_version))?;

    let value = match stored_version.cmp(&T::SCHEMA_VERSION) {
        std::cmp::Ordering::Greater => {
            return Err(ParseFailure::FutureSchema(
                stored_version,
                T::SCHEMA_VERSION,
            ));
        }
        std::cmp::Ordering::Less => migrator.migrate(value, stored_version, T::SCHEMA_VERSION)?,
        std::cmp::Ordering::Equal => value,
    };

    value
        .try_into()
        .map_err(|err| ParseFailure::Deserialize(TomlProblem::mismatch(&err)))
}

fn read_and_parse<T: Versioned>(path: &Path, migrator: &Migrator<T>) -> Result<T, ParseFailure> {
    let raw = fs::read_to_string(path)?;
    parse_with_migration(&raw, migrator)
}

/// Shared load-with-backup-fallback logic for [`TypedStore`] and
/// [`SingletonStore`]: a corrupt/unparsable primary file logs a warning and
/// falls back to the newest backup that parses, only erroring when every
/// backup also fails. A file of a newer version is not damage: neither an
/// older backup nor one behind a newer backup stands in for it.
fn load_with_fallback<T: Versioned>(
    primary: &Path,
    rotator: &BackupRotator,
    migrator: &Migrator<T>,
    display_name: &str,
) -> Result<Loaded<T>, LoadError> {
    if !primary.exists() {
        return Err(LoadError::NotFound(display_name.to_string()));
    }

    match read_and_parse(primary, migrator) {
        Ok(value) => Ok(Loaded::Fresh(value)),
        Err(ParseFailure::FutureSchema(found, supported)) => Err(LoadError::NewerVersion {
            path: primary.to_path_buf(),
            found,
            supported,
        }),
        Err(primary_err) => {
            tracing::warn!(
                path = %primary.display(),
                error = %primary_err,
                "store file failed to load, attempting the newest valid backup"
            );

            let backups = rotator.list_backups(display_name).unwrap_or_default();
            for backup_path in backups {
                match read_and_parse(&backup_path, migrator) {
                    Ok(value) => {
                        tracing::warn!(
                            primary = %primary.display(),
                            backup = %backup_path.display(),
                            "loaded from backup after the primary file failed to parse"
                        );
                        return Ok(Loaded::FromBackup { value, backup_path });
                    }
                    Err(ParseFailure::FutureSchema(found, supported)) => {
                        return Err(LoadError::NewerVersion {
                            path: backup_path,
                            found,
                            supported,
                        });
                    }
                    Err(_) => {}
                }
            }

            Err(LoadError::CorruptNoBackup {
                path: primary.to_path_buf(),
                last_error: primary_err.to_string(),
            })
        }
    }
}

/// Backs up the current file (if any), then atomically writes `value` in its place. The caller
/// must already hold the store's lock ([`FileLock`] is not re-entrant). Unless `replaces_newer`,
/// nothing is written where loading reports a newer version, so that neither
/// the file nor the backup holding that version is lost.
fn write_locked<T: Versioned>(
    path: &Path,
    rotator: &BackupRotator,
    display_name: &str,
    migrator: &Migrator<T>,
    value: &T,
    replaces_newer: bool,
) -> Result<(), StoreError> {
    if !replaces_newer {
        // A file that cannot be read may be of a newer version.
        if let Err(err) = fs::read(path)
            && err.kind() != io::ErrorKind::NotFound
        {
            return Err(err.into());
        }
        if let Err(LoadError::NewerVersion {
            path,
            found,
            supported,
        }) = load_with_fallback(path, rotator, migrator, display_name)
        {
            return Err(StoreError::NewerVersion {
                path,
                found,
                supported,
            });
        }
    }
    rotator
        .rotate(display_name, path)
        .map_err(StoreError::Backup)?;
    let contents = toml::to_string_pretty(value)?;
    AtomicWriter::write(path, contents.as_bytes())?;
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::Io(err)),
    }
}

/// One directory of `<uuid>.toml` files for a single [`StoredEntity`] type.
pub struct TypedStore<T: StoredEntity> {
    dir: PathBuf,
    rotator: BackupRotator,
    migrator: Migrator<T>,
}

impl<T: StoredEntity> TypedStore<T> {
    /// Opens (creating if needed) `<data_root>/<T::KIND_DIR>` as this
    /// type's store directory, with the private-directory permission
    /// convention applied to it and its `.backups` subdirectory.
    pub fn open(data_root: &Path, max_backups: usize) -> io::Result<Self> {
        let dir = data_root.join(T::KIND_DIR);
        super::ensure_private_dir(&dir)?;
        let backup_dir = dir.join(".backups");
        super::ensure_private_dir(&backup_dir)?;
        Ok(Self {
            dir,
            rotator: BackupRotator::new(backup_dir, max_backups),
            migrator: T::migrator(),
        })
    }

    #[must_use]
    pub fn with_migrator(mut self, migrator: Migrator<T>) -> Self {
        self.migrator = migrator;
        self
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn file_stem(id: T::Id) -> String {
        T::id_uuid(id).to_string()
    }

    fn entity_path(&self, id: T::Id) -> PathBuf {
        self.dir.join(format!("{}.toml", Self::file_stem(id)))
    }

    pub fn load(&self, id: T::Id) -> Result<Loaded<T>, LoadError> {
        load_with_fallback(
            &self.entity_path(id),
            &self.rotator,
            &self.migrator,
            &Self::file_stem(id),
        )
    }

    /// The stamp of the entity's own file, which says nothing about its backups; `None` when it
    /// cannot tell a later version ([`FileStamp::read`]).
    pub fn stamp(&self, id: T::Id) -> io::Result<Option<FileStamp>> {
        FileStamp::read(&self.entity_path(id))
    }

    pub fn save(&self, value: &T) -> Result<(), StoreError> {
        let id = value.id();
        let _lock = FileLock::acquire_timeout(&self.dir, DEFAULT_LOCK_TIMEOUT)?;
        write_locked(
            &self.entity_path(id),
            &self.rotator,
            &Self::file_stem(id),
            &self.migrator,
            value,
            false,
        )
    }

    /// [`TypedStore::save`], after which no earlier version stays: the backups are deleted and
    /// `value` becomes the only one. For a change that a backup must not undo, since a backup is
    /// read when the file is damaged. A crash in between leaves the new file with fewer backups.
    pub fn save_resetting_backups(&self, value: &T) -> Result<(), StoreError> {
        let id = value.id();
        let (path, name) = (self.entity_path(id), Self::file_stem(id));
        let _lock = FileLock::acquire_timeout(&self.dir, DEFAULT_LOCK_TIMEOUT)?;
        write_locked(&path, &self.rotator, &name, &self.migrator, value, false)?;
        self.rotator.purge(&name).map_err(StoreError::Backup)?;
        self.rotator
            .rotate(&name, &path)
            .map_err(StoreError::Backup)
    }

    /// Every id with a `<uuid>.toml` file directly in this store's
    /// directory (the `.backups` subdirectory and `.lock` file are not
    /// entities and are skipped).
    pub fn list(&self) -> io::Result<Vec<T::Id>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
                continue;
            }
            if let Some(uuid) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| Uuid::parse_str(stem).ok())
            {
                ids.push(T::id_from_uuid(uuid));
            }
        }
        Ok(ids)
    }

    /// Backs up and removes the entity's file. Removing an id with no file
    /// is not an error.
    pub fn delete(&self, id: T::Id) -> Result<(), StoreError> {
        let path = self.entity_path(id);
        let _lock = FileLock::acquire_timeout(&self.dir, DEFAULT_LOCK_TIMEOUT)?;
        self.rotator
            .rotate(&Self::file_stem(id), &path)
            .map_err(StoreError::Backup)?;
        remove_if_exists(&path)
    }

    /// Removes the entity's file and every backup of it, without taking a
    /// new one - for data that must not outlive its deletion (the vault's
    /// encrypted entries). Removing an id with no file is not an error, so
    /// a purge that failed partway can simply be retried. Files are
    /// unlinked, not overwritten: on SSDs and copy-on-write filesystems an
    /// overwrite gives no erasure guarantee anyway. The backups go first, so
    /// a failure leaves the entity listed and the purge can be retried
    /// instead of leaving backups no listing reaches.
    pub fn purge(&self, id: T::Id) -> Result<(), StoreError> {
        let _lock = FileLock::acquire_timeout(&self.dir, DEFAULT_LOCK_TIMEOUT)?;
        self.rotator.purge(&Self::file_stem(id))?;
        remove_if_exists(&self.entity_path(id))?;
        Ok(())
    }
}

/// A single fixed-name file (e.g. `settings.toml`) sharing `TypedStore`'s
/// atomic-write, backup and lock primitives, for [`Versioned`] types that
/// have exactly one instance rather than an id-keyed collection - the settings layer's
/// `UserSettings`.
pub struct SingletonStore<T: Versioned> {
    path: PathBuf,
    name: String,
    rotator: BackupRotator,
    migrator: Migrator<T>,
    replaces_newer: bool,
    lock_timeout: Duration,
}

impl<T: Versioned> SingletonStore<T> {
    /// Opens `<data_root>/<file_name>` as this singleton's file, with the
    /// private-directory permission convention applied to `data_root` and
    /// its `.backups` subdirectory.
    pub fn open(data_root: &Path, file_name: &str, max_backups: usize) -> io::Result<Self> {
        super::ensure_private_dir(data_root)?;
        let backup_dir = data_root.join(".backups");
        super::ensure_private_dir(&backup_dir)?;
        Ok(Self {
            path: data_root.join(file_name),
            name: file_name.trim_end_matches(".toml").to_string(),
            rotator: BackupRotator::new(backup_dir, max_backups),
            migrator: Migrator::new(),
            replaces_newer: false,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
        })
    }

    /// For state the app can make again: a file of a newer version still fails to
    /// [`load`](Self::load), but [`update`](Self::update) treats it as absent and a write
    /// replaces it, keeping it as a backup where the store keeps those.
    #[must_use]
    pub fn replacing_newer(mut self) -> Self {
        self.replaces_newer = true;
        self
    }

    #[must_use]
    pub fn with_migrator(mut self, migrator: Migrator<T>) -> Self {
        self.migrator = migrator;
        self
    }

    /// How long a write waits for another writer's lock (10 s unless changed).
    #[must_use]
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<Loaded<T>, LoadError> {
        load_with_fallback(&self.path, &self.rotator, &self.migrator, &self.name)
    }

    pub fn save(&self, value: &T) -> Result<(), StoreError> {
        let _lock = FileLock::acquire_timeout(self.lock_dir(), self.lock_timeout)?;
        write_locked(
            &self.path,
            &self.rotator,
            &self.name,
            &self.migrator,
            value,
            self.replaces_newer,
        )
    }

    /// Load-modify-save as one step under the store's lock, so concurrent
    /// updaters (the GUI and the headless CLI) never lose each other's
    /// change the way a separate [`Self::load`] then [`Self::save`] can.
    ///
    /// `apply` gets the current value (`None` when no file exists yet) and
    /// returns the value to write plus a result for the caller; an `Err`
    /// from `apply` aborts without writing anything. The lock is not
    /// re-entrant, so `apply` must not call `save` or `update` on a store
    /// for the same directory.
    pub fn update<R, E, F>(&self, apply: F) -> Result<R, E>
    where
        F: FnOnce(Option<Loaded<T>>) -> Result<(T, R), E>,
        E: From<StoreError> + From<LoadError>,
    {
        let _lock = FileLock::acquire_timeout(self.lock_dir(), self.lock_timeout)
            .map_err(StoreError::from)?;
        let current = match self.load() {
            Ok(loaded) => Some(loaded),
            Err(LoadError::NotFound(_)) => None,
            Err(LoadError::NewerVersion { .. }) if self.replaces_newer => None,
            Err(err) => return Err(err.into()),
        };
        let (next, result) = apply(current)?;
        write_locked(
            &self.path,
            &self.rotator,
            &self.name,
            &self.migrator,
            &next,
            self.replaces_newer,
        )?;
        Ok(result)
    }

    fn lock_dir(&self) -> &Path {
        match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        }
    }
}

/// Implements [`Versioned`] and [`StoredEntity`] for one of the model
/// types. Kept here rather than in `model/` per that module's "pure data,
/// no storage I/O" convention.
macro_rules! impl_stored_entity {
    ($ty:ty, $id:ident, $kind_dir:literal $(, migrator = $migrator:expr)?) => {
        impl Versioned for $ty {
            const SCHEMA_VERSION: u32 = <$ty>::SCHEMA_VERSION;

            fn schema_version(&self) -> u32 {
                self.schema_version
            }
        }

        impl StoredEntity for $ty {
            type Id = $id;
            const KIND_DIR: &'static str = $kind_dir;

            fn id(&self) -> Self::Id {
                self.id
            }

            fn id_uuid(id: Self::Id) -> Uuid {
                id.0
            }

            fn id_from_uuid(uuid: Uuid) -> Self::Id {
                $id(uuid)
            }

            $(
                fn migrator() -> Migrator<Self> {
                    $migrator
                }
            )?
        }
    };
}

/// A migration step that reads the older value as `T` (whose reader accepts the older shape),
/// lets `upgrade` change it and writes it back.
fn typed_step<T: Versioned + 'static>(
    upgrade: fn(&mut T) -> bool,
) -> impl Fn(toml::Value) -> Result<toml::Value, String> + Send + Sync + 'static {
    move |value| {
        let mut typed: T = value
            .try_into()
            .map_err(|err| TomlProblem::mismatch(&err).to_string())?;
        upgrade(&mut typed);
        toml::Value::try_from(&typed).map_err(|err| err.to_string())
    }
}

use crate::model::{
    BroadcastGroup, BroadcastGroupId, ButtonBar, ButtonBarId, ColorProfile, ColorProfileId, Folder,
    FolderId, FtpProtocolProfile, HighlightProfile, HighlightProfileId, KeepaliveProfile,
    KeepaliveProfileId, KeyMappingProfile, KeyMappingProfileId, LocalShellProtocolProfile,
    ProtocolProfileId, RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile, Session,
    SessionId, SftpProtocolProfile, SshConfigProfile, SshConfigProfileId, SshProtocolProfile,
    TelnetProtocolProfile, VncProtocolProfile,
};

impl_stored_entity!(
    Session,
    SessionId,
    "sessions",
    migrator = Migrator::new().register(1, typed_step(Session::upgrade))
);
/// Version 2 of every protocol profile kind only added `tags`; a version 1 file reads as it is.
fn protocol_profile_migrator<T>() -> Migrator<T> {
    Migrator::new().register(1, Ok)
}

impl_stored_entity!(Folder, FolderId, "folders");
impl_stored_entity!(ColorProfile, ColorProfileId, "profiles/color");
impl_stored_entity!(
    HighlightProfile,
    HighlightProfileId,
    "profiles/highlight",
    // Version 2 only added colour forms; a version 1 file reads as it is.
    migrator = Migrator::new().register(1, Ok)
);
impl_stored_entity!(KeepaliveProfile, KeepaliveProfileId, "profiles/keepalive");
impl_stored_entity!(
    KeyMappingProfile,
    KeyMappingProfileId,
    "profiles/key-mapping"
);
impl_stored_entity!(SshConfigProfile, SshConfigProfileId, "profiles/ssh-config");
impl_stored_entity!(ButtonBar, ButtonBarId, "button-bars");
impl_stored_entity!(BroadcastGroup, BroadcastGroupId, "broadcast-groups");
impl_stored_entity!(
    SshProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/ssh",
    migrator = protocol_profile_migrator()
);
impl_stored_entity!(
    SftpProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/sftp",
    migrator = protocol_profile_migrator()
);
impl_stored_entity!(
    ScpProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/scp",
    migrator = protocol_profile_migrator()
);
impl_stored_entity!(
    TelnetProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/telnet",
    migrator = protocol_profile_migrator()
);
impl_stored_entity!(
    SerialProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/serial",
    migrator = protocol_profile_migrator()
);
impl_stored_entity!(
    RdpProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/rdp",
    migrator = protocol_profile_migrator()
);
impl_stored_entity!(
    VncProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/vnc",
    migrator = protocol_profile_migrator()
);
impl_stored_entity!(
    FtpProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/ftp",
    migrator = protocol_profile_migrator()
);
impl_stored_entity!(
    LocalShellProtocolProfile,
    ProtocolProfileId,
    "profiles/protocol/local-shell",
    migrator = protocol_profile_migrator()
);

#[cfg(feature = "fuzzing")]
pub mod fuzzing;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Folder;

    fn sample_folder() -> Folder {
        Folder {
            id: FolderId::random(),
            name: "Datacenter A".into(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        }
    }

    #[test]
    fn save_then_load_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let folder = sample_folder();

        store.save(&folder).expect("save");
        let loaded = store.load(folder.id).expect("load");

        assert!(!loaded.used_backup());
        assert_eq!(loaded.into_value(), folder);
    }

    #[test]
    fn out_of_range_schema_version_is_rejected_not_wrapped() {
        for version in ["-1", "4294967296", "4294967297"] {
            let raw = format!(
                "schema_version = {version}
name = \"x\"
"
            );
            let result = parse_with_migration(&raw, &Folder::migrator());
            assert!(
                matches!(result, Err(ParseFailure::InvalidSchemaVersion(_))),
                "{version}: {result:?}"
            );
        }
    }

    #[test]
    fn load_of_unknown_id_is_not_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");

        let result = store.load(FolderId::random());

        assert!(matches!(result, Err(LoadError::NotFound(_))));
    }

    #[test]
    fn list_reports_saved_ids_and_ignores_backups_and_lock_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let a = sample_folder();
        let b = sample_folder();
        store.save(&a).expect("save a");
        store.save(&b).expect("save b");
        // A second save of `a` produces a backup file alongside the
        // `.lock` file `open`/`save` already created; neither should show
        // up in `list()`.
        store.save(&a).expect("re-save a");

        let mut ids = store.list().expect("list");
        ids.sort_by_key(|id| id.0);
        let mut expected = vec![a.id, b.id];
        expected.sort_by_key(|id| id.0);

        assert_eq!(ids, expected);
    }

    #[test]
    fn delete_removes_the_file_and_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let folder = sample_folder();
        store.save(&folder).expect("save");

        store.delete(folder.id).expect("delete");
        assert!(matches!(store.load(folder.id), Err(LoadError::NotFound(_))));

        store.delete(folder.id).expect("second delete is a no-op");
    }

    /// Regression test directly modeling mRemoteNG #2278 (malformed store
    /// crashes next launch): a corrupted primary file must not be a hard
    /// error as long as a valid backup exists, and it must not silently
    /// return empty/default data either.
    #[test]
    fn load_falls_back_to_the_newest_valid_backup_when_primary_is_corrupt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let mut folder = sample_folder();
        folder.name = "v1".into();
        store.save(&folder).expect("save v1");
        std::thread::sleep(std::time::Duration::from_millis(2));
        folder.name = "v2".into();
        store.save(&folder).expect("save v2, backs up v1");
        std::thread::sleep(std::time::Duration::from_millis(2));
        folder.name = "v3".into();
        store.save(&folder).expect("save v3, backs up v2");

        // Corrupt the primary file (currently "v3") in place, simulating
        // mRemoteNG's malformed-import crash trigger.
        let path = dir
            .path()
            .join("folders")
            .join(format!("{}.toml", folder.id.0));
        fs::write(&path, b"this is not valid = = = toml").expect("corrupt primary");

        let loaded = store.load(folder.id).expect("falls back to backup");

        assert!(loaded.used_backup());
        assert_eq!(
            loaded.value().name,
            "v2",
            "must use the newest backup, not just any"
        );
    }

    #[test]
    fn load_errors_when_primary_and_every_backup_are_corrupt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let folder = sample_folder();
        store.save(&folder).expect("save v1");
        store.save(&folder).expect("save v2, backs up v1");

        let folder_dir = dir.path().join("folders");
        let path = folder_dir.join(format!("{}.toml", folder.id.0));
        fs::write(&path, b"not valid toml").expect("corrupt primary");
        for backup in store
            .rotator
            .list_backups(&folder.id.0.to_string())
            .unwrap()
        {
            fs::write(backup, b"also not valid toml").expect("corrupt backup");
        }

        let result = store.load(folder.id);

        assert!(matches!(result, Err(LoadError::CorruptNoBackup { .. })));
    }

    #[test]
    fn a_save_that_resets_the_backups_keeps_only_the_new_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = TypedStore::<Folder>::open(dir.path(), 5).expect("open");
        let folder = sample_folder();
        store.save(&folder).expect("save");
        store.save(&folder).expect("save again");
        let changed = Folder {
            name: "changed".into(),
            ..folder.clone()
        };

        store.save_resetting_backups(&changed).expect("save");
        assert_eq!(store.load(folder.id).expect("load").into_value(), changed);

        fs::write(store.entity_path(folder.id), "damaged").expect("write");
        let loaded = store.load(folder.id).expect("load");
        assert!(loaded.used_backup());
        assert_eq!(loaded.into_value(), changed);
        let backups = fs::read_dir(store.dir.join(".backups")).expect("backups");
        assert_eq!(backups.count(), 1);
    }

    #[test]
    fn a_store_with_a_short_lock_wait_gives_up_without_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SingletonStore::<Folder>::open(dir.path(), "folder.toml", 5)
            .expect("open")
            .with_lock_timeout(Duration::ZERO);
        let folder = sample_folder();
        store.save(&folder).expect("save");
        let before = fs::read(store.path()).expect("read");
        let changed = Folder {
            name: "changed".into(),
            ..folder.clone()
        };

        let held = FileLock::try_acquire(dir.path()).expect("lock");
        let update = store.update::<(), UpdateTestError, _>(|_| Ok((changed.clone(), ())));
        assert!(matches!(
            update,
            Err(UpdateTestError::Store(StoreError::Lock(
                LockError::TimedOut(..)
            )))
        ));
        assert!(matches!(
            store.save(&changed),
            Err(StoreError::Lock(LockError::TimedOut(..)))
        ));
        assert_eq!(fs::read(store.path()).expect("read"), before);

        drop(held);
        store.save(&changed).expect("free again");
        assert_eq!(store.load().expect("load").into_value(), changed);
    }

    #[test]
    fn singleton_store_round_trips_and_reports_not_found_before_first_save() {
        #[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
        struct Settings {
            theme: String,
            schema_version: u32,
        }
        impl Versioned for Settings {
            const SCHEMA_VERSION: u32 = 1;
            fn schema_version(&self) -> u32 {
                self.schema_version
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<Settings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");

        assert!(matches!(store.load(), Err(LoadError::NotFound(_))));

        let settings = Settings {
            theme: "dark".into(),
            schema_version: 1,
        };
        store.save(&settings).expect("save");

        assert_eq!(store.load().expect("load").into_value(), settings);
    }

    #[test]
    fn purge_removes_the_file_and_every_backup_and_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let folder = sample_folder();
        let other = sample_folder();
        for _ in 0..3 {
            store.save(&folder).expect("save");
        }
        store.save(&other).expect("save other");
        store.save(&other).expect("re-save other");
        let stem = folder.id.0.to_string();
        assert!(!store.rotator.list_backups(&stem).unwrap().is_empty());

        store.purge(folder.id).expect("purge");

        assert!(matches!(store.load(folder.id), Err(LoadError::NotFound(_))));
        assert!(store.rotator.list_backups(&stem).unwrap().is_empty());
        assert_eq!(
            store
                .rotator
                .list_backups(&other.id.0.to_string())
                .unwrap()
                .len(),
            1,
            "other entities' backups are untouched"
        );
        store.purge(folder.id).expect("second purge is a no-op");
    }

    #[test]
    fn a_purge_that_cannot_remove_a_backup_keeps_the_entity_listed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let folder = sample_folder();
        store.save(&folder).expect("save");
        store.save(&folder).expect("re-save");
        let stem = folder.id.0.to_string();
        // A directory under a backup's name cannot be unlinked as a file.
        let stuck = store
            .rotator
            .backup_dir()
            .join(format!("{stem}.{:020}-stuck.toml", 1));
        std::fs::create_dir(&stuck).expect("stuck backup");
        std::fs::write(stuck.join("keep"), "x").expect("fill");

        assert!(store.purge(folder.id).is_err());
        assert_eq!(store.list().expect("list"), [folder.id], "still listed");

        std::fs::remove_dir_all(&stuck).expect("unstick");
        store.purge(folder.id).expect("retry");
        assert!(store.list().expect("list").is_empty());
        assert!(store.rotator.list_backups(&stem).unwrap().is_empty());
    }

    #[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
    struct Counter {
        count: u32,
        schema_version: u32,
    }

    impl Versioned for Counter {
        const SCHEMA_VERSION: u32 = 1;
        fn schema_version(&self) -> u32 {
            self.schema_version
        }
    }

    impl Counter {
        fn new(count: u32) -> Self {
            Self {
                count,
                schema_version: Self::SCHEMA_VERSION,
            }
        }
    }

    #[derive(Debug, thiserror::Error)]
    enum UpdateTestError {
        #[error(transparent)]
        Store(#[from] StoreError),
        #[error(transparent)]
        Load(#[from] LoadError),
        #[error("refused")]
        Refused,
    }

    #[test]
    fn lock_dir_of_a_bare_file_name_is_the_current_directory() {
        let store = |path: &str| SingletonStore::<Counter> {
            path: PathBuf::from(path),
            name: "a".into(),
            rotator: BackupRotator::new(PathBuf::from(".backups"), 0),
            migrator: Migrator::new(),
            replaces_newer: false,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
        };

        assert_eq!(store("a.toml").lock_dir(), Path::new("."));
        assert_eq!(store("dir/a.toml").lock_dir(), Path::new("dir"));
    }

    /// Two updaters, each with its own store handle (as two processes would
    /// have), increment one counter concurrently. The read-modify-write
    /// window is widened with a sleep; without the lock spanning load
    /// through write, increments would be lost.
    #[test]
    fn concurrent_updates_are_serialised_with_no_lost_update() {
        const PER_THREAD: u32 = 25;
        let dir = tempfile::tempdir().expect("tempdir");
        SingletonStore::open(dir.path(), "counter.toml", 0)
            .expect("open")
            .save(&Counter::new(0))
            .expect("seed");

        let updater = |root: PathBuf| {
            move || {
                let store: SingletonStore<Counter> =
                    SingletonStore::open(&root, "counter.toml", 0).expect("open");
                for _ in 0..PER_THREAD {
                    store
                        .update(|current| {
                            let count = current.expect("seeded").into_value().count;
                            std::thread::sleep(Duration::from_millis(1));
                            Ok::<_, UpdateTestError>((Counter::new(count + 1), ()))
                        })
                        .expect("update");
                }
            }
        };
        let a = std::thread::spawn(updater(dir.path().to_path_buf()));
        let b = std::thread::spawn(updater(dir.path().to_path_buf()));
        a.join().expect("updater a");
        b.join().expect("updater b");

        let store: SingletonStore<Counter> =
            SingletonStore::open(dir.path(), "counter.toml", 0).expect("open");
        assert_eq!(store.load().expect("load").value().count, 2 * PER_THREAD);
    }

    #[test]
    fn update_sees_a_missing_file_as_none_and_an_error_writes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<Counter> =
            SingletonStore::open(dir.path(), "counter.toml", 5).expect("open");

        let refused = store.update(|current| {
            assert!(current.is_none());
            Err::<(Counter, ()), _>(UpdateTestError::Refused)
        });
        assert!(matches!(refused, Err(UpdateTestError::Refused)));
        assert!(!store.path().exists(), "an aborted update writes nothing");

        let created = store.update(|current| {
            assert!(current.is_none());
            Ok::<_, UpdateTestError>((Counter::new(7), "created"))
        });
        assert_eq!(created.expect("create"), "created");
        assert_eq!(store.load().expect("load").value().count, 7);
    }

    fn counter_store(dir: &Path) -> SingletonStore<Counter> {
        SingletonStore::open(dir, "counter.toml", 5).expect("open")
    }

    const NEWER: &str = "count = 9\nschema_version = 2\n";

    /// The counter file holding `count = 2` with a backup of `count = 1`.
    fn counter_with_a_backup(dir: &Path) -> SingletonStore<Counter> {
        let store = counter_store(dir);
        store.save(&Counter::new(1)).expect("save 1");
        store.save(&Counter::new(2)).expect("save 2");
        store
    }

    fn backups_of(store: &SingletonStore<Counter>) -> Vec<String> {
        store
            .rotator
            .list_backups(&store.name)
            .expect("backups")
            .into_iter()
            .map(|path| fs::read_to_string(path).expect("read backup"))
            .collect()
    }

    #[test]
    fn a_newer_primary_is_refused_even_with_a_valid_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = counter_with_a_backup(dir.path());
        fs::write(store.path(), NEWER).expect("write");

        let err = store.load().expect_err("refused");

        assert!(
            matches!(
                &err,
                LoadError::NewerVersion { path, found: 2, supported: 1 } if path == store.path()
            ),
            "{err}"
        );
    }

    #[test]
    fn a_newer_backup_before_a_valid_one_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = counter_with_a_backup(dir.path());
        std::thread::sleep(Duration::from_millis(2));
        fs::write(store.path(), NEWER).expect("write");
        store
            .rotator
            .rotate(&store.name, store.path())
            .expect("back up the newer file");
        fs::write(store.path(), "not = = toml").expect("damage");

        assert!(matches!(store.load(), Err(LoadError::NewerVersion { .. })));
    }

    #[test]
    fn saving_over_a_newer_file_changes_neither_file_nor_backups() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = counter_with_a_backup(dir.path());
        fs::write(store.path(), NEWER).expect("write");
        let backups = backups_of(&store);

        let saved = store.save(&Counter::new(3));

        assert!(matches!(saved, Err(StoreError::NewerVersion { .. })));
        assert_eq!(fs::read_to_string(store.path()).expect("read"), NEWER);
        assert_eq!(backups_of(&store), backups);
    }

    #[test]
    fn an_update_of_a_newer_file_writes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = counter_with_a_backup(dir.path());
        fs::write(store.path(), NEWER).expect("write");

        let updated =
            store.update(|_| -> Result<(Counter, ()), UpdateTestError> { unreachable!() });

        assert!(matches!(
            updated,
            Err(UpdateTestError::Load(LoadError::NewerVersion { .. }))
        ));
        assert_eq!(fs::read_to_string(store.path()).expect("read"), NEWER);
    }

    #[test]
    fn a_store_replacing_newer_files_writes_and_keeps_the_newer_file_as_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = counter_store(dir.path()).replacing_newer();
        fs::write(store.path(), NEWER).expect("write");
        assert!(matches!(store.load(), Err(LoadError::NewerVersion { .. })));

        store
            .update(|current| {
                assert!(current.is_none());
                Ok::<_, UpdateTestError>((Counter::new(3), ()))
            })
            .expect("update");

        assert_eq!(store.load().expect("load").value().count, 3);
        assert_eq!(backups_of(&store), [NEWER]);

        fs::write(store.path(), NEWER).expect("write");
        store.save(&Counter::new(4)).expect("save");
        assert_eq!(store.load().expect("load").value().count, 4);
    }

    /// A damaged counter file whose newest readable backup is of a newer version, with a
    /// damaged backup after it.
    fn damaged_over_a_newer_backup(dir: &Path) -> SingletonStore<Counter> {
        let store = counter_with_a_backup(dir);
        for contents in [NEWER, "not = = toml"] {
            std::thread::sleep(Duration::from_millis(2));
            fs::write(store.path(), contents).expect("write");
            store
                .rotator
                .rotate(&store.name, store.path())
                .expect("back up");
        }
        store
    }

    #[test]
    fn saving_over_a_damaged_file_with_a_newer_backup_keeps_that_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = damaged_over_a_newer_backup(dir.path());
        let backups = backups_of(&store);
        assert!(matches!(store.load(), Err(LoadError::NewerVersion { .. })));

        for count in 0..6 {
            let saved = store.save(&Counter::new(count));

            assert!(
                matches!(&saved, Err(StoreError::NewerVersion { path, found: 2, supported: 1 })
                    if fs::read_to_string(path).expect("read") == NEWER),
                "{saved:?}"
            );
        }
        let updated =
            store.update(|_| -> Result<(Counter, ()), UpdateTestError> { unreachable!() });

        assert!(matches!(
            updated,
            Err(UpdateTestError::Load(LoadError::NewerVersion { .. }))
        ));
        assert_eq!(
            fs::read_to_string(store.path()).expect("read"),
            "not = = toml"
        );
        assert_eq!(backups_of(&store), backups);
    }

    #[test]
    fn a_typed_store_keeps_the_newer_backup_of_a_damaged_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let folder = sample_folder();
        let path = store.entity_path(folder.id);
        let stem = folder.id.0.to_string();
        fs::write(&path, "schema_version = 99\n").expect("write");
        store.rotator.rotate(&stem, &path).expect("back up");
        fs::write(&path, "not = = toml").expect("damage");

        let saved = store.save(&folder);

        assert!(matches!(
            saved,
            Err(StoreError::NewerVersion { found: 99, .. })
        ));
        assert_eq!(fs::read_to_string(&path).expect("read"), "not = = toml");
        assert_eq!(store.rotator.list_backups(&stem).expect("backups").len(), 1);
    }

    #[test]
    fn a_damaged_file_with_a_readable_backup_is_written_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        // The newer backup lies behind a readable one, so loading does not report it.
        let store = damaged_over_a_newer_backup(dir.path());
        std::thread::sleep(Duration::from_millis(2));
        fs::write(store.path(), "count = 5\nschema_version = 1\n").expect("write");
        store
            .rotator
            .rotate(&store.name, store.path())
            .expect("back up");
        fs::write(store.path(), "not = = toml").expect("damage");

        store.save(&Counter::new(6)).expect("save");
        fs::write(store.path(), "not = = toml").expect("damage");
        store
            .update(|current| {
                assert!(current.is_some_and(|loaded| loaded.used_backup()));
                Ok::<_, UpdateTestError>((Counter::new(7), ()))
            })
            .expect("update");

        assert_eq!(store.load().expect("load").value().count, 7);
    }

    #[test]
    fn a_missing_file_is_written_whatever_its_backups_hold() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = damaged_over_a_newer_backup(dir.path());
        fs::remove_file(store.path()).expect("remove");

        store.save(&Counter::new(3)).expect("save");

        assert_eq!(store.load().expect("load").value().count, 3);
    }

    #[test]
    fn a_store_replacing_newer_files_writes_over_a_damaged_file_with_a_newer_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = damaged_over_a_newer_backup(dir.path()).replacing_newer();

        store
            .update(|current| {
                assert!(current.is_none());
                Ok::<_, UpdateTestError>((Counter::new(3), ()))
            })
            .expect("update");
        fs::write(store.path(), "not = = toml").expect("damage");
        store.save(&Counter::new(4)).expect("save");

        assert_eq!(store.load().expect("load").value().count, 4);
    }

    #[test]
    fn a_newer_file_can_still_be_deleted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: TypedStore<Folder> = TypedStore::open(dir.path(), 5).expect("open");
        let folder = sample_folder();
        for remove in [TypedStore::delete, TypedStore::purge] {
            fs::write(store.entity_path(folder.id), "schema_version = 99\n").expect("write");

            remove(&store, folder.id).expect("removed");

            assert!(!store.entity_path(folder.id).exists());
        }
    }

    #[test]
    fn try_map_keeps_the_backup_provenance() {
        let path = PathBuf::from("backup.toml");
        let mapped: Result<Loaded<u32>, ()> = Loaded::FromBackup {
            value: 2u32,
            backup_path: path.clone(),
        }
        .try_map(|v| Ok(v * 10));
        assert!(matches!(
            mapped,
            Ok(Loaded::FromBackup { value: 20, backup_path }) if backup_path == path
        ));
        assert!(Loaded::Fresh(1u32).try_map(|_| Err::<u32, _>(())).is_err());
    }

    mod highlight_versions {
        use super::*;
        use crate::model::{HighlightColor, HighlightRole};

        const ID: &str = "4c1d2f8e-58a6-4b8e-9d0c-2b6f1a3e7c90";

        /// A profile file exactly as a build before palette colours wrote it.
        fn version_1_file() -> String {
            format!(
                "id = \"{ID}\"\nname = \"Old\"\nschema_version = 1\n\n[[rules]]\nregex = \"ERROR\"\nenabled = true\nstyle = \"BOLD\"\n\n[rules.fg]\nr = 255\ng = 0\nb = 0\n"
            )
        }

        fn store(dir: &Path) -> TypedStore<HighlightProfile> {
            TypedStore::open(dir, 5).expect("open")
        }

        fn id() -> HighlightProfileId {
            HighlightProfileId(Uuid::parse_str(ID).expect("uuid"))
        }

        #[test]
        fn an_older_rgb_profile_loads_and_saves_back_byte_for_byte_at_version_1() {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = store(dir.path());
            let path = store.entity_path(id());
            fs::write(&path, version_1_file()).expect("write");

            let loaded = store.load(id()).expect("load").into_value();
            assert_eq!(loaded.schema_version, HighlightProfile::SCHEMA_VERSION);
            assert_eq!(
                loaded.rules[0].fg,
                Some(HighlightColor::Rgb(crate::model::Rgb {
                    r: 255,
                    g: 0,
                    b: 0
                }))
            );
            store.save(&loaded).expect("save");

            assert_eq!(fs::read_to_string(&path).expect("read"), version_1_file());
        }

        #[test]
        fn a_profile_with_a_role_colour_is_written_at_version_2_and_reads_back() {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = store(dir.path());
            fs::write(store.entity_path(id()), version_1_file()).expect("write");
            let mut profile = store.load(id()).expect("load").into_value();
            profile.rules[0].bg = Some(HighlightColor::Role(HighlightRole::Danger));

            store.save(&profile).expect("save");

            let written = fs::read_to_string(store.entity_path(id())).expect("read");
            assert!(written.contains("schema_version = 2\n"), "{written}");
            assert!(written.contains("role = \"danger\""), "{written}");
            assert_eq!(store.load(id()).expect("load").into_value(), profile);
        }
    }

    mod protocol_profile_versions {
        use super::*;
        use crate::model::SshProtocolProfile;

        const ID: &str = "5d2e3f9a-69b7-4c9f-8e1d-3c7a2b4f8d01";

        /// A profile file exactly as a build before profile tags wrote it.
        fn version_1_file() -> String {
            format!(
                "id = \"{ID}\"\nname = \"Lab\"\nschema_version = 1\n\n[endpoint]\nport = 2222\n"
            )
        }

        fn id() -> ProtocolProfileId {
            ProtocolProfileId(Uuid::parse_str(ID).expect("uuid"))
        }

        fn store(dir: &Path) -> TypedStore<SshProtocolProfile> {
            TypedStore::open(dir, 5).expect("open")
        }

        #[test]
        fn an_untagged_version_1_profile_loads_and_saves_back_byte_for_byte() {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = store(dir.path());
            fs::write(store.entity_path(id()), version_1_file()).expect("write");

            let loaded = store.load(id()).expect("load").into_value();
            assert_eq!(loaded.schema_version, SshProtocolProfile::SCHEMA_VERSION);
            assert!(loaded.tags.is_empty());
            assert_eq!(loaded.endpoint.port, Some(2222));
            store.save(&loaded).expect("save");

            assert_eq!(
                fs::read_to_string(store.entity_path(id())).expect("read"),
                version_1_file()
            );
        }

        #[test]
        fn a_tagged_profile_is_written_at_version_2_and_reads_back() {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = store(dir.path());
            fs::write(store.entity_path(id()), version_1_file()).expect("write");
            let mut profile = store.load(id()).expect("load").into_value();
            profile.tags = vec!["Core".to_owned(), "lab".to_owned()];

            store.save(&profile).expect("save");

            let written = fs::read_to_string(store.entity_path(id())).expect("read");
            assert!(written.contains("schema_version = 2\n"), "{written}");
            assert!(written.contains("tags = ["), "{written}");
            assert_eq!(store.load(id()).expect("load").into_value(), profile);
        }

        #[test]
        fn a_profile_of_a_newer_schema_is_refused() {
            let dir = tempfile::tempdir().expect("tempdir");
            let store = store(dir.path());
            let newer = version_1_file().replace("schema_version = 1", "schema_version = 3");
            fs::write(store.entity_path(id()), newer).expect("write");

            assert!(store.load(id()).is_err());
        }
    }

    /// Damaged session files whose port knock sequence must stay out of every message.
    mod knock_sequences {
        use std::fs::File;
        use std::sync::Arc;

        use super::*;
        use crate::model::{
            KnockProtocol, KnockSequence, KnockStep, ProtocolConfig, SshSessionConfig,
            TerminalSettings,
        };

        const PORTS: [&str; 2] = ["47001", "47002"];

        fn session() -> Session {
            let mut config = SshSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: "h".into(),
                port: None,
                auth_method: None,
                algorithm_profile: None,
                credential: None,
                proxy: None,
                username: None,
                transfer_mode: None,
                transfer_limit: None,
                options: Default::default(),
            };
            config.options.knock = Some(KnockSequence(
                PORTS
                    .iter()
                    .map(|port| KnockStep {
                        port: port.parse().expect("port"),
                        protocol: KnockProtocol::Tcp,
                        delay_ms: 5,
                    })
                    .collect(),
            ));
            Session {
                accent: None,
                id: SessionId::random(),
                name: "s".into(),
                folder: None,
                tags: Vec::new(),
                protocol: ProtocolConfig::Ssh(config),
                schema_version: Session::SCHEMA_VERSION,
                terminal: TerminalSettings::default(),
                order: None,
                description: String::new(),
                notes: String::new(),
                protocol_profile: None,
            }
        }

        /// The stored session with `from` replaced by `to` in its file.
        fn damaged(dir: &Path, from: &str, to: &str) -> (TypedStore<Session>, Session) {
            let store = TypedStore::open(dir, 5).expect("open");
            let session = session();
            store.save(&session).expect("save");
            damage(&store, &session, from, to);
            (store, session)
        }

        fn damage(store: &TypedStore<Session>, session: &Session, from: &str, to: &str) {
            let path = store.entity_path(session.id);
            let text = fs::read_to_string(&path).expect("read");
            assert!(text.contains(from), "{text}");
            fs::write(&path, text.replacen(from, to, 1)).expect("damage");
        }

        /// The message of the failed load and its `last_error`.
        fn failure(from: &str, to: &str) -> (String, String) {
            let dir = tempfile::tempdir().expect("tempdir");
            let (store, session) = damaged(dir.path(), from, to);
            let err = store.load(session.id).expect_err("does not load");
            let shown = err.to_string();
            let LoadError::CorruptNoBackup { last_error, .. } = err else {
                panic!("{err:?}");
            };
            for port in PORTS {
                assert!(!last_error.contains(port), "{last_error}");
                assert!(!shown.contains(port), "{shown}");
            }
            (shown, last_error)
        }

        #[test]
        fn a_syntax_error_names_the_place_but_not_the_line_text() {
            let text = toml::to_string_pretty(&session()).expect("toml");
            let line = 1 + text
                .lines()
                .position(|line| line.contains(PORTS[0]))
                .expect("the port is stored");
            let (shown, last_error) = failure("port = 47001", "port = 47001 47003");
            for text in [shown, last_error] {
                assert!(text.contains(&format!("line {line}, column ")), "{text}");
                assert!(!text.contains("47003"), "{text}");
            }
        }

        #[test]
        fn a_wrong_type_names_what_was_expected_but_not_the_value() {
            let (_, last_error) = failure("port = 47001", "port = \"47001\"");
            assert!(
                last_error.ends_with("invalid type: string, expected u16"),
                "{last_error}"
            );
            let (_, last_error) = failure("port = 47001", "port = 470011");
            assert!(
                last_error.ends_with("invalid value: integer, expected u16"),
                "{last_error}"
            );
        }

        #[test]
        fn an_unknown_variant_is_not_quoted() {
            let (_, last_error) = failure("protocol = \"tcp\"", "protocol = \"47001\"");
            assert!(
                last_error.ends_with("unknown variant, expected `tcp` or `udp`"),
                "{last_error}"
            );
        }

        #[test]
        fn a_missing_field_is_still_named() {
            let (_, last_error) = failure("port = 47001\n", "");
            assert!(last_error.ends_with("missing field `port`"), "{last_error}");
        }

        #[test]
        fn the_backup_fallback_warning_holds_no_port() {
            for to in ["port = 47001 47003", "port = \"47001\""] {
                let dir = tempfile::tempdir().expect("tempdir");
                let store = TypedStore::open(dir.path(), 5).expect("open");
                let session = session();
                store.save(&session).expect("save");
                store.save(&session).expect("save again, backs up");
                damage(&store, &session, "port = 47001", to);
                let log = dir.path().join("log.txt");
                let subscriber = tracing_subscriber::fmt()
                    .with_writer(Arc::new(File::create(&log).expect("log")))
                    .finish();

                let loaded = tracing::subscriber::with_default(subscriber, || {
                    store.load(session.id).expect("the backup loads")
                });

                assert!(loaded.used_backup());
                let logged = fs::read_to_string(log).expect("log");
                assert!(logged.contains("store file failed to load"), "{logged}");
                for port in PORTS {
                    assert!(!logged.contains(port), "{logged}");
                }
            }
        }
    }
}
