//! Link entries: vault entries whose secret is read from an external credential source on
//! each use ([`Vault::put_link`], [`Vault::open_entry`]).
//!
//! A link is an ordinary record in `entries/` with its own id, so sessions, profiles, tag
//! credentials and scripts reference it like any entry. Its label, username and tags are
//! local metadata; its `external` blob holds the source and item ids; its secret blob holds
//! only the link kind tag. [`Vault::get_entry`] refuses links, so only callers that opted in
//! through [`Vault::open_entry`] ever see an external secret.
//!
//! The source is never called with the vault borrowed: [`Vault::open_entry`] decrypts the
//! link and returns a [`PendingFetch`], and [`PendingFetch::fetch`] runs once the caller has
//! released the vault (a slow `bw` call must not hold the app's vault mutex). The fetch goes
//! through a [`SourceHandle`], so it still refuses once the vault has locked.
//!
//! `vault.toml` carries the `external_links` flag while any link exists, so builds without
//! links refuse the vault instead of rotating its key past records they cannot read: it is
//! set before the first link is written and cleared only after the last one is deleted.

use std::fmt;
use std::path::PathBuf;

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_core::storage::{FileLock, LoadError, Loaded};

use crate::entry::{EntryOrigin, ExternalLink, LinkEntry, VaultEntry};
use crate::error::{Result, VaultError};
use crate::source::{ExternalDetails, SourceError, SourceHandle};
use crate::vault::Vault;

/// How often a link write sets the flag again after a concurrent delete of the last link
/// cleared it.
const FLAG_ATTEMPTS: usize = 3;

/// What [`Vault::open_entry`] found for an id.
#[derive(Debug)]
pub enum Opened {
    /// An entry holding its own secret, read as [`Vault::get_entry`] reads it.
    Local(Loaded<VaultEntry>),
    /// A link entry; call [`PendingFetch::fetch`] after releasing the vault.
    External(PendingFetch),
}

/// A link entry ready to read its secret from its source. Holds the decrypted link and local
/// metadata and a [`SourceHandle`], never the vault, so it can be used after the vault guard
/// is dropped; the handle refuses with [`VaultError::Locked`] once the vault has locked.
pub struct PendingFetch {
    handle: SourceHandle,
    entry: LinkEntry,
    /// Set when the link record was read from a backup.
    backup: Option<PathBuf>,
}

impl PendingFetch {
    pub fn id(&self) -> CredentialRef {
        self.entry.id
    }

    pub fn link(&self) -> ExternalLink {
        self.entry.link
    }

    pub fn label(&self) -> Option<&str> {
        self.entry.label.as_deref()
    }

    /// The link's source, e.g. to unlock it after [`PendingFetch::fetch`] reported it locked.
    pub fn source(&self) -> &SourceHandle {
        &self.handle
    }

    /// Reads the item's secret from the source now; nothing is cached, so every call asks the
    /// source again. Blocking; call off the UI thread and without holding the vault. The
    /// entry's username is the local one, else the item's (an empty item username counts as
    /// none). [`Loaded::FromBackup`] when the link itself was read from a backup.
    ///
    /// [`VaultError::Locked`] once the vault has locked; [`VaultError::Source`] for any source
    /// failure, [`SourceError::WrongKind`] included when the item's secret is not the kind the
    /// link expects.
    pub fn fetch(&self) -> Result<Loaded<VaultEntry>> {
        let link = self.entry.link;
        let secret = self.handle.fetch(link.item, link.expects)?;
        if !link.accepts(&secret.kind) {
            return Err(VaultError::Source {
                source: link.source,
                error: SourceError::WrongKind,
            });
        }
        let username = match &self.entry.username {
            Some(local) => Some(Secret::new(local.expose_secret().clone())),
            None => secret
                .username
                .filter(|username| !username.expose_secret().trim().is_empty()),
        };
        let details = ExternalDetails {
            host: secret.host,
            fields: secret.fields,
        }
        .under_local(self.entry.host.as_deref(), &self.entry.fields);
        let entry = VaultEntry {
            id: self.entry.id,
            kind: secret.kind,
            label: self.entry.label.clone(),
            username,
            tags: self.entry.tags.clone(),
            host: details.host,
            fields: details.fields,
        };
        Ok(match &self.backup {
            None => Loaded::Fresh(entry),
            Some(path) => Loaded::FromBackup {
                value: entry,
                backup_path: path.clone(),
            },
        })
    }
}

impl fmt::Debug for PendingFetch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingFetch")
            .field("id", &self.entry.id)
            .field("link", &self.entry.link)
            .field("from_backup", &self.backup.is_some())
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Writes a link entry: label, username, tags and link sealed under the DEK like any
    /// entry's metadata, and no secret. Replaces a link with the same id (a new target or new
    /// details); refused with [`VaultError::LocalEntry`] when the id holds an entry with its
    /// own secret. The source need not be attached. Sets the `vault.toml` links flag first.
    /// Fails with [`VaultError::KeyChanged`], writing nothing, when another process rotated the
    /// DEK since this one unlocked.
    pub fn put_link(&mut self, link: &LinkEntry) -> Result<()> {
        let keys = self.unlocked()?;
        let result = (|| {
            let _lock = self.links_flagged_lock()?;
            let previous = self.entries.load(link.id).ok().map(Loaded::into_value);
            if previous.as_ref().is_some_and(|record| !record.is_link()) {
                return Err(VaultError::LocalEntry(link.id));
            }
            let record = self.cipher.encrypt_link(keys.write_key(), link)?;
            let record = Self::keep_scripts(keys, previous.as_ref(), record)?;
            self.entries.save(&record)?;
            Ok(())
        })();
        match &result {
            Ok(()) => self
                .labels
                .set(link.id, link.label.clone(), link.tags.clone()),
            Err(_) => {
                if let Err(err) = self.clear_links_flag() {
                    tracing::warn!(vault_id = %self.id, error = %err, "external links flag could not be cleared");
                }
            }
        }
        result
    }

    /// Whether the entry holds its own secret or links to a source, decrypting the link blob
    /// only - never a secret blob. Errors as [`Vault::get_entry`] otherwise.
    pub fn entry_origin(&self, id: CredentialRef) -> Result<EntryOrigin> {
        let keys = self.unlocked()?;
        let record = self.load_record(id)?.into_value();
        if record.id() != id {
            return Err(VaultError::EntryIdMismatch);
        }
        if !record.is_link() {
            return Ok(EntryOrigin::Local);
        }
        match self
            .cipher
            .decrypt_external_with_any(&keys.read_keys(), &record)
        {
            Err(VaultError::Decrypt) if self.keys_changed() => Err(VaultError::KeyChanged),
            result => Ok(result?.map_or(EntryOrigin::Local, EntryOrigin::External)),
        }
    }

    /// Opens any entry: [`Opened::Local`] as [`Vault::get_entry`] reads it, or for a link
    /// [`Opened::External`] with the decrypted link, ready to fetch once the caller releases
    /// the vault. No source is called here. [`VaultError::SourceNotAttached`] when the link's
    /// source is not attached; errors as [`Vault::get_entry`] otherwise.
    pub fn open_entry(&self, id: CredentialRef) -> Result<Opened> {
        let keys = self.unlocked()?;
        let loaded = self.load_record(id)?;
        if !loaded.value().is_link() {
            return self.decrypt_local(keys, loaded, id).map(Opened::Local);
        }
        let backup = match &loaded {
            Loaded::Fresh(_) => None,
            Loaded::FromBackup { backup_path, .. } => {
                tracing::warn!(vault_id = %self.id, "vault link entry was read from a backup and may be stale");
                Some(backup_path.clone())
            }
        };
        let record = loaded.into_value();
        if record.id() != id {
            return Err(VaultError::EntryIdMismatch);
        }
        let entry = match self
            .cipher
            .decrypt_link_with_any(&keys.read_keys(), &record)
        {
            Err(VaultError::Decrypt) if self.keys_changed() => return Err(VaultError::KeyChanged),
            result => result?,
        };
        let source = entry.link.source;
        let handle = self
            .sources()
            .get(source)
            .ok_or(VaultError::SourceNotAttached(source))?;
        Ok(Opened::External(PendingFetch {
            handle,
            entry,
            backup,
        }))
    }

    /// The vault lock, taken once `vault.toml` has the links flag set (set first when needed).
    fn links_flagged_lock(&self) -> Result<FileLock> {
        for _ in 0..FLAG_ATTEMPTS {
            if !self.reload()?.external_links {
                self.update_file(|file| {
                    self.check_keys(file)?;
                    file.external_links = true;
                    Ok(())
                })?;
            }
            let lock = self.vault_lock()?;
            let file = self.reload()?;
            self.check_keys(&file)?;
            // A delete of the last link in another process may have cleared it.
            if file.external_links {
                return Ok(lock);
            }
        }
        Err(VaultError::LinksChanged)
    }

    /// Clears the links flag when no link entry is left, checked under the vault lock.
    pub(crate) fn clear_links_flag(&self) -> Result<()> {
        if !self.reload()?.external_links {
            return Ok(());
        }
        self.update_file(|file| {
            if !self.any_link()? {
                file.external_links = false;
            }
            Ok(())
        })
    }

    /// Whether any stored entry may be a link, read from the records' shape without
    /// decrypting anything. An entry that cannot be read counts as one, so the flag stays.
    fn any_link(&self) -> Result<bool> {
        for id in self.entries.list()? {
            match self.entries.load(id) {
                Ok(loaded) if !loaded.value().is_link() => {}
                Err(LoadError::NotFound(_)) => {}
                _ => return Ok(true),
            }
        }
        Ok(false)
    }
}
