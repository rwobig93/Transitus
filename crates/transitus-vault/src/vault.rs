use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use transitus_core::model::CredentialRef;
use transitus_core::storage::{LoadError, Loaded, SingletonStore, TypedStore, Versioned};
use uuid::Uuid;

use crate::dek::{self, Dek, WrappedDek};
use crate::entry::{EntryCipher, EntryRecord, VaultEntry, XChaChaEntryCipher};
use crate::error::{Result, VaultError};
use crate::kek::{KekProvider, Slot};

/// File holding the vault id and every key slot's wrapped DEK.
pub const VAULT_FILE: &str = "vault.toml";

/// No backups of the vault file: it only changes when a key slot changes, so every backup
/// would be a DEK wrapped under a retired KEK (an old master password, a revoked keyring
/// entry) that must stop working. Crash safety comes from the atomic write instead.
const VAULT_FILE_BACKUPS: usize = 0;

/// Entry files keep rotating backups on [`Vault::put_entry`] so a corrupt entry file can
/// fall back to its previous version ([`Vault::get_entry`] reports that as
/// [`Loaded::FromBackup`]). Trade-off: the DEK never rotates, so up to this many superseded
/// ciphertexts (e.g. a changed password's old value) stay decryptable by anyone who later
/// obtains the DEK. [`Vault::delete_entry`] purges them, so a deleted credential leaves
/// nothing behind; full protection for superseded values needs DEK rotation.
const ENTRY_BACKUPS: usize = 5;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    schema_version: u32,
    vault_id: Uuid,
    slots: Vec<SlotRecord>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlotRecord {
    slot: Slot,
    dek: WrappedDek,
}

impl VaultFile {
    fn slot(&self, slot: Slot) -> Option<&SlotRecord> {
        self.slots.iter().find(|record| record.slot == slot)
    }

    fn slot_mut(&mut self, slot: Slot) -> Option<&mut SlotRecord> {
        self.slots.iter_mut().find(|record| record.slot == slot)
    }
}

impl Versioned for VaultFile {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// A credential vault directory:
///
/// - `vault.toml` - vault id plus one wrapped DEK per key slot (never the DEK itself);
/// - `entries/<id>.toml` - one encrypted entry per file, with `entries/.backups/`.
///
/// The plaintext DEK exists in memory only between [`Vault::unlock`] and [`Vault::lock`].
/// Entries are decrypted one at a time by [`Vault::get_entry`] when a connection needs
/// them - never in bulk at unlock (the mRemoteNG CVE-2023-30367 failure mode).
///
/// Auto-lock: the app calls [`Vault::touch`] on user activity and [`Vault::check_idle`]
/// periodically, and calls [`Vault::lock`] directly from its OS suspend / screen-lock event
/// handlers (phase 4); this crate does not hook OS events itself. Only `touch` and a
/// successful unlock reset the idle timer - vault operations do not, so automated credential
/// fetches (scripts, reconnect loops) cannot keep an unattended vault unlocked.
///
/// Every change to `vault.toml` is a load-modify-write under the store's cross-process lock
/// ([`SingletonStore::update`]), so the GUI and headless CLI never lose each other's slot
/// changes.
pub struct Vault {
    id: Uuid,
    file: SingletonStore<VaultFile>,
    entries: TypedStore<EntryRecord>,
    cipher: Box<dyn EntryCipher>,
    dek: Option<Dek>,
    last_activity: Instant,
}

impl Vault {
    /// Creates a new vault in `dir` with a fresh random DEK wrapped by `provider`, returned
    /// unlocked. Fails if a vault already exists there (checked under the store lock, so two
    /// concurrent creates cannot both succeed). A keyring provider's vault id becomes the new
    /// vault's id; otherwise a random one is generated.
    pub fn create(dir: &Path, provider: &dyn KekProvider) -> Result<Self> {
        let (file, entries) = Self::stores(dir)?;
        // Fast path only, before the (possibly slow) wrap; the check that counts is below.
        if file.path().exists() {
            return Err(VaultError::AlreadyInitialized);
        }
        let vault_id = provider.bound_vault_id().unwrap_or_else(Uuid::new_v4);
        let dek = Dek::generate()?;
        let wrapped = Self::wrap_checked(provider, &dek, vault_id)?;
        file.update(|current| {
            if current.is_some() {
                return Err(VaultError::AlreadyInitialized);
            }
            let new_file = VaultFile {
                schema_version: VaultFile::SCHEMA_VERSION,
                vault_id,
                slots: vec![SlotRecord {
                    slot: provider.slot(),
                    dek: wrapped,
                }],
            };
            Ok((new_file, ()))
        })?;
        tracing::info!(%vault_id, slot = %provider.slot(), "vault created");
        Ok(Self {
            id: vault_id,
            file,
            entries,
            cipher: Box::new(XChaChaEntryCipher),
            dek: Some(dek),
            last_activity: Instant::now(),
        })
    }

    /// Opens an existing vault, locked. Never creates one: a missing vault file is
    /// [`VaultError::NotInitialized`].
    pub fn open(dir: &Path) -> Result<Self> {
        let (file, entries) = Self::stores(dir)?;
        let id = Self::load(&file)?.vault_id;
        Ok(Self {
            id,
            file,
            entries,
            cipher: Box::new(XChaChaEntryCipher),
            dek: None,
            last_activity: Instant::now(),
        })
    }

    fn stores(dir: &Path) -> Result<(SingletonStore<VaultFile>, TypedStore<EntryRecord>)> {
        Ok((
            SingletonStore::open(dir, VAULT_FILE, VAULT_FILE_BACKUPS)?,
            TypedStore::open(dir, ENTRY_BACKUPS)?,
        ))
    }

    fn load(file: &SingletonStore<VaultFile>) -> Result<VaultFile> {
        match file.load() {
            Ok(loaded) => Ok(loaded.into_value()),
            Err(LoadError::NotFound(_)) => Err(VaultError::NotInitialized),
            Err(err) => Err(err.into()),
        }
    }

    /// Re-reads the vault file so slot changes made by another process (GUI vs headless
    /// CLI) are seen, and checks it still belongs to this vault.
    fn reload(&self) -> Result<VaultFile> {
        let file = Self::load(&self.file)?;
        self.check_owner(&file)?;
        Ok(file)
    }

    fn check_owner(&self, file: &VaultFile) -> Result<()> {
        if file.vault_id == self.id {
            Ok(())
        } else {
            Err(VaultError::MalformedHeader("vault file was replaced"))
        }
    }

    /// Applies `change` to the current vault file and writes it back, all under the store's
    /// cross-process lock. An error from `change` writes nothing.
    fn update_file<R>(&self, change: impl FnOnce(&mut VaultFile) -> Result<R>) -> Result<R> {
        self.file.update(|current| {
            let mut file = current.ok_or(VaultError::NotInitialized)?.into_value();
            self.check_owner(&file)?;
            let result = change(&mut file)?;
            Ok((file, result))
        })
    }

    /// Wraps and immediately unwraps again, so a provider that cannot open what it wrote
    /// (e.g. a keyring that silently dropped the entry) never gets persisted.
    fn wrap_checked(provider: &dyn KekProvider, dek: &Dek, vault_id: Uuid) -> Result<WrappedDek> {
        let wrapped = provider.wrap_dek(dek, vault_id)?;
        if !provider.unwrap_dek(&wrapped)?.same_as(dek) {
            return Err(VaultError::RewrapMismatch);
        }
        Ok(wrapped)
    }

    fn unlocked_dek(&self) -> Result<&Dek> {
        self.dek.as_ref().ok_or(VaultError::Locked)
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn is_unlocked(&self) -> bool {
        self.dek.is_some()
    }

    /// Unwraps the DEK from `provider`'s key slot. Only the DEK is decrypted; no entry is.
    pub fn unlock(&mut self, provider: &dyn KekProvider) -> Result<()> {
        let file = self.reload()?;
        let record = file
            .slot(provider.slot())
            .ok_or(VaultError::SlotMissing(provider.slot()))?;
        if record.dek.vault_id()? != self.id {
            return Err(VaultError::MalformedHeader(
                "key slot belongs to another vault",
            ));
        }
        self.dek = Some(provider.unwrap_dek(&record.dek)?);
        self.last_activity = Instant::now();
        tracing::info!(vault_id = %self.id, slot = %provider.slot(), "vault unlocked");
        Ok(())
    }

    /// Drops (and thereby zeroizes) the in-memory DEK. Idempotent. Call from idle timeout
    /// and OS suspend / screen-lock handlers.
    pub fn lock(&mut self) {
        if self.dek.take().is_some() {
            tracing::info!(vault_id = %self.id, "vault locked");
        }
    }

    /// Decrypts exactly the requested entry. [`Loaded::FromBackup`] means the entry file was
    /// unreadable and its newest valid backup was used, so the credential may be stale (an
    /// earlier value); callers should surface that to the user.
    pub fn get_entry(&self, id: CredentialRef) -> Result<Loaded<VaultEntry>> {
        let dek = self.unlocked_dek()?;
        let loaded = match self.entries.load(id) {
            Ok(loaded) => loaded,
            Err(LoadError::NotFound(_)) => return Err(VaultError::EntryNotFound(id)),
            Err(err) => return Err(err.into()),
        };
        if loaded.used_backup() {
            tracing::warn!(vault_id = %self.id, "vault entry was read from a backup and may be stale");
        }
        loaded.try_map(|record| {
            if record.id() != id {
                return Err(VaultError::EntryIdMismatch);
            }
            self.cipher.decrypt(dek, &record)
        })
    }

    /// Encrypts `entry` under the DEK with a fresh nonce and writes it atomically. The
    /// persisted type can only hold ciphertext. The superseded version is kept as a backup
    /// (see `ENTRY_BACKUPS`).
    pub fn put_entry(&mut self, entry: &VaultEntry) -> Result<()> {
        let record = self.cipher.encrypt(self.unlocked_dek()?, entry)?;
        self.entries.save(&record)?;
        Ok(())
    }

    /// Deletes the entry and every backup of it, so no ciphertext of a deleted credential
    /// stays on disk.
    pub fn delete_entry(&mut self, id: CredentialRef) -> Result<()> {
        self.unlocked_dek()?;
        self.entries.purge(id)?;
        Ok(())
    }

    /// Ids of stored entries, read from file names; nothing is decrypted.
    pub fn list_entries(&self) -> Result<Vec<CredentialRef>> {
        Ok(self.entries.list()?)
    }

    /// Key slots currently present in the vault file.
    pub fn slots(&self) -> Result<Vec<Slot>> {
        Ok(self
            .reload()?
            .slots
            .iter()
            .map(|record| record.slot)
            .collect())
    }

    /// Switches a key slot's KEK source (e.g. master password to keyring): a DEK re-wrap
    /// only, via [`dek::rewrap`]. `old` must still open the slot (re-authentication), the
    /// re-wrapped DEK must equal the unlocked one, and entries are never touched.
    ///
    /// `old`'s stored material (its keyring entry) is retired only after the new wrap has
    /// been written and read back from disk; if that cannot be confirmed the old material is
    /// kept and a warning logged, so a failed switch never leaves the slot unopenable.
    ///
    /// Without a DEK rotation, anyone holding an earlier copy of `vault.toml` plus the old
    /// secret (e.g. a leaked old master password) can still unwrap the DEK from that copy -
    /// the same limit as [`Vault::revoke`].
    pub fn switch_kek(&mut self, old: &dyn KekProvider, new: &dyn KekProvider) -> Result<()> {
        let current = self.unlocked_dek()?;
        if old.slot() != new.slot() {
            return Err(VaultError::SlotMismatch);
        }
        if old.keyring_locator().is_some() && old.keyring_locator() == new.keyring_locator() {
            return Err(VaultError::SameKekSource);
        }
        let slot = old.slot();
        let rewrapped = self.update_file(|file| {
            let record = file.slot_mut(slot).ok_or(VaultError::SlotMissing(slot))?;
            let (rewrapped, unwrapped) = dek::rewrap_verified(old, new, &record.dek)?;
            if !unwrapped.same_as(current) {
                return Err(VaultError::RewrapMismatch);
            }
            record.dek = rewrapped.clone();
            Ok(rewrapped)
        })?;
        tracing::info!(vault_id = %self.id, %slot, "vault key source switched");
        self.retire_if_persisted(old, slot, &rewrapped);
        Ok(())
    }

    /// Retires `old` only when the vault file on disk holds `persisted` in `slot`.
    fn retire_if_persisted(&self, old: &dyn KekProvider, slot: Slot, persisted: &WrappedDek) {
        let confirmed = self.reload().is_ok_and(|file| {
            file.slot(slot)
                .is_some_and(|record| &record.dek == persisted)
        });
        if !confirmed {
            tracing::warn!(
                vault_id = %self.id,
                %slot,
                "could not confirm the new key slot on disk; keeping the old key source's stored material"
            );
            return;
        }
        if let Err(err) = old.retire() {
            tracing::warn!(error = %err, "could not remove the old key source's stored material");
        }
    }

    /// Adds a key slot for `provider` (e.g. [`crate::UnattendedKeyringKek`] for 8-4's
    /// headless CLI) wrapping the unlocked DEK. Fails if the slot already exists; use
    /// [`Vault::switch_kek`] to change an existing slot's source.
    pub fn enroll(&mut self, provider: &dyn KekProvider) -> Result<()> {
        let slot = provider.slot();
        let wrapped = Self::wrap_checked(provider, self.unlocked_dek()?, self.id)?;
        self.update_file(|file| {
            if file.slot(slot).is_some() {
                return Err(VaultError::SlotOccupied(slot));
            }
            file.slots.push(SlotRecord { slot, dek: wrapped });
            Ok(())
        })?;
        tracing::info!(vault_id = %self.id, %slot, "vault key slot enrolled");
        Ok(())
    }

    /// Removes a key slot so its KEK no longer opens this vault file. Refuses to remove the
    /// last slot. Deleting the slot's keyring entry is the provider's
    /// [`KekProvider::retire`]. Anyone who copied the vault file earlier can still use the
    /// revoked KEK against that copy; full revocation needs a DEK rotation.
    pub fn revoke(&mut self, slot: Slot) -> Result<()> {
        self.unlocked_dek()?;
        self.update_file(|file| {
            if file.slot(slot).is_none() {
                return Err(VaultError::SlotMissing(slot));
            }
            if file.slots.len() == 1 {
                return Err(VaultError::LastSlot);
            }
            file.slots.retain(|record| record.slot != slot);
            Ok(())
        })?;
        tracing::info!(vault_id = %self.id, %slot, "vault key slot revoked");
        Ok(())
    }

    /// Records user activity now for the idle auto-lock.
    pub fn touch(&mut self) {
        self.touch_at(Instant::now());
    }

    pub fn touch_at(&mut self, now: Instant) {
        self.last_activity = now;
    }

    /// Locks the vault if it has been idle for at least `threshold`; returns whether it
    /// locked.
    pub fn check_idle(&mut self, threshold: Duration) -> bool {
        self.check_idle_at(Instant::now(), threshold)
    }

    /// [`Vault::check_idle`] against an explicit `now`, for deterministic tests.
    pub fn check_idle_at(&mut self, now: Instant, threshold: Duration) -> bool {
        let idle = now.saturating_duration_since(self.last_activity) >= threshold;
        if idle && self.is_unlocked() {
            tracing::info!(vault_id = %self.id, "vault idle timeout reached");
            self.lock();
            return true;
        }
        false
    }

    #[cfg(test)]
    pub(crate) fn with_cipher(mut self, cipher: Box<dyn EntryCipher>) -> Self {
        self.cipher = cipher;
        self
    }

    #[cfg(test)]
    pub(crate) fn dek_bytes(&self) -> Option<[u8; crate::key::KEY_LEN]> {
        self.dek.as_ref().map(|dek| *dek.key().as_bytes())
    }
}
