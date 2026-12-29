use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use transitus_core::model::{CredentialRef, ScriptIdentity};
use transitus_core::profiles::protocol::TagCredentials;
use transitus_core::storage::{
    AtomicWriter, FileLock, LoadError, Loaded, SingletonStore, StoreError, TypedStore, Versioned,
};
use uuid::Uuid;

use crate::dek::{self, Dek, DekRing, KeyIds, WrappedDek};
use crate::entry::{
    CustomField, EntryCipher, EntryFields, EntryHost, EntryRecord, EntrySummary, EntryTags,
    LabelMatch, VaultEntry, XChaChaEntryCipher,
};
use crate::error::{Result, VaultError};
use crate::kek::{KekProvider, Slot};
use crate::label_cache::{LabelCache, Listed};
use crate::lock_request::LockRequest;
use crate::rotate::PendingRotation;
use crate::script_secret::{AllowedScripts, ScriptSecretRecord};
use crate::source::{CredentialSource, SourceId, SourceRegistry};

type Stores = (
    SingletonStore<VaultFile>,
    TypedStore<EntryRecord>,
    TypedStore<ScriptSecretRecord>,
);

/// File holding the vault id and every key slot's wrapped DEK.
pub const VAULT_FILE: &str = "vault.toml";

/// No backups of the vault file: it only changes when a key slot changes, so every backup
/// would be a DEK wrapped under a retired KEK (an old master password, a revoked keyring
/// entry) that must stop working. Crash safety comes from the atomic write instead.
const VAULT_FILE_BACKUPS: usize = 0;

/// Entry files keep rotating backups on [`Vault::put_entry`] so a corrupt entry file can
/// fall back to its previous version ([`Vault::get_entry`] reports that as
/// [`Loaded::FromBackup`]). Trade-off: up to this many superseded ciphertexts (e.g. a
/// changed password's old value) stay decryptable by anyone who later obtains the DEK.
/// [`Vault::delete_entry`] purges one entry's, so a deleted credential leaves nothing
/// behind; [`Vault::rotate_dek`] purges all of them and replaces the DEK.
const ENTRY_BACKUPS: usize = 5;

/// Script secret files keep backups for the same reason and with the same trade-off as entry
/// files; deleting a script secret purges its backups.
const SCRIPT_SECRET_BACKUPS: usize = ENTRY_BACKUPS;

/// Same wait as the store's own lock, which guards single writes only.
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// `dek_id`, `rotation`, `script_secrets` and `external_links` are omitted while unset, so a
/// vault that was never rotated and holds no script secret and no link keeps the exact format
/// older builds write (see the format note in `rotate.rs`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultFile {
    schema_version: u32,
    vault_id: Uuid,
    /// Id of the current DEK; absent until the first rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dek_id: Option<Uuid>,
    pub(crate) slots: Vec<SlotRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rotation: Option<PendingRotation>,
    /// Set while any script secret exists. Builds without script secrets reject the file
    /// (`deny_unknown_fields`) rather than rotating the DEK without re-encrypting them.
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) script_secrets: bool,
    /// Set while any link entry exists. Builds without links reject the file
    /// (`deny_unknown_fields`) rather than rotating the DEK past records they cannot read.
    #[serde(default, skip_serializing_if = "is_false")]
    pub(crate) external_links: bool,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SlotRecord {
    pub(crate) slot: Slot,
    pub(crate) dek: WrappedDek,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl SlotRecord {
    pub(crate) fn find(records: &[SlotRecord], slot: Slot) -> Option<&SlotRecord> {
        records.iter().find(|record| record.slot == slot)
    }
}

impl VaultFile {
    pub(crate) fn slot(&self, slot: Slot) -> Option<&SlotRecord> {
        SlotRecord::find(&self.slots, slot)
    }

    fn slot_mut(&mut self, slot: Slot) -> Option<&mut SlotRecord> {
        self.slots.iter_mut().find(|record| record.slot == slot)
    }

    /// Compared with [`DekRing::ids`].
    fn key_ids(&self) -> KeyIds {
        (
            self.dek_id,
            self.rotation.as_ref().map(|rotation| rotation.dek_id),
        )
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
/// - `entries/<id>.toml` - one encrypted entry per file, with `entries/.backups/`; a link
///   entry ([`Vault::put_link`]) stores where its secret lives instead of the secret;
/// - `script-secrets/<id>.toml` - one encrypted script secret per file (name, value and allowed
///   scripts), with `script-secrets/.backups/`; never listed with the entries (`script_secret.rs`).
///
/// The plaintext DEK exists in memory only between [`Vault::unlock`] and [`Vault::lock`], but
/// for the copy a started [`KekSwitch`] keeps until its keys are derived.
/// Entries are decrypted one at a time by [`Vault::get_entry`] when a connection needs
/// them - never in bulk at unlock (the mRemoteNG CVE-2023-30367 failure mode).
///
/// Auto-lock: the app calls [`Vault::touch`] on user activity and [`Vault::check_idle`]
/// periodically, and calls [`Vault::lock`] directly from its OS suspend / screen-lock event
/// handlers; this crate does not hook OS events itself. Only `touch` and a
/// successful unlock reset the idle timer - vault operations do not, so automated credential
/// fetches (scripts, reconnect loops) cannot keep an unattended vault unlocked.
///
/// Every change to `vault.toml` is a load-modify-write under the store's cross-process lock
/// ([`SingletonStore::update`]), so the GUI and headless CLI never lose each other's slot
/// changes. Entry writes and deletes hold the same lock, so they cannot interleave with a
/// [`Vault::rotate_dek`] in another process.
pub struct Vault {
    pub(crate) id: Uuid,
    file: SingletonStore<VaultFile>,
    pub(crate) entries: TypedStore<EntryRecord>,
    pub(crate) script_secrets: TypedStore<ScriptSecretRecord>,
    pub(crate) cipher: Box<dyn EntryCipher>,
    pub(crate) keys: Option<DekRing>,
    /// Entry labels as of the last unlock and this process's writes; kept by [`Vault::lock`]
    /// so [`Vault::find_labels`] still answers, and never persisted.
    pub(crate) labels: LabelCache,
    last_activity: Instant,
    /// External credential sources; locked whenever this vault locks.
    sources: SourceRegistry,
}

/// How [`Vault::reseal_as`] differs from a change of an entry's details.
#[derive(Clone, Copy, Default)]
struct Resealing {
    /// Take an entry that only loads from a backup too, and one that stopped a rotation.
    repair: bool,
    /// Delete the backups of the entry as it was before.
    reset_backups: bool,
}

/// What an entry's file says about the scripts allowed to read its secret
/// ([`Vault::stored_scripts`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredScripts {
    /// The list in use; empty lets every script with a grant read the entry.
    Listed(Vec<ScriptIdentity>),
    /// The entry file is damaged and this list is from a backup, so it can be an earlier one.
    FromBackup(Vec<ScriptIdentity>),
    /// The entry was restricted and its list is gone.
    Missing,
}

/// A started change of a key slot's source ([`Vault::begin_kek_switch`]). Holds a copy of the
/// DEK, in locked memory like the vault's own, that outlives a [`Vault::lock`] and is zeroized
/// when this is dropped or [`KekSwitch::derive`] ends.
pub struct KekSwitch<'k> {
    old: &'k dyn KekProvider,
    new: &'k dyn KekProvider,
    key_ids: KeyIds,
    wrapped: WrappedDek,
    dek: Dek,
}

/// A change of a key slot's source with its new wrap made ([`KekSwitch::derive`]), for
/// [`Vault::finish_kek_switch`]. Holds no key; dropping it leaves the vault as it was.
pub struct DerivedKekSwitch<'k> {
    old: &'k dyn KekProvider,
    key_ids: KeyIds,
    /// The wrap the slot held when the change started.
    replaced: WrappedDek,
    rewrapped: WrappedDek,
}

impl<'k> KekSwitch<'k> {
    /// The slow step: re-wraps the DEK, which derives the key of a master password each time
    /// one is used. Touches neither the vault nor its folder. Every copy of the DEK made for the
    /// change is zeroized when this returns, whatever the outcome.
    pub fn derive(self) -> Result<DerivedKekSwitch<'k>> {
        let (rewrapped, unwrapped) = dek::rewrap_verified(self.old, self.new, &self.wrapped)?;
        if !unwrapped.same_as(&self.dek) {
            return Err(VaultError::RewrapMismatch);
        }
        Ok(DerivedKekSwitch {
            old: self.old,
            key_ids: self.key_ids,
            replaced: self.wrapped,
            rewrapped,
        })
    }
}

impl Vault {
    /// Creates a new vault in `dir` with a fresh random DEK wrapped by `provider`, returned
    /// unlocked. Fails if a vault already exists there (checked under the store lock, so two
    /// concurrent creates cannot both succeed). A keyring provider's vault id becomes the new
    /// vault's id; otherwise a random one is generated.
    pub fn create(dir: &Path, provider: &dyn KekProvider) -> Result<Self> {
        let (file, entries, script_secrets) = Self::stores(dir)?;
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
                dek_id: None,
                slots: vec![SlotRecord {
                    slot: provider.slot(),
                    dek: wrapped,
                }],
                rotation: None,
                script_secrets: false,
                external_links: false,
            };
            Ok((new_file, ()))
        })?;
        tracing::info!(%vault_id, slot = %provider.slot(), "vault created");
        let vault = Self {
            id: vault_id,
            file,
            entries,
            script_secrets,
            cipher: Box::new(XChaChaEntryCipher),
            keys: Some(DekRing::new(dek, None, None)),
            labels: LabelCache::default(),
            last_activity: Instant::now(),
            sources: SourceRegistry::new(),
        };
        vault.sources.open();
        vault.read_labels();
        Ok(vault)
    }

    /// Opens an existing vault, locked. Never creates one: a missing vault file is
    /// [`VaultError::NotInitialized`].
    pub fn open(dir: &Path) -> Result<Self> {
        let (file, entries, script_secrets) = Self::stores(dir)?;
        let id = Self::load(&file)?.vault_id;
        Ok(Self {
            id,
            file,
            entries,
            script_secrets,
            cipher: Box::new(XChaChaEntryCipher),
            keys: None,
            labels: LabelCache::default(),
            last_activity: Instant::now(),
            sources: SourceRegistry::new(),
        })
    }

    fn stores(dir: &Path) -> Result<Stores> {
        Ok((
            SingletonStore::open(dir, VAULT_FILE, VAULT_FILE_BACKUPS)?,
            TypedStore::open(dir, ENTRY_BACKUPS)?,
            TypedStore::open(dir, SCRIPT_SECRET_BACKUPS)?,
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
    pub(crate) fn reload(&self) -> Result<VaultFile> {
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
    pub(crate) fn update_file<R>(
        &self,
        change: impl FnOnce(&mut VaultFile) -> Result<R>,
    ) -> Result<R> {
        self.file.update(|current| {
            let mut file = current.ok_or(VaultError::NotInitialized)?.into_value();
            self.check_owner(&file)?;
            let result = change(&mut file)?;
            Ok((file, result))
        })
    }

    /// [`Vault::update_file`] for slot changes: refused while a key rotation is unfinished
    /// (its block would not cover the change) and when another process rotated the DEK
    /// since this one unlocked.
    fn update_slots<R>(&self, change: impl FnOnce(&mut VaultFile) -> Result<R>) -> Result<R> {
        self.update_file(|file| {
            if file.rotation.is_some() {
                return Err(VaultError::RotationPending);
            }
            self.check_keys(file)?;
            change(file)
        })
    }

    /// The in-memory DEKs must be the ones `file` names, or this process would write under
    /// a key another process has rotated away.
    pub(crate) fn check_keys(&self, file: &VaultFile) -> Result<()> {
        if self.held_keys()?.ids() == file.key_ids() {
            Ok(())
        } else {
            Err(VaultError::KeyChanged)
        }
    }

    /// The vault directory's cross-process lock, the one [`SingletonStore::update`] takes
    /// for `vault.toml`. Not re-entrant: never call `update_file` while holding it.
    pub(crate) fn vault_lock(&self) -> Result<FileLock> {
        let dir = self.file.path().parent().unwrap_or_else(|| Path::new("."));
        Ok(FileLock::acquire_timeout(dir, LOCK_TIMEOUT).map_err(StoreError::from)?)
    }

    /// Wraps and immediately unwraps again, so a provider that cannot open what it wrote
    /// (e.g. a keyring that silently dropped the entry) never gets persisted.
    pub(crate) fn wrap_checked(
        provider: &dyn KekProvider,
        dek: &Dek,
        vault_id: Uuid,
    ) -> Result<WrappedDek> {
        let wrapped = provider.wrap_dek(dek, vault_id)?;
        if !provider.unwrap_dek(&wrapped)?.same_as(dek) {
            return Err(VaultError::RewrapMismatch);
        }
        Ok(wrapped)
    }

    /// The keys for a new operation; [`VaultError::Locked`] also while a lock is requested.
    pub(crate) fn unlocked(&self) -> Result<&DekRing> {
        if self.lock_request().pending() {
            return Err(VaultError::Locked);
        }
        self.held_keys()
    }

    /// The keys for the next step of an operation that already runs, such as a rotation: it goes
    /// on to its end when a lock is requested meanwhile, because stopping half way needs a repair.
    pub(crate) fn held_keys(&self) -> Result<&DekRing> {
        self.keys.as_ref().ok_or(VaultError::Locked)
    }

    /// Where a lock can be asked for while another thread holds this vault.
    pub fn lock_request(&self) -> LockRequest {
        self.sources.lock_request()
    }

    /// Answers to `request` from now on, instead of the one the vault was opened with.
    pub fn share_lock_request(&mut self, request: LockRequest) {
        self.sources.set_lock_request(request);
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    /// Whether the entries can be read: not while a lock is requested.
    pub fn is_unlocked(&self) -> bool {
        self.unlocked().is_ok()
    }

    /// Unwraps the DEK from `provider`'s key slot. Only the DEK is decrypted; no entry is.
    /// While a key rotation is unfinished the slot's pending DEK is unwrapped too, so every
    /// entry stays readable ([`Vault::rotation_pending`]).
    pub fn unlock(&mut self, provider: &dyn KekProvider) -> Result<()> {
        let file = self.reload()?;
        let slot = provider.slot();
        let record = file.slot(slot).ok_or(VaultError::SlotMissing(slot))?;
        let current = self.unwrap_own(provider, &record.dek)?;
        let pending = match &file.rotation {
            None => None,
            Some(rotation) => {
                let record = SlotRecord::find(&rotation.slots, slot).ok_or(
                    VaultError::MalformedHeader("unfinished rotation lacks this key slot"),
                )?;
                tracing::warn!(vault_id = %self.id, "vault has an unfinished data key rotation");
                Some((rotation.dek_id, self.unwrap_own(provider, &record.dek)?))
            }
        };
        self.keys = Some(DekRing::new(current, file.dek_id, pending));
        self.sources.open();
        self.read_labels();
        self.last_activity = Instant::now();
        tracing::info!(vault_id = %self.id, %slot, "vault unlocked");
        Ok(())
    }

    /// Fills the label map from the entry files, decrypting label and tag blobs only.
    fn read_labels(&self) {
        match self.list_metadata() {
            Ok(listing) => self.labels.replace(listing),
            Err(err) => {
                tracing::warn!(vault_id = %self.id, error = %err, "vault labels could not be read");
            }
        }
    }

    fn unwrap_own(&self, provider: &dyn KekProvider, wrapped: &WrappedDek) -> Result<Dek> {
        if wrapped.vault_id()? != self.id {
            return Err(VaultError::MalformedHeader(
                "key slot belongs to another vault",
            ));
        }
        provider.unwrap_dek(wrapped)
    }

    /// Whether a [`Vault::rotate_dek`] was interrupted; works while locked. Until it is
    /// finished, slot changes are refused and older builds cannot open the vault.
    pub fn rotation_pending(&self) -> Result<bool> {
        Ok(self.reload()?.rotation.is_some())
    }

    /// Drops (and thereby zeroizes) the in-memory DEKs and locks every attached source.
    /// Idempotent, and settles a pending [`LockRequest`]. Call from idle timeout and OS suspend /
    /// screen-lock handlers.
    pub fn lock(&mut self) {
        let request = self.lock_request();
        let seen = request.mark();
        self.sources.lock_all();
        if self.keys.take().is_some() {
            tracing::info!(vault_id = %self.id, "vault locked");
        }
        request.settle(seen);
    }

    /// Attaches an external credential source, replacing (and locking) any source with the
    /// same id. A source attached while the vault is locked is locked first.
    pub fn attach_source(&mut self, source: Arc<dyn CredentialSource>) {
        self.sources.attach(source);
    }

    /// Detaches and locks a source; returns whether one was attached.
    pub fn detach_source(&mut self, id: SourceId) -> bool {
        self.sources.detach(id)
    }

    /// The attached sources. Take a [`SourceHandle`](crate::SourceHandle) from here and
    /// release the vault before a slow unlock or fetch; the handle still refuses while the
    /// vault is locked.
    pub fn sources(&self) -> &SourceRegistry {
        &self.sources
    }

    /// Decrypts exactly the requested entry. [`Loaded::FromBackup`] means the entry file was
    /// unreadable and its newest valid backup was used, so the credential may be stale (an
    /// earlier value); callers should surface that to the user. An entry that does not
    /// decrypt because another process rotated the DEK since this one unlocked is
    /// [`VaultError::KeyChanged`], not [`VaultError::Decrypt`].
    ///
    /// Local entries only: a link entry is [`VaultError::ExternalEntry`], so a caller that has
    /// not opted into external secrets ([`Vault::open_entry`]) can never copy one into an
    /// export, a re-saved entry or a log.
    pub fn get_entry(&self, id: CredentialRef) -> Result<Loaded<VaultEntry>> {
        let keys = self.unlocked()?;
        let loaded = self.load_record(id)?;
        self.decrypt_local(keys, loaded, id)
    }

    /// The local entry in `loaded`, read as [`Vault::get_entry`] documents.
    pub(crate) fn decrypt_local(
        &self,
        keys: &DekRing,
        loaded: Loaded<EntryRecord>,
        id: CredentialRef,
    ) -> Result<Loaded<VaultEntry>> {
        if loaded.used_backup() {
            tracing::warn!(vault_id = %self.id, "vault entry was read from a backup and may be stale");
        }
        loaded.try_map(|record| {
            if record.id() != id {
                return Err(VaultError::EntryIdMismatch);
            }
            if record.is_link() {
                return Err(VaultError::ExternalEntry(id));
            }
            match self.cipher.decrypt_with_any(&keys.read_keys(), &record) {
                Err(VaultError::Decrypt) if self.keys_changed() => Err(VaultError::KeyChanged),
                result => result,
            }
        })
    }

    pub(crate) fn keys_changed(&self) -> bool {
        self.reload()
            .is_ok_and(|file| matches!(self.check_keys(&file), Err(VaultError::KeyChanged)))
    }

    /// Encrypts `entry` under the DEK with a fresh nonce and writes it atomically. The
    /// persisted type can only hold ciphertext. The superseded version is kept as a backup
    /// (see `ENTRY_BACKUPS`). Fails with [`VaultError::KeyChanged`], writing nothing, when
    /// another process rotated the DEK since this one unlocked, and with
    /// [`VaultError::ReadOnlyEntry`] when `entry.id` is a link entry (its label, username and
    /// tags change through [`Vault::set_details_and_tags`] and the like).
    pub fn put_entry(&mut self, entry: &VaultEntry) -> Result<()> {
        let keys = self.unlocked()?;
        let _lock = self.vault_lock()?;
        self.check_keys(&self.reload()?)?;
        let previous = self.previous_record(entry.id)?;
        if previous.as_ref().is_some_and(EntryRecord::is_link) {
            return Err(VaultError::ReadOnlyEntry(entry.id));
        }
        let record = self.cipher.encrypt(keys.write_key(), entry)?;
        let record = Self::keep_scripts(keys, previous.as_ref(), record)?;
        self.save_over(previous.as_ref(), &record)?;
        self.labels
            .set(entry.id, entry.label.clone(), entry.tags.clone());
        Ok(())
    }

    /// The record a write of entry `id` replaces; `None` for no file and for an unreadable
    /// one, which is overwritten: saving again is how it is repaired. A file of a newer version
    /// is an error, so its allowed scripts and link are not lost.
    pub(crate) fn previous_record(&self, id: CredentialRef) -> Result<Option<EntryRecord>> {
        match self.entries.load(id) {
            Ok(loaded) => Ok(Some(loaded.into_value())),
            Err(err @ LoadError::NewerVersion { .. }) => Err(err.into()),
            Err(_) => Ok(None),
        }
    }

    /// Saves `record` in place of `previous`. When that is what binds the secret to its list, no
    /// earlier version stays as a backup: with the file damaged it would be read again, without
    /// a restriction that holds.
    pub(crate) fn save_over(
        &self,
        previous: Option<&EntryRecord>,
        record: &EntryRecord,
    ) -> Result<()> {
        let was_bound = previous.is_some_and(|previous| previous.is_bound().unwrap_or(false));
        if record.is_bound()? && !was_bound {
            self.entries.save_resetting_backups(record)?;
        } else {
            self.entries.save(record)?;
        }
        Ok(())
    }

    /// Deletes the entry, every backup of it and any temp file a crashed write of it left
    /// behind, so no ciphertext of a deleted credential stays on disk. A link entry is
    /// deleted the same way (the source item is untouched); deleting the last one clears the
    /// `vault.toml` links flag.
    pub fn delete_entry(&mut self, id: CredentialRef) -> Result<()> {
        self.unlocked()?;
        {
            // A rotation in another process must not write the entry back after this.
            let _lock = self.vault_lock()?;
            let file_name = format!("{}.toml", id.0);
            // The entry file goes last: while it stays, the entry is listed and can be deleted again.
            Self::remove_files_in(self.entries.dir(), |path| {
                AtomicWriter::temp_target(path) == Some(file_name.as_str())
            })?;
            self.entries.purge(id)?;
            self.labels.remove(id);
        }
        // The entry is gone either way; a flag left set only keeps older builds out, and the
        // next delete clears it.
        if let Err(err) = self.clear_links_flag() {
            tracing::warn!(vault_id = %self.id, error = %err, "external links flag could not be cleared");
        }
        Ok(())
    }

    /// Ids of stored entries, read from file names; nothing is decrypted.
    pub fn list_entries(&self) -> Result<Vec<CredentialRef>> {
        Ok(self.entries.list()?)
    }

    /// The id each of `labels` names, by exact case-sensitive match after trimming, without
    /// decrypting any secret. While unlocked the labels are read from the entry files; while
    /// locked the map from the last unlock and this process's writes answers, so a rename by
    /// another process shows up at the next unlock. Entries whose file is gone are never
    /// returned. A vault that was never unlocked answers
    /// [`LabelOutcome::Unavailable`](crate::LabelOutcome::Unavailable) for every label.
    pub fn find_labels(&self, labels: &[String]) -> Result<Vec<LabelMatch>> {
        if self.is_unlocked() {
            self.labels.refresh(self.list_metadata()?);
        }
        let listed: HashSet<_> = self.list_entries()?.into_iter().collect();
        Ok(self.labels.matches(labels, &listed))
    }

    /// The entries that carry tags, with their labels, for the sessions whose tags pick a
    /// credential; no secret is decrypted. Read like [`Vault::find_labels`]: from the entry files
    /// while unlocked, from the memory of the last unlock and this process's writes while
    /// locked, and [`TagCredentials::unknown`] while the vault was never unlocked in this
    /// process.
    pub fn tag_credentials(&self) -> Result<TagCredentials> {
        if self.is_unlocked() {
            self.labels.refresh(self.list_metadata()?);
        }
        let listed: HashSet<_> = self.list_entries()?.into_iter().collect();
        Ok(self
            .labels
            .tagged(&listed)
            .map_or_else(TagCredentials::unknown, TagCredentials::known))
    }

    /// Every entry's label and tags, decrypting those blobs only; `None` for one that cannot
    /// be read.
    fn list_metadata(&self) -> Result<Vec<Listed>> {
        let keys = self.unlocked()?;
        let deks = keys.read_keys();
        Ok(self
            .listed_records()?
            .into_iter()
            .map(|(id, record)| match record {
                None => Listed {
                    id,
                    label: None,
                    tags: None,
                },
                Some(record) => Listed {
                    id,
                    label: self
                        .cipher
                        .decrypt_label_with_any(&deks, &record)
                        .unwrap_or(None),
                    tags: self.cipher.decrypt_tags_with_any(&deks, &record).ok(),
                },
            })
            .collect())
    }

    /// Every entry id with its label, decrypting the label blobs only - no secret is
    /// decrypted. An entry without a label, or whose label cannot be read (it is damaged, or
    /// another process rotated the DEK since this one unlocked), yields `None` rather than
    /// an error, so a picker can still list it.
    pub fn list_labels(&self) -> Result<Vec<(CredentialRef, Option<String>)>> {
        let keys = self.unlocked()?;
        let deks = keys.read_keys();
        Ok(self
            .listed_records()?
            .into_iter()
            .map(|(id, record)| {
                let label = record.and_then(|record| {
                    self.cipher
                        .decrypt_label_with_any(&deks, &record)
                        .unwrap_or(None)
                });
                (id, label)
            })
            .collect())
    }

    /// [`Vault::list_labels`] with each entry's username, tags, host, custom fields and link
    /// source too, decrypting those blobs only - no secret blob is opened, a link's included.
    /// A blob that is missing or cannot be read yields `None` (or empty) for that field rather
    /// than an error.
    pub fn list_summaries(&self) -> Result<Vec<EntrySummary>> {
        let keys = self.unlocked()?;
        let deks = keys.read_keys();
        Ok(self
            .listed_records()?
            .into_iter()
            .map(|(id, record)| match record {
                None => EntrySummary {
                    id,
                    label: None,
                    username: None,
                    tags: Vec::new(),
                    host: None,
                    fields: Vec::new(),
                    source: None,
                },
                Some(record) => EntrySummary {
                    id,
                    label: self
                        .cipher
                        .decrypt_label_with_any(&deks, &record)
                        .unwrap_or(None),
                    username: self
                        .cipher
                        .decrypt_username_with_any(&deks, &record)
                        .unwrap_or(None),
                    tags: self
                        .cipher
                        .decrypt_tags_with_any(&deks, &record)
                        .unwrap_or_default(),
                    host: self
                        .cipher
                        .decrypt_host_with_any(&deks, &record)
                        .unwrap_or(None),
                    fields: self
                        .cipher
                        .decrypt_fields_with_any(&deks, &record)
                        .unwrap_or_default(),
                    source: self
                        .cipher
                        .decrypt_external_with_any(&deks, &record)
                        .ok()
                        .flatten()
                        .map(|link| link.source),
                },
            })
            .collect())
    }

    /// Every stored entry's record for a listing; `None` for one that cannot be read or is
    /// bound to another id. Entries deleted since the directory listing are skipped.
    fn listed_records(&self) -> Result<Vec<(CredentialRef, Option<EntryRecord>)>> {
        let mut records = Vec::new();
        for id in self.entries.list()? {
            let record = match self.entries.load(id) {
                Ok(loaded) => Some(loaded.into_value()).filter(|record| record.id() == id),
                Err(LoadError::NotFound(_)) => continue,
                Err(err) => {
                    tracing::warn!(vault_id = %self.id, error = %err, "vault entry could not be read for the listing");
                    None
                }
            };
            records.push((id, record));
        }
        Ok(records)
    }

    /// The entry's username, decrypting the username blob only - never the secret. `None`
    /// when the entry has no username, or when its username blob cannot be read (logged, the
    /// same as [`Vault::get_entry`] does). Errors as [`Vault::get_entry`] otherwise.
    pub fn username(&self, id: CredentialRef) -> Result<Option<String>> {
        let keys = self.unlocked()?;
        let loaded = self.load_record(id)?;
        if loaded.used_backup() {
            tracing::warn!(vault_id = %self.id, "vault entry was read from a backup and may be stale");
        }
        let record = loaded.into_value();
        if record.id() != id {
            return Err(VaultError::EntryIdMismatch);
        }
        match self
            .cipher
            .decrypt_username_with_any(&keys.read_keys(), &record)
        {
            Err(VaultError::Decrypt) if self.keys_changed() => Err(VaultError::KeyChanged),
            Err(err) => {
                tracing::warn!(vault_id = %self.id, error = %err, "vault entry username could not be read");
                Ok(None)
            }
            Ok(username) => Ok(username),
        }
    }

    pub(crate) fn load_record(&self, id: CredentialRef) -> Result<Loaded<EntryRecord>> {
        match self.entries.load(id) {
            Ok(loaded) => Ok(loaded),
            Err(LoadError::NotFound(_)) => Err(VaultError::EntryNotFound(id)),
            Err(err) => Err(err.into()),
        }
    }

    /// Replaces (or with `None` removes) an entry's label, re-sealing only the label blob;
    /// the secret's ciphertext stays byte for byte the same, except that a secret an earlier
    /// build did not tie to its allowed scripts is sealed again to do so, which fails when that
    /// list cannot be read. The superseded file is kept as a backup like any entry write, unless
    /// the secret was just tied. Refused with [`VaultError::RotationPending`] while a
    /// key rotation is unfinished, since the entry may still be under the old DEK; and with
    /// [`VaultError::KeyChanged`], writing nothing, when another process rotated the DEK.
    pub fn set_label(&mut self, id: CredentialRef, label: Option<&str>) -> Result<()> {
        self.reseal(id, |cipher, dek, record| {
            cipher.encrypt_label(dek, record, label)
        })
    }

    /// [`Vault::set_label`] for the username blob.
    pub fn set_username(&mut self, id: CredentialRef, username: Option<&str>) -> Result<()> {
        self.reseal(id, |cipher, dek, record| {
            cipher.encrypt_username(dek, record, username)
        })
    }

    /// [`Vault::set_label`] and [`Vault::set_username`] in one entry write, so both change
    /// or neither does.
    pub fn set_details(
        &mut self,
        id: CredentialRef,
        label: Option<&str>,
        username: Option<&str>,
    ) -> Result<()> {
        self.reseal(id, |cipher, dek, record| {
            let relabelled = cipher.encrypt_label(dek, record, label)?;
            cipher.encrypt_username(dek, &relabelled, username)
        })
    }

    /// [`Vault::set_label`] for the tags blob; an empty list removes it. The tags follow
    /// [`EntryTags::parse`]. A record with tags is written at schema 2, one without at 1.
    pub fn set_tags(&mut self, id: CredentialRef, tags: &[String]) -> Result<()> {
        let tags = EntryTags::parse(tags)?;
        self.reseal(id, |cipher, dek, record| {
            cipher.encrypt_tags(dek, record, &tags)
        })
    }

    /// [`Vault::set_details`] and [`Vault::set_tags`] in one entry write, so all change or
    /// none does.
    pub fn set_details_and_tags(
        &mut self,
        id: CredentialRef,
        label: Option<&str>,
        username: Option<&str>,
        tags: &[String],
    ) -> Result<()> {
        let tags = EntryTags::parse(tags)?;
        self.reseal(id, |cipher, dek, record| {
            let relabelled = cipher.encrypt_label(dek, record, label)?;
            let renamed = cipher.encrypt_username(dek, &relabelled, username)?;
            cipher.encrypt_tags(dek, &renamed, &tags)
        })
    }

    /// [`Vault::set_label`] for the host and custom fields blobs, both in one entry write:
    /// `None` removes the host and an empty list the fields. The host follows
    /// [`EntryHost::parse`] and the fields [`EntryFields::parse`]. A record with either is
    /// written at schema 4; one without goes back to the version its other blobs need.
    pub fn set_host_and_fields(
        &mut self,
        id: CredentialRef,
        host: Option<&str>,
        fields: &[CustomField],
    ) -> Result<()> {
        let host = host.map(EntryHost::parse).transpose()?;
        let fields = EntryFields::parse(fields)?;
        self.reseal(id, |cipher, dek, record| {
            cipher.encrypt_host_and_fields(dek, record, host.as_deref(), &fields)
        })
    }

    /// The scripts allowed to read the entry's secret, decrypting that list only - never the
    /// secret. Empty when the entry names none, which lets every script whose grant lists the
    /// entry read it. A list that cannot be read, is missing
    /// ([`VaultError::AllowedScriptsMissing`]) or comes from a backup
    /// ([`VaultError::EntryNeedsRepair`]) is an error, so a caller enforcing it fails closed.
    /// Errors as [`Vault::get_entry`] otherwise; works for link entries too.
    pub fn allowed_scripts(&self, id: CredentialRef) -> Result<Vec<ScriptIdentity>> {
        match self.stored_scripts(id)? {
            StoredScripts::Listed(scripts) => Ok(scripts),
            StoredScripts::FromBackup(_) => Err(VaultError::EntryNeedsRepair(id)),
            StoredScripts::Missing => Err(VaultError::AllowedScriptsMissing(id)),
        }
    }

    /// [`Vault::allowed_scripts`] for an editor, which can repair the entry with
    /// [`Vault::repair_allowed_scripts`]. Not for a caller that enforces the list.
    pub fn stored_scripts(&self, id: CredentialRef) -> Result<StoredScripts> {
        let keys = self.unlocked()?;
        let loaded = self.load_record(id)?;
        let from_backup = loaded.used_backup();
        let record = loaded.into_value();
        if record.id() != id {
            return Err(VaultError::EntryIdMismatch);
        }
        match record.open_scripts(&keys.read_keys()) {
            Ok(scripts) if from_backup => Ok(StoredScripts::FromBackup(scripts.into_vec())),
            Ok(scripts) => Ok(StoredScripts::Listed(scripts.into_vec())),
            Err(VaultError::AllowedScriptsMissing(_)) => Ok(StoredScripts::Missing),
            Err(VaultError::Decrypt) if self.keys_changed() => Err(VaultError::KeyChanged),
            Err(err) => Err(err),
        }
    }

    /// [`Vault::set_label`] for the scripts allowed to read the entry's secret: at most
    /// [`crate::MAX_ALLOWED_SCRIPTS`], duplicates collapsed, an empty list removes the
    /// restriction. A record with a list is written at schema 5. The list stays with the entry
    /// when its secret, link or other details are saved again. Setting a list deletes the
    /// entry's backups, which hold it with an earlier list or none.
    pub fn set_allowed_scripts(
        &mut self,
        id: CredentialRef,
        scripts: &[ScriptIdentity],
    ) -> Result<()> {
        self.write_scripts(id, scripts, false)
    }

    /// [`Vault::set_allowed_scripts`] that also takes an entry whose file is damaged, which it
    /// writes again as its backup has it, and one that stopped a key rotation because its list is
    /// missing. Only for a user who was told so and checked the list.
    pub fn repair_allowed_scripts(
        &mut self,
        id: CredentialRef,
        scripts: &[ScriptIdentity],
    ) -> Result<()> {
        self.write_scripts(id, scripts, true)
    }

    fn write_scripts(
        &mut self,
        id: CredentialRef,
        scripts: &[ScriptIdentity],
        repair: bool,
    ) -> Result<()> {
        let scripts = AllowedScripts::new(scripts.to_vec())?;
        let resealing = Resealing {
            repair,
            reset_backups: !scripts.is_empty(),
        };
        self.reseal_as(resealing, id, |_, dek, record| {
            record.with_scripts(dek, &scripts)
        })
    }

    /// `record` with the allowed scripts of `previous`, the stored version it replaces,
    /// re-sealed under the write key; a list that cannot be read or is missing fails the write
    /// rather than dropping the restriction.
    pub(crate) fn keep_scripts(
        keys: &DekRing,
        previous: Option<&EntryRecord>,
        record: EntryRecord,
    ) -> Result<EntryRecord> {
        match previous {
            Some(previous) => {
                let scripts = previous.open_scripts(&keys.read_keys())?;
                record.with_scripts(keys.write_key(), &scripts)
            }
            None => Ok(record),
        }
    }

    /// Re-seals metadata blobs of a stored entry under the guards [`Vault::set_label`]
    /// documents; `change` must keep the secret.
    fn reseal(
        &mut self,
        id: CredentialRef,
        change: impl FnOnce(&dyn EntryCipher, &Dek, &EntryRecord) -> Result<EntryRecord>,
    ) -> Result<()> {
        self.reseal_as(Resealing::default(), id, change)
    }

    fn reseal_as(
        &mut self,
        resealing: Resealing,
        id: CredentialRef,
        change: impl FnOnce(&dyn EntryCipher, &Dek, &EntryRecord) -> Result<EntryRecord>,
    ) -> Result<()> {
        let keys = self.unlocked()?;
        let _lock = self.vault_lock()?;
        let file = self.reload()?;
        self.check_keys(&file)?;
        if file.rotation.is_some() && !resealing.repair {
            return Err(VaultError::RotationPending);
        }
        let loaded = self.load_record(id)?;
        if loaded.used_backup() && !resealing.repair {
            return Err(VaultError::EntryNeedsRepair(id));
        }
        let record = loaded.into_value();
        if record.id() != id {
            return Err(VaultError::EntryIdMismatch);
        }
        // Every change keeps the secret and link blobs, so a link stays a link.
        // While a rotation is unfinished the entry stays under the key it is under.
        let dek = if file.rotation.is_some() {
            let opens = |dek: &&Dek| record.opens_with(dek);
            keys.read_keys()
                .into_iter()
                .find(opens)
                .ok_or(VaultError::Decrypt)?
        } else {
            keys.current()
        };
        let mut resealed = change(self.cipher.as_ref(), dek, &record)?;
        if resealed.has_unbound_scripts()? {
            let scripts = resealed.open_scripts(&[dek])?;
            resealed = resealed.with_scripts(dek, &scripts)?;
        }
        if resealing.reset_backups {
            self.entries.save_resetting_backups(&resealed)?;
        } else {
            self.save_over(Some(&record), &resealed)?;
        }
        let label = self.cipher.decrypt_label(dek, &resealed).unwrap_or(None);
        let tags = self.cipher.decrypt_tags(dek, &resealed).unwrap_or_default();
        self.labels.set(id, label, tags);
        Ok(())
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

    /// Whether `slot` opens with a master password (`true`) or a keyring entry (`false`), read
    /// from its header without unwrapping anything; works while locked.
    /// [`VaultError::SlotMissing`] when the vault has no such slot.
    pub fn slot_has_password(&self, slot: Slot) -> Result<bool> {
        let file = self.reload()?;
        let record = file.slot(slot).ok_or(VaultError::SlotMissing(slot))?;
        Ok(record.dek.header()?.kdf.is_some())
    }

    /// Switches a key slot's KEK source (e.g. master password to keyring): a DEK re-wrap
    /// only, via [`dek::rewrap`]. `old` must still open the slot (re-authentication), the
    /// re-wrapped DEK must equal the unlocked one, and entries are never touched.
    ///
    /// `old`'s stored material (its keyring entry) is retired only after the new wrap has
    /// been written and read back from disk; if that cannot be confirmed the old material is
    /// kept and a warning logged, so a failed switch never leaves the slot unopenable.
    ///
    /// The DEK itself does not change, so anyone holding an earlier copy of `vault.toml` plus
    /// the old secret (e.g. a leaked old master password) can still unwrap it from that copy
    /// and decrypt the current entries - the same limit as [`Vault::revoke`]. Follow with
    /// [`Vault::rotate_dek`] to cut that copy off.
    ///
    /// Switching the [`Slot::Interactive`] source (a master-password change, password to
    /// keyring or back) also removes a [`Slot::Unattended`] slot in the same write, so any
    /// such change turns unattended unlock off. Deleting that slot's keyring entry stays the
    /// caller's job: it lives in the keyring of the account that turned unattended unlock on,
    /// which is often not this one (`transitus-cli vault unattended disable --vault-id`).
    ///
    /// The vault folder's lock is not held while the keys are derived, so a change of the slot
    /// or the DEK by another process meanwhile is [`VaultError::KeyChanged`], writing nothing.
    /// A caller that shares the vault runs the three steps itself and lets go of the vault for
    /// the slow one: [`Vault::begin_kek_switch`], [`KekSwitch::derive`],
    /// [`Vault::finish_kek_switch`].
    pub fn switch_kek(&mut self, old: &dyn KekProvider, new: &dyn KekProvider) -> Result<()> {
        let derived = self.begin_kek_switch(old, new)?.derive()?;
        self.finish_kek_switch(derived).map(drop)
    }

    /// The first step of [`Vault::switch_kek`]: checks that the switch can start and takes what
    /// it needs from the vault. Derives no key and writes nothing.
    pub fn begin_kek_switch<'k>(
        &self,
        old: &'k dyn KekProvider,
        new: &'k dyn KekProvider,
    ) -> Result<KekSwitch<'k>> {
        let current = self.unlocked()?.current();
        let slot = old.slot();
        if slot != new.slot() {
            return Err(VaultError::SlotMismatch);
        }
        if old.keyring_locator().is_some() && old.keyring_locator() == new.keyring_locator() {
            return Err(VaultError::SameKekSource);
        }
        let file = self.reload()?;
        if file.rotation.is_some() {
            return Err(VaultError::RotationPending);
        }
        self.check_keys(&file)?;
        let record = file.slot(slot).ok_or(VaultError::SlotMissing(slot))?;
        Ok(KekSwitch {
            old,
            new,
            key_ids: file.key_ids(),
            wrapped: record.dek.clone(),
            dek: current.copy()?,
        })
    }

    /// The last step of [`Vault::switch_kek`]: writes the new wrap and returns whether that
    /// removed a [`Slot::Unattended`] slot. Needs no key, so it also finishes a switch the vault
    /// was locked during.
    ///
    /// Writes nothing and retires nothing when a key rotation was started since
    /// ([`VaultError::RotationPending`]), or when it finished or the slot was changed
    /// ([`VaultError::KeyChanged`]): the wrap would put the slot back to an earlier key.
    pub fn finish_kek_switch(&mut self, derived: DerivedKekSwitch<'_>) -> Result<bool> {
        let DerivedKekSwitch {
            old,
            key_ids,
            replaced,
            rewrapped,
        } = derived;
        let slot = old.slot();
        let dropped = self.update_file(|file| {
            if file.rotation.is_some() {
                return Err(VaultError::RotationPending);
            }
            if file.key_ids() != key_ids {
                return Err(VaultError::KeyChanged);
            }
            let record = file
                .slot_mut(slot)
                .filter(|record| record.dek == replaced)
                .ok_or(VaultError::KeyChanged)?;
            record.dek = rewrapped.clone();
            let before = file.slots.len();
            if slot == Slot::Interactive {
                file.slots.retain(|record| record.slot != Slot::Unattended);
            }
            Ok(file.slots.len() != before)
        })?;
        tracing::info!(vault_id = %self.id, %slot, "vault key source switched");
        if dropped {
            tracing::info!(
                vault_id = %self.id,
                slot = %Slot::Unattended,
                "vault key slot revoked by a change of the interactive key"
            );
        }
        self.retire_if_persisted(old, slot, &rewrapped);
        Ok(dropped)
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

    /// Adds a key slot for `provider` (e.g. [`crate::UnattendedKeyringKek`], which
    /// `transitus-cli vault unattended enable` enrols) wrapping the unlocked DEK. Fails if the
    /// slot already exists; use [`Vault::switch_kek`] to change an existing slot's source.
    pub fn enroll(&mut self, provider: &dyn KekProvider) -> Result<()> {
        let slot = provider.slot();
        let wrapped = Self::wrap_checked(provider, self.unlocked()?.current(), self.id)?;
        self.update_slots(|file| {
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
    /// revoked KEK against that copy and the current entries; a following
    /// [`Vault::rotate_dek`] makes it useless against everything written after it.
    pub fn revoke(&mut self, slot: Slot) -> Result<()> {
        self.unlocked()?;
        self.update_slots(|file| {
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

    /// Counts `by` more idle time, for time the monotonic clock did not see (a suspend).
    pub fn age_idle_by(&mut self, by: Duration) {
        if let Some(earlier) = self.last_activity.checked_sub(by) {
            self.last_activity = earlier;
        }
    }

    /// Locks the vault if it has been idle for at least `threshold`; returns whether it
    /// locked.
    pub fn check_idle(&mut self, threshold: Duration) -> bool {
        self.check_idle_at(Instant::now(), threshold)
    }

    /// [`Vault::check_idle`] against an explicit `now`, for deterministic tests.
    pub fn check_idle_at(&mut self, now: Instant, threshold: Duration) -> bool {
        let idle = now.saturating_duration_since(self.last_activity) >= threshold;
        if idle && self.keys.is_some() {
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
        self.keys
            .as_ref()
            .map(|keys| *keys.current().key().as_bytes())
    }
}

/// The DEKs zeroize themselves on drop; sources hold their own state and would outlive
/// the vault through any `Arc` a caller kept, so they are locked here.
impl Drop for Vault {
    fn drop(&mut self) {
        self.sources.lock_all();
    }
}
