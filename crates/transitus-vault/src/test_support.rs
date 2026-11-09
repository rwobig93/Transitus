use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use uuid::Uuid;

use crate::dek::Dek;
use crate::entry::{EntryCipher, EntryKind, EntryRecord, VaultEntry, XChaChaEntryCipher};
use crate::error::Result;
use crate::kdf::KdfParams;
use crate::kek::{KeyringKek, KeyringStore, MasterPasswordKek};
use crate::source::{
    CredentialSource, ExternalItem, ExternalKind, ExternalSecret, SourceError, SourceId,
    SourceKind, SourceState, SourceUnlock,
};

/// Minimum Argon2id cost so tests stay fast; production params are covered by header tests.
pub(crate) const FAST_KDF: KdfParams = KdfParams {
    m_cost_kib: 8,
    t_cost: 1,
    p_cost: 1,
};

pub(crate) fn password_kek(password: &str) -> MasterPasswordKek {
    MasterPasswordKek::with_params(Secret::new(password.to_owned()), FAST_KDF).expect("kek")
}

pub(crate) fn memory_keyring_kek(vault_id: Uuid) -> KeyringKek {
    KeyringKek::with_store(Box::new(MemoryKeyring::default()), vault_id)
}

type Entries = HashMap<(String, String), Vec<u8>>;

/// In-memory stand-in for the OS keyring; clones share state.
#[derive(Clone, Default)]
pub(crate) struct MemoryKeyring(Arc<Mutex<Entries>>);

impl MemoryKeyring {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.lock().expect("lock").is_empty()
    }
}

impl KeyringStore for MemoryKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret<Vec<u8>>>> {
        let map = self.0.lock().expect("lock");
        Ok(map
            .get(&(service.to_owned(), account.to_owned()))
            .map(|bytes| Secret::new(bytes.clone())))
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        let mut map = self.0.lock().expect("lock");
        map.insert((service.to_owned(), account.to_owned()), secret.to_vec());
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<()> {
        let mut map = self.0.lock().expect("lock");
        map.remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

/// Instrumented test double around the real entry cipher: records the id of every entry
/// it is asked to decrypt.
#[derive(Clone, Default)]
pub(crate) struct CountingCipher {
    decrypted: Arc<Mutex<Vec<CredentialRef>>>,
}

impl CountingCipher {
    pub(crate) fn decrypted(&self) -> Vec<CredentialRef> {
        self.decrypted.lock().expect("lock").clone()
    }
}

impl EntryCipher for CountingCipher {
    fn encrypt(&self, dek: &Dek, entry: &VaultEntry) -> Result<EntryRecord> {
        XChaChaEntryCipher.encrypt(dek, entry)
    }

    fn decrypt(&self, dek: &Dek, record: &EntryRecord) -> Result<VaultEntry> {
        self.decrypted.lock().expect("lock").push(record.id());
        XChaChaEntryCipher.decrypt(dek, record)
    }

    fn encrypt_label(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        label: Option<&str>,
    ) -> Result<EntryRecord> {
        XChaChaEntryCipher.encrypt_label(dek, record, label)
    }

    fn decrypt_label(&self, dek: &Dek, record: &EntryRecord) -> Result<Option<String>> {
        XChaChaEntryCipher.decrypt_label(dek, record)
    }

    fn encrypt_username(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        username: Option<&str>,
    ) -> Result<EntryRecord> {
        XChaChaEntryCipher.encrypt_username(dek, record, username)
    }

    fn decrypt_username(&self, dek: &Dek, record: &EntryRecord) -> Result<Option<String>> {
        XChaChaEntryCipher.decrypt_username(dek, record)
    }

    fn encrypt_tags(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        tags: &[String],
    ) -> Result<EntryRecord> {
        XChaChaEntryCipher.encrypt_tags(dek, record, tags)
    }

    fn decrypt_tags(&self, dek: &Dek, record: &EntryRecord) -> Result<Vec<String>> {
        XChaChaEntryCipher.decrypt_tags(dek, record)
    }
}

/// Hook run inside [`FakeSource::unlock`] after the password check and before the source
/// counts as unlocked, with no lock of the source held.
type UnlockHook = Arc<dyn Fn() + Send + Sync>;

struct FakeItem {
    id: Uuid,
    title: String,
    username: Option<String>,
    password: String,
}

#[derive(Default)]
struct FakeState {
    unlocked: bool,
    items: Vec<FakeItem>,
    unlocks: usize,
    locks: usize,
    during_unlock: Option<UnlockHook>,
}

/// In-memory [`CredentialSource`] unlocked by one password, holding password items.
pub(crate) struct FakeSource {
    id: SourceId,
    password: String,
    state: Mutex<FakeState>,
}

impl FakeSource {
    pub(crate) fn new(password: &str) -> Arc<Self> {
        Arc::new(Self {
            id: SourceId(Uuid::new_v4()),
            password: password.to_owned(),
            state: Mutex::default(),
        })
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().expect("lock")
    }

    /// Adds a password item; returns its id.
    pub(crate) fn add_item(&self, title: &str, username: Option<&str>, password: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.inner().items.push(FakeItem {
            id,
            title: title.to_owned(),
            username: username.map(str::to_owned),
            password: password.to_owned(),
        });
        id
    }

    pub(crate) fn is_unlocked(&self) -> bool {
        self.inner().unlocked
    }

    /// Successful unlocks so far.
    pub(crate) fn unlocks(&self) -> usize {
        self.inner().unlocks
    }

    pub(crate) fn locks(&self) -> usize {
        self.inner().locks
    }

    /// Runs `hook` inside every later unlock, e.g. to lock the vault mid-unlock.
    pub(crate) fn during_unlock(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.inner().during_unlock = Some(Arc::new(hook));
    }
}

impl CredentialSource for FakeSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn kind(&self) -> SourceKind {
        SourceKind::KeePass
    }

    fn state(&self) -> SourceState {
        if self.is_unlocked() {
            SourceState::Unlocked
        } else {
            SourceState::Locked
        }
    }

    fn unlock(&self, secret: SourceUnlock) -> Result<(), SourceError> {
        let SourceUnlock::Password(password) = secret else {
            return Err(SourceError::BadUnlock);
        };
        if *password.expose_secret() != self.password {
            return Err(SourceError::BadUnlock);
        }
        let hook = self.inner().during_unlock.clone();
        if let Some(hook) = hook {
            hook();
        }
        let mut state = self.inner();
        state.unlocked = true;
        state.unlocks += 1;
        Ok(())
    }

    fn lock(&self) {
        let mut state = self.inner();
        state.unlocked = false;
        state.locks += 1;
    }

    fn fetch(&self, item: Uuid, expects: ExternalKind) -> Result<ExternalSecret, SourceError> {
        let state = self.inner();
        if !state.unlocked {
            return Err(SourceError::Locked);
        }
        let found = state
            .items
            .iter()
            .find(|candidate| candidate.id == item)
            .ok_or(SourceError::NotFound)?;
        match expects {
            ExternalKind::Password => Ok(ExternalSecret {
                username: found.username.clone().map(Secret::new),
                kind: EntryKind::Password(Secret::new(found.password.clone())),
            }),
        }
    }

    fn browse(&self, query: &str, limit: usize) -> Result<Vec<ExternalItem>, SourceError> {
        let state = self.inner();
        if !state.unlocked {
            return Err(SourceError::Locked);
        }
        let query = query.to_lowercase();
        Ok(state
            .items
            .iter()
            .filter(|item| item.title.to_lowercase().contains(&query))
            .take(limit)
            .map(|item| ExternalItem {
                id: item.id,
                title: item.title.clone(),
                username: item.username.clone(),
            })
            .collect())
    }
}
