use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use uuid::Uuid;

use crate::dek::Dek;
use crate::entry::{
    CustomField, EntryCipher, EntryRecord, ExternalLink, LinkEntry, VaultEntry, XChaChaEntryCipher,
};
use crate::error::Result;
pub(crate) use crate::fake_source::FakeSource;
use crate::kdf::KdfParams;
use crate::kek::{KeyringKek, KeyringStore, MasterPasswordKek};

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

    fn encrypt_host_and_fields(
        &self,
        dek: &Dek,
        record: &EntryRecord,
        host: Option<&str>,
        fields: &[CustomField],
    ) -> Result<EntryRecord> {
        XChaChaEntryCipher.encrypt_host_and_fields(dek, record, host, fields)
    }

    fn decrypt_host(&self, dek: &Dek, record: &EntryRecord) -> Result<Option<String>> {
        XChaChaEntryCipher.decrypt_host(dek, record)
    }

    fn decrypt_fields(&self, dek: &Dek, record: &EntryRecord) -> Result<Vec<CustomField>> {
        XChaChaEntryCipher.decrypt_fields(dek, record)
    }

    fn encrypt_link(&self, dek: &Dek, link: &LinkEntry) -> Result<EntryRecord> {
        XChaChaEntryCipher.encrypt_link(dek, link)
    }

    /// Counted like [`EntryCipher::decrypt`]: it opens the secret blob.
    fn decrypt_link(&self, dek: &Dek, record: &EntryRecord) -> Result<LinkEntry> {
        self.decrypted.lock().expect("lock").push(record.id());
        XChaChaEntryCipher.decrypt_link(dek, record)
    }

    fn decrypt_external(&self, dek: &Dek, record: &EntryRecord) -> Result<Option<ExternalLink>> {
        XChaChaEntryCipher.decrypt_external(dek, record)
    }
}
