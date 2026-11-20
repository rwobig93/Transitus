use std::collections::HashMap;
use std::sync::Arc;

use keyring_core::{CredentialStore, Entry, Error};
use transitus_core::logging::Secret;

use super::{KeyringStore, keyring_error};
use crate::error::Result;

const PERSISTENCE: &str = "persistence";
/// `CRED_PERSIST_LOCAL_MACHINE`. The store's default, `CRED_PERSIST_ENTERPRISE`, roams with the
/// user profile, which would copy the raw KEK to the profile server and to every machine the
/// user signs in to.
const LOCAL: &str = "Local";

/// Generic credentials in the Windows Credential Manager, always written with Local persistence.
/// An entry still on another persistence (written before this was enforced) is re-written as
/// Local on its next successful read.
pub(super) struct LocalCredentials {
    store: Arc<CredentialStore>,
}

impl LocalCredentials {
    pub(super) fn os() -> Result<Self> {
        let store = windows_native_keyring_store::Store::new().map_err(keyring_error)?;
        Ok(Self { store })
    }

    fn entry(&self, service: &str, account: &str) -> Result<Entry> {
        let modifiers = HashMap::from([(PERSISTENCE, LOCAL)]);
        self.store
            .build(service, account, Some(&modifiers))
            .map_err(keyring_error)
    }

    /// Re-writes `secret`, just read from `entry`, when the credential is not Local yet. Only
    /// the persistence changes; a failure is logged and leaves the entry as it was, since the
    /// caller already holds the value and the next read tries again.
    fn keep_local(entry: &Entry, secret: &[u8]) {
        let persistence = match entry.get_attributes() {
            Ok(mut attributes) => attributes.remove(PERSISTENCE),
            Err(err) => {
                tracing::warn!(error = %keyring_error(err), "vault keyring entry persistence could not be read");
                return;
            }
        };
        if persistence.is_some_and(|value| value.eq_ignore_ascii_case(LOCAL)) {
            return;
        }
        match entry.set_secret(secret) {
            Ok(()) => tracing::info!("vault keyring entry moved to local persistence"),
            Err(err) => {
                tracing::warn!(error = %keyring_error(err), "vault keyring entry could not be moved to local persistence");
            }
        }
    }
}

impl KeyringStore for LocalCredentials {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret<Vec<u8>>>> {
        let entry = self.entry(service, account)?;
        let secret = match entry.get_secret() {
            Ok(bytes) => Secret::new(bytes),
            Err(Error::NoEntry) => return Ok(None),
            Err(err) => return Err(keyring_error(err)),
        };
        Self::keep_local(&entry, secret.expose_secret());
        Ok(Some(secret))
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> Result<()> {
        self.entry(service, account)?
            .set_secret(secret)
            .map_err(keyring_error)
    }

    fn delete(&self, service: &str, account: &str) -> Result<()> {
        match self.entry(service, account)?.delete_credential() {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(err) => Err(keyring_error(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::sync::Mutex;

    use keyring_core::api::{CredentialApi, CredentialStoreApi};
    use keyring_core::{Credential, Result as KeyringResult};
    use windows_native_keyring_store::CredPersist;

    use super::*;

    const SERVICE: &str = "transitus-vault";
    const ACCOUNT: &str = "account";

    #[derive(Clone)]
    struct Stored {
        secret: Vec<u8>,
        persistence: String,
    }

    #[derive(Default)]
    struct State {
        entries: HashMap<(String, String), Stored>,
        writes: usize,
        fail_reads: bool,
    }

    /// Mirrors the persistence handling of the Windows store: the `persistence` modifier
    /// defaults to Enterprise and applies only when the secret is written.
    #[derive(Clone, Default)]
    struct MockStore(Arc<Mutex<State>>);

    impl MockStore {
        fn seed(&self, secret: &[u8], persistence: &str) {
            self.0.lock().unwrap().entries.insert(
                (SERVICE.into(), ACCOUNT.into()),
                Stored {
                    secret: secret.to_vec(),
                    persistence: persistence.into(),
                },
            );
        }

        fn stored(&self) -> Option<Stored> {
            let state = self.0.lock().unwrap();
            state
                .entries
                .get(&(SERVICE.into(), ACCOUNT.into()))
                .cloned()
        }

        fn writes(&self) -> usize {
            self.0.lock().unwrap().writes
        }

        fn fail_reads(&self) {
            self.0.lock().unwrap().fail_reads = true;
        }

        fn credentials(&self) -> LocalCredentials {
            LocalCredentials {
                store: Arc::new(self.clone()),
            }
        }
    }

    impl CredentialStoreApi for MockStore {
        fn vendor(&self) -> String {
            "mock".into()
        }

        fn id(&self) -> String {
            "mock".into()
        }

        fn build(
            &self,
            service: &str,
            user: &str,
            modifiers: Option<&HashMap<&str, &str>>,
        ) -> KeyringResult<Entry> {
            let persistence = modifiers
                .and_then(|mods| mods.get(PERSISTENCE).copied())
                .unwrap_or("Enterprise");
            let persistence: CredPersist = persistence.parse()?;
            let credential: Arc<Credential> = Arc::new(MockCredential {
                state: self.0.clone(),
                key: (service.into(), user.into()),
                persistence: persistence.to_string(),
            });
            Ok(Entry::new_with_credential(credential))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct MockCredential {
        state: Arc<Mutex<State>>,
        key: (String, String),
        persistence: String,
    }

    impl MockCredential {
        fn read(&self) -> KeyringResult<Stored> {
            let state = self.state.lock().unwrap();
            if state.fail_reads {
                return Err(Error::NoStorageAccess("read refused".into()));
            }
            state.entries.get(&self.key).cloned().ok_or(Error::NoEntry)
        }
    }

    impl CredentialApi for MockCredential {
        fn set_secret(&self, secret: &[u8]) -> KeyringResult<()> {
            let mut state = self.state.lock().unwrap();
            state.writes += 1;
            state.entries.insert(
                self.key.clone(),
                Stored {
                    secret: secret.to_vec(),
                    persistence: self.persistence.clone(),
                },
            );
            Ok(())
        }

        fn get_secret(&self) -> KeyringResult<Vec<u8>> {
            self.read().map(|stored| stored.secret)
        }

        fn get_attributes(&self) -> KeyringResult<HashMap<String, String>> {
            let stored = self.read()?;
            Ok(HashMap::from([(PERSISTENCE.into(), stored.persistence)]))
        }

        fn delete_credential(&self) -> KeyringResult<()> {
            let mut state = self.state.lock().unwrap();
            state
                .entries
                .remove(&self.key)
                .map(drop)
                .ok_or(Error::NoEntry)
        }

        fn get_credential(&self) -> KeyringResult<Option<Arc<Credential>>> {
            Ok(None)
        }

        fn get_specifiers(&self) -> Option<(String, String)> {
            Some(self.key.clone())
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    #[test]
    fn new_entries_are_written_with_local_persistence() {
        let store = MockStore::default();
        store
            .credentials()
            .set(SERVICE, ACCOUNT, b"kek")
            .expect("set");

        let stored = store.stored().expect("entry written");
        assert_eq!(stored.persistence, LOCAL);
        assert_eq!(stored.secret, b"kek");
    }

    #[test]
    fn roaming_entry_is_rewritten_as_local_after_a_successful_read() {
        let store = MockStore::default();
        store.seed(b"kek", "Enterprise");
        let credentials = store.credentials();

        let read = credentials.get(SERVICE, ACCOUNT).expect("get");

        assert_eq!(read.expect("entry").expose_secret(), b"kek");
        let stored = store.stored().expect("entry kept");
        assert_eq!(stored.persistence, LOCAL);
        assert_eq!(stored.secret, b"kek", "migration must keep the value");
        assert_eq!(store.writes(), 1);

        credentials.get(SERVICE, ACCOUNT).expect("second get");
        assert_eq!(store.writes(), 1, "a Local entry is not re-written");
    }

    #[test]
    fn failed_read_leaves_the_entry_untouched() {
        let store = MockStore::default();
        store.seed(b"kek", "Enterprise");
        store.fail_reads();

        assert!(store.credentials().get(SERVICE, ACCOUNT).is_err());

        let stored = store.stored().expect("entry kept");
        assert_eq!(stored.persistence, "Enterprise");
        assert_eq!(stored.secret, b"kek");
        assert_eq!(store.writes(), 0);
    }

    #[test]
    fn missing_entry_is_none_and_writes_nothing() {
        let store = MockStore::default();

        let read = store.credentials().get(SERVICE, ACCOUNT).expect("get");

        assert!(read.is_none());
        assert_eq!(store.writes(), 0);
    }

    /// Real Credential Manager: an entry written with the store's Enterprise default comes
    /// back Local, with the same value, after one read. Ignored because tests must not write
    /// to a developer's credential store; run manually with `--ignored`.
    #[test]
    #[ignore = "touches the real Windows Credential Manager"]
    fn os_roaming_entry_is_migrated_to_local() {
        let account = uuid::Uuid::new_v4().to_string();
        let os = windows_native_keyring_store::Store::new().expect("store");
        let roaming = os.build(SERVICE, &account, None).expect("entry");
        roaming.set_secret(b"kek").expect("seed roaming entry");
        let persistence =
            |entry: &Entry| entry.get_attributes().expect("attributes")[PERSISTENCE].clone();
        assert_eq!(persistence(&roaming), "Enterprise");

        let credentials = LocalCredentials::os().expect("credentials");
        let read = credentials.get(SERVICE, &account).expect("get");
        let after = persistence(&roaming);
        let reread = roaming.get_secret().expect("reread");
        credentials.delete(SERVICE, &account).expect("delete");

        assert_eq!(read.expect("entry").expose_secret(), b"kek");
        assert_eq!(after, LOCAL);
        assert_eq!(reread, b"kek");
    }
}
