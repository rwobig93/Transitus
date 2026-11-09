//! The update proxy's credentials from the vault: the custom proxy setting names a vault entry,
//! read each time the update service prepares a request, so it works once the vault is unlocked.

use transitus_core::model::CredentialRef;
use transitus_update::{ProxyAuth, ProxyAuthSource};
use transitus_vault::{EntryKind, VaultEntry, VaultError};

use crate::session_lock::{Reader, VaultSlot};

/// Reads the update proxy's credential from the shared vault slot, so a vault created while the
/// app runs is used by the next read.
pub struct VaultProxyAuth {
    vault: VaultSlot,
}

impl VaultProxyAuth {
    pub fn new(vault: VaultSlot) -> Self {
        Self { vault }
    }
}

impl ProxyAuthSource for VaultProxyAuth {
    /// A Password entry with a username. The vault lock is released before this returns, and
    /// before a linked credential's source is read, so no network call ever waits on it. The
    /// update service asks nobody: a locked source counts as unreadable.
    fn resolve(&self, credential: CredentialRef) -> Option<ProxyAuth> {
        let vault = self.vault.get()?;
        let read = self
            .vault
            .sources()
            .read(&vault, credential, Reader::Unattended);
        let VaultEntry { kind, username, .. } = match read {
            Ok(loaded) => loaded.into_value(),
            Err(VaultError::Locked) => return None,
            Err(err) => {
                tracing::warn!(error = %err, "the update proxy credential could not be read from the vault");
                return None;
            }
        };
        let EntryKind::Password(password) = kind else {
            tracing::warn!("the update proxy credential is not a password entry");
            return None;
        };
        let Some(username) = username.filter(|name| !name.expose_secret().trim().is_empty()) else {
            tracing::warn!("the update proxy credential has no username");
            return None;
        };
        Some(ProxyAuth::new(username, password))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use transitus_core::logging::Secret;
    use transitus_vault::{MasterPasswordKek, Vault};

    use super::*;

    struct Rig {
        _dir: tempfile::TempDir,
        kek: MasterPasswordKek,
        vault: Arc<Mutex<Vault>>,
    }

    impl Rig {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("vault folder");
            let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
            let vault = Vault::create(dir.path(), &kek).expect("vault");
            Self {
                _dir: dir,
                kek,
                vault: Arc::new(Mutex::new(vault)),
            }
        }

        fn put(&self, entry: &VaultEntry) -> CredentialRef {
            self.vault
                .lock()
                .expect("vault")
                .put_entry(entry)
                .expect("put");
            entry.id
        }

        fn password(&self, username: Option<&str>) -> CredentialRef {
            let entry = VaultEntry::new(EntryKind::Password(Secret::new("s3cret".to_owned())));
            let entry = match username {
                Some(name) => entry.with_username(name).expect("username"),
                None => entry,
            };
            self.put(&entry)
        }

        fn source(&self) -> VaultProxyAuth {
            VaultProxyAuth::new(VaultSlot::filled(Arc::clone(&self.vault)))
        }
    }

    #[test]
    fn an_unlocked_password_entry_with_a_username_supplies_the_credentials() {
        let rig = Rig::new();
        let id = rig.password(Some("proxy-user"));

        let auth = rig.source().resolve(id).expect("credentials");

        assert_eq!(auth.username().expose_secret(), "proxy-user");
        assert_eq!(auth.password().expose_secret(), "s3cret");
        let shown = format!("{auth:?}");
        assert!(
            !shown.contains("proxy-user") && !shown.contains("s3cret"),
            "{shown}"
        );
        assert!(rig.vault.try_lock().is_ok(), "the vault lock is released");
    }

    #[test]
    fn nothing_is_supplied_by_a_locked_vault_until_it_is_unlocked() {
        let rig = Rig::new();
        let id = rig.password(Some("proxy-user"));
        let source = rig.source();
        rig.vault.lock().expect("vault").lock();

        assert!(source.resolve(id).is_none());

        rig.vault
            .lock()
            .expect("vault")
            .unlock(&rig.kek)
            .expect("unlock");
        assert!(
            source.resolve(id).is_some(),
            "not cached from the locked state"
        );
    }

    #[test]
    fn a_missing_entry_supplies_nothing() {
        let rig = Rig::new();

        assert!(rig.source().resolve(CredentialRef::random()).is_none());
    }

    #[test]
    fn a_key_entry_supplies_nothing() {
        let rig = Rig::new();
        let id = rig.put(
            &VaultEntry::new(EntryKind::KeyFileRef("id_ed25519".into()))
                .with_username("proxy-user")
                .expect("username"),
        );

        assert!(rig.source().resolve(id).is_none());
    }

    #[test]
    fn a_password_entry_without_a_username_supplies_nothing() {
        let rig = Rig::new();
        let id = rig.password(None);

        assert!(rig.source().resolve(id).is_none());
    }

    #[test]
    fn a_vault_created_after_the_source_supplies_the_credentials() {
        let slot = VaultSlot::default();
        let source = VaultProxyAuth::new(slot.clone());
        let rig = Rig::new();
        let id = rig.password(Some("proxy-user"));
        assert!(source.resolve(id).is_none(), "no vault yet");

        assert!(slot.fill(Arc::clone(&rig.vault)));

        let auth = source.resolve(id).expect("credentials");
        assert_eq!(auth.username().expose_secret(), "proxy-user");
    }
}
