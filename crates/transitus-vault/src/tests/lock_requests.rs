//! Lock requests made while the vault is in use.

use super::*;
use crate::kek::KeyringStore;
use crate::{CredentialSource, FakeSource, LockRequest, SourceState, SourceUnlock};

/// A keyring that asks for a lock whenever its entry is read, as a screen lock would while a
/// key change runs.
struct AskingKeyring {
    entries: MemoryKeyring,
    request: LockRequest,
}

impl KeyringStore for AskingKeyring {
    fn get(&self, service: &str, account: &str) -> crate::Result<Option<Secret<Vec<u8>>>> {
        self.request.ask();
        self.entries.get(service, account)
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> crate::Result<()> {
        self.entries.set(service, account, secret)
    }

    fn delete(&self, service: &str, account: &str) -> crate::Result<()> {
        self.entries.delete(service, account)
    }
}

#[test]
fn a_requested_lock_reads_as_locked_before_the_vault_locks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let mut entry = password_entry("secret");
    vault.put_entry(&entry).expect("put");
    let source = FakeSource::new("source password");
    vault.attach_source(source.clone() as std::sync::Arc<dyn CredentialSource>);
    let handle = vault.sources().get(source.id()).expect("attached");
    let unlock = || SourceUnlock::Password(Secret::new("source password".to_owned()));
    handle.unlock(unlock()).expect("unlock source");

    vault.lock_request().ask();

    assert!(!vault.is_unlocked());
    assert!(matches!(vault.get_entry(entry.id), Err(VaultError::Locked)));
    entry.label = Some("changed".to_owned());
    assert!(matches!(vault.put_entry(&entry), Err(VaultError::Locked)));
    assert!(matches!(handle.browse("", 1), Err(VaultError::Locked)));
    assert!(matches!(handle.unlock(unlock()), Err(VaultError::Locked)));

    vault.lock();
    assert!(!vault.lock_request().pending());
    assert_eq!(source.state(), SourceState::Locked);
    vault.unlock(&password_kek("master")).expect("unlock");
    assert!(vault.is_unlocked());
}

#[test]
fn a_rotation_goes_on_to_its_end_when_a_lock_is_asked_for() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, expected) = two_slot_vault(dir.path(), 2);
    let request = vault.lock_request();

    vault
        .rotate_dek_with(&[&password, &unattended], &mut |step| {
            if step == Step::Prepared {
                request.ask();
            }
            Ok(())
        })
        .expect("rotate");

    assert!(!vault.is_unlocked(), "the request still stands");
    assert!(!vault.rotation_pending().expect("header"));
    vault.lock();
    assert_all_readable(dir.path(), &password, &expected);
    assert!(
        matches!(
            vault.rotate_dek(&[&password, &unattended]),
            Err(VaultError::Locked)
        ),
        "a new one does not start"
    );
}

#[test]
fn a_change_of_the_key_source_goes_on_to_its_end_when_a_lock_is_asked_for() {
    let dir = tempfile::tempdir().expect("tempdir");
    let old = password_kek("master");
    let mut vault = Vault::create(dir.path(), &old).expect("create");
    let entry = password_entry("secret");
    vault.put_entry(&entry).expect("put");
    let new = KeyringKek::with_store(
        Box::new(AskingKeyring {
            entries: MemoryKeyring::default(),
            request: vault.lock_request(),
        }),
        vault.id(),
    );
    new.provision().expect("provision");
    vault.lock();
    vault.unlock(&old).expect("unlock");

    vault.switch_kek(&old, &new).expect("switch");

    assert!(vault.lock_request().pending());
    vault.lock();
    vault.unlock(&new).expect("the new source opens it");
    vault.lock();
    assert!(!vault.lock_request().pending());
    vault.unlock(&new).expect("unlock");
    vault.lock();
    assert!(vault.unlock(&old).is_err(), "the old one no longer does");
}
