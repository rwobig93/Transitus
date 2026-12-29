//! Lock requests made while the vault is in use.

use transitus_core::storage::FileLock;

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

fn vault_file(dir: &Path) -> Vec<u8> {
    fs::read(dir.join(crate::VAULT_FILE)).expect("vault file")
}

fn opens_with(dir: &Path, provider: &dyn KekProvider) -> bool {
    Vault::open(dir).expect("open").unlock(provider).is_ok()
}

#[test]
fn a_kek_switch_finishes_after_a_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old, new) = (password_kek("master"), password_kek("new password"));
    let mut vault = Vault::create(dir.path(), &old).expect("create");
    let entry = password_entry("secret");
    vault.put_entry(&entry).expect("put");

    let switch = vault.begin_kek_switch(&old, &new).expect("begin");
    vault.lock();
    let derived = switch.derive().expect("derive");
    let dropped = vault.finish_kek_switch(derived).expect("finish");

    assert!(!dropped, "there was no unattended slot");
    assert!(!vault.is_unlocked(), "finishing does not unlock");
    assert!(!opens_with(dir.path(), &old));
    vault.unlock(&new).expect("the new password opens it");
    let loaded = vault.get_entry(entry.id).expect("entry");
    assert_eq!(password_of(loaded.value()), "secret");
}

#[test]
fn a_kek_switch_given_up_before_its_end_leaves_the_old_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let old = password_kek("master");
    let new = password_kek("new password");
    let wrong = password_kek("not the master");
    let before = vault_file(dir.path());

    drop(vault.begin_kek_switch(&old, &new).expect("begin"));
    let derived = vault.begin_kek_switch(&old, &new).expect("begin").derive();
    drop(derived.expect("derive"));
    let failed = vault
        .begin_kek_switch(&wrong, &new)
        .expect("begin")
        .derive();

    assert!(matches!(failed, Err(VaultError::Decrypt)));
    assert_eq!(vault_file(dir.path()), before);
    assert!(opens_with(dir.path(), &old));
    assert!(!opens_with(dir.path(), &new));
}

#[test]
fn a_kek_switch_does_not_overwrite_a_change_made_meanwhile() {
    let dir = tempfile::tempdir().expect("tempdir");
    let old = password_kek("master");
    let (slower, faster) = (password_kek("slower"), password_kek("faster"));
    let mut vault = Vault::create(dir.path(), &old).expect("create");

    let switch = vault.begin_kek_switch(&old, &slower).expect("begin");
    vault.switch_kek(&old, &faster).expect("switch");
    let before = vault_file(dir.path());
    let derived = switch.derive().expect("derive");

    assert!(matches!(
        vault.finish_kek_switch(derived),
        Err(VaultError::KeyChanged)
    ));
    assert_eq!(vault_file(dir.path()), before);
    assert!(opens_with(dir.path(), &faster));
    assert!(!opens_with(dir.path(), &slower));
}

/// The old source is a keyring entry, which a finished switch deletes: a refused one must not,
/// because it still opens the vault.
#[test]
fn a_kek_switch_does_not_finish_over_a_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = MemoryKeyring::default();
    let old = KeyringKek::with_store(Box::new(store.clone()), Uuid::new_v4());
    old.provision().expect("provision");
    let new = password_kek("new password");
    let mut vault = Vault::create(dir.path(), &old).expect("create");
    let entry = password_entry("secret");
    vault.put_entry(&entry).expect("put");
    let expected = [(entry.id, "secret".to_owned())];
    let derived = |vault: &Vault| {
        let switch = vault.begin_kek_switch(&old, &new).expect("begin");
        switch.derive().expect("derive")
    };
    let during = derived(&vault);
    let after = derived(&vault);

    let crash = vault.rotate_dek_with(&[&old], &mut |step| match step {
        Step::Prepared => Err(io::Error::other("simulated crash").into()),
        _ => Ok(()),
    });
    assert!(crash.is_err());
    let before = vault_file(dir.path());
    assert!(matches!(
        vault.finish_kek_switch(during),
        Err(VaultError::RotationPending)
    ));
    assert_eq!(vault_file(dir.path()), before);
    assert_all_readable(dir.path(), &old, &expected);

    vault.rotate_dek(&[&old]).expect("finish the rotation");
    let before = vault_file(dir.path());
    assert!(matches!(
        vault.finish_kek_switch(after),
        Err(VaultError::KeyChanged)
    ));
    assert_eq!(vault_file(dir.path()), before);
    assert!(!store.is_empty(), "the source in use is kept");
    assert_all_readable(dir.path(), &old, &expected);
}

#[test]
fn a_kek_switch_drops_and_reports_an_unattended_slot_enrolled_meanwhile() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old, new) = (password_kek("master"), password_kek("new password"));
    let mut vault = Vault::create(dir.path(), &old).expect("create");
    let unattended =
        UnattendedKeyringKek::with_store(Box::new(MemoryKeyring::default()), vault.id());
    unattended.provision().expect("provision");

    let switch = vault.begin_kek_switch(&old, &new).expect("begin");
    vault.enroll(&unattended).expect("enroll");
    let derived = switch.derive().expect("derive");

    assert!(vault.finish_kek_switch(derived).expect("finish"));
    assert_eq!(vault.slots().expect("slots"), [Slot::Interactive]);
    assert!(opens_with(dir.path(), &new));
    assert!(!opens_with(dir.path(), &unattended));
}

/// A keyring that notes on each read whether another process could lock the vault folder.
struct FolderProbe {
    entries: MemoryKeyring,
    dir: PathBuf,
    free: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
}

impl KeyringStore for FolderProbe {
    fn get(&self, service: &str, account: &str) -> crate::Result<Option<Secret<Vec<u8>>>> {
        let free = FileLock::try_acquire(&self.dir).is_ok();
        self.free.lock().expect("lock").push(free);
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
fn a_kek_switch_uses_the_key_sources_with_the_vault_folder_free() {
    let dir = tempfile::tempdir().expect("tempdir");
    let free = std::sync::Arc::default();
    let probe = FolderProbe {
        entries: MemoryKeyring::default(),
        dir: dir.path().to_owned(),
        free: std::sync::Arc::clone(&free),
    };
    let old = KeyringKek::with_store(Box::new(probe), Uuid::new_v4());
    old.provision().expect("provision");
    let mut vault = Vault::create(dir.path(), &old).expect("create");
    free.lock().expect("lock").clear();

    vault
        .switch_kek(&old, &password_kek("new password"))
        .expect("switch");

    assert_eq!(*free.lock().expect("lock"), [true]);
}
