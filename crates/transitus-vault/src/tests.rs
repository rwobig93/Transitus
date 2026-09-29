use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_core::storage::TypedStore;
use uuid::Uuid;

use crate::entry::{EntryCipher, EntryRecord, XChaChaEntryCipher};
use crate::test_support::{CountingCipher, MemoryKeyring, memory_keyring_kek, password_kek};
use crate::{
    Dek, EntryKind, KekProvider, KeyringKek, MasterPasswordKek, Slot, UnattendedKeyringKek, Vault,
    VaultEntry, VaultError,
};

const SENTINEL: &str = "PLAINTEXT-SENTINEL-7f3a9c";

fn password_entry(secret: &str) -> VaultEntry {
    VaultEntry::new(EntryKind::Password(Secret::new(secret.to_owned())))
}

fn password_of(entry: &VaultEntry) -> &str {
    match &entry.kind {
        EntryKind::Password(p) => p.expose_secret(),
        other => panic!("expected a password entry, got {other:?}"),
    }
}

/// Creates a password-protected vault holding `n` password entries; returns their ids.
fn vault_with_entries(dir: &Path, n: usize) -> Vec<CredentialRef> {
    let mut vault = Vault::create(dir, &password_kek("master")).expect("create");
    (0..n)
        .map(|i| {
            let entry = password_entry(&format!("secret-{i}"));
            vault.put_entry(&entry).expect("put");
            entry.id
        })
        .collect()
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

fn entry_file(dir: &Path, id: CredentialRef) -> PathBuf {
    dir.join("entries").join(format!("{}.toml", id.0))
}

/// Acceptance: switching KEK source (master password -> mock keyring) is only a DEK
/// re-wrap - identical DEK bytes before and after, entry files untouched.
#[test]
fn switch_kek_keeps_identical_dek_bytes_and_never_touches_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let password = password_kek("master");
    let mut vault = Vault::create(dir.path(), &password).expect("create");
    let entry = password_entry("db-password");
    vault.put_entry(&entry).expect("put");
    let dek_before = vault.dek_bytes().expect("unlocked");
    let entry_bytes_before = fs::read(entry_file(dir.path(), entry.id)).expect("read");

    let store = MemoryKeyring::default();
    let keyring = KeyringKek::with_store(Box::new(store.clone()), vault.id());
    keyring.provision().expect("provision");
    vault.switch_kek(&password, &keyring).expect("switch");
    assert_eq!(vault.dek_bytes(), Some(dek_before));

    let mut reopened = Vault::open(dir.path()).expect("open");
    assert!(matches!(
        reopened.unlock(&password),
        Err(VaultError::MalformedHeader(_))
    ));
    reopened.unlock(&keyring).expect("unlock with keyring");
    assert_eq!(reopened.dek_bytes(), Some(dek_before));
    assert_eq!(
        fs::read(entry_file(dir.path(), entry.id)).expect("read"),
        entry_bytes_before
    );
    assert_eq!(
        password_of(reopened.get_entry(entry.id).expect("get").value()),
        "db-password"
    );

    let new_password = password_kek("new master");
    reopened
        .switch_kek(&keyring, &new_password)
        .expect("switch back");
    assert!(
        store.is_empty(),
        "the retired keyring KEK must not be retained"
    );
    reopened.lock();
    reopened
        .unlock(&new_password)
        .expect("unlock with new password");
    assert_eq!(reopened.dek_bytes(), Some(dek_before));
}

#[test]
fn switch_kek_requires_the_old_source_and_refuses_the_same_keyring_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let keyring = memory_keyring_kek(vault.id());
    keyring.provision().expect("provision");

    assert!(matches!(
        vault.switch_kek(&password_kek("not the master"), &keyring),
        Err(VaultError::Decrypt)
    ));

    vault
        .switch_kek(&password_kek("master"), &keyring)
        .expect("switch");
    assert!(matches!(
        vault.switch_kek(&keyring, &keyring),
        Err(VaultError::SameKekSource)
    ));
}

/// Acceptance: flipping any single byte of a stored header (every position, every single
/// bit plus all bits) makes decryption fail - never wrong plaintext.
#[test]
fn tampering_any_entry_header_byte_fails_decryption() {
    let dek = Dek::generate().expect("dek");
    let record = XChaChaEntryCipher
        .encrypt(&dek, &password_entry(SENTINEL))
        .expect("encrypt");
    let header_len = record.clone().sealed_mut().raw_header_mut().len();

    for position in 0..header_len {
        for mask in [1u8, 2, 4, 8, 16, 32, 64, 128, 0xFF] {
            let mut tampered = record.clone();
            tampered.sealed_mut().raw_header_mut()[position] ^= mask;
            assert!(
                XChaChaEntryCipher.decrypt(&dek, &tampered).is_err(),
                "byte {position} ^ {mask:#04x} was not detected"
            );
        }
    }
    assert!(XChaChaEntryCipher.decrypt(&dek, &record).is_ok());
}

#[test]
fn tampering_any_wrapped_dek_header_byte_fails_unwrap() {
    let vault_id = Uuid::new_v4();
    let keyring = memory_keyring_kek(vault_id);
    keyring.provision().expect("provision");
    let providers: [(&dyn KekProvider, &[u8]); 2] = [
        (&keyring, &[1, 2, 4, 8, 16, 32, 64, 128, 0xFF]),
        // Each password unwrap runs Argon2id, so fewer masks; out-of-bounds KDF params
        // produced by a flip are rejected before deriving.
        (&password_kek("master"), &[0x01, 0xFF]),
    ];
    for (provider, masks) in providers {
        let dek = Dek::generate().expect("dek");
        let wrapped = provider.wrap_dek(&dek, vault_id).expect("wrap");
        let header_len = wrapped.clone().sealed_mut().raw_header_mut().len();

        for position in 0..header_len {
            for &mask in masks {
                let mut tampered = wrapped.clone();
                tampered.sealed_mut().raw_header_mut()[position] ^= mask;
                assert!(
                    provider.unwrap_dek(&tampered).is_err(),
                    "slot {} byte {position} ^ {mask:#04x} was not detected",
                    provider.slot()
                );
            }
        }
        assert!(provider.unwrap_dek(&wrapped).expect("unwrap").same_as(&dek));
    }
}

#[test]
fn tampered_ciphertext_on_disk_fails_decryption() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 1);
    let path = entry_file(dir.path(), ids[0]);
    let text = fs::read_to_string(&path).expect("read");
    let (prefix, rest) = text.split_at(text.find("ciphertext = \"").expect("field") + 14);
    let flipped = if rest.starts_with('A') { 'B' } else { 'A' };
    fs::write(&path, format!("{prefix}{flipped}{}", &rest[1..])).expect("write");

    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    assert!(matches!(vault.get_entry(ids[0]), Err(VaultError::Decrypt)));
}

/// Acceptance: unlocking a vault with N entries and fetching one decrypts exactly that
/// one entry, observed through an instrumented cipher double.
#[test]
fn unlock_decrypts_no_entries_and_get_entry_decrypts_exactly_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 5);
    let counter = CountingCipher::default();
    let mut vault = Vault::open(dir.path())
        .expect("open")
        .with_cipher(Box::new(counter.clone()));

    vault.unlock(&password_kek("master")).expect("unlock");
    assert!(
        counter.decrypted().is_empty(),
        "unlock must not decrypt entries"
    );

    let entry = vault.get_entry(ids[2]).expect("get");

    assert!(!entry.used_backup());
    assert_eq!(password_of(entry.value()), "secret-2");
    assert_eq!(counter.decrypted(), vec![ids[2]]);
}

/// Reproduction-style regression test for mRemoteNG CVE-2023-30367: that client decrypted
/// every stored credential at startup under a hardcoded default key (`mR3m`), so anyone
/// with the config file - or a memory dump of the running process - recovered every
/// password. Here: (1) no code path opens a vault without a real KEK source - missing
/// vault, locked vault, empty password, wrong password and missing keyring entry all fail
/// and leave it locked; (2) a correct unlock decrypts zero entries and each fetch decrypts
/// exactly the one requested.
#[test]
fn cve_2023_30367_no_default_key_and_no_eager_bulk_decrypt() {
    let empty = tempfile::tempdir().expect("tempdir");
    assert!(matches!(
        Vault::open(empty.path()),
        Err(VaultError::NotInitialized)
    ));
    assert!(
        !empty.path().join(crate::VAULT_FILE).exists(),
        "opening must never create a vault"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 10);
    let counter = CountingCipher::default();
    let mut vault = Vault::open(dir.path())
        .expect("open")
        .with_cipher(Box::new(counter.clone()));

    assert!(matches!(vault.get_entry(ids[0]), Err(VaultError::Locked)));
    assert!(matches!(
        MasterPasswordKek::new(Secret::new(String::new())),
        Err(VaultError::EmptyPassword)
    ));
    assert!(matches!(
        vault.unlock(&password_kek("mR3m")),
        Err(VaultError::Decrypt)
    ));
    assert!(!vault.is_unlocked());

    vault.unlock(&password_kek("master")).expect("unlock");
    assert!(counter.decrypted().is_empty(), "no eager bulk decrypt");
    for (n, id) in ids.iter().take(3).enumerate() {
        vault.get_entry(*id).expect("get");
        assert_eq!(counter.decrypted().len(), n + 1);
    }
    assert_eq!(counter.decrypted(), ids[..3].to_vec());
}

/// "Never a default key": a keyring-protected vault whose keyring entry is gone cannot be
/// unlocked by anything else.
#[test]
fn vault_without_its_kek_source_fails_to_unlock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = MemoryKeyring::default();
    let keyring = KeyringKek::with_store(Box::new(store.clone()), Uuid::new_v4());
    keyring.provision().expect("provision");
    let created = Vault::create(dir.path(), &keyring).expect("create");
    assert_eq!(
        created.id(),
        keyring.vault_id(),
        "create adopts the bound id"
    );
    keyring.retire().expect("remove the keyring entry");

    let mut vault = Vault::open(dir.path()).expect("open");
    assert!(matches!(
        vault.unlock(&keyring),
        Err(VaultError::KekUnavailable)
    ));
    assert!(matches!(
        vault.unlock(&password_kek("anything")),
        Err(VaultError::MalformedHeader(_))
    ));
    assert!(!vault.is_unlocked());
    assert!(
        store.is_empty(),
        "a failed unlock must not create key material"
    );
}

/// Acceptance: after `lock()`, reading a previously readable entry fails until a fresh
/// `unlock()` succeeds.
#[test]
fn lock_blocks_reads_until_a_fresh_unlock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 2);
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    vault.get_entry(ids[0]).expect("readable while unlocked");

    vault.lock();

    assert!(vault.dek_bytes().is_none(), "lock drops the in-memory DEK");
    assert!(matches!(vault.get_entry(ids[0]), Err(VaultError::Locked)));
    assert!(matches!(
        vault.put_entry(&password_entry("x")),
        Err(VaultError::Locked)
    ));
    assert!(vault.unlock(&password_kek("wrong")).is_err());
    assert!(matches!(vault.get_entry(ids[0]), Err(VaultError::Locked)));

    vault.unlock(&password_kek("master")).expect("unlock again");
    assert_eq!(
        password_of(vault.get_entry(ids[0]).expect("get").value()),
        "secret-0"
    );
}

#[test]
fn idle_timeout_locks_the_vault_without_real_sleeps() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 1);
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    let threshold = Duration::from_secs(15 * 60);
    let start = Instant::now();
    vault.touch_at(start);

    assert!(!vault.check_idle_at(start + threshold - Duration::from_secs(1), threshold));
    vault.touch_at(start + Duration::from_secs(600));
    assert!(
        !vault.check_idle_at(start + threshold, threshold),
        "touch resets the timer"
    );
    assert!(vault.check_idle_at(start + Duration::from_secs(600) + threshold, threshold));

    assert!(!vault.is_unlocked());
    assert!(matches!(vault.get_entry(ids[0]), Err(VaultError::Locked)));
    assert!(
        !vault.check_idle_at(start + threshold * 10, threshold),
        "already locked"
    );
}

/// Only explicit user activity (`touch`) resets the idle timer: automated fetches and
/// writes must not keep an unattended vault unlocked.
#[test]
fn vault_operations_do_not_reset_the_idle_timer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 2);
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    let threshold = Duration::from_secs(15 * 60);
    let start = Instant::now();
    vault.touch_at(start);

    vault.get_entry(ids[0]).expect("get");
    vault.put_entry(&password_entry("new")).expect("put");
    vault.delete_entry(ids[1]).expect("delete");

    assert!(
        vault.check_idle_at(start + threshold, threshold),
        "entry operations must not count as user activity"
    );
}

/// Encryption-state invariant (mRemoteNG #1346): no saved file - entries, their backups,
/// the vault file - contains plaintext, including after re-saves and a KEK switch.
#[test]
fn saved_files_never_contain_plaintext() {
    let dir = tempfile::tempdir().expect("tempdir");
    let password = password_kek("master");
    let mut vault = Vault::create(dir.path(), &password).expect("create");
    let mut entry = VaultEntry::new(EntryKind::SshKey {
        private_key: Secret::new(format!("{SENTINEL}-key").into_bytes()),
        passphrase: Some(Secret::new(format!("{SENTINEL}-phrase"))),
    });
    vault.put_entry(&entry).expect("put");
    entry.kind = EntryKind::Password(Secret::new(SENTINEL.to_owned()));
    vault.put_entry(&entry).expect("re-save creates a backup");
    let keyring = memory_keyring_kek(vault.id());
    keyring.provision().expect("provision");
    vault.switch_kek(&password, &keyring).expect("switch");

    let files = files_under(dir.path());
    assert!(
        files
            .iter()
            .any(|f| f.to_string_lossy().contains(".backups"))
    );
    for file in files {
        let bytes = fs::read(&file).expect("read");
        assert!(
            !bytes
                .windows(SENTINEL.len())
                .any(|w| w == SENTINEL.as_bytes()),
            "{} contains plaintext",
            file.display()
        );
    }
    // Also check the decoded ciphertext, in case plaintext were ever stored base64-encoded.
    let store = TypedStore::<EntryRecord>::open(dir.path(), 5).expect("store");
    let mut record = store.load(entry.id).expect("load").into_value();
    let ciphertext = record.sealed_mut().raw_ciphertext();
    assert!(
        !ciphertext
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes())
    );
}

#[test]
fn vault_file_keeps_no_backup_wrapped_under_a_retired_kek() {
    let dir = tempfile::tempdir().expect("tempdir");
    let old = password_kek("leaked password");
    let mut vault = Vault::create(dir.path(), &old).expect("create");
    vault
        .switch_kek(&old, &password_kek("new password"))
        .expect("switch");

    let backups = dir.path().join(".backups");
    let leftovers = fs::read_dir(&backups).map_or(0, |entries| entries.count());
    assert_eq!(
        leftovers, 0,
        "no vault-file backups may survive a KEK switch"
    );
    assert!(Vault::open(dir.path()).expect("open").unlock(&old).is_err());
}

#[test]
fn unattended_slot_is_enrolled_and_revoked_independently() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 1);
    let mut vault = Vault::open(dir.path()).expect("open");
    let unattended =
        UnattendedKeyringKek::with_store(Box::new(MemoryKeyring::default()), vault.id());
    unattended.provision().expect("provision");

    assert!(matches!(vault.enroll(&unattended), Err(VaultError::Locked)));
    vault.unlock(&password_kek("master")).expect("unlock");
    vault.enroll(&unattended).expect("enroll");
    assert!(matches!(
        vault.enroll(&unattended),
        Err(VaultError::SlotOccupied(Slot::Unattended))
    ));
    assert_eq!(
        vault.slots().expect("slots"),
        vec![Slot::Interactive, Slot::Unattended]
    );

    let mut headless = Vault::open(dir.path()).expect("open");
    headless.unlock(&unattended).expect("unattended unlock");
    assert_eq!(
        password_of(headless.get_entry(ids[0]).expect("get").value()),
        "secret-0"
    );

    vault.revoke(Slot::Unattended).expect("revoke");
    headless.lock();
    assert!(matches!(
        headless.unlock(&unattended),
        Err(VaultError::SlotMissing(Slot::Unattended))
    ));
    headless
        .unlock(&password_kek("master"))
        .expect("interactive still works");
    assert!(matches!(
        vault.revoke(Slot::Interactive),
        Err(VaultError::LastSlot)
    ));
}

#[test]
fn create_refuses_to_overwrite_an_existing_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    vault_with_entries(dir.path(), 0);
    assert!(matches!(
        Vault::create(dir.path(), &password_kek("other")),
        Err(VaultError::AlreadyInitialized)
    ));
}

#[test]
fn unknown_entry_and_list_do_not_decrypt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut ids = vault_with_entries(dir.path(), 3);
    let counter = CountingCipher::default();
    let mut vault = Vault::open(dir.path())
        .expect("open")
        .with_cipher(Box::new(counter.clone()));
    vault.unlock(&password_kek("master")).expect("unlock");

    let mut listed = vault.list_entries().expect("list");
    listed.sort_by_key(|id| id.0);
    ids.sort_by_key(|id| id.0);
    assert_eq!(listed, ids);
    let missing = CredentialRef::random();
    assert!(matches!(
        vault.get_entry(missing),
        Err(VaultError::EntryNotFound(id)) if id == missing
    ));
    vault.delete_entry(ids[0]).expect("delete");
    assert!(matches!(
        vault.get_entry(ids[0]),
        Err(VaultError::EntryNotFound(_))
    ));
    assert!(counter.decrypted().is_empty());
}

/// Swapping two entry files on disk leaves each a validly sealed record for the other id;
/// asking for one id must not return the other entry's secret.
#[test]
fn swapped_entry_files_are_rejected_not_returned_under_the_wrong_id() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 2);
    let (path_a, path_b) = (
        entry_file(dir.path(), ids[0]),
        entry_file(dir.path(), ids[1]),
    );
    let (bytes_a, bytes_b) = (fs::read(&path_a).expect("a"), fs::read(&path_b).expect("b"));
    fs::write(&path_a, bytes_b).expect("swap a");
    fs::write(&path_b, bytes_a).expect("swap b");

    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");

    for id in &ids {
        assert!(matches!(
            vault.get_entry(*id),
            Err(VaultError::EntryIdMismatch)
        ));
    }
}

/// A corrupt entry file falls back to its previous version, and the caller is told the
/// credential came from a backup rather than silently getting a stale value.
#[test]
fn get_entry_reports_a_stale_credential_read_from_a_backup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let mut entry = password_entry("old-password");
    vault.put_entry(&entry).expect("put v1");
    entry.kind = EntryKind::Password(Secret::new("new-password".into()));
    vault.put_entry(&entry).expect("put v2, backs up v1");
    fs::write(entry_file(dir.path(), entry.id), "not = = toml").expect("corrupt");

    let loaded = vault.get_entry(entry.id).expect("falls back to the backup");

    assert!(loaded.used_backup());
    assert_eq!(password_of(loaded.value()), "old-password");
}

#[test]
fn delete_entry_leaves_no_ciphertext_or_backup_behind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("to-delete");
    let kept = password_entry("kept");
    for _ in 0..3 {
        vault.put_entry(&entry).expect("put");
    }
    vault.put_entry(&kept).expect("put kept");
    let mentions = |id: CredentialRef| {
        files_under(&dir.path().join("entries"))
            .into_iter()
            .filter(|f| f.to_string_lossy().contains(&id.0.to_string()))
            .count()
    };
    assert!(mentions(entry.id) > 1, "re-saves created backups");

    vault.delete_entry(entry.id).expect("delete");

    assert_eq!(mentions(entry.id), 0);
    assert_eq!(mentions(kept.id), 1);
}

/// Two vaults using the same OS keyring never share an entry, so moving one vault off the
/// keyring (which retires its entry) cannot lock the other out.
#[test]
fn retiring_one_vaults_keyring_kek_leaves_another_vault_unlockable() {
    let store = MemoryKeyring::default();
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("a"),
        tempfile::tempdir().expect("b"),
    );
    let kek_a = KeyringKek::with_store(Box::new(store.clone()), Uuid::new_v4());
    let kek_b = KeyringKek::with_store(Box::new(store.clone()), Uuid::new_v4());
    kek_a.provision().expect("provision a");
    kek_b.provision().expect("provision b");
    let mut vault_a = Vault::create(dir_a.path(), &kek_a).expect("create a");
    Vault::create(dir_b.path(), &kek_b).expect("create b");

    vault_a
        .switch_kek(&kek_a, &password_kek("a"))
        .expect("switch a off the keyring");

    let mut vault_b = Vault::open(dir_b.path()).expect("open b");
    vault_b.unlock(&kek_b).expect("b still unlocks");
}

/// The old key source is retired only after the new wrap is persisted: a switch whose new
/// wrap fails (here: a provider bound to another vault) keeps the old keyring entry.
#[test]
fn failed_switch_kek_keeps_the_old_key_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = MemoryKeyring::default();
    let old = KeyringKek::with_store(Box::new(store.clone()), Uuid::new_v4());
    old.provision().expect("provision");
    let mut vault = Vault::create(dir.path(), &old).expect("create");
    let wrong_vault = KeyringKek::with_store(Box::new(store), Uuid::new_v4());
    wrong_vault.provision().expect("provision");

    assert!(matches!(
        vault.switch_kek(&old, &wrong_vault),
        Err(VaultError::WrongVault)
    ));

    let mut reopened = Vault::open(dir.path()).expect("open");
    reopened.unlock(&old).expect("old source still works");
}

#[test]
fn vault_can_be_shared_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Vault>();
}
