use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_core::storage::{LoadError, SingletonStore, TypedStore, Versioned};
use uuid::Uuid;

use crate::entry::{EntryCipher, EntryRecord, XChaChaEntryCipher};
use crate::rotate::Step;
use crate::test_support::{CountingCipher, MemoryKeyring, memory_keyring_kek, password_kek};
use crate::{
    Dek, EntryKind, KekProvider, KeyringKek, MasterPasswordKek, Slot, UnattendedKeyringKek, Vault,
    VaultEntry, VaultError,
};

mod entry_scripts;
mod fields;
mod find;
mod labels;
mod links;
mod lock_requests;
mod script_secrets;
mod sources;
mod tags;
mod username;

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

#[test]
fn saving_a_secret_over_a_newer_entry_file_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id = vault_with_entries(dir.path(), 1)[0];
    let path = entry_file(dir.path(), id);
    let newer = "schema_version = 99\n";
    fs::write(&path, newer).expect("write");
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    let mut entry = password_entry("replacement");
    entry.id = id;

    let saved = vault.put_entry(&entry);

    assert!(
        matches!(saved, Err(VaultError::Load(LoadError::NewerVersion { .. }))),
        "{saved:?}"
    );
    assert_eq!(fs::read_to_string(&path).expect("read"), newer);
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

#[test]
fn aging_the_idle_time_brings_the_idle_lock_closer() {
    let dir = tempfile::tempdir().expect("tempdir");
    vault_with_entries(dir.path(), 1);
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    let threshold = Duration::from_secs(15 * 60);
    let start = Instant::now();
    vault.touch_at(start);

    vault.age_idle_by(Duration::from_secs(5 * 60));
    assert!(!vault.check_idle_at(start + Duration::from_secs(9 * 60), threshold));
    assert!(vault.check_idle_at(start + Duration::from_secs(10 * 60), threshold));
    // A span longer than the clock's own history is skipped, not a panic.
    vault.age_idle_by(Duration::MAX);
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

/// A master-password change (any switch of the interactive key) turns unattended unlock off in
/// the same write; the unattended keyring entry is left for its own account to remove.
#[test]
fn switching_the_interactive_key_drops_the_unattended_slot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 1);
    let mut vault = Vault::open(dir.path()).expect("open");
    let store = MemoryKeyring::default();
    let unattended = UnattendedKeyringKek::with_store(Box::new(store.clone()), vault.id());
    unattended.provision().expect("provision");
    vault.unlock(&password_kek("master")).expect("unlock");
    vault.enroll(&unattended).expect("enroll");

    vault
        .switch_kek(&password_kek("master"), &password_kek("changed"))
        .expect("change the master password");

    assert_eq!(vault.slots().expect("slots"), vec![Slot::Interactive]);
    let mut headless = Vault::open(dir.path()).expect("open");
    assert!(matches!(
        headless.unlock(&unattended),
        Err(VaultError::SlotMissing(Slot::Unattended))
    ));
    assert!(
        !store.is_empty(),
        "the keyring entry is the caller's to retire"
    );
    headless
        .unlock(&password_kek("changed"))
        .expect("new password");
    assert_eq!(
        password_of(headless.get_entry(ids[0]).expect("get").value()),
        "secret-0"
    );
}

#[test]
fn switching_the_interactive_key_without_an_unattended_slot_keeps_the_slots() {
    let dir = tempfile::tempdir().expect("tempdir");
    vault_with_entries(dir.path(), 0);
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    let keyring = memory_keyring_kek(vault.id());
    keyring.provision().expect("provision");

    vault
        .switch_kek(&password_kek("master"), &keyring)
        .expect("password to keyring");

    assert_eq!(vault.slots().expect("slots"), vec![Slot::Interactive]);
    assert!(!vault.slot_has_password(Slot::Interactive).expect("slot"));
}

/// A vault created after the old folder was removed by hand never inherits unattended unlock:
/// the old unattended key belongs to the old vault id.
#[test]
fn a_new_vault_in_place_of_a_deleted_one_has_no_unattended_slot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (old, _, unattended, _) = two_slot_vault(dir.path(), 1);
    drop(old);
    fs::remove_dir_all(dir.path()).expect("remove the old vault");

    let mut fresh = Vault::create(dir.path(), &password_kek("new master")).expect("create");

    assert_eq!(fresh.slots().expect("slots"), vec![Slot::Interactive]);
    fresh.lock();
    assert!(matches!(
        fresh.unlock(&unattended),
        Err(VaultError::SlotMissing(Slot::Unattended))
    ));
    fresh.unlock(&password_kek("new master")).expect("unlock");
    assert!(matches!(
        fresh.enroll(&unattended),
        Err(VaultError::WrongVault)
    ));
}

#[test]
fn slot_has_password_tells_password_slots_from_keyring_slots_while_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    vault_with_entries(dir.path(), 0);
    let mut vault = Vault::open(dir.path()).expect("open");
    assert!(vault.slot_has_password(Slot::Interactive).expect("slot"));
    assert!(matches!(
        vault.slot_has_password(Slot::Unattended),
        Err(VaultError::SlotMissing(Slot::Unattended))
    ));

    let unattended =
        UnattendedKeyringKek::with_store(Box::new(MemoryKeyring::default()), vault.id());
    unattended.provision().expect("provision");
    vault.unlock(&password_kek("master")).expect("unlock");
    vault.enroll(&unattended).expect("enroll");
    vault.lock();
    assert!(!vault.slot_has_password(Slot::Unattended).expect("slot"));

    let keyring_dir = tempfile::tempdir().expect("tempdir");
    let keyring = memory_keyring_kek(Uuid::new_v4());
    keyring.provision().expect("provision");
    let mut keyring_vault = Vault::create(keyring_dir.path(), &keyring).expect("create");
    keyring_vault.lock();
    assert!(
        !keyring_vault
            .slot_has_password(Slot::Interactive)
            .expect("slot")
    );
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

    let entries = dir.path().join("entries");
    let leftover = entries.join(format!(".{}.toml.tmp-Ab12Cd", entry.id.0));
    fs::copy(entry_file(dir.path(), entry.id), &leftover).expect("leftover temp file");
    let other = entries.join(format!(".{}.toml.tmp-Ab12Cd", kept.id.0));
    fs::copy(entry_file(dir.path(), kept.id), &other).expect("leftover temp file");

    vault.delete_entry(entry.id).expect("delete");

    assert_eq!(
        mentions(entry.id),
        0,
        "file, backups and temp file are gone"
    );
    assert_eq!(mentions(kept.id), 2, "another entry's files are left alone");
}

#[test]
fn a_delete_that_cannot_remove_a_backup_leaves_the_entry_listed_and_deletable_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("to-delete");
    for _ in 0..2 {
        vault.put_entry(&entry).expect("put");
    }
    // A directory under a backup's name cannot be unlinked as a file.
    let stuck = dir
        .path()
        .join("entries")
        .join(".backups")
        .join(format!("{}.{:020}-stuck.toml", entry.id.0, 1));
    fs::create_dir(&stuck).expect("stuck backup");
    fs::write(stuck.join("keep"), "x").expect("fill");

    assert!(vault.delete_entry(entry.id).is_err());
    assert_eq!(
        vault.list_entries().expect("list"),
        [entry.id],
        "still listed"
    );
    assert!(vault.get_entry(entry.id).is_ok());

    fs::remove_dir_all(&stuck).expect("unstick");
    vault.delete_entry(entry.id).expect("retry");
    let remaining = files_under(&dir.path().join("entries"))
        .into_iter()
        .filter(|file| file.to_string_lossy().contains(&entry.id.0.to_string()))
        .count();
    assert_eq!(remaining, 0);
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

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    files_under(dir)
        .into_iter()
        .map(|file| {
            let bytes = fs::read(&file).expect("read");
            (file, bytes)
        })
        .collect()
}

/// Every base64 ciphertext field in the folder: entries, their backups and the key slots.
fn ciphertexts_under(dir: &Path) -> Vec<String> {
    files_under(dir)
        .iter()
        .flat_map(|file| {
            fs::read_to_string(file)
                .expect("read")
                .lines()
                .filter_map(|line| line.strip_prefix("ciphertext = "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn entry_backups(dir: &Path) -> usize {
    fs::read_dir(dir.join("entries").join(".backups")).map_or(0, |files| files.count())
}

/// The label every entry of [`two_slot_vault`] carries, derived from its secret.
fn label_for(secret: &str) -> String {
    format!("label of {secret}")
}

/// A vault with a password slot and an enrolled unattended slot, holding `n` labelled
/// entries that were each saved twice, so every entry has a backup holding an earlier value
/// and an earlier label.
fn two_slot_vault(
    dir: &Path,
    n: usize,
) -> (
    Vault,
    MasterPasswordKek,
    UnattendedKeyringKek,
    Vec<(CredentialRef, String)>,
) {
    let password = password_kek("master");
    let mut vault = Vault::create(dir, &password).expect("create");
    let unattended =
        UnattendedKeyringKek::with_store(Box::new(MemoryKeyring::default()), vault.id());
    unattended.provision().expect("provision");
    vault.enroll(&unattended).expect("enroll");
    let expected = (0..n)
        .map(|i| {
            let earlier = format!("earlier-{i}");
            let mut entry = password_entry(&earlier)
                .with_label(&label_for(&earlier))
                .expect("label");
            vault.put_entry(&entry).expect("put");
            let secret = format!("secret-{i}");
            entry.kind = EntryKind::Password(Secret::new(secret.clone()));
            entry.label = Some(label_for(&secret));
            vault.put_entry(&entry).expect("re-put");
            (entry.id, secret)
        })
        .collect();
    (vault, password, unattended, expected)
}

/// Opens `dir` from disk, as after a crash, and checks every entry decrypts to its value.
fn assert_all_readable(
    dir: &Path,
    provider: &dyn KekProvider,
    expected: &[(CredentialRef, String)],
) {
    let mut vault = Vault::open(dir).expect("open");
    vault.unlock(provider).expect("unlock");
    assert_eq!(vault.list_entries().expect("list").len(), expected.len());
    for (id, secret) in expected {
        let loaded = vault.get_entry(*id).expect("every entry decrypts");
        assert!(!loaded.used_backup());
        assert_eq!(password_of(loaded.value()), secret);
    }
}

/// An attacker's view: `old_vault_file` (an earlier copy of `vault.toml`) next to the
/// current entry files, unlocked with a secret that was valid for that copy. Returns how
/// many entries it decrypts; anything other than an authentication failure panics.
fn entries_opened_by_old_copy(
    dir: &Path,
    old_vault_file: &[u8],
    old: &dyn KekProvider,
    ids: &[CredentialRef],
) -> usize {
    let copy = tempfile::tempdir().expect("tempdir");
    fs::write(copy.path().join(crate::VAULT_FILE), old_vault_file).expect("write");
    fs::create_dir_all(copy.path().join("entries")).expect("mkdir");
    for id in ids {
        fs::copy(entry_file(dir, *id), entry_file(copy.path(), *id)).expect("copy");
    }
    let mut vault = Vault::open(copy.path()).expect("open the old copy");
    vault
        .unlock(old)
        .expect("the old copy still unlocks with its own secret");
    let opened = ids
        .iter()
        .filter(|id| match vault.get_entry(**id) {
            Ok(_) => true,
            Err(VaultError::Decrypt) => false,
            Err(err) => panic!("unexpected error {err}"),
        })
        .count();
    let labels_opened = vault
        .list_labels()
        .expect("labels")
        .iter()
        .filter(|(_, label)| label.is_some())
        .count();
    assert_eq!(
        labels_opened, opened,
        "labels open exactly with their entries"
    );
    opened
}

/// Like [`assert_all_readable`] for the labels of a [`two_slot_vault`]: read from disk by
/// `list_labels`, they match what each entry was last saved with.
fn assert_labels_readable(
    dir: &Path,
    provider: &dyn KekProvider,
    expected: &[(CredentialRef, String)],
) {
    let mut vault = Vault::open(dir).expect("open");
    vault.unlock(provider).expect("unlock");
    let mut labels = vault.list_labels().expect("labels");
    labels.sort_by_key(|(id, _)| id.0);
    let mut wanted: Vec<_> = expected
        .iter()
        .map(|(id, secret)| (*id, Some(label_for(secret))))
        .collect();
    wanted.sort_by_key(|(id, _)| id.0);
    assert_eq!(labels, wanted);
    for (id, secret) in expected {
        let loaded = vault.get_entry(*id).expect("get");
        assert_eq!(loaded.value().label, Some(label_for(secret)));
    }
}

fn ids_of(expected: &[(CredentialRef, String)]) -> Vec<CredentialRef> {
    expected.iter().map(|(id, _)| *id).collect()
}

/// Rotation re-encrypts every entry (0, 1 and many), and afterwards nothing in the folder -
/// entries, backups, key slots - is a ciphertext from before it, so a pre-rotation copy of
/// `vault.toml` with the same master password decrypts no current entry.
#[test]
fn rotate_dek_re_encrypts_every_entry_and_leaves_no_old_ciphertext() {
    for n in [0, 1, 50] {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut vault, password, unattended, expected) = two_slot_vault(dir.path(), n);
        let old_vault_file = fs::read(dir.path().join(crate::VAULT_FILE)).expect("read");
        let old_ciphertexts = ciphertexts_under(dir.path());
        let dek_before = vault.dek_bytes();
        assert_eq!(entry_backups(dir.path()), n, "every entry has a backup");

        vault.rotate_dek(&[&password, &unattended]).expect("rotate");

        assert_ne!(vault.dek_bytes(), dek_before);
        assert!(!vault.rotation_pending().expect("pending"));
        for provider in [&password as &dyn KekProvider, &unattended] {
            assert_all_readable(dir.path(), provider, &expected);
            assert_labels_readable(dir.path(), provider, &expected);
        }
        assert_eq!(entry_backups(dir.path()), 0, "old-DEK backups are purged");
        let current = ciphertexts_under(dir.path());
        assert!(
            old_ciphertexts.iter().all(|old| !current.contains(old)),
            "{n} entries: a pre-rotation ciphertext is still on disk"
        );
        let ids = ids_of(&expected);
        assert_eq!(
            entries_opened_by_old_copy(dir.path(), &old_vault_file, &password, &ids),
            0
        );
    }
}

/// Fault injection between every persisted step: whatever the step, the folder unlocks
/// with every key source and decrypts every entry, and calling `rotate_dek` again finishes
/// the job (including entries written while the rotation was pending).
#[test]
fn a_crash_after_any_rotation_step_loses_nothing_and_a_retry_finishes() {
    let crash_points = [
        Step::Prepared,
        Step::Reencrypted(1),
        Step::Reencrypted(2),
        Step::Reencrypted(3),
        Step::Purged,
        Step::Committed,
    ];
    for crash_at in crash_points {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut vault, password, unattended, mut expected) = two_slot_vault(dir.path(), 3);
        let old_vault_file = fs::read(dir.path().join(crate::VAULT_FILE)).expect("read");

        let result = vault.rotate_dek_with(&[&password, &unattended], &mut |step| {
            if step == crash_at {
                Err(io::Error::other("simulated crash").into())
            } else {
                Ok(())
            }
        });

        assert!(result.is_err(), "{crash_at:?}");
        for (id, secret) in &expected {
            let entry = vault
                .get_entry(*id)
                .expect("the failed process still reads");
            assert_eq!(password_of(entry.value()), secret);
        }
        drop(vault);
        for provider in [&password as &dyn KekProvider, &unattended] {
            assert_all_readable(dir.path(), provider, &expected);
            assert_labels_readable(dir.path(), provider, &expected);
        }
        let mut reopened = Vault::open(dir.path()).expect("open");
        assert_eq!(
            reopened.rotation_pending().expect("pending"),
            crash_at != Step::Committed,
            "{crash_at:?}"
        );
        reopened.unlock(&unattended).expect("unlock");
        let added = password_entry("added-mid-rotation")
            .with_label(&label_for("added-mid-rotation"))
            .expect("label");
        reopened
            .put_entry(&added)
            .expect("writes work while pending");
        expected.push((added.id, "added-mid-rotation".to_owned()));

        reopened
            .rotate_dek(&[&password, &unattended])
            .expect("a retry finishes");

        assert!(!reopened.rotation_pending().expect("pending"));
        for provider in [&password as &dyn KekProvider, &unattended] {
            assert_all_readable(dir.path(), provider, &expected);
            assert_labels_readable(dir.path(), provider, &expected);
        }
        assert_eq!(entry_backups(dir.path()), 0, "{crash_at:?}");
        let ids = ids_of(&expected);
        assert_eq!(
            entries_opened_by_old_copy(dir.path(), &old_vault_file, &password, &ids),
            0,
            "{crash_at:?}"
        );
    }
}

/// Revoking a slot alone leaves its secret useful against an earlier `vault.toml` copy and
/// the current entries; a rotation afterwards cuts it off.
#[test]
fn revoke_then_rotate_makes_the_revoked_secret_useless_against_current_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, expected) = two_slot_vault(dir.path(), 2);
    let ids = ids_of(&expected);
    let with_unattended = fs::read(dir.path().join(crate::VAULT_FILE)).expect("read");

    vault.revoke(Slot::Unattended).expect("revoke");
    assert_eq!(
        entries_opened_by_old_copy(dir.path(), &with_unattended, &unattended, &ids),
        2,
        "revoke alone does not protect against an old copy"
    );

    vault.rotate_dek(&[&password]).expect("rotate");

    assert_eq!(
        entries_opened_by_old_copy(dir.path(), &with_unattended, &unattended, &ids),
        0
    );
    assert_all_readable(dir.path(), &password, &expected);
}

#[test]
fn rotation_with_an_uncovered_slot_changes_nothing_on_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, _unattended, _) = two_slot_vault(dir.path(), 2);
    let before = snapshot(dir.path());
    let dek_before = vault.dek_bytes();

    assert!(matches!(
        vault.rotate_dek(&[&password]),
        Err(VaultError::SlotNotCovered(Slot::Unattended))
    ));

    assert_eq!(snapshot(dir.path()), before);
    assert_eq!(vault.dek_bytes(), dek_before);
    assert!(!vault.rotation_pending().expect("pending"));
}

#[test]
fn rotation_with_a_wrong_or_misplaced_provider_changes_nothing_on_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let password = password_kek("master");
    let mut vault = Vault::create(dir.path(), &password).expect("create");
    vault.put_entry(&password_entry("a")).expect("put");
    let keyring = memory_keyring_kek(vault.id());
    keyring.provision().expect("provision");
    let unattended =
        UnattendedKeyringKek::with_store(Box::new(MemoryKeyring::default()), vault.id());
    unattended.provision().expect("provision");
    let wrong = password_kek("not the master");
    let before = snapshot(dir.path());

    let rejected = |vault: &mut Vault, providers: &[&dyn KekProvider]| {
        let err = vault.rotate_dek(providers).expect_err("must fail");
        assert_eq!(snapshot(dir.path()), before);
        err
    };

    assert!(matches!(
        rejected(&mut vault, &[&wrong]),
        VaultError::Decrypt
    ));
    assert!(matches!(
        rejected(&mut vault, &[&keyring]),
        VaultError::MalformedHeader(_)
    ));
    assert!(matches!(
        rejected(&mut vault, &[&password, &unattended]),
        VaultError::SlotMissing(Slot::Unattended)
    ));
    let mut locked = Vault::open(dir.path()).expect("open");
    assert!(matches!(
        rejected(&mut locked, &[&password]),
        VaultError::Locked
    ));
}

/// A process that unlocked before another one rotated holds a DEK that no longer opens
/// anything; it must not write under it.
#[test]
fn a_process_unlocked_before_a_rotation_cannot_write_under_the_old_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 1);
    let password = password_kek("master");
    let mut rotator = Vault::open(dir.path()).expect("open");
    rotator.unlock(&password).expect("unlock");
    let mut stale = Vault::open(dir.path()).expect("open");
    stale.unlock(&password).expect("unlock");
    let unattended =
        UnattendedKeyringKek::with_store(Box::new(MemoryKeyring::default()), stale.id());
    unattended.provision().expect("provision");

    rotator.rotate_dek(&[&password]).expect("rotate");
    let before = snapshot(dir.path());

    assert!(matches!(
        stale.put_entry(&password_entry("lost")),
        Err(VaultError::KeyChanged)
    ));
    assert!(matches!(
        stale.enroll(&unattended),
        Err(VaultError::KeyChanged)
    ));
    assert!(matches!(
        stale.rotate_dek(&[&password]),
        Err(VaultError::KeyChanged)
    ));
    assert_eq!(snapshot(dir.path()), before);

    stale.unlock(&password).expect("unlock again");
    let entry = password_entry("after re-unlock");
    stale.put_entry(&entry).expect("put");
    assert_eq!(
        password_of(rotator.get_entry(entry.id).expect("get").value()),
        "after re-unlock"
    );
    assert_eq!(
        password_of(rotator.get_entry(ids[0]).expect("get").value()),
        "secret-0"
    );
}

/// Another process writing and deleting entries between the rotation's steps: a writer
/// that unlocked mid-rotation writes under the new DEK, a stale one is refused, and a
/// deleted entry is not written back.
#[test]
fn entries_changed_by_another_process_during_a_rotation_stay_consistent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, expected) = two_slot_vault(dir.path(), 3);
    let mut stale = Vault::open(dir.path()).expect("open");
    stale.unlock(&password).expect("unlock");
    let mut other = Vault::open(dir.path()).expect("open");
    let added = password_entry("added");
    let deleted = expected[1].0;

    vault
        .rotate_dek_with(&[&password, &unattended], &mut |step| {
            match step {
                Step::Prepared => {
                    other.unlock(&password)?;
                    assert!(matches!(
                        stale.put_entry(&password_entry("lost")),
                        Err(VaultError::KeyChanged)
                    ));
                }
                Step::Reencrypted(1) => {
                    other.delete_entry(deleted)?;
                    other.put_entry(&added)?;
                }
                _ => {}
            }
            Ok(())
        })
        .expect("rotate");

    let mut remaining: Vec<_> = expected
        .into_iter()
        .filter(|(id, _)| *id != deleted)
        .collect();
    remaining.push((added.id, "added".to_owned()));
    assert_all_readable(dir.path(), &password, &remaining);
    assert!(!entry_file(dir.path(), deleted).exists());
}

/// While a rotation is unfinished its block must cover exactly the current slots, so slot
/// changes wait for it.
#[test]
fn slot_changes_are_refused_while_a_rotation_is_pending() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, expected) = two_slot_vault(dir.path(), 1);
    let keyring = memory_keyring_kek(vault.id());
    keyring.provision().expect("provision");
    let crash = vault.rotate_dek_with(&[&password, &unattended], &mut |step| match step {
        Step::Prepared => Err(io::Error::other("simulated crash").into()),
        _ => Ok(()),
    });
    assert!(crash.is_err());
    let before = snapshot(dir.path());

    assert!(matches!(
        vault.revoke(Slot::Unattended),
        Err(VaultError::RotationPending)
    ));
    assert!(matches!(
        vault.switch_kek(&password, &keyring),
        Err(VaultError::RotationPending)
    ));
    assert_eq!(snapshot(dir.path()), before);

    vault.rotate_dek(&[&password, &unattended]).expect("finish");
    vault
        .revoke(Slot::Unattended)
        .expect("revoke after the rotation");
    assert_all_readable(dir.path(), &password, &expected);
}

/// `vault.toml` and an entry exactly as written before key rotation existed.
const FIXTURE_VAULT: &str = r#"schema_version = 1
vault_id = "b5966dbd-717b-48f6-9a52-9c0cb7e75d58"

[[slots]]
slot = "interactive"

[slots.dek]
header = "VFhWSAABAQK1lm29cXtI9ppSnAy3511YAQAAAAgAAAABAAAAAblUtEgjgYVMZm3BPbtDbGLwmOoGwvp0yF7JaBNQjYW0e3uT/HOlM1A="
ciphertext = "twJeYeOOv5XmXfoAItYwVc17Paba89R3PC1a1vp8mD4bmVW5nwdgWVGNMoygL6Ic"
"#;
const FIXTURE_ENTRY_ID: &str = "b589b4b4-1804-4d1d-a234-5bb868cf7adb";
const FIXTURE_ENTRY: &str = r#"schema_version = 1
id = "b589b4b4-1804-4d1d-a234-5bb868cf7adb"

[sealed]
header = "VFhWSAABAQG1ibS0GARNHaI0W7hoz3rbAMEEvh9qmHLsqpswxNm8PYQ3ajcor4E6Bw=="
ciphertext = "XXCmfkXN8D//cddnj72gqNq/6EmxfjU9OSZIXy08nsksb0c="
"#;

#[test]
fn a_vault_written_before_rotation_existed_opens_and_rotates() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join(crate::VAULT_FILE), FIXTURE_VAULT).expect("write");
    fs::create_dir_all(dir.path().join("entries")).expect("mkdir");
    let id = CredentialRef(Uuid::parse_str(FIXTURE_ENTRY_ID).expect("uuid"));
    fs::write(entry_file(dir.path(), id), FIXTURE_ENTRY).expect("write");
    let expected = [(id, "fixture-secret".to_owned())];
    assert_all_readable(dir.path(), &password_kek("master"), &expected);

    let mut vault = Vault::open(dir.path()).expect("open");
    assert!(!vault.rotation_pending().expect("pending"));
    vault.unlock(&password_kek("master")).expect("unlock");
    vault
        .rotate_dek(&[&password_kek("master")])
        .expect("rotate");

    assert_all_readable(dir.path(), &password_kek("master"), &expected);
    assert_eq!(
        entries_opened_by_old_copy(
            dir.path(),
            FIXTURE_VAULT.as_bytes(),
            &password_kek("master"),
            &[id]
        ),
        0
    );
}

/// The `vault.toml` shape of builds without key rotation.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyVaultFile {
    schema_version: u32,
    vault_id: Uuid,
    slots: Vec<LegacySlot>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacySlot {
    slot: Slot,
    dek: crate::WrappedDek,
}

impl Versioned for LegacyVaultFile {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

fn loads_in_an_older_build(dir: &Path) -> bool {
    let store = SingletonStore::<LegacyVaultFile>::open(dir, crate::VAULT_FILE, 0).expect("open");
    match store.load() {
        Ok(_) => true,
        Err(LoadError::CorruptNoBackup { .. }) => false,
        Err(err) => panic!("unexpected error {err}"),
    }
}

/// A never-rotated vault keeps the format older builds read; once a rotation starts they
/// refuse the file (fail closed) instead of ignoring the block and writing under the old DEK.
#[test]
fn older_builds_read_unrotated_vaults_and_refuse_rotating_or_rotated_ones() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, _) = two_slot_vault(dir.path(), 1);
    assert!(loads_in_an_older_build(dir.path()));

    let crash = vault.rotate_dek_with(&[&password, &unattended], &mut |step| match step {
        Step::Prepared => Err(io::Error::other("simulated crash").into()),
        _ => Ok(()),
    });
    assert!(crash.is_err());
    assert!(!loads_in_an_older_build(dir.path()));

    vault.rotate_dek(&[&password, &unattended]).expect("finish");
    assert!(!loads_in_an_older_build(dir.path()));
}

/// A crashed entry write leaves `.<id>.toml.tmp-<random>` next to the entry, possibly
/// holding an old-DEK ciphertext; the rotation deletes it but no file of another shape.
#[test]
fn rotation_purges_temp_files_left_by_crashed_entry_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, expected) = two_slot_vault(dir.path(), 2);
    let entries = dir.path().join("entries");
    let id = expected[0].0;
    let leftover = entries.join(format!(".{}.toml.tmp-Ab12Cd", id.0));
    fs::copy(entry_file(dir.path(), id), &leftover).expect("leftover temp file");
    let unrelated = entries.join(format!("{}.toml.tmp-Ab12Cd", id.0));
    fs::write(&unrelated, "keep").expect("unrelated file");
    let old_ciphertexts = ciphertexts_under(dir.path());

    vault.rotate_dek(&[&password, &unattended]).expect("rotate");

    assert!(!leftover.exists(), "the leftover temp file is purged");
    assert_eq!(fs::read_to_string(&unrelated).expect("read"), "keep");
    let current = ciphertexts_under(dir.path());
    assert!(old_ciphertexts.iter().all(|old| !current.contains(old)));
    assert_all_readable(dir.path(), &password, &expected);
}

/// A process holding the pre-rotation DEK is told to unlock again rather than that its
/// entries no longer decrypt.
#[test]
fn a_process_unlocked_before_a_rotation_reads_key_changed_not_decrypt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ids = vault_with_entries(dir.path(), 1);
    let password = password_kek("master");
    let mut rotator = Vault::open(dir.path()).expect("open");
    rotator.unlock(&password).expect("unlock");
    let mut stale = Vault::open(dir.path()).expect("open");
    stale.unlock(&password).expect("unlock");

    rotator.rotate_dek(&[&password]).expect("rotate");

    assert!(matches!(
        stale.get_entry(ids[0]),
        Err(VaultError::KeyChanged)
    ));
    stale.unlock(&password).expect("unlock again");
    assert_eq!(
        password_of(stale.get_entry(ids[0]).expect("get").value()),
        "secret-0"
    );
}
