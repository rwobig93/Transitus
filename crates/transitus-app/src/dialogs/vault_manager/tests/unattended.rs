use std::collections::HashMap;
use std::sync::Arc;

use transitus_vault::{KekProvider, KeyringStore, Result as VaultResult, Slot};
use uuid::Uuid;

use super::*;

const MASTER: &str = "master password";

type Entries = HashMap<(String, String), Vec<u8>>;

/// An in-memory keyring; clones share their entries.
#[derive(Clone, Default)]
pub(super) struct MemoryKeyring(Arc<Mutex<Entries>>);

impl MemoryKeyring {
    pub(super) fn is_empty(&self) -> bool {
        self.0.lock().expect("lock").is_empty()
    }
}

impl KeyringStore for MemoryKeyring {
    fn get(&self, service: &str, account: &str) -> VaultResult<Option<Secret<Vec<u8>>>> {
        let entries = self.0.lock().expect("lock");
        Ok(entries
            .get(&(service.to_owned(), account.to_owned()))
            .map(|bytes| Secret::new(bytes.clone())))
    }

    fn set(&self, service: &str, account: &str, secret: &[u8]) -> VaultResult<()> {
        let mut entries = self.0.lock().expect("lock");
        entries.insert((service.to_owned(), account.to_owned()), secret.to_vec());
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> VaultResult<()> {
        let mut entries = self.0.lock().expect("lock");
        entries.remove(&(service.to_owned(), account.to_owned()));
        Ok(())
    }
}

/// The vault ids the retire function was called with.
pub(super) type Retired = Arc<Mutex<Vec<Uuid>>>;

fn master() -> MasterPasswordKek {
    MasterPasswordKek::for_tests(Secret::new(MASTER.to_owned())).expect("kek")
}

fn unattended_kek(keyring: &MemoryKeyring, id: Uuid) -> UnattendedKeyringKek {
    UnattendedKeyringKek::with_store(Box::new(keyring.clone()), id)
}

/// A vault with an enrolled unattended slot whose key is in the returned keyring.
pub(super) fn enrolled() -> (TempDir, Mutex<Vault>, MemoryKeyring) {
    let (dir, vault) = vault();
    let keyring = MemoryKeyring::default();
    {
        let mut vault = guard(&vault);
        let kek = unattended_kek(&keyring, vault.id());
        kek.provision().expect("provision");
        vault.enroll(&kek).expect("enroll");
    }
    (dir, vault, keyring)
}

/// A manager whose retire function records the vault id and deletes from `keyring`.
pub(super) fn manager_over(keyring: &MemoryKeyring) -> (VaultManager, Retired) {
    let retired = Retired::default();
    let (recorded, keyring) = (Arc::clone(&retired), keyring.clone());
    let manager = VaultManager::with_retire(move |id| {
        recorded.lock().expect("lock").push(id);
        unattended_kek(&keyring, id).retire()
    });
    (manager, retired)
}

pub(super) fn slots(vault: &Mutex<Vault>) -> Vec<Slot> {
    guard(vault).slots().expect("slots")
}

fn has_turn_off(manager: &VaultManager) -> bool {
    Ui::new(manager.view().expect("dialog"))
        .focusables()
        .into_iter()
        .any(|(id, _)| id == Some(Ui::<Message>::named(TURN_OFF_ID)))
}

pub(super) fn retired(retired: &Retired) -> Vec<Uuid> {
    retired.lock().expect("lock").clone()
}

#[test]
fn an_enrolled_slot_shows_on_with_a_turn_off_button_and_keep_changes_nothing() {
    let (_dir, vault, keyring) = enrolled();
    let (mut manager, recorder) = manager_over(&keyring);
    let _ = manager.open(&vault);
    assert_eq!(open(&manager).unattended, Unattended::On);
    assert!(has_turn_off(&manager));

    send(&mut manager, &vault, Message::TurnOff);
    assert!(matches!(open(&manager).view, View::TurnOff), "asks first");
    assert_eq!(slots(&vault).len(), 2, "asking changes nothing");
    send(&mut manager, &vault, Message::Back);

    assert!(matches!(open(&manager).view, View::List));
    assert_eq!(open(&manager).unattended, Unattended::On);
    assert!(slots(&vault).contains(&Slot::Unattended));
    assert!(retired(&recorder).is_empty());
    assert!(!keyring.is_empty(), "the key is still in the keyring");
}

#[test]
fn turning_off_removes_the_slot_retires_this_accounts_key_and_shows_off() {
    let (dir, vault, keyring) = enrolled();
    let id = guard(&vault).id();
    let (mut manager, recorder) = manager_over(&keyring);
    let _ = manager.open(&vault);

    send_all(
        &mut manager,
        &vault,
        vec![Message::TurnOff, Message::ConfirmTurnOff],
    );

    assert_eq!(
        slots(&vault),
        [Slot::Interactive],
        "only the unattended slot goes"
    );
    assert_eq!(retired(&recorder), [id], "retired once, for this vault");
    assert!(keyring.is_empty(), "the keyring entry is deleted");
    let shown = open(&manager);
    assert_eq!(shown.unattended, Unattended::Off);
    assert_eq!(shown.notice, Some(strings::VAULT_MANAGER_TURNED_OFF));
    assert!(shown.error.is_none());
    assert!(matches!(shown.view, View::List));
    assert!(!has_turn_off(&manager));

    let mut again = Vault::open(dir.path()).expect("open");
    again.unlock(&master()).expect("interactive slot kept");
}

#[test]
fn confirming_without_the_question_does_nothing_and_a_new_question_clears_the_notice() {
    let (_dir, vault, keyring) = enrolled();
    let (mut manager, recorder) = manager_over(&keyring);
    let _ = manager.open(&vault);

    send(&mut manager, &vault, Message::ConfirmTurnOff);
    assert!(slots(&vault).contains(&Slot::Unattended));
    assert!(retired(&recorder).is_empty());

    send_all(
        &mut manager,
        &vault,
        vec![Message::TurnOff, Message::ConfirmTurnOff],
    );
    assert!(open(&manager).notice.is_some());
    send(&mut manager, &vault, Message::New);
    assert!(open(&manager).notice.is_none());
}

#[test]
fn a_vault_without_the_slot_shows_off_and_no_button_and_keeps_its_interactive_slot() {
    let (_dir, vault) = vault();
    let (mut manager, recorder) = manager_over(&MemoryKeyring::default());
    let _ = manager.open(&vault);

    assert_eq!(open(&manager).unattended, Unattended::Off);
    assert!(!has_turn_off(&manager));
    send_all(
        &mut manager,
        &vault,
        vec![Message::TurnOff, Message::ConfirmTurnOff],
    );

    assert!(matches!(open(&manager).view, View::List), "no question");
    assert_eq!(slots(&vault), [Slot::Interactive]);
    assert!(retired(&recorder).is_empty());
}

#[test]
fn a_vault_error_leaves_the_slot_and_the_key_and_shows_the_error() {
    let (dir, vault, keyring) = enrolled();
    let (mut manager, recorder) = manager_over(&keyring);
    let _ = manager.open(&vault);
    let id = guard(&vault).id();

    // Another process rotates the data key, so this handle's key is out of date.
    let mut other = Vault::open(dir.path()).expect("open");
    other.unlock(&master()).expect("unlock");
    other
        .rotate_dek(&[&master(), &unattended_kek(&keyring, id)])
        .expect("rotate");

    send_all(
        &mut manager,
        &vault,
        vec![Message::TurnOff, Message::ConfirmTurnOff],
    );

    let shown = open(&manager);
    let error = shown.error.as_deref().expect("error shown");
    assert!(error.starts_with("Nothing was changed"), "{error}");
    assert!(shown.notice.is_none());
    assert_eq!(shown.unattended, Unattended::On);
    assert!(slots(&vault).contains(&Slot::Unattended));
    assert!(retired(&recorder).is_empty(), "the key stays");
    assert!(!keyring.is_empty());
}

#[test]
fn the_messages_print_no_data() {
    let printed = format!("{:?} {:?}", Message::TurnOff, Message::ConfirmTurnOff);
    assert_eq!(printed, "TurnOff ConfirmTurnOff");
}

fn row_texts(manager: &VaultManager) -> Vec<String> {
    crate::credential_origin::probe::texts(manager.view().expect("dialog"))
}

fn shows(manager: &VaultManager, text: &str) -> bool {
    row_texts(manager).iter().any(|shown| shown == text)
}

#[test]
fn an_enrolled_vault_under_the_policy_says_forbidden_and_keeps_turn_off() {
    let (_dir, vault, keyring) = enrolled();
    let (mut manager, _) = manager_over(&keyring);
    manager.set_unattended_forbidden(true);
    let _ = manager.open(&vault);

    assert!(shows(
        &manager,
        strings::VAULT_MANAGER_UNATTENDED_ON_FORBIDDEN
    ));
    assert!(!shows(&manager, strings::VAULT_MANAGER_UNATTENDED_ON));
    assert!(has_turn_off(&manager));
}

#[test]
fn an_off_vault_under_the_policy_says_forbidden_and_has_no_cli_hint() {
    let (_dir, vault) = vault();
    let (mut manager, _) = manager_over(&MemoryKeyring::default());
    manager.set_unattended_forbidden(true);
    let _ = manager.open(&vault);

    assert!(shows(
        &manager,
        strings::VAULT_MANAGER_UNATTENDED_OFF_FORBIDDEN
    ));
    assert!(!shows(&manager, strings::VAULT_MANAGER_UNATTENDED_OFF));
    assert!(!shows(&manager, strings::VAULT_MANAGER_UNATTENDED_OFF_HINT));
}

#[test]
fn without_the_policy_the_rows_are_unchanged() {
    let (_dir, vault, keyring) = enrolled();
    let (mut manager, _) = manager_over(&keyring);
    let _ = manager.open(&vault);
    assert!(shows(&manager, strings::VAULT_MANAGER_UNATTENDED_ON));

    let (_dir, vault) = self::vault();
    let (mut off, _) = manager_over(&MemoryKeyring::default());
    let _ = off.open(&vault);
    assert!(shows(&off, strings::VAULT_MANAGER_UNATTENDED_OFF));
    assert!(shows(&off, strings::VAULT_MANAGER_UNATTENDED_OFF_HINT));
}

#[test]
fn a_policy_change_while_the_manager_is_open_updates_the_row() {
    let (_dir, vault, keyring) = enrolled();
    let (mut manager, _) = manager_over(&keyring);
    let _ = manager.open(&vault);
    assert!(shows(&manager, strings::VAULT_MANAGER_UNATTENDED_ON));

    manager.set_unattended_forbidden(true);
    assert!(shows(
        &manager,
        strings::VAULT_MANAGER_UNATTENDED_ON_FORBIDDEN
    ));

    manager.set_unattended_forbidden(false);
    assert!(shows(&manager, strings::VAULT_MANAGER_UNATTENDED_ON));
}
