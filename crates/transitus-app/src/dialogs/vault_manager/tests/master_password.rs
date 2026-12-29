use transitus_vault::KeyringKek;

use super::script_secrets::texts;
use super::unattended::{MemoryKeyring, enrolled, manager_over, retired, slots};
use super::*;
use crate::dialogs::vault_manager::master_password as fields;
use crate::dialogs::vault_manager::master_password::Form;
use crate::dialogs::vault_setup::Keks;

const OLD: &str = "master password";
const NEW: &str = "a brand new password";

pub(super) fn keks() -> Keks {
    Keks::for_tests(KeyringKek::new)
}

fn kek(password: &str) -> MasterPasswordKek {
    MasterPasswordKek::for_tests(Secret::new(password.to_owned())).expect("kek")
}

/// Whether a fresh handle on the vault folder opens with `password`.
fn opens_with(dir: &TempDir, password: &str) -> bool {
    Vault::open(dir.path())
        .expect("open")
        .unlock(&kek(password))
        .is_ok()
}

fn type_form(manager: &mut VaultManager, vault: &Mutex<Vault>, typed: [&str; 3]) {
    let [current, new, confirm] = typed.map(str::to_owned);
    send_all(
        manager,
        vault,
        vec![
            Message::Current(current),
            Message::NewPassword(new),
            Message::ConfirmPassword(confirm),
        ],
    );
}

fn in_form(manager: &VaultManager) -> &Form {
    match &open(manager).view {
        View::ChangePassword(form) => form,
        _ => panic!("no change password form"),
    }
}

/// Opens the form, types the passwords and saves; the change the manager asks to run.
fn ask_change(
    manager: &mut VaultManager,
    vault: &Mutex<Vault>,
    typed: [&str; 3],
) -> Option<Change> {
    send(manager, vault, Message::ChangePassword);
    type_form(manager, vault, typed);
    match send(manager, vault, Message::Save) {
        Some(Request::ChangePassword(change)) => Some(change),
        Some(
            Request::Lock | Request::Rotate(_) | Request::ReloadSources | Request::UnlockSource(_),
        ) => {
            panic!("not a password change")
        }
        None => None,
    }
}

/// Runs the change as the owner does and gives the answer back to the manager.
fn finish(manager: &mut VaultManager, vault: &Mutex<Vault>, change: Change) {
    let id = change.id();
    let result = change.run(vault, &keks());
    send(manager, vault, Message::PasswordChanged(id, result));
}

fn has_change_button(manager: &VaultManager) -> bool {
    Ui::new(manager.view().expect("dialog"))
        .focusables()
        .into_iter()
        .any(|(id, _)| id == Some(Ui::<Message>::named(CHANGE_PASSWORD_ID)))
}

#[test]
fn the_password_changes_without_touching_the_entries() {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "s3cret-pw");
    let id = only_id(&manager);

    let change = ask_change(&mut manager, &vault, [OLD, NEW, NEW]).expect("accepted");
    assert!(in_form(&manager).is_busy(), "busy while it runs");
    finish(&mut manager, &vault, change);

    assert!(matches!(open(&manager).view, View::List));
    assert_eq!(
        open(&manager).notice,
        Some(strings::VAULT_MANAGER_PASSWORD_CHANGED)
    );
    assert!(!opens_with(&dir, OLD), "the old password no longer opens");
    let mut reopened = Vault::open(dir.path()).expect("open");
    reopened.unlock(&kek(NEW)).expect("the new password opens");
    let loaded = reopened.get_entry(id).expect("entry").into_value();
    assert_eq!(password_of(&loaded), "s3cret-pw");
}

#[test]
fn a_wrong_current_password_changes_nothing_and_says_so() {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);

    let change = ask_change(&mut manager, &vault, ["not the password", NEW, NEW]).expect("asked");
    finish(&mut manager, &vault, change);

    assert!(!in_form(&manager).is_busy(), "the form takes input again");
    assert_eq!(
        open(&manager).error.as_deref(),
        Some("The current password is not right")
    );
    assert!(opens_with(&dir, OLD));
    assert!(!opens_with(&dir, NEW));
}

#[test]
fn passwords_that_are_not_acceptable_never_reach_the_vault() {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    send(&mut manager, &vault, Message::ChangePassword);

    let cases = [
        ["", NEW, NEW],
        [OLD, "short", "short"],
        [OLD, NEW, "another password entirely"],
        [OLD, OLD, OLD],
    ];
    for typed in cases {
        type_form(&mut manager, &vault, typed);
        assert!(!in_form(&manager).can_save(), "{typed:?}");
        assert!(
            send(&mut manager, &vault, Message::Save).is_none(),
            "{typed:?}"
        );
        assert!(!in_form(&manager).is_busy(), "{typed:?}");
    }
    assert!(opens_with(&dir, OLD));
}

#[test]
fn a_change_with_an_unattended_slot_drops_it_retires_the_key_and_says_so() {
    let (dir, vault, keyring) = enrolled();
    let id = guard(&vault).id();
    let (mut manager, recorder) = manager_over(&keyring);
    let _ = manager.open(&vault);

    let change = ask_change(&mut manager, &vault, [OLD, NEW, NEW]).expect("accepted");
    assert!(
        retired(&recorder).is_empty(),
        "nothing retired before it ran"
    );
    finish(&mut manager, &vault, change);

    assert_eq!(slots(&vault), [Slot::Interactive]);
    assert_eq!(retired(&recorder), [id]);
    assert!(keyring.is_empty(), "this account's key is gone");
    assert_eq!(open(&manager).unattended, Unattended::Off);
    assert_eq!(
        open(&manager).notice,
        Some(strings::VAULT_MANAGER_PASSWORD_CHANGED_UNATTENDED)
    );
    assert!(opens_with(&dir, NEW));
}

#[test]
fn a_change_without_an_unattended_slot_retires_nothing() {
    let keyring = MemoryKeyring::default();
    let (_dir, vault) = vault();
    let (mut manager, recorder) = manager_over(&keyring);
    let _ = manager.open(&vault);

    let change = ask_change(&mut manager, &vault, [OLD, NEW, NEW]).expect("accepted");
    finish(&mut manager, &vault, change);

    assert!(retired(&recorder).is_empty());
}

#[test]
fn the_button_is_offered_for_a_password_vault_only() {
    let (_dir, vault) = vault();
    let manager = opened(&vault);
    assert!(has_change_button(&manager));

    let dir = tempfile::tempdir().expect("tempdir");
    let keyring_kek = KeyringKek::with_store(Box::new(MemoryKeyring::default()), Uuid::new_v4());
    keyring_kek.provision().expect("provision");
    let keyring_vault = Mutex::new(Vault::create(dir.path(), &keyring_kek).expect("create"));
    let mut manager = opened(&keyring_vault);
    assert!(!has_change_button(&manager));

    send(&mut manager, &keyring_vault, Message::ChangePassword);
    assert!(matches!(open(&manager).view, View::List), "no form either");
}

#[test]
fn typed_passwords_are_wiped_when_the_form_closes_or_the_vault_locks() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send(&mut manager, &vault, Message::ChangePassword);
    type_form(&mut manager, &vault, [OLD, NEW, NEW]);
    assert!(in_form(&manager).is_dirty());

    manager.discard();
    assert!(!manager.is_open(), "nothing is kept");

    let before = wiped_bytes();
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::Current(OLD.to_owned()),
            Message::NewPassword(NEW.to_owned()),
            Message::ConfirmPassword(NEW.to_owned()),
        ],
    );
    assert_eq!(
        wiped_bytes() - before,
        OLD.len() + 2 * NEW.len(),
        "late input is dropped wiped"
    );
}

#[test]
fn leaving_a_typed_form_asks_first_and_an_untouched_one_just_goes_back() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![Message::ChangePassword, Message::Back],
    );
    assert!(matches!(open(&manager).view, View::List));

    send_all(
        &mut manager,
        &vault,
        vec![Message::ChangePassword, Message::Current(OLD.to_owned())],
    );
    send(&mut manager, &vault, Message::Back);
    assert!(open(&manager).asking_discard);
    send(&mut manager, &vault, Message::Discard);
    assert!(matches!(open(&manager).view, View::List));
}

#[test]
fn closing_while_the_change_runs_asks_and_the_answer_is_still_taken() {
    let (dir, vault, keyring) = enrolled();
    let id = guard(&vault).id();
    let (mut manager, recorder) = manager_over(&keyring);
    let _ = manager.open(&vault);
    let change = ask_change(&mut manager, &vault, [OLD, NEW, NEW]).expect("accepted");

    send(&mut manager, &vault, Message::Close);
    assert!(open(&manager).asking_discard, "asks before abandoning it");
    send(&mut manager, &vault, Message::KeepEditing);
    assert!(manager.is_open());
    send(&mut manager, &vault, Message::Close);
    send(&mut manager, &vault, Message::Discard);
    assert!(!manager.is_open());

    finish(&mut manager, &vault, change);
    assert_eq!(
        retired(&recorder),
        [id],
        "the dropped slot's key is still retired"
    );
    assert!(opens_with(&dir, NEW));
}

#[test]
fn the_end_of_an_earlier_change_leaves_a_second_form_as_it_is() {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    let failing = ask_change(&mut manager, &vault, ["not the password", NEW, NEW]).expect("asked");
    let close = || vec![Message::Close, Message::Discard];
    send_all(&mut manager, &vault, close());
    let _ = manager.open(&vault);
    let changing = ask_change(&mut manager, &vault, [OLD, NEW, NEW]).expect("asked");
    send_all(&mut manager, &vault, close());
    let _ = manager.open(&vault);
    let last = ask_change(&mut manager, &vault, [NEW, OLD, OLD]).expect("asked");
    send(&mut manager, &vault, Message::Close);
    let untouched = |manager: &VaultManager| {
        in_form(manager).is_busy()
            && in_form(manager).is_dirty()
            && open(manager).asking_discard
            && open(manager).closing
    };
    assert!(untouched(&manager), "the third form waits for its change");

    finish(&mut manager, &vault, failing);
    assert!(untouched(&manager));
    let wrong = "The current password is not right".to_owned();
    assert_eq!(open(&manager).key_result, Some((true, wrong)));

    finish(&mut manager, &vault, changing);
    assert!(untouched(&manager));
    let changed = strings::VAULT_MANAGER_PASSWORD_CHANGED.to_owned();
    assert_eq!(open(&manager).key_result, Some((false, changed)));

    finish(&mut manager, &vault, last);
    assert!(matches!(open(&manager).view, View::List));
    assert!(!open(&manager).asking_discard);
    assert!(opens_with(&dir, OLD), "the last change set it back");
}

#[test]
fn the_result_of_a_change_from_before_is_shown_on_every_tab() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    let change = ask_change(&mut manager, &vault, [OLD, NEW, NEW]).expect("asked");
    send_all(&mut manager, &vault, vec![Message::Close, Message::Discard]);
    let _ = manager.open(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Name("half typed".to_owned()),
            Message::Close,
        ],
    );

    finish(&mut manager, &vault, change);
    let told = strings::VAULT_MANAGER_PASSWORD_CHANGED.to_owned();
    assert!(form(&manager).is_dirty());
    assert!(open(&manager).asking_discard && open(&manager).closing);
    assert!(texts(&manager).contains(&told));

    send(&mut manager, &vault, Message::KeepEditing);
    for tab in [Tab::Sources, Tab::ScriptSecrets, Tab::Credentials] {
        send(&mut manager, &vault, Message::Tab(tab));
        if open(&manager).asking_discard {
            send(&mut manager, &vault, Message::Discard);
        }
        assert!(open(&manager).tab == tab);
        assert!(texts(&manager).contains(&told));
    }

    send(&mut manager, &vault, Message::ChangePassword);
    assert!(!texts(&manager).contains(&told), "a new change starts");
}

#[test]
fn the_form_tabs_current_new_confirm_show_back_save_and_enter_saves_once_acceptable() {
    use iced::keyboard::key::Named;

    use crate::dialogs::keys::harness::press;

    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send(&mut manager, &vault, Message::ChangePassword);

    let order: Vec<Option<String>> = Ui::new(manager.view().expect("dialog"))
        .focusables()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let named = Ui::<Message>::named;
    let form = [
        fields::CURRENT_ID,
        fields::NEW_ID,
        fields::CONFIRM_ID,
        fields::SHOW_ID,
        fields::BACK_ID,
    ];
    let tail: Vec<_> = order.iter().rev().take(5).rev().cloned().collect();
    assert_eq!(tail, form.map(|id| Some(named(id))));
    // Save is not pressable until the passwords are acceptable.
    type_form(&mut manager, &vault, [OLD, NEW, NEW]);
    let ready: Vec<_> = Ui::new(manager.view().expect("dialog"))
        .focusables()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ready.last(), Some(&Some(named(fields::SAVE_ID))));

    let mut ui = Ui::new(manager.view().expect("dialog"));
    let keys = |ui: &mut Ui<'_, Message>, key| -> Vec<String> {
        ui.send(&[press(key, false)], None)
            .iter()
            .map(|message| format!("{message:?}"))
            .collect()
    };
    assert_eq!(keys(&mut ui, Named::Escape), ["Back"]);
    ui.focus(fields::CURRENT_ID);
    let entered: Vec<String> = ui
        .tap(Named::Enter)
        .iter()
        .map(|message| format!("{message:?}"))
        .collect();
    assert_eq!(entered, ["Save"]);
}

#[test]
fn the_messages_print_no_password() {
    let printed = format!(
        "{:?}{:?}{:?}",
        Message::Current("hunter2hunter2".to_owned()),
        Message::NewPassword("hunter2hunter2".to_owned()),
        Message::ConfirmPassword("hunter2hunter2".to_owned()),
    );
    assert!(!printed.contains("hunter2"));
}
