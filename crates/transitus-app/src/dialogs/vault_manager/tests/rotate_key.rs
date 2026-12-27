use transitus_vault::KeyringKek;

use super::master_password::keks;
use super::script_secrets::{add, on_secrets, read};
use super::unattended::{MemoryKeyring, enrolled, manager_over, retired};
use super::*;
use crate::dialogs::vault_manager::rotate_key::{
    FINISH_ID, PASSWORD_ID as ROTATE_PASSWORD_ID, Question, Rotation,
};
use crate::dialogs::vault_setup::Keks;

const MASTER: &str = "master password";

fn question(manager: &VaultManager) -> &Question {
    match &open(manager).view {
        View::Rotate(question) => question,
        _ => panic!("no rotation question"),
    }
}

/// Opens the question, types the password when there is one and confirms; the rotation the
/// manager asks to run.
fn ask_rotation(
    manager: &mut VaultManager,
    vault: &Mutex<Vault>,
    password: Option<&str>,
) -> Option<Rotation> {
    send(manager, vault, Message::Rotate);
    if let Some(password) = password {
        send(manager, vault, Message::RotatePassword(password.to_owned()));
    }
    match send(manager, vault, Message::ConfirmRotate) {
        Some(Request::Rotate(rotation)) => Some(rotation),
        Some(
            Request::Lock
            | Request::ChangePassword(_)
            | Request::ReloadSources
            | Request::UnlockSource(_),
        ) => panic!("not a rotation"),
        None => None,
    }
}

/// Runs the rotation as the owner does and gives the answer back to the manager.
fn finish_rotation(
    manager: &mut VaultManager,
    vault: &Mutex<Vault>,
    keks: &Keks,
    rotation: Rotation,
) -> Result<(), KeyFailure> {
    let result = rotation.run(vault, keks);
    send(manager, vault, Message::Rotated(result.clone()));
    result
}

fn vault_file(dir: &TempDir) -> Vec<u8> {
    std::fs::read(dir.path().join("vault.toml")).expect("vault.toml")
}

/// The data key id `vault.toml` records; none until the first rotation.
fn dek_id(dir: &TempDir) -> Option<String> {
    String::from_utf8(vault_file(dir))
        .expect("utf8")
        .lines()
        .find(|line| line.starts_with("dek_id"))
        .map(str::to_owned)
}

fn backup_files(dir: &TempDir) -> usize {
    ["entries", "script-secrets"]
        .iter()
        .filter_map(|folder| std::fs::read_dir(dir.path().join(folder).join(".backups")).ok())
        .map(|files| files.count())
        .sum()
}

fn has_button(manager: &VaultManager, id: &'static str) -> bool {
    Ui::new(manager.view().expect("dialog"))
        .focusables()
        .into_iter()
        .any(|(found, _)| found == Some(Ui::<Message>::named(id)))
}

/// A vault with two credentials (one of them edited, so a backup exists) and a script secret.
fn filled() -> (TempDir, Mutex<Vault>, VaultManager) {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "first", "pw-one");
    add_password(&mut manager, &vault, "second", "pw-two");
    let first = open(&manager).entries[0].id;
    send_all(
        &mut manager,
        &vault,
        vec![Message::Select(first), Message::Edit],
    );
    send(
        &mut manager,
        &vault,
        Message::Password("pw-edited".to_owned()),
    );
    send(&mut manager, &vault, Message::Save);
    let mut on_tab = on_secrets(&vault);
    add(&mut on_tab, &vault, "token", "tok-value", &["job.lua"]);
    (dir, vault, manager)
}

#[test]
fn the_question_opens_in_the_password_field_and_returns_there_after_a_wrong_one() {
    let (_dir, vault, mut manager) = filled();
    let focused_after = |manager: &VaultManager, task: Task<Message>| {
        let mut ui = Ui::new(manager.view().expect("dialog"));
        ui.run_task(task);
        ui.focused()
    };
    let password = Some(Ui::<Message>::named(ROTATE_PASSWORD_ID));

    let (opening, _) = manager.update(Message::Rotate, &vault, None);
    assert_eq!(focused_after(&manager, opening), password);

    send(
        &mut manager,
        &vault,
        Message::RotatePassword("wrong".to_owned()),
    );
    let Some(Request::Rotate(rotation)) = send(&mut manager, &vault, Message::ConfirmRotate) else {
        panic!("asked");
    };
    let result = rotation.run(&vault, &keks());
    assert!(result.is_err());
    let (failed, _) = manager.update(Message::Rotated(result), &vault, None);
    assert_eq!(focused_after(&manager, failed), password);
}

#[test]
fn rotating_keeps_every_credential_and_script_secret_readable_under_a_new_key() {
    let (dir, vault, mut manager) = filled();
    let ids: Vec<_> = open(&manager).entries.iter().map(|e| e.id).collect();
    let values: Vec<_> = ids
        .iter()
        .map(|id| password_of(&entry(&vault, *id)).to_owned())
        .collect();
    assert_eq!(dek_id(&dir), None, "never rotated");
    assert!(backup_files(&dir) > 0, "there is something to purge");

    let rotation = ask_rotation(&mut manager, &vault, Some(MASTER)).expect("asked");
    assert!(question(&manager).is_busy(), "busy while it runs");
    finish_rotation(&mut manager, &vault, &keks(), rotation).expect("rotated");

    assert!(matches!(open(&manager).view, View::List));
    assert_eq!(open(&manager).notice, Some(strings::VAULT_MANAGER_ROTATED));
    assert!(dek_id(&dir).is_some(), "the data key changed");
    assert_eq!(backup_files(&dir), 0, "old ciphertexts are gone");
    let after: Vec<_> = ids
        .iter()
        .map(|id| password_of(&entry(&vault, *id)).to_owned())
        .collect();
    assert_eq!(after, values);
    assert_eq!(
        read(&vault, "token", "job.lua").as_deref(),
        Some("tok-value")
    );
    let mut reopened = Vault::open(dir.path()).expect("open");
    reopened
        .unlock(&MasterPasswordKek::for_tests(Secret::new(MASTER.to_owned())).expect("kek"))
        .expect("the same password still opens it");
}

#[test]
fn a_wrong_password_rotates_nothing_and_is_wiped() {
    let (dir, vault, mut manager) = filled();
    let before = vault_file(&dir);

    let rotation = ask_rotation(&mut manager, &vault, Some("not the password")).expect("asked");
    let result = finish_rotation(&mut manager, &vault, &keks(), rotation);

    assert_eq!(result, Err(KeyFailure::WrongPassword));
    assert_eq!(vault_file(&dir), before, "nothing was written");
    assert!(!guard(&vault).rotation_pending().expect("pending"));
    assert!(!question(&manager).is_busy(), "asks again");
    assert!(
        !question(&manager).can_start(),
        "the typed password was wiped"
    );
}

#[test]
fn an_unattended_slot_blocks_the_rotation_and_offers_to_turn_it_off() {
    let (dir, vault, keyring) = enrolled();
    let (mut manager, recorder) = manager_over(&keyring);
    let _ = manager.open(&vault);
    let before = vault_file(&dir);

    assert!(ask_rotation(&mut manager, &vault, Some(MASTER)).is_none());
    assert!(question(&manager).is_blocked());
    assert_eq!(vault_file(&dir), before, "nothing changed on disk");

    send(&mut manager, &vault, Message::TurnOff);
    assert!(matches!(open(&manager).view, View::TurnOff));
    send(&mut manager, &vault, Message::ConfirmTurnOff);
    assert_eq!(open(&manager).unattended, Unattended::Off);
    assert_eq!(retired(&recorder).len(), 1);

    let rotation = ask_rotation(&mut manager, &vault, Some(MASTER)).expect("now it can");
    finish_rotation(&mut manager, &vault, &keks(), rotation).expect("rotated");
    assert!(dek_id(&dir).is_some());
}

#[test]
fn keeping_the_vault_as_it_is_closes_the_question_and_wipes_what_was_typed() {
    let (dir, vault, mut manager) = filled();
    let before = vault_file(&dir);
    send(&mut manager, &vault, Message::Rotate);
    send(
        &mut manager,
        &vault,
        Message::RotatePassword(MASTER.to_owned()),
    );
    assert!(question(&manager).can_start());

    send(&mut manager, &vault, Message::Back);
    assert!(matches!(open(&manager).view, View::List));
    let wiped = wiped_bytes();
    send(
        &mut manager,
        &vault,
        Message::RotatePassword(MASTER.to_owned()),
    );
    assert_eq!(wiped_bytes() - wiped, MASTER.len(), "late input is wiped");
    assert_eq!(vault_file(&dir), before);

    send(&mut manager, &vault, Message::Rotate);
    send(
        &mut manager,
        &vault,
        Message::RotatePassword(MASTER.to_owned()),
    );
    manager.discard();
    assert!(!manager.is_open(), "locking drops the question");
}

/// Two credentials and a file in `entries` that fails the re-encryption after it started.
fn interrupted() -> (TempDir, Mutex<Vault>, std::path::PathBuf, VaultManager) {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "first", "pw-one");
    add_password(&mut manager, &vault, "second", "pw-two");
    let bad = dir
        .path()
        .join("entries")
        .join(format!("{}.toml", Uuid::new_v4()));
    std::fs::write(&bad, b"not an entry").expect("write");

    let rotation = ask_rotation(&mut manager, &vault, Some(MASTER)).expect("asked");
    let result = finish_rotation(&mut manager, &vault, &keks(), rotation);
    assert!(result.is_err(), "the bad file stops it");
    (dir, vault, bad, manager)
}

#[test]
fn a_rotation_that_stops_is_reported_pending_and_finishing_it_completes_it() {
    let (dir, vault, bad, mut manager) = interrupted();
    assert!(guard(&vault).rotation_pending().expect("pending"));
    let shown = open(&manager).rotation_pending;
    assert!(shown, "the manager knows it is unfinished");
    assert!(
        question(&manager).error().is_some(),
        "the question says why and that rotating again resumes"
    );

    send(&mut manager, &vault, Message::Back);
    let mut fresh = opened(&vault);
    assert!(has_button(&fresh, FINISH_ID));
    assert!(!has_button(&fresh, ROTATE_ID), "finish replaces rotate");

    std::fs::remove_file(bad).expect("remove");
    let rotation = ask_rotation(&mut fresh, &vault, Some(MASTER)).expect("asked");
    finish_rotation(&mut fresh, &vault, &keks(), rotation).expect("finished");

    assert!(!guard(&vault).rotation_pending().expect("pending"));
    assert!(!open(&fresh).rotation_pending);
    assert!(!has_button(&fresh, FINISH_ID));
    assert_eq!(backup_files(&dir), 0);
    for entry_name in names(&fresh) {
        assert!(["first", "second"].contains(&entry_name.as_str()));
    }
    let id = open(&fresh).entries[0].id;
    assert!(password_of(&entry(&vault, id)).starts_with("pw-"));
}

#[test]
fn a_keyring_vault_rotates_without_a_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = MemoryKeyring::default();
    let id = Uuid::new_v4();
    let kek = KeyringKek::with_store(Box::new(store.clone()), id);
    kek.provision().expect("provision");
    let vault = Mutex::new(Vault::create(dir.path(), &kek).expect("create"));
    let keks = {
        let store = store.clone();
        Keks::for_tests(move |id| KeyringKek::with_store(Box::new(store.clone()), id))
    };
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "only", "pw-only");

    let rotation = ask_rotation(&mut manager, &vault, None).expect("no password needed");
    finish_rotation(&mut manager, &vault, &keks, rotation).expect("rotated");

    assert!(dek_id(&dir).is_some());
    let id = only_id(&manager);
    assert_eq!(password_of(&entry(&vault, id)), "pw-only");
}

#[test]
fn closing_while_it_rotates_asks_first() {
    let (_dir, vault, mut manager) = filled();
    let rotation = ask_rotation(&mut manager, &vault, Some(MASTER)).expect("asked");

    send(&mut manager, &vault, Message::Close);
    assert!(open(&manager).asking_discard);
    send(&mut manager, &vault, Message::KeepEditing);
    assert!(manager.is_open());

    finish_rotation(&mut manager, &vault, &keks(), rotation).expect("rotated");
    assert!(matches!(open(&manager).view, View::List));
    assert!(!open(&manager).asking_discard, "the question is over");
}
