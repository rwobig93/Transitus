use std::collections::HashMap;

use iced::keyboard::key::Named;
use transitus_vault::KeyringStore;

use super::*;
use crate::dialogs::keys::harness::{Ui, press};

const GOOD: &str = "correct horse battery";

/// An in-memory keyring; clones share their entries.
#[derive(Clone, Default)]
struct MemoryKeyring(Arc<Mutex<Entries>>);

/// Keyring entries by service and account.
type Entries = HashMap<(String, String), Vec<u8>>;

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

/// A keyring that cannot store anything, like a Linux session without a Secret Service.
struct NoKeyring;

impl KeyringStore for NoKeyring {
    fn get(&self, _: &str, _: &str) -> VaultResult<Option<Secret<Vec<u8>>>> {
        Ok(None)
    }

    fn set(&self, _: &str, _: &str, _: &[u8]) -> VaultResult<()> {
        Err(VaultError::Keyring("no secret service".to_owned()))
    }

    fn delete(&self, _: &str, _: &str) -> VaultResult<()> {
        Ok(())
    }
}

fn keks(keyring: &MemoryKeyring) -> Keks {
    let keyring = keyring.clone();
    Keks::for_tests(move |id| KeyringKek::with_store(Box::new(keyring.clone()), id))
}

fn opened() -> VaultSetup {
    let mut setup = VaultSetup::default();
    let _ = setup.open(false);
    setup
}

fn typed(password: &str, confirmation: &str) -> VaultSetup {
    let mut setup = opened();
    let _ = setup.update(Message::Password(password.to_owned()));
    let _ = setup.update(Message::Confirm(confirmation.to_owned()));
    setup
}

fn create(setup: &mut VaultSetup) -> Option<Request> {
    setup.update(Message::Create).1
}

fn open(setup: &VaultSetup) -> &Open {
    setup.open.as_ref().expect("open")
}

fn names(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| format!("{m:?}")).collect()
}

fn attempt(dir: &Path, chosen: Chosen, keks: Keks) -> Result<NewVault, SetupFailure> {
    CreateAttempt {
        dir: dir.to_owned(),
        chosen,
        keks,
        request: LockRequest::default(),
    }
    .run()
}

#[test]
fn a_master_password_needs_twelve_characters_typed_twice_the_same() {
    let short = "eleven char";
    assert_eq!(short.chars().count(), MIN_PASSWORD_CHARS - 1);
    assert!(create(&mut typed(short, short)).is_none(), "too short");
    assert_eq!(
        PasswordProblem::of(
            &open(&typed(short, short)).password,
            &open(&typed(short, short)).confirm
        ),
        Some(PasswordProblem::TooShort { typed: 11 })
    );
    // Characters, not bytes: twelve two-byte characters are long enough.
    let umlauts = "ääääääääääää";
    assert!(create(&mut typed(umlauts, umlauts)).is_some());

    let mut mismatch = typed(GOOD, "correct horse battery!");
    assert!(create(&mut mismatch).is_none(), "not the same");
    assert_eq!(
        PasswordProblem::of(&open(&mismatch).password, &open(&mismatch).confirm),
        Some(PasswordProblem::Mismatch)
    );

    let mut setup = typed(GOOD, GOOD);
    match create(&mut setup) {
        Some(Request::Create(Chosen::Password(password))) => {
            assert_eq!(password.expose_secret(), GOOD);
        }
        other => panic!("no creation: {other:?}"),
    }
    let open = open(&setup);
    assert!(open.busy);
    assert!(open.password.is_empty(), "moved out, nothing kept");
    assert!(open.confirm.is_empty(), "wiped");
}

#[test]
fn both_fields_hold_their_text_in_zeroizing_strings() {
    fn wiped_when_replaced_or_dropped(_: &Zeroizing<String>) {}
    let setup = opened();
    wiped_when_replaced_or_dropped(open(&setup).password.zeroizing());
    wiped_when_replaced_or_dropped(open(&setup).confirm.zeroizing());
}

#[test]
fn nothing_typed_reaches_debug_output() {
    let mut setup = typed("hunter2-hunter2", "hunter2-hunter2");
    let messages = [
        Message::Password("hunter2-hunter2".to_owned()),
        Message::Confirm("hunter2-hunter2".to_owned()),
    ];
    let request = create(&mut setup);

    let printed = format!("{messages:?} {setup:?} {request:?}");

    assert!(!printed.contains("hunter2"), "{printed}");
    assert!(printed.contains("Password(<redacted>)"));
}

#[test]
fn show_is_off_until_toggled_and_creating_or_choosing_the_keyring_hides_and_wipes() {
    let mut setup = typed(GOOD, GOOD);
    assert!(!open(&setup).reveal.is_shown());

    let _ = setup.update(Message::Show(true));
    assert!(open(&setup).reveal.is_shown());
    let _ = setup.update(Message::Protection(Protection::Keyring));
    assert!(!open(&setup).reveal.is_shown());
    assert!(open(&setup).password.is_empty() && open(&setup).confirm.is_empty());

    let mut setup = typed(GOOD, GOOD);
    let _ = setup.update(Message::Show(true));
    create(&mut setup);
    assert!(!open(&setup).reveal.is_shown(), "hidden while creating");
}

#[test]
fn releasing_show_hides_and_holding_again_shows_again() {
    let mut setup = typed(GOOD, GOOD);
    let _ = setup.update(Message::Show(true));
    assert!(open(&setup).reveal.is_shown());
    let _ = setup.update(Message::Show(false));
    assert!(!open(&setup).reveal.is_shown());
    let _ = setup.update(Message::Show(true));
    assert!(open(&setup).reveal.is_shown());
}

#[test]
fn typing_is_ignored_while_a_creation_runs_and_cancel_waits_for_it() {
    let mut setup = typed(GOOD, GOOD);
    create(&mut setup);

    let _ = setup.update(Message::Password("late".to_owned()));
    assert!(open(&setup).password.is_empty());
    assert!(setup.update(Message::Cancel).1.is_none());
    assert!(create(&mut setup).is_none());
}

#[test]
fn a_password_vault_is_created_unlocked_and_opens_with_that_password_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let password = Secret::new(GOOD.to_owned());

    let vault = attempt(
        dir.path(),
        Chosen::Password(password),
        keks(&MemoryKeyring::default()),
    )
    .expect("created")
    .into_shared();

    let mut vault = vault.lock().expect("lock");
    assert!(vault.is_unlocked());
    assert!(
        vault
            .slot_has_password(transitus_vault::Slot::Interactive)
            .expect("slot")
    );
    vault.lock();
    let kek = MasterPasswordKek::for_tests(Secret::new(GOOD.to_owned())).expect("kek");
    vault.unlock(&kek).expect("the same password opens it");
}

#[test]
fn an_existing_vault_is_never_replaced() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keyring = MemoryKeyring::default();
    drop(attempt(dir.path(), Chosen::Keyring, keks(&keyring)).expect("first"));
    let file = dir.path().join(VAULT_FILE);
    let before = std::fs::read(&file).expect("vault file");

    let again = attempt(
        dir.path(),
        Chosen::Password(Secret::new(GOOD.to_owned())),
        keks(&keyring),
    );

    assert!(matches!(again, Err(SetupFailure::Exists)));
    assert_eq!(std::fs::read(&file).expect("vault file"), before);
    assert!(holds_a_vault(dir.path()));

    let mut setup = VaultSetup::default();
    let _ = setup.open(true);
    assert!(create(&mut setup).is_none(), "nothing to create");
    let mut ui = Ui::new(setup.view().expect("dialog"));
    assert_eq!(
        ui.focusables(),
        [(Some(Ui::<Message>::named(CANCEL_ID)), false)],
        "only Close"
    );
    assert_eq!(names(&ui.tap(Named::Enter)), Vec::<String>::new());
    assert_eq!(
        names(&ui.send(&[press(Named::Escape, false)], None)),
        ["Cancel"]
    );
}

#[test]
fn entries_left_without_their_vault_file_count_as_a_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(dir.path().join(ENTRIES_DIR)).expect("entries");
    assert!(!holds_a_vault(dir.path()));
    std::fs::write(
        dir.path()
            .join(ENTRIES_DIR)
            .join(format!("{}.toml", Uuid::new_v4())),
        "ciphertext",
    )
    .expect("entry");

    assert!(holds_a_vault(dir.path()));
    assert!(matches!(
        attempt(dir.path(), Chosen::Keyring, keks(&MemoryKeyring::default())),
        Err(SetupFailure::Exists)
    ));
    assert!(!dir.path().join(VAULT_FILE).exists());
}

#[test]
fn a_keyring_vault_keeps_its_key_in_the_keyring() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keyring = MemoryKeyring::default();

    let vault = attempt(dir.path(), Chosen::Keyring, keks(&keyring))
        .expect("created")
        .into_shared();

    let vault = vault.lock().expect("lock");
    assert!(vault.is_unlocked());
    assert!(
        !vault
            .slot_has_password(transitus_vault::Slot::Interactive)
            .expect("slot")
    );
    assert_eq!(keyring.0.lock().expect("lock").len(), 1);
}

#[test]
fn an_unavailable_keyring_creates_nothing_and_the_dialog_switches_to_a_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let keks = Keks::for_tests(|id| KeyringKek::with_store(Box::new(NoKeyring), id));

    let failure = attempt(dir.path(), Chosen::Keyring, keks).expect_err("no keyring");

    assert!(matches!(failure, SetupFailure::KeyringUnavailable(_)));
    assert!(!holds_a_vault(dir.path()));

    let mut setup = opened();
    let _ = setup.update(Message::Protection(Protection::Keyring));
    assert!(matches!(
        create(&mut setup),
        Some(Request::Create(Chosen::Keyring))
    ));
    let (_, request) = setup.update(Message::Finished(Err(failure.clone())));
    assert!(request.is_none(), "still open");
    let open = open(&setup);
    assert_eq!(open.protection, Protection::Password);
    assert_eq!(open.error, Some(failure.clone()));
    assert!(strings::vault_setup_failed(&failure).contains("master password"));
}

#[test]
fn a_keyring_entry_made_for_a_vault_that_could_not_be_created_is_removed() {
    let dir = tempfile::tempdir().expect("tempdir");
    // A file where the vault folder should be: the keyring works, the vault cannot be written.
    let blocked = dir.path().join("vault");
    std::fs::write(&blocked, "not a folder").expect("file");
    let keyring = MemoryKeyring::default();

    assert!(attempt(&blocked, Chosen::Keyring, keks(&keyring)).is_err());

    assert!(keyring.0.lock().expect("lock").is_empty());
}

#[test]
fn a_created_vault_closes_the_dialog_and_is_handed_over() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut setup = typed(GOOD, GOOD);
    let Some(Request::Create(chosen)) = create(&mut setup) else {
        panic!("no creation");
    };
    let created = attempt(dir.path(), chosen, keks(&MemoryKeyring::default()));

    let (_, request) = setup.update(Message::Finished(created));

    assert!(matches!(request, Some(Request::Created(_))));
    assert!(!setup.is_open());
}

mod keyboard {
    use super::*;

    #[test]
    fn tab_goes_protection_password_confirmation_show_cancel_create() {
        let setup = typed(GOOD, GOOD);
        let mut ui = Ui::new(setup.view().expect("dialog"));

        let order: Vec<Option<String>> = ui.focusables().into_iter().map(|(id, _)| id).collect();
        let expected: Vec<Option<String>> = [
            PROTECTION_ID,
            PASSWORD_ID,
            CONFIRM_ID,
            SHOW_ID,
            CANCEL_ID,
            CREATE_ID,
        ]
        .into_iter()
        .map(|id| Some(Ui::<Message>::named(id)))
        .collect();
        assert_eq!(order, expected);
    }

    #[test]
    fn enter_creates_only_once_the_passwords_are_acceptable_and_escape_cancels() {
        let setup = typed(GOOD, "different!!!!");
        let mut ui = Ui::new(setup.view().expect("dialog"));
        ui.focus(CONFIRM_ID);
        assert!(ui.tap(Named::Enter).is_empty(), "not the same");
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Cancel"]
        );
        drop(ui);

        let setup = typed(GOOD, GOOD);
        let mut ui = Ui::new(setup.view().expect("dialog"));
        ui.focus(CONFIRM_ID);
        assert_eq!(names(&ui.tap(Named::Enter)), ["Create"]);
    }

    #[test]
    fn typing_in_the_fields_publishes_redacted_messages() {
        let setup = opened();
        let mut ui = Ui::new(setup.view().expect("dialog"));
        ui.focus(PASSWORD_ID);
        let typed = "x";
        assert_eq!(names(&ui.type_text(typed)), ["Password(<redacted>)"]);
    }

    #[test]
    fn the_keyring_choice_starts_on_create_and_enter_creates() {
        let mut setup = opened();
        let _ = setup.update(Message::Protection(Protection::Keyring));
        let mut ui = Ui::new(setup.view().expect("dialog"));
        assert_eq!(ui.focusables().len(), 3, "protection, Cancel, Create");
        assert_eq!(names(&ui.tap(Named::Enter)), ["Create"]);
    }
}
