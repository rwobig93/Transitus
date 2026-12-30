use super::*;

pub(super) fn credentials_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::Credentials)
        .collect()
}

pub(super) fn app_with_unlocked_vault(dir: &tempfile::TempDir) -> App {
    let mut app = app_with_editors(dir);
    unlock_new_vault(&mut app, dir);
    app
}

/// Gives `app` a new, unlocked vault in `dir`.
fn unlock_new_vault(app: &mut App, dir: &tempfile::TempDir) {
    let kek = transitus_vault::MasterPasswordKek::for_tests(transitus_core::logging::Secret::new(
        "master password".to_owned(),
    ))
    .expect("kek");
    let vault_dir = dir.path().join("vault");
    let vault = transitus_vault::Vault::create(&vault_dir, &kek).expect("create vault");
    app.session_lock = SessionLock::new(Some(vault));
    app.session_lock.set_dirs(
        dir.path(),
        dir.path(),
        dir.path().join("scripts"),
        vault_dir,
    );
}

#[test]
fn a_vault_created_while_running_is_announced_as_in_use_without_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let vault_dir = dir.path().join("vault");
    app.session_lock.set_dirs(
        dir.path(),
        dir.path(),
        dir.path().join("scripts"),
        vault_dir.clone(),
    );
    let handed_out = app.session_lock.vault_slot();
    assert!(!app.sessions.has_prompt());

    let created = vault_setup::CreateAttempt {
        dir: vault_dir,
        chosen: vault_setup::Chosen::Password(transitus_core::logging::Secret::new(
            "master password".to_owned(),
        )),
        keks: vault_setup::Keks::for_tests(transitus_vault::KeyringKek::new),
        request: transitus_vault::LockRequest::default(),
    }
    .run();
    let _ = app.update(Message::VaultSetup(vault_setup::Message::Finished(created)));

    assert_eq!(app.session_lock.state(), session_lock::VaultState::Unlocked);
    assert!(handed_out.is_filled(), "holders made at start see it");
    assert!(app.sessions.has_prompt(), "the notice that it is in use");
}

#[test]
fn a_one_time_dialog_opened_during_a_key_rotation_gets_the_labels_when_it_ends() {
    use crate::dialogs::vault_manager;
    use crate::session::prompt::SavedCredentials;
    use transitus_vault::{EntryKind, VaultEntry};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = tab_context_menu::app_with_links(&dir);
    unlock_new_vault(&mut app, &dir);
    let vault = app.session_lock.vault().expect("vault");
    let secret = transitus_core::logging::Secret::new("hunter2".to_owned());
    let entry = VaultEntry::new(EntryKind::Password(secret))
        .with_label("prod bastion")
        .expect("label");
    vault
        .lock()
        .expect("vault lock")
        .put_entry(&entry)
        .expect("store the credential");
    let saved = tab_context_menu::telnet_session(&dir);
    let rotation = vault_manager::Rotation::through_the_keyring();
    let _ = app.session_lock.rotate_key(rotation, vault);
    let _ = app.session_tree_action(session_tree::Action::ChooseOneTimeConnect(saved));
    let listed = |app: &App| {
        let open = app.one_time_dialog.as_ref().expect("the dialog");
        match open.dialog.saved() {
            SavedCredentials::Available(names) => names[0].display().to_owned(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(listed(&app), strings::credential_label(entry.id));

    let rotated = vault_manager::Message::Rotated(Ok(()));
    let _ = app.update(Message::VaultManager(rotated));

    assert_eq!(listed(&app), "prod bastion");
}

/// An app whose scripts have `triggers`, with the automation open on `dir`.
fn app_with_triggers(
    dir: &tempfile::TempDir,
    triggers: &[(&str, transitus_core::model::TriggerKind)],
) -> App {
    use transitus_core::model::{ScriptIdentity, ScriptSettings, ScriptTriggers, TriggerSpec};

    let mut app = app_with_editors(dir);
    let settings = ScriptSettings::in_config_dir(dir.path());
    for (script, kind) in triggers {
        settings
            .set_triggers(
                &ScriptIdentity::parse(script).expect("identity"),
                ScriptTriggers::new(vec![TriggerSpec::new(*kind)]),
            )
            .expect("triggers");
    }
    let _ = app.automation.open(
        dir.path(),
        dir.path(),
        &dir.path()
            .join(transitus_script::host::ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut app.panels,
    );
    app
}

fn due_scripts(app: &mut App) -> Vec<String> {
    app.automation.take_seen_triggers()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trigger_events_follow_the_vault_unlocking_and_locking() {
    use transitus_core::model::TriggerKind;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_triggers(
        &dir,
        &[
            ("on_unlock.lua", TriggerKind::EveryUnlock),
            ("on_lock.lua", TriggerKind::OnVaultLock),
        ],
    );
    let vault_dir = dir.path().join("vault");
    app.session_lock.set_dirs(
        dir.path(),
        dir.path(),
        dir.path().join("scripts"),
        vault_dir.clone(),
    );

    let created = vault_setup::CreateAttempt {
        dir: vault_dir,
        chosen: vault_setup::Chosen::Password(transitus_core::logging::Secret::new(
            "master password".to_owned(),
        )),
        keks: vault_setup::Keks::for_tests(transitus_vault::KeyringKek::new),
        request: transitus_vault::LockRequest::default(),
    }
    .run();
    let _ = app.update(Message::VaultSetup(vault_setup::Message::Finished(created)));
    assert_eq!(app.session_lock.state(), session_lock::VaultState::Unlocked);
    assert_eq!(due_scripts(&mut app), ["on_unlock.lua every_unlock"]);

    let _ = app.update(Message::SessionLock(session_lock::Message::Activity));
    assert!(
        due_scripts(&mut app).is_empty(),
        "a message that leaves the vault alone"
    );

    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
    assert_eq!(due_scripts(&mut app), ["on_lock.lua on_vault_lock"]);
    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
    assert!(due_scripts(&mut app).is_empty(), "locked once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_during_a_rotation_does_not_wait_for_it() {
    use transitus_core::model::TriggerKind;

    let dir = tempfile::tempdir().expect("tempdir");
    let vault_dir = dir.path().join("vault");
    let created = vault_setup::CreateAttempt {
        dir: vault_dir.clone(),
        chosen: vault_setup::Chosen::Password(transitus_core::logging::Secret::new(
            "master password".to_owned(),
        )),
        keks: vault_setup::Keks::for_tests(transitus_vault::KeyringKek::new),
        request: transitus_vault::LockRequest::default(),
    }
    .run();
    let mut app = app_with_triggers(&dir, &[("on_lock.lua", TriggerKind::OnVaultLock)]);
    app.session_lock.set_dirs(
        dir.path(),
        dir.path(),
        dir.path().join("scripts"),
        vault_dir,
    );
    let _ = app.update(Message::VaultSetup(vault_setup::Message::Finished(created)));
    let vault = app.session_lock.vault().expect("vault");
    let (held, is_held) = std::sync::mpsc::channel();
    let (done, is_done) = std::sync::mpsc::channel::<()>();
    let rotation = std::thread::spawn(move || {
        let _guard = vault.lock().expect("lock");
        held.send(()).expect("send");
        is_done
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_ok()
    });
    is_held.recv().expect("held");

    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
    let _ = app.update(Message::SessionLock(session_lock::Message::Tick));

    let _ = done.send(());
    assert!(rotation.join().expect("thread"), "the window waited");
    assert_eq!(app.session_lock.state(), session_lock::VaultState::Locked);
    assert_eq!(due_scripts(&mut app), ["on_lock.lua on_vault_lock"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_periodic_tick_reaches_the_triggers() {
    use transitus_core::model::TriggerKind;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_triggers(
        &dir,
        &[("daily.lua", TriggerKind::DailyAt { hour: 0, minute: 0 })],
    );
    let _ = app.update(Message::SessionLock(session_lock::Message::Activity));
    assert!(due_scripts(&mut app).is_empty(), "only a tick counts");

    let _ = app.update(Message::SessionLock(session_lock::Message::Tick));
    assert_eq!(due_scripts(&mut app), ["daily.lua daily_at:00:00"]);
}

fn started_runs(app: &App) -> Vec<String> {
    app.scripts_panel().expect("panel").run_names()
}

fn toggle_pause(app: &mut App, paused: bool) {
    let _ = app.update(Message::Automation(automation::Message::Panel(
        automation::panel::Message::TriggersPausedToggled(paused),
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pausing_triggers_stops_the_next_run_and_the_settings_row_and_drawer_agree() {
    use transitus_core::model::TriggerKind;

    let dir = tempfile::tempdir().expect("tempdir");
    let scripts = dir.path().join("scripts");
    std::fs::create_dir_all(&scripts).expect("library");
    std::fs::write(scripts.join("a.lua"), "print('a')").expect("script");
    let mut app = app_with_triggers(&dir, &[("a.lua", TriggerKind::FirstUnlockOfDay)]);

    toggle_pause(&mut app, true);
    assert!(app.settings.effective().pause_script_triggers);
    assert!(app.automation.triggers_paused());
    assert_eq!(
        app.scripts_panel().expect("panel").triggers_paused(),
        (true, false)
    );
    app.automation.trigger_event(TriggerEvent::VaultUnlocked);
    let _ = app.update(Message::SessionLock(session_lock::Message::Activity));
    assert!(started_runs(&app).is_empty(), "paused: nothing starts");

    // The Settings row flips it back; the drawer follows.
    let _ = app.update(Message::Settings(
        settings_screen::Message::PauseScriptTriggersToggled(false),
    ));
    assert!(!app.automation.triggers_paused());
    assert_eq!(
        app.scripts_panel().expect("panel").triggers_paused(),
        (false, false)
    );
    app.automation.trigger_event(TriggerEvent::VaultUnlocked);
    let _ = app.update(Message::SessionLock(session_lock::Message::Activity));
    assert_eq!(
        started_runs(&app),
        ["a.lua"],
        "resumed: the next unlock runs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_policy_keeps_triggers_paused_whatever_the_user_chose() {
    use transitus_core::model::TriggerKind;

    let dir = tempfile::tempdir().expect("tempdir");
    let scripts = dir.path().join("scripts");
    std::fs::create_dir_all(&scripts).expect("library");
    std::fs::write(scripts.join("a.lua"), "print('a')").expect("script");
    let mut app = app_with_triggers(&dir, &[("a.lua", TriggerKind::FirstUnlockOfDay)]);
    app.settings.set_forbid_script_triggers_for_test(true);
    app.apply_pause_script_triggers();

    assert!(!app.settings.effective().pause_script_triggers);
    assert!(app.automation.triggers_paused(), "paused by the policy");
    assert_eq!(
        app.scripts_panel().expect("panel").triggers_paused(),
        (false, true),
        "the drawer shows the lock"
    );
    toggle_pause(&mut app, false);
    assert!(app.automation.triggers_paused(), "still paused");
}

pub(super) fn manage(app: &mut App) -> Task<Message> {
    app.update(Message::SessionLock(session_lock::Message::Manage))
}

pub(super) fn title_bar_close(app: &mut App, window: window::Id) {
    let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
        window,
        title_bar::Message::Close,
    )));
}

#[test]
fn manage_credentials_opens_one_window_and_a_second_press_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);

    let opened = manage(&mut app);
    let windows = credentials_windows(&app);
    assert_eq!(windows.len(), 1);
    assert!(opened.units() > 0, "a window is requested");
    let window = windows[0];
    assert!(app.session_lock.is_manager_open());
    assert_eq!(app.title(window), strings::credentials_window_title());
    drop(app.view(window));
    assert!(
        !app.modal_open(),
        "a window, not a modal over the main window"
    );

    let again = manage(&mut app);
    assert_eq!(credentials_windows(&app), [window], "no second window");
    assert_eq!(again.units(), 1, "only a focus request");
}

#[test]
fn manage_credentials_from_a_session_editor_opens_the_window_and_leaves_the_editor_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    let editor = properties_windows(&app)[0];

    let _ = app.update(Message::SessionProperties(
        editor,
        session_editor::Message::ManageCredentials,
    ));

    assert_eq!(credentials_windows(&app).len(), 1);
    assert!(app.session_lock.is_manager_open());
    assert!(app.session_editors.is_open(editor));
    assert!(!closing(&app, editor));
    assert!(
        !app.session_lock.is_dialog_open(),
        "nothing opened over the main window"
    );
}

#[test]
fn manage_credentials_from_a_protocol_profile_opens_the_window_and_keeps_its_edits() {
    use crate::dialogs::profile_editors::protocol::{FormEdit, ProtocolMessage};
    use crate::dialogs::profile_editors::shell::ShellMessage;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    app.profile_editors.set_data_dir(dir.path());
    let _ = app.update(show_profiles());
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
        profile_editors::ProfileType::Protocols,
    )));
    let ssh = |message| {
        Message::ProfileEditors(profile_editors::Message::Protocols(ProtocolMessage::Ssh(
            message,
        )))
    };
    let _ = app.update(ssh(ShellMessage::New));
    let _ = app.update(ssh(ShellMessage::Edit(FormEdit::Form(
        session_editor::Message::Edit(session_editor::Edit::Name("Lab".to_owned())),
    ))));
    assert_eq!(app.profile_editors.dirty_count(), 1);

    let _ = app.update(ssh(ShellMessage::Edit(FormEdit::Form(
        session_editor::Message::ManageCredentials,
    ))));

    assert_eq!(credentials_windows(&app).len(), 1);
    assert!(app.session_lock.is_manager_open());
    assert!(app.profile_editors.is_open());
    assert_eq!(app.profile_editors.dirty_count(), 1, "the edits stay");
    assert!(!app.profile_editors.take_credential_request());
}

#[test]
fn locking_the_vault_closes_the_credentials_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    let _ = manage(&mut app);
    let window = credentials_windows(&app)[0];
    assert!(!closing(&app, window));

    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));

    assert!(!app.session_lock.is_manager_open());
    assert!(closing(&app, window));
    assert_eq!(app.credentials_window(), None);
}

#[test]
fn the_credentials_windows_close_button_asks_before_losing_typed_text() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    let _ = manage(&mut app);
    let window = credentials_windows(&app)[0];
    for message in [
        vault_manager::Message::New,
        vault_manager::Message::Name("typed".to_owned()),
    ] {
        let _ = app.update(Message::VaultManager(message));
    }

    title_bar_close(&mut app, window);
    assert!(!closing(&app, window), "the question comes first");
    assert!(app.session_lock.is_manager_open());

    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::CloseRequested,
    ));
    assert!(!closing(&app, window), "the OS close button asks too");

    let _ = app.update(Message::VaultManager(vault_manager::Message::Discard));
    assert!(!app.session_lock.is_manager_open());
    assert!(closing(&app, window), "discarding closes the window");
}

#[test]
fn the_credentials_windows_close_button_closes_it_when_nothing_is_typed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    let _ = manage(&mut app);
    let window = credentials_windows(&app)[0];

    title_bar_close(&mut app, window);

    assert!(!app.session_lock.is_manager_open());
    assert!(closing(&app, window));
}

#[test]
fn a_credentials_window_the_os_closed_takes_the_manager_state_with_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    let _ = manage(&mut app);
    let _ = app.update(Message::VaultManager(vault_manager::Message::New));
    let window = credentials_windows(&app)[0];

    close_window(&mut app, window);

    assert!(credentials_windows(&app).is_empty());
    assert!(!app.session_lock.is_manager_open(), "typed text is gone");
    let _ = manage(&mut app);
    assert_eq!(credentials_windows(&app).len(), 1, "a fresh window opens");
    assert!(app.session_lock.is_manager_open());
}

#[test]
fn the_credentials_window_reopens_at_the_size_it_closed_with() {
    use iced::Size;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    let request = |app: &App| {
        app.windows
            .child_request(ChildKind::Credentials)
            .settings()
            .clone()
    };
    let _ = manage(&mut app);
    let window = credentials_windows(&app)[0];
    let opened = request(&app);
    assert_eq!(opened.size, ChildKind::Credentials.default_size());
    assert_eq!(opened.min_size, Some(ChildKind::Credentials.min_size()));
    open_and_resize(&mut app, window, None, opened.size, Size::new(900.0, 700.0));

    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
    close_window(&mut app, window);

    assert_eq!(request(&app).size, Size::new(900.0, 700.0));
    assert_eq!(
        app.windows
            .child_request(ChildKind::Settings)
            .settings()
            .size,
        ChildKind::Settings.default_size(),
        "another kind keeps its own size"
    );
}

#[test]
fn manage_credentials_on_a_locked_vault_asks_to_unlock_before_any_window_opens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    app.session_lock.lock();
    let _ = manage(&mut app);
    assert!(
        credentials_windows(&app).is_empty(),
        "locked: the unlock dialog first"
    );
    assert!(app.session_lock.is_dialog_open());
}
