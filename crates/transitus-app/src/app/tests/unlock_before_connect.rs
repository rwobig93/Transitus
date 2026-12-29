use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, ProtocolConfig, RdpDisplayOverrides, RdpSecurity, RdpSessionConfig, Session,
    TerminalSettings, VncDisplaySettings, VncSessionConfig,
};
use transitus_core::storage::TypedStore;
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use super::*;
use crate::rdp_session::{RdpKey, prompt};
use crate::session::test_support::ClosedPort;
use crate::vnc::VncKey;
use crate::widgets::remote_display::RemoteDisplay;
use crate::workspace::Content;

mod reconnect_matrix;
mod unattended_connect;

const MASTER: &str = "master password";

fn kek() -> MasterPasswordKek {
    MasterPasswordKek::for_tests(Secret::new(MASTER.to_owned())).expect("kek")
}

/// An app over a locked vault holding the password of "alice", with the sessions saved
/// in `dir`.
fn app_with_locked_vault(dir: &tempfile::TempDir) -> (App, CredentialRef) {
    let mut app = app_in(dir, LockedFields::default());
    let vault_dir = dir.path().join("vault");
    let mut vault = Vault::create(&vault_dir, &kek()).expect("create vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("hunter2".to_owned())));
    vault.put_entry(&entry).expect("put");
    vault
        .set_username(entry.id, Some("alice"))
        .expect("username");
    vault.lock();
    app.session_lock = SessionLock::new(Some(vault));
    app.session_lock.set_dirs(
        dir.path(),
        dir.path(),
        dir.path().join("scripts"),
        vault_dir,
    );
    app.sessions.set_data_dir(dir.path());
    app.rdp
        .open_system(dir.path(), app.session_lock.vault_slot(), false);
    (app, entry.id)
}

fn save_session(dir: &Path, protocol: ProtocolConfig) -> SessionId {
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "remote".into(),
        folder: None,
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    TypedStore::<Session>::open(dir, 5)
        .expect("store")
        .save(&session)
        .expect("save");
    session.id
}

fn rdp_session(dir: &Path, credential: CredentialRef) -> SessionId {
    save_session(
        dir,
        ProtocolConfig::Rdp(RdpSessionConfig {
            host: "win.example".into(),
            port: Some(3389),
            display: RdpDisplayOverrides::default(),
            credential: Some(credential.into()),
            proxy: None,
            security: Some(RdpSecurity::Nla),
            connect_timeout_secs: None,
            connect_attempts: Some(3),
            channels: Default::default(),
            action_bar: None,
            action_bar_position: None,
            gateway: None,
        }),
    )
}

fn vnc_session(dir: &Path, credential: CredentialRef, port: u16) -> SessionId {
    save_session(
        dir,
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(port),
            display: VncDisplaySettings::default().into(),
            credential: Some(credential.into()),
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    )
}

fn blank_display() -> Content {
    Content::RemoteDisplay(Box::new(RemoteDisplay::blank()))
}

fn vnc_placeholder() -> Content {
    Content::Placeholder {
        kind: crate::vnc::tab::KIND.into(),
    }
}

/// The layout an earlier run left, holding tabs with these keys.
fn save_layout(dir: &tempfile::TempDir, tabs: Vec<(String, Content)>) {
    let mut earlier = app_in(dir, LockedFields::default());
    earlier.windows.load_persisted(dir.path());
    for (key, content) in tabs {
        let _ = earlier.windows.open_session("remote", Some(key), content);
    }
}

/// Accepts the saved layout in `dir`, as the restore button does.
fn restore_layout(app: &mut App, dir: &Path) {
    app.windows.load_persisted(dir);
    let main = app.windows.main_window();
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        workspace::Message::RestoreAccepted,
    )));
}

fn tab_of(app: &App, key: &str) -> TabId {
    app.windows
        .workspace(app.windows.main_window())
        .expect("main workspace")
        .tabs()
        .find(|tab| tab.session() == Some(key))
        .map(workspace::Tab::id)
        .expect("the restored tab")
}

fn is_placeholder(app: &App, tab: TabId) -> bool {
    matches!(
        app.find_tab(tab).expect("tab").content(),
        Content::Placeholder { .. }
    )
}

fn skip(app: &mut App) {
    let _ = app.update(Message::VaultUnlock(vault_unlock::Message::Skip));
}

fn cancel_account(app: &mut App) {
    let _ = app.update(Message::Rdp(rdp_session::Message::Prompt(
        prompt::Message::Cancel,
    )));
}

/// Unlocks the vault and reports the finished attempt to the open dialog.
fn unlock(app: &mut App) {
    app.session_lock
        .vault()
        .expect("vault")
        .lock()
        .expect("lock")
        .unlock(&kek())
        .expect("unlock");
    let _ = app.update(Message::VaultUnlock(vault_unlock::Message::Finished(
        Ok(()),
    )));
}

#[test]
fn a_restored_rdp_tab_asks_to_unlock_before_its_account_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, credential) = app_with_locked_vault(&dir);
    let key = RdpKey::Saved(rdp_session(dir.path(), credential)).to_string();
    save_layout(&dir, vec![(key.clone(), blank_display())]);

    restore_layout(&mut app, dir.path());
    assert!(app.session_lock.is_dialog_open(), "the unlock dialog first");
    assert!(!app.rdp.has_prompt(), "no account dialog behind it");

    skip(&mut app);
    assert!(!app.session_lock.is_dialog_open());
    assert!(app.rdp.has_prompt(), "Skip asks for the password as before");
}

#[test]
fn unlocking_for_a_restored_rdp_tab_connects_it_with_the_stored_credential() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, credential) = app_with_locked_vault(&dir);
    let key = RdpKey::Saved(rdp_session(dir.path(), credential)).to_string();
    save_layout(&dir, vec![(key, blank_display())]);

    restore_layout(&mut app, dir.path());
    assert!(app.session_lock.is_dialog_open());
    unlock(&mut app);

    assert!(!app.session_lock.is_dialog_open());
    assert!(
        !app.rdp.has_prompt(),
        "the credential answers what the dialog would ask"
    );
}

#[test]
fn a_reconnect_or_retry_of_an_rdp_tab_asks_to_unlock_before_the_account_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, credential) = app_with_locked_vault(&dir);
    let key = RdpKey::Saved(rdp_session(dir.path(), credential)).to_string();
    save_layout(&dir, vec![(key.clone(), blank_display())]);
    restore_layout(&mut app, dir.path());
    skip(&mut app);
    cancel_account(&mut app);
    let tab = tab_of(&app, &key);
    assert!(!app.rdp.has_prompt() && !app.session_lock.is_dialog_open());

    let _ = app.tab_action(tab, TabAction::Reconnect);
    assert!(app.session_lock.is_dialog_open(), "Reconnect unlocks first");
    assert!(!app.rdp.has_prompt());
    skip(&mut app);
    assert!(app.rdp.has_prompt(), "Skip goes on to the password prompt");
    cancel_account(&mut app);

    let _ = app.update(Message::Rdp(rdp_session::Message::Tab(
        tab,
        RdpTabAction::Retry,
    )));
    assert!(app.session_lock.is_dialog_open(), "Retry unlocks first");
    assert!(!app.rdp.has_prompt());
    skip(&mut app);
    assert!(app.rdp.has_prompt());
    cancel_account(&mut app);

    let _ = app.tab_action(tab, TabAction::Reconnect);
    unlock(&mut app);
    assert!(!app.rdp.has_prompt(), "unlocked: the credential connects");
    let _ = app.tab_action(tab, TabAction::Reconnect);
    assert!(
        !app.session_lock.is_dialog_open(),
        "an unlocked vault does not ask"
    );
}

#[test]
fn a_quick_rdp_tab_reconnects_without_the_unlock_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, _) = app_with_locked_vault(&dir);
    let key = RdpKey::Quick {
        host: "win.example".into(),
        port: 3389,
        username: None,
    }
    .to_string();
    save_layout(&dir, vec![(key.clone(), blank_display())]);

    restore_layout(&mut app, dir.path());
    assert!(!app.session_lock.is_dialog_open(), "nothing stored to read");
    assert!(app.rdp.has_prompt());
    cancel_account(&mut app);

    let tab = tab_of(&app, &key);
    let _ = app.tab_action(tab, TabAction::Reconnect);
    assert!(!app.session_lock.is_dialog_open());
    assert!(app.rdp.has_prompt());
}

fn one_time_rdp(app: &mut App, session: SessionId, credential: Option<CredentialRef>) {
    let _ = app.unlock_or_session_tree_action(session_tree::Action::OneTimeConnect {
        session,
        protocol: transitus_core::model::ProfileProtocol::Rdp,
        credential: credential.map(crate::session::prompt::EnteredCredential::Saved),
    });
}

#[test]
fn a_one_time_rdp_connect_with_a_vault_credential_asks_to_unlock_first_and_signs_in_with_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, credential) = app_with_locked_vault(&dir);
    // The session's own credential is not in the vault: only the chosen one answers.
    let session = rdp_session(dir.path(), CredentialRef::random());

    one_time_rdp(&mut app, session, Some(credential));
    assert!(app.session_lock.is_dialog_open(), "the unlock dialog first");
    assert!(!app.rdp.has_prompt(), "no account dialog behind it");
    unlock(&mut app);
    assert!(!app.session_lock.is_dialog_open());
    assert!(
        !app.rdp.has_prompt(),
        "the chosen credential answers what the dialog would ask"
    );

    one_time_rdp(&mut app, session, None);
    assert!(
        app.rdp.has_prompt(),
        "without a choice the session's own credential signs in, and the vault lacks it"
    );
}

#[test]
fn a_one_time_rdp_connect_skipping_the_unlock_asks_for_the_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, credential) = app_with_locked_vault(&dir);
    let session = rdp_session(dir.path(), credential);

    one_time_rdp(&mut app, session, None);
    assert!(
        app.session_lock.is_dialog_open(),
        "the session's own vault credential unlocks first too"
    );
    skip(&mut app);
    assert!(app.rdp.has_prompt(), "Skip asks for the password as before");
}

#[test]
fn a_one_time_rdp_connect_with_a_typed_password_needs_neither_the_vault_nor_the_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, credential) = app_with_locked_vault(&dir);
    let session = rdp_session(dir.path(), credential);

    let _ = app.unlock_or_session_tree_action(session_tree::Action::OneTimeConnect {
        session,
        protocol: transitus_core::model::ProfileProtocol::Rdp,
        credential: Some(crate::session::prompt::EnteredCredential::Password {
            username: "root".into(),
            password: zeroize::Zeroizing::new("typed".into()),
        }),
    });
    assert!(
        !app.session_lock.is_dialog_open(),
        "the typed password replaces the vault's"
    );
    assert!(
        !app.rdp.has_prompt(),
        "it answers what the dialog would ask"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_vnc_tab_and_its_reconnect_ask_to_unlock_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let closed = ClosedPort::reserve();
    let (mut app, credential) = app_with_locked_vault(&dir);
    let key = VncKey::Saved(vnc_session(dir.path(), credential, closed.port())).to_string();
    save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);

    restore_layout(&mut app, dir.path());
    let tab = tab_of(&app, &key);
    assert!(app.session_lock.is_dialog_open(), "the unlock dialog first");
    assert!(is_placeholder(&app, tab), "not connected yet");

    skip(&mut app);
    assert!(!is_placeholder(&app, tab), "Skip connects the tab");

    let _ = app.vnc_connection_action(tab, TabAction::Reconnect);
    assert!(app.session_lock.is_dialog_open(), "Reconnect unlocks first");
    skip(&mut app);
    assert!(!app.session_lock.is_dialog_open());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connecting_vnc_tab_offers_disconnect_to_the_menu_and_chord_but_not_on_its_bar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let closed = ClosedPort::reserve();
    let (mut app, credential) = app_with_locked_vault(&dir);
    let key = VncKey::Saved(vnc_session(dir.path(), credential, closed.port())).to_string();
    save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
    restore_layout(&mut app, dir.path());
    let tab = tab_of(&app, &key);
    skip(&mut app);
    let main = app.windows.main_window();

    assert!(
        app.tab_menu_state(tab).enabled(TabAction::Disconnect),
        "the tab menu and Ctrl+Shift+D can end the connection"
    );
    assert!(
        app.status_bar_message(tab, BarAction::Disconnect).is_none(),
        "the VNC tab has no status bar action to route"
    );
    let shown = crate::credential_origin::probe::texts(app.view(main));
    assert!(
        !shown.contains(&strings::TAB_MENU_DISCONNECT.to_owned()),
        "no Disconnect button on the bar or in the status bar: {shown:?}"
    );
    let _ = app.update(Message::Chrome(Some(main), Chord::Disconnect));
    assert!(app.find_tab(tab).is_some(), "the tab stays");
}

/// The running connection number of VNC tab `tab`.
fn vnc_generation(app: &mut App, tab: TabId) -> u64 {
    let (_, vnc) = app
        .windows
        .display_tab_mut::<VncTab>(tab)
        .expect("a VNC tab");
    (0..16).find(|n| vnc.is_current(*n)).expect("a generation")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bar_reconnect_of_a_vnc_tab_unlocks_first_and_connects_after_the_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let closed = ClosedPort::reserve();
    let (mut app, credential) = app_with_locked_vault(&dir);
    let key = VncKey::Saved(vnc_session(dir.path(), credential, closed.port())).to_string();
    save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
    restore_layout(&mut app, dir.path());
    let tab = tab_of(&app, &key);
    skip(&mut app);
    let first = vnc_generation(&mut app, tab);

    let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
    assert!(app.session_lock.is_dialog_open(), "the bar unlocks first");
    assert_eq!(vnc_generation(&mut app, tab), first, "not connected yet");

    unlock(&mut app);
    assert!(!app.session_lock.is_dialog_open());
    assert_eq!(vnc_generation(&mut app, tab), first + 1, "connected after");

    let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
    assert!(
        !app.session_lock.is_dialog_open(),
        "an unlocked vault does not ask"
    );
    assert_eq!(vnc_generation(&mut app, tab), first + 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_typed_for_a_vnc_tab_does_not_stop_its_reconnect_asking_to_unlock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let closed = ClosedPort::reserve();
    let (mut app, credential) = app_with_locked_vault(&dir);
    let key = VncKey::Saved(vnc_session(dir.path(), credential, closed.port())).to_string();
    save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
    restore_layout(&mut app, dir.path());
    let tab = tab_of(&app, &key);
    skip(&mut app);

    let (_, vnc) = app
        .windows
        .display_tab_mut::<VncTab>(tab)
        .expect("a VNC tab");
    vnc.use_login(None, zeroize::Zeroizing::new(b"typed".to_vec()));
    assert!(!app.session_lock.is_dialog_open());

    let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
    assert!(app.session_lock.is_dialog_open(), "Reconnect unlocks first");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bar_reconnect_of_a_quick_vnc_tab_connects_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let closed = ClosedPort::reserve();
    let (mut app, _) = app_with_locked_vault(&dir);
    let key = VncKey::Quick {
        host: "127.0.0.1".into(),
        port: closed.port(),
        username: None,
    }
    .to_string();
    save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
    restore_layout(&mut app, dir.path());
    let tab = tab_of(&app, &key);
    assert!(!app.session_lock.is_dialog_open(), "nothing stored to read");
    let first = vnc_generation(&mut app, tab);

    let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
    assert!(!app.session_lock.is_dialog_open());
    assert_eq!(vnc_generation(&mut app, tab), first + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reconnect_of_a_vnc_tab_a_script_holds_does_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let closed = ClosedPort::reserve();
    let (mut app, _) = app_with_locked_vault(&dir);
    let key = VncKey::Quick {
        host: "127.0.0.1".into(),
        port: closed.port(),
        username: None,
    }
    .to_string();
    save_layout(&dir, vec![(key.clone(), vnc_placeholder())]);
    restore_layout(&mut app, dir.path());
    let tab = tab_of(&app, &key);
    let first = vnc_generation(&mut app, tab);

    hold_tab(&app, tab);
    let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
    assert_eq!(vnc_generation(&mut app, tab), first, "held: no reconnect");

    app.automation
        .holds()
        .release_tab(transitus_script::api::TabId(tab.get()));
    let _ = app.update(Message::Vnc(crate::vnc::Message::Reconnect { tab }));
    assert_eq!(vnc_generation(&mut app, tab), first + 1);
}

#[test]
fn the_unlock_button_of_a_sign_in_prompt_opens_the_unlock_dialog_and_fills_the_prompt() {
    use crate::dialogs::keys::harness::Ui;
    use crate::session::prompt::{EntryMessage, EntryMethod};

    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, credential) = app_with_locked_vault(&dir);
    let session = rdp_session(dir.path(), credential);
    one_time_rdp(&mut app, session, None);
    skip(&mut app);
    let edit = |app: &mut App, message| {
        let _ = app.update(Message::Rdp(rdp_session::Message::Prompt(message)));
    };
    edit(
        &mut app,
        prompt::Message::Entry(EntryMessage::Method(EntryMethod::Saved)),
    );
    let lists = |app: &App| {
        let mut ui = Ui::new(app.view(app.windows.main_window()));
        ui.focus(prompt::INPUT_ID);
        ui.focused().is_some()
    };
    assert!(!lists(&app), "the vault is locked");

    edit(&mut app, prompt::Message::Unlock);
    assert!(app.session_lock.is_dialog_open());
    assert!(app.rdp.has_prompt(), "the prompt waits under it");
    skip(&mut app);
    assert!(!lists(&app), "Skip leaves the vault locked");

    edit(&mut app, prompt::Message::Unlock);
    unlock(&mut app);
    assert!(!app.session_lock.is_dialog_open());
    assert!(lists(&app), "the credentials to choose from");

    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
    assert!(!lists(&app), "a lock takes them away again");
}

#[test]
fn a_lock_asked_for_during_the_unlock_of_a_prompt_keeps_the_vault_and_the_list_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, credential) = app_with_locked_vault(&dir);
    let session = rdp_session(dir.path(), credential);
    one_time_rdp(&mut app, session, None);
    skip(&mut app);
    let _ = app.update(Message::Rdp(rdp_session::Message::Prompt(
        prompt::Message::Unlock,
    )));
    let _ = app.update(Message::VaultUnlock(vault_unlock::Message::Input(
        MASTER.into(),
    )));
    let _ = app.update(Message::VaultUnlock(vault_unlock::Message::Unlock));
    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));

    let _ = app.update(Message::VaultUnlock(vault_unlock::Message::Finished(
        Ok(()),
    )));

    assert_eq!(
        app.session_lock.state(),
        session_lock::VaultState::Locked,
        "the lock wins"
    );
    assert!(matches!(
        app.saved_credentials(),
        crate::session::prompt::SavedCredentials::Locked
    ));
    assert!(app.session_lock.is_dialog_open(), "it says why");
}
