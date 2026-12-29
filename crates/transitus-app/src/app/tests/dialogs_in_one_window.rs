use super::*;

/// Whether `window` draws a dialog with one of the controls `ids` (the first control of the
/// dialog takes focus when it is asked to).
fn shows_dialog(app: &App, window: window::Id, ids: &[&'static str]) -> bool {
    let mut ui = crate::dialogs::keys::harness::Ui::new(app.view(window));
    ids.iter().any(|id| {
        ui.focus(*id);
        ui.focused().is_some()
    })
}

const PROMPT_IDS: [&str; 1] = [crate::session::prompt::PROMPT_INPUT_ID];
const UNLOCK_IDS: [&str; 3] = [
    vault_unlock::PASSWORD_ID,
    vault_unlock::UNLOCK_ID,
    vault_unlock::SKIP_ID,
];

/// Switches to Session list mode and connects an SSH session to each of `hosts`, each in a
/// window of its own; the connections stay in `Connecting`.
pub(super) fn session_windows(app: &mut App, hosts: [&str; 2]) -> [(TabId, window::Id); 2] {
    pick_mode(app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    hosts.map(|host| {
        let before: Vec<_> = app.sessions.tabs().collect();
        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Ssh,
                username: Some("alice".into()),
                host: host.into(),
                port: 22,
                port_typed: true,
            },
        ));
        let tab = app
            .sessions
            .tabs()
            .find(|tab| !before.contains(tab))
            .expect("a session tab opened");
        (tab, app.windows.find_tab(tab).expect("its window"))
    })
}

/// Puts a trusted-X11 question for `host` in the sessions' prompt queue, asked through a bare
/// hub: no tab is named, so the host stands in.
async fn ask_trusted_x11(app: &mut App, host: &str) -> tokio::task::JoinHandle<bool> {
    let (hub, rx) = crate::session::prompt::PromptHub::new();
    ask_trusted_x11_through(app, host, std::sync::Arc::new(hub), rx).await
}

/// [`ask_trusted_x11`] asked through `prompter`, whose hub sends its event to `rx`.
async fn ask_trusted_x11_through(
    app: &mut App,
    host: &str,
    prompter: std::sync::Arc<dyn transitus_ssh::prompt::AuthPrompter>,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<crate::session::prompt::HubEvent>,
) -> tokio::task::JoinHandle<bool> {
    use transitus_ssh::prompt::TrustedX11Request;

    let request = TrustedX11Request {
        host: host.into(),
        port: 22,
        warning: "trusted",
    };
    let asking = tokio::spawn(async move { prompter.confirm_trusted_x11(&request).await });
    let event = crate::session::test_support::bounded(rx.recv())
        .await
        .expect("the question");
    let _ = app.update(Message::Session(session::Message::Hub(event)));
    asking
}

/// Asks for the username of a quick SSH connect into `tab`, as a restored tab does when the
/// model has no name for it.
fn ask_username_for(app: &mut App, tab: TabId, host: &str) {
    let spec = crate::session::spec::ConnectSpec::quick(
        &session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Ssh,
            username: None,
            host: host.into(),
            port: 22,
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &app.settings.effective().proxy,
    )
    .expect("spec");
    let _ = app.sessions.connect_spec(
        spec,
        Some(tab),
        app.settings.effective(),
        app.settings.locked(),
        &mut app.windows,
    );
}

pub(super) fn focus_window(app: &mut App, window: window::Id) {
    let _ = app.update(Message::Windows(window_modes::Message::Window(
        windows::Message::Event(window, window::Event::Focused),
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_is_drawn_in_the_window_of_the_tab_that_asked_and_nowhere_else() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
    assert!(alpha != bravo && alpha != main && bravo != main);
    let tab_in = |app: &App, window| {
        let mut ui = crate::dialogs::keys::harness::Ui::new(app.view(window));
        ui.tab();
        ui.focused_position().is_some()
    };
    assert!(tab_in(&app, main), "Tab reaches the main window's widgets");

    let asking = ask_trusted_x11(&mut app, "bravo").await;

    assert!(app.modal_open());
    assert!(shows_dialog(&app, bravo, &PROMPT_IDS), "the asking window");
    assert!(!shows_dialog(&app, alpha, &PROMPT_IDS), "another session");
    assert!(!shows_dialog(&app, main, &PROMPT_IDS), "the main window");
    assert!(app.modal_in(bravo) && !app.modal_in(alpha) && !app.modal_in(main));
    assert!(
        !tab_in(&app, main) && !tab_in(&app, alpha),
        "Tab does not leave the dialog for another window"
    );
    assert_eq!(
        app.chrome_subscription().units(),
        1,
        "shortcuts stay on in the main window"
    );
    assert!(
        app.route_chord(bravo, Chord::Settings).units() == 0,
        "a chord in the window with the dialog is dropped"
    );

    let _ = app.update(Message::Session(session::Message::Prompt(
        session::prompt::Message::TrustedX11(false),
    )));
    assert!(
        !crate::session::test_support::bounded(asking)
            .await
            .expect("answered")
    );
    assert!(!app.modal_open());
    for window in [main, alpha, bravo] {
        assert!(!shows_dialog(&app, window, &PROMPT_IDS));
        assert!(!app.modal_in(window));
    }
}

/// A script's question is a dialog in the window of the tab it names, modal like the connect
/// questions: the terminal behind it gets no keys, and answering it closes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_question_is_a_dialog_in_the_window_of_its_tab_and_takes_the_keyboard() {
    use transitus_script::api::{CallOrigin, ConfirmRequest, UiAnswer, UiPrompt};

    const SCRIPT_IDS: [&str; 1] = [crate::automation::prompt::FOCUS_ID];
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(_, alpha), (bravo_tab, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
    let _ = app.update(Message::SystemThemeMode(Mode::None));
    assert!(!app.modal_open());
    assert!(!app.modal_in(bravo));

    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let call = automation::HostCall::Ui(Box::new(automation::UiCall {
        id: 1,
        origin: CallOrigin::new("deploy.lua", true),
        prompt: UiPrompt::Confirm(ConfirmRequest {
            tab: Some(transitus_script::api::TabId(bravo_tab.get())),
            ..ConfirmRequest::default()
        }),
        reply: crate::vnc::Reply::new(tx),
    }));
    let _ = app.update(Message::Automation(automation::Message::Event(
        automation::Event::Host(call),
    )));

    assert!(app.modal_open());
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
    assert!(app.modal_in(bravo), "the window of the tab it names");
    assert!(shows_dialog(&app, bravo, &SCRIPT_IDS));
    for other in [main, alpha] {
        assert!(!app.modal_in(other));
        assert!(!shows_dialog(&app, other, &SCRIPT_IDS));
    }
    assert!(
        app.windows
            .workspace(bravo)
            .is_some_and(|workspace| !workspace.has_keyboard_focus()),
        "the terminal behind the dialog gets no keys"
    );

    let _ = app.update(Message::Automation(automation::Message::Prompt(
        crate::automation::prompt::Message::Cancel,
    )));
    assert_eq!(
        rx.try_recv().expect("answered").expect("an answer"),
        UiAnswer::Dismissed
    );
    assert!(!app.modal_open());
    for window in [main, alpha, bravo] {
        assert!(!app.modal_in(window));
        assert!(!shows_dialog(&app, window, &SCRIPT_IDS));
    }
}

/// The VNC questions are dialogs like the SSH and RDP ones: drawn in the asking tab's window
/// only, modal (the display gets no keys), and the tab's clock waits meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vnc_question_is_a_dialog_in_the_window_of_its_tab_and_takes_the_keyboard() {
    use transitus_rfb::security::{Fingerprint, IdentityKind, PresentedIdentity, TrustDecision};

    const VNC_IDS: [&str; 1] = [crate::vnc::prompt::INPUT_ID];
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
    let closed = crate::session::test_support::ClosedPort::reserve();
    let _ = app.session_tree_action(session_tree::Action::QuickConnect(
        session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Vnc,
            username: None,
            host: "127.0.0.1".into(),
            port: closed.port(),
            port_typed: true,
        },
    ));
    let tab = app
        .windows
        .workspaces()
        .flat_map(|(_, workspace)| workspace.tabs())
        .find(|tab| tab.kind() == crate::vnc::tab::KIND)
        .map(workspace::Tab::id)
        .expect("the VNC tab");
    let window = app.windows.find_tab(tab).expect("its window");
    let others: Vec<_> = [main, alpha, bravo]
        .into_iter()
        .filter(|other| *other != window)
        .collect();
    let _ = app.update(Message::SystemThemeMode(Mode::None));
    assert!(!app.modal_open());
    assert!(!app.modal_in(window));

    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let identity = PresentedIdentity {
        host: "127.0.0.1".into(),
        port: closed.port(),
        kind: IdentityKind::TlsCertificate,
        fingerprint: Fingerprint::of(b"cert"),
        display_fingerprint: Fingerprint::of(b"cert").to_string(),
        chain_error: None,
    };
    let _ = app.update(Message::Vnc(crate::vnc::Message::Identity {
        tab,
        generation: 1,
        identity: Box::new(identity),
        previous: None,
        reply: crate::vnc::Reply::new(tx),
    }));

    assert!(app.modal_open());
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
    assert!(app.modal_in(window), "the asking tab's window");
    assert!(shows_dialog(&app, window, &VNC_IDS));
    for other in &others {
        assert!(!app.modal_in(*other));
        assert!(!shows_dialog(&app, *other, &VNC_IDS));
    }
    assert!(
        app.windows
            .workspace(window)
            .is_some_and(|workspace| !workspace.has_keyboard_focus()),
        "the display behind the dialog gets no keys"
    );
    let (_, vnc) = app
        .windows
        .display_tab_mut::<VncTab>(tab)
        .expect("the VNC tab");
    assert!(vnc.is_asking(), "its connect clock waits");

    let _ = app.update(Message::Vnc(crate::vnc::Message::Prompt(
        crate::vnc::prompt::Message::Trust(TrustDecision::Reject),
    )));
    assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));
    assert!(!app.modal_open());
    for window in [main, alpha, bravo, window] {
        assert!(!app.modal_in(window));
        assert!(!shows_dialog(&app, window, &VNC_IDS));
    }
    let (_, vnc) = app
        .windows
        .display_tab_mut::<VncTab>(tab)
        .expect("the VNC tab");
    assert!(!vnc.is_asking());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_tabs_username_prompt_is_drawn_in_that_tabs_window_and_connects_into_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(_, alpha), (tab, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
    let tabs: Vec<_> = app.sessions.tabs().collect();
    for window in [bravo, main, alpha] {
        focus_window(&mut app, window);
    }

    ask_username_for(&mut app, tab, "restored");

    assert!(app.modal_open());
    assert!(shows_dialog(&app, bravo, &PROMPT_IDS), "the tab's window");
    assert!(
        !shows_dialog(&app, alpha, &PROMPT_IDS),
        "the window used last"
    );
    assert!(!shows_dialog(&app, main, &PROMPT_IDS), "the main window");
    assert!(app.modal_in(bravo) && !app.modal_in(alpha) && !app.modal_in(main));

    for message in [
        session::prompt::Message::Input(0, "carol".into()),
        session::prompt::Message::Submit,
    ] {
        let _ = app.update(Message::Session(session::Message::Prompt(message)));
    }

    assert!(!app.modal_open());
    for window in [main, alpha, bravo] {
        assert!(!shows_dialog(&app, window, &PROMPT_IDS));
        assert!(!app.modal_in(window));
    }
    assert_eq!(app.windows.find_tab(tab), Some(bravo), "the same window");
    assert_eq!(app.sessions.tabs().collect::<Vec<_>>(), tabs, "no new tab");
    assert_eq!(
        app.sessions
            .spec(tab)
            .and_then(crate::session::spec::ConnectSpec::username),
        Some("carol"),
        "the answer connects the asking tab"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_prompt_no_tab_connects_for_is_drawn_in_the_window_used_last() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);

    for last in [alpha, bravo, main] {
        focus_window(&mut app, last);
        let asking = ask_trusted_x11(&mut app, "nowhere").await;

        for window in [main, alpha, bravo] {
            assert_eq!(
                shows_dialog(&app, window, &PROMPT_IDS),
                window == last,
                "drawn in the window used last only"
            );
            assert_eq!(app.modal_in(window), window == last);
        }
        let _ = app.update(Message::Session(session::Message::Prompt(
            session::prompt::Message::TrustedX11(false),
        )));
        assert!(
            !crate::session::test_support::bounded(asking)
                .await
                .expect("answered")
        );
        assert!(!app.modal_open());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_stamped_with_a_tab_beats_another_window_with_the_same_host() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(_, alpha), (tab, bravo)] = session_windows(&mut app, ["shared", "shared"]);
    focus_window(&mut app, alpha);
    let (hub, rx) = crate::session::prompt::PromptHub::new();
    let prompter = std::sync::Arc::new(crate::session::prompt::TabPrompter::new(
        tab,
        std::sync::Arc::new(hub),
    ));

    let asking = ask_trusted_x11_through(&mut app, "shared", prompter, rx).await;

    assert!(shows_dialog(&app, bravo, &PROMPT_IDS), "the stamped tab");
    assert!(
        !shows_dialog(&app, alpha, &PROMPT_IDS),
        "same host, used last"
    );
    assert!(!shows_dialog(&app, main, &PROMPT_IDS));
    assert!(app.modal_in(bravo) && !app.modal_in(alpha) && !app.modal_in(main));
    let _ = app.update(Message::Session(session::Message::Prompt(
        session::prompt::Message::TrustedX11(false),
    )));
    assert!(
        !crate::session::test_support::bounded(asking)
            .await
            .expect("answered")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notice_goes_to_the_window_used_last_and_the_unlock_follows_the_same_rule() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
    for window in [alpha, bravo, main, alpha] {
        focus_window(&mut app, window);
    }

    app.sessions.notify("careful".into());

    assert!(shows_dialog(&app, alpha, &PROMPT_IDS));
    assert!(!shows_dialog(&app, bravo, &PROMPT_IDS));
    assert!(!shows_dialog(&app, main, &PROMPT_IDS));
    let _ = app.update(Message::Session(session::Message::Prompt(
        session::prompt::Message::Dismiss,
    )));
    assert!(!app.modal_open());

    // The vault unlock, with the main window behind a focused session window.
    give_locked_vault(&mut app, &dir);
    focus_window(&mut app, bravo);
    let _ = manage(&mut app);

    assert!(app.session_lock.is_dialog_open());
    assert!(shows_dialog(&app, bravo, &UNLOCK_IDS));
    assert!(!shows_dialog(&app, alpha, &UNLOCK_IDS));
    assert!(!shows_dialog(&app, main, &UNLOCK_IDS));
}

/// Gives `app` a locked vault that opens with a master password.
fn give_locked_vault(app: &mut App, dir: &tempfile::TempDir) {
    let kek = transitus_vault::MasterPasswordKek::for_tests(transitus_core::logging::Secret::new(
        "master password".to_owned(),
    ))
    .expect("kek");
    let vault_dir = dir.path().join("vault");
    app.session_lock = SessionLock::new(Some(
        transitus_vault::Vault::create(&vault_dir, &kek).expect("vault"),
    ));
    app.session_lock.set_dirs(
        dir.path(),
        dir.path(),
        dir.path().join("scripts"),
        vault_dir,
    );
    app.session_lock.lock();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlocking_from_a_prompt_in_a_session_window_opens_over_it_and_takes_the_keyboard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(_, alpha), (_, bravo)] = session_windows(&mut app, ["alpha", "bravo"]);
    give_locked_vault(&mut app, &dir);
    let _asking = ask_trusted_x11(&mut app, "bravo").await;
    assert!(shows_dialog(&app, bravo, &PROMPT_IDS));
    focus_window(&mut app, bravo);

    for unlock in [
        Message::Session(session::Message::Prompt(session::prompt::Message::Unlock)),
        Message::Vnc(crate::vnc::Message::Prompt(
            crate::vnc::prompt::Message::Unlock,
        )),
    ] {
        let _ = app.update(unlock);
        assert!(shows_dialog(&app, bravo, &UNLOCK_IDS));
        assert!(!shows_dialog(&app, alpha, &UNLOCK_IDS));
        assert!(!shows_dialog(&app, main, &UNLOCK_IDS));
        assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
        let _ = app.update(Message::VaultUnlock(vault_unlock::Message::Skip));
        assert!(app.sessions.has_prompt(), "the prompt is still there");
        assert!(shows_dialog(&app, bravo, &PROMPT_IDS));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_central_window_shows_every_dialog_without_session_windows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();

    app.sessions.notify("careful".into());

    assert!(shows_dialog(&app, main, &PROMPT_IDS));
    assert!(app.modal_in(main));
}

#[test]
fn unchecking_the_box_stops_the_question_of_the_pasting_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (tab, received) = main_terminal(&mut app);
    let main = app.windows.main_window();
    app.windows
        .terminal_mut(tab)
        .expect("terminal")
        .paste("one\ntwo");
    settle(&mut app);
    assert!(app.paste_reviews.is_open());
    assert!(app.confirms_multiline_paste(main, tab));

    let _ = app.update(Message::PasteReview(paste_review::Message::AskToggled(
        tab, false,
    )));

    assert!(!app.confirms_multiline_paste(main, tab));
    assert!(app.paste_reviews.is_open(), "this paste is still waiting");
    assert!(received.take().is_empty());

    let _ = app.update(Message::PasteReview(paste_review::Message::Paste(tab)));
    assert_eq!(received.take(), b"one\rtwo".to_vec());
    assert!(!app.paste_reviews.is_open() && !app.modal_open());

    // Later pastes go straight out.
    app.windows
        .terminal_mut(tab)
        .expect("terminal")
        .paste("three\nfour");
    assert_eq!(received.take(), b"three\rfour".to_vec());
}

#[test]
fn the_input_options_of_a_tab_decide_its_paste_review() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (tab, received) = main_terminal(&mut app);
    let main = app.windows.main_window();

    let own = |confirm_multiline_paste| InputConfig {
        confirm_multiline_paste,
        ..InputConfig::default()
    };
    let terminal = app.windows.terminal_mut(tab).expect("terminal");
    terminal.set_input_config(own(true));
    terminal.paste("one\ntwo");
    settle(&mut app);
    assert!(app.confirms_multiline_paste(main, tab), "its own options");
    assert!(app.paste_reviews.is_open(), "the tab asks");
    assert!(received.take().is_empty());

    let _ = app.update(Message::PasteReview(paste_review::Message::Cancel(tab)));
    let terminal = app.windows.terminal_mut(tab).expect("terminal");
    terminal.set_input_config(own(false));
    terminal.paste("three\nfour");
    assert!(!app.paste_reviews.is_open(), "the tab does not ask");
    assert_eq!(received.take(), b"three\rfour".to_vec());
}

#[test]
fn cancelling_and_editing_decide_what_the_terminal_sends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (tab, received) = main_terminal(&mut app);
    let paste = |app: &mut App, text: &str| {
        app.windows.terminal_mut(tab).expect("terminal").paste(text);
        settle(app);
    };

    paste(&mut app, "one\ntwo");
    let _ = app.update(Message::PasteReview(paste_review::Message::Cancel(tab)));
    assert!(received.take().is_empty());
    assert!(!app.paste_reviews.is_open() && !app.modal_open());

    paste(&mut app, "one\ntwo");
    let select_all = text_editor::Action::SelectAll;
    let typed = text_editor::Action::Edit(text_editor::Edit::Paste(std::sync::Arc::new(
        "ls\x1b\n".to_owned(),
    )));
    for action in [select_all, typed] {
        let _ = app.update(Message::PasteReview(paste_review::Message::Edit(
            tab, action,
        )));
    }
    let _ = app.update(Message::PasteReview(paste_review::Message::Paste(tab)));
    assert_eq!(received.take(), b"ls\r".to_vec(), "the edit, sanitised");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_review_for_a_session_that_ended_is_dropped_and_sends_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    app.windows
        .terminal_mut(tab)
        .expect("terminal")
        .paste("one\ntwo");
    settle(&mut app);
    assert!(app.paste_reviews.is_open());

    app.sessions.disconnect(tab);
    settle(&mut app);

    assert!(!app.paste_reviews.is_open() && !app.modal_open());
    let terminal = app.windows.terminal_mut(tab).expect("terminal");
    assert!(terminal.pending_paste().is_none());
}

#[test]
fn closing_the_tab_drops_the_popup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let (tab, _received) = main_terminal(&mut app);
    app.windows
        .terminal_mut(tab)
        .expect("terminal")
        .paste("one\ntwo");
    settle(&mut app);
    assert!(app.modal_open());
    assert!(shows_paste_review(&app, main));

    assert!(
        app.windows
            .workspace_mut(main)
            .expect("workspace")
            .close_tab(tab)
    );
    settle(&mut app);

    assert!(!app.paste_reviews.is_open());
    assert!(!app.modal_open());
    assert!(!shows_paste_review(&app, main));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_button_bar_panel_shows_the_strip_title_of_the_tab_it_follows() {
    use transitus_core::tab_title::{TabTitle, TabTitleMode, TitleContext};

    use crate::session::test_support::RecordingTransport;
    use crate::workspace::TitleRule;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_linked_by(&dir, Box::new(SharedLink(RecordingTransport::new())));
    let target = |app: &App| {
        app.panels
            .host::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
            .expect("the button bar panel")
            .target_title()
            .map(str::to_owned)
    };
    assert_eq!(target(&app), None, "no session tab");

    let first = quick_telnet(&mut app, 23);
    connected(&mut app, first).await;
    let main = app.windows.main_window();
    let rule = TitleRule::new(
        &TabTitle {
            mode: TabTitleMode::Template,
            template: "{user}@{host}".into(),
        },
        &TabTitle::default(),
        TitleContext {
            session: "switch".into(),
            host: Some("core".into()),
            port: Some(23),
            user: Some("ops".into()),
            protocol: "telnet",
            folder: None,
            title: None,
        },
    );
    app.windows
        .workspace_mut(main)
        .expect("workspace")
        .set_tab_title_rule(first, rule);
    let _ = app.after_windows_changed();
    assert_eq!(
        target(&app).as_deref(),
        Some("ops@core"),
        "the strip title, not the session name"
    );

    let second = quick_telnet(&mut app, 2323);
    connected(&mut app, second).await;
    let shown = app
        .windows
        .workspace(main)
        .and_then(|workspace| workspace.tabs().find(|tab| tab.id() == second))
        .map(|tab| tab.label_parts().main.to_owned());
    assert_eq!(target(&app), shown, "the newly active tab");
    assert_ne!(target(&app).as_deref(), Some("ops@core"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_button_bar_press_closes_its_drawer_only_with_close_on_action() {
    use transitus_core::button_bar::{BarExport, ButtonAction, EscapedString};
    use transitus_core::model::{Button, ButtonBar, ButtonBarId};

    use crate::session::test_support::{RecordingTransport, wait_until};

    let dir = tempfile::tempdir().expect("tempdir");
    let transport = RecordingTransport::new();
    let mut app = app_linked_by(&dir, Box::new(SharedLink(transport.clone())));
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let id = ButtonBarPanel::panel_id();
    app.panels
        .host_mut::<ButtonBarPanel>(&id)
        .expect("registered")
        .open(
            dir.path(),
            dir.path(),
            crate::session_lock::VaultSlot::default(),
        );
    let bar = ButtonBar {
        id: ButtonBarId::random(),
        name: "Ops".into(),
        buttons: vec![Button {
            label: "Go".into(),
            action: ButtonAction::SendString(EscapedString::parse("go").expect("parses")),
            hook_args: Default::default(),
            hook_ask: false,
        }],
        schema_version: ButtonBar::SCHEMA_VERSION,
    };
    let export = BarExport::from_bars([&bar]).to_toml().expect("export");
    let _ = app.update(Message::ButtonBar(
        button_bar_panel::Message::ClipboardRead(Some(export)),
    ));
    let _ = app.after_windows_changed();
    let press = |app: &mut App| {
        let _ = app.update(Message::ButtonBar(button_bar_panel::Message::Pressed(0)));
    };

    let _ = app.panels.open_drawer(&id);
    press(&mut app);
    assert_eq!(app.panels.dock().drawer(), Some(&id), "off: stays open");

    let _ = app.update(Message::Panels(panels::Message::ToggleCloseOnAction(
        id.clone(),
    )));
    press(&mut app);
    assert_eq!(app.panels.dock().drawer(), None, "on: the press closes it");
    wait_until(|| transport.written() == b"gogo").await;

    let _ = app.panels.open_drawer(&CommandPanel::panel_id());
    press(&mut app);
    assert_eq!(
        app.panels.dock().drawer(),
        Some(&CommandPanel::panel_id()),
        "a press in the strip leaves another drawer open"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scripts_run_closes_its_drawer_only_with_close_on_action_and_even_when_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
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
    let library = dir
        .path()
        .join(transitus_script::host::ScriptLibrary::DIR_NAME);
    std::fs::write(library.join("plain.lua"), "print('x')\n").expect("script");
    std::fs::write(
        library.join("never.lua"),
        "-- transitus:parameters\n-- ask = \"never\"\n-- [[parameter]]\n\
         -- name = \"folder\"\n-- type = \"string\"\n-- required = true\nprint('x')\n",
    )
    .expect("script");
    std::fs::write(
        library.join("asks.lua"),
        "-- transitus:parameters\n-- [[parameter]]\n-- name = \"folder\"\n\
         -- type = \"string\"\n-- required = true\nprint('x')\n",
    )
    .expect("script");
    let id = ScriptsPanel::panel_id();
    let run = |app: &mut App, name: &str| {
        let _ = app.update(Message::Automation(automation::Message::Panel(
            automation::panel::Message::Run(name.to_owned()),
        )));
    };

    let _ = app.panels.open_drawer(&id);
    run(&mut app, "plain.lua");
    assert_eq!(app.panels.dock().drawer(), Some(&id), "off: stays open");

    let _ = app.update(Message::Panels(panels::Message::ToggleCloseOnAction(
        id.clone(),
    )));
    run(&mut app, "asks.lua");
    assert_eq!(
        app.panels.dock().drawer(),
        Some(&id),
        "a form still asking is not an attempt"
    );
    run(&mut app, "plain.lua");
    assert_eq!(app.panels.dock().drawer(), None, "on: the run closes it");

    let _ = app.panels.open_drawer(&id);
    run(&mut app, "never.lua");
    assert_eq!(app.panels.dock().drawer(), None, "a refused run closes it");
    let notice = app
        .panels
        .host::<ScriptsPanel>(&id)
        .and_then(|panel| panel.notice().map(str::to_owned));
    assert!(notice.is_some_and(|notice| notice.contains("`folder`")));

    let _ = app.panels.open_drawer(&CommandPanel::panel_id());
    run(&mut app, "plain.lua");
    assert_eq!(
        app.panels.dock().drawer(),
        Some(&CommandPanel::panel_id()),
        "a run leaves another drawer open"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_tab_a_script_holds_cancels_the_script() {
    use crate::session::test_support::RecordingTransport;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_linked_by(&dir, Box::new(SharedLink(RecordingTransport::new())));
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
    let library = dir
        .path()
        .join(transitus_script::host::ScriptLibrary::DIR_NAME);
    // The run waits on a host call nobody answers here, so it is still running when the
    // tab closes.
    std::fs::write(
        library.join("wait.lua"),
        "-- transitus:capabilities\n-- api = [\"tabs:read\"]\ntransitus.tabs.list()\n",
    )
    .expect("script");
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let id = ScriptsPanel::panel_id();
    let _ = app.update(Message::Automation(automation::Message::Panel(
        automation::panel::Message::Run("wait.lua".to_owned()),
    )));
    let cancelled = |app: &App| {
        app.panels
            .host::<ScriptsPanel>(&id)
            .and_then(|panel| panel.run(RunId(1)))
            .map(|run| run.cancel.is_cancelled())
    };
    assert_eq!(cancelled(&app), Some(false), "running in the tab");

    let main = app.windows.main_window();
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::CloseTab(tab),
    )));

    assert_eq!(cancelled(&app), Some(false), "the question comes first");
    assert!(app.find_tab(tab).is_some() && app.pending_close.is_some());

    let _ = app.update(Message::CloseConfirm(close_confirm::Answer::Confirmed));

    assert!(app.find_tab(tab).is_none());
    assert_eq!(cancelled(&app), Some(true), "the closed tab cancelled it");
}

/// An app with a connected Telnet tab (writing to the returned transport) and the library
/// script `wait.lua`, whose run waits on a host call nobody answers here until the test ends
/// it ([`run_ended`]).
async fn telnet_with_waiting_script(
    dir: &tempfile::TempDir,
) -> (App, TabId, crate::session::test_support::RecordingTransport) {
    let transport = crate::session::test_support::RecordingTransport::new();
    let mut app = app_linked_by(dir, Box::new(SharedLink(transport.clone())));
    let library = dir
        .path()
        .join(transitus_script::host::ScriptLibrary::DIR_NAME);
    let _ = app.automation.open(
        dir.path(),
        dir.path(),
        &library,
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut app.panels,
    );
    std::fs::write(
        library.join("wait.lua"),
        "-- transitus:capabilities\n-- api = [\"tabs:read\"]\ntransitus.tabs.list()\n",
    )
    .expect("script");
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    (app, tab, transport)
}

fn run_waiting_script(app: &mut App) {
    let _ = app.update(Message::Automation(automation::Message::Panel(
        automation::panel::Message::Run("wait.lua".to_owned()),
    )));
}

fn run_ended(app: &mut App, run: RunId) {
    let _ = app.update(Message::Automation(automation::Message::Event(
        automation::Event::Run(run, automation::RunEvent::Finished { succeeded: true }),
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_run_locks_its_terminal_tab_until_it_ends_while_its_writes_go_out() {
    use crate::session::test_support::wait_until;

    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, tab, transport) = telnet_with_waiting_script(&dir).await;
    let main = app.windows.main_window();
    let type_x = |app: &mut App| {
        let messages = crate::dialogs::keys::harness::Ui::new(app.view(main))
            .send(&[crate::workspace::test_support::typed_x()], None);
        for message in messages {
            let _ = app.update(message);
        }
    };
    let locked = |app: &mut App| {
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .input_locked()
    };
    type_x(&mut app);
    wait_until(|| transport.written().ends_with(b"x")).await;

    run_waiting_script(&mut app);
    assert!(locked(&mut app), "the run holds the tab");
    let before = transport.written().len();
    type_x(&mut app);
    assert!(app.sessions.send(tab, b"api"), "the script's own path");
    wait_until(|| transport.written().ends_with(b"api")).await;
    assert_eq!(
        &transport.written()[before..],
        b"api",
        "the typed key never went out"
    );

    run_ended(&mut app, RunId(1));
    assert!(!locked(&mut app), "the end lets go");
    type_x(&mut app);
    wait_until(|| transport.written().ends_with(b"apix")).await;
}

/// The card over the tab of the waiting run in the main window.
fn shown_hold(app: &App, tab: TabId) -> Option<crate::widgets::script_hold::ScriptHold> {
    app.windows
        .main_workspace()
        .and_then(|workspace| workspace.tabs().find(|open| open.id() == tab))
        .and_then(|open| open.hold().cloned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_on_the_card_asks_the_run_to_stop_and_the_card_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, tab, _transport) = telnet_with_waiting_script(&dir).await;
    run_waiting_script(&mut app);
    assert!(shown_hold(&app, tab).is_some_and(|hold| !hold.cancelling));

    let main = app.windows.main_window();
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::CancelHold(tab),
    )));

    let run = app
        .panels
        .host::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .and_then(|panel| panel.run(RunId(1)))
        .expect("the run");
    assert!(run.cancel_requested && run.cancel.is_cancelled());
    assert!(
        shown_hold(&app, tab).is_some_and(|hold| hold.cancelling),
        "the card shows Cancelling... and the tab stays held until the run ends"
    );
    run_ended(&mut app, RunId(1));
    assert_eq!(shown_hold(&app, tab), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_card_ticks_fast_only_while_its_ring_turns_on_screen() {
    use std::time::Duration;

    let fast = Some(crate::widgets::progress_ring::FRAME);
    let slow = Some(Duration::from_secs(1));
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, tab, _transport) = telnet_with_waiting_script(&dir).await;
    assert_eq!(app.scripts_tick_period(), None, "no run");

    run_waiting_script(&mut app);
    assert_eq!(app.scripts_tick_period(), fast, "a turning ring is shown");
    assert_eq!(app.scripts_tick_subscription().units(), 1);

    let _ = app.update(Message::SystemMotion(SystemMotion::Reduced));
    assert_eq!(
        app.scripts_tick_period(),
        slow,
        "reduced motion: a still ring"
    );
    let _ = app.update(Message::SystemMotion(SystemMotion::Allowed));

    app.panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel")
        .set_progress(
            RunId(1),
            transitus_script::api::RunProgress {
                fraction: Some(0.4),
                message: None,
            },
        );
    let _ = app.update(Message::ScriptsTick);
    assert_eq!(
        app.scripts_tick_period(),
        slow,
        "a filled ring only shows time"
    );

    // Another tab in front of the held one: nothing of the run is on screen.
    let main = app.windows.main_window();
    let _ = app.windows.workspace_mut(main).expect("main").open_content(
        "other",
        None,
        workspace::Content::Placeholder { kind: "x".into() },
    );
    let _ = app.update(Message::ScriptsTick);
    assert!(shown_hold(&app, tab).is_some(), "still held");
    assert_eq!(app.scripts_tick_period(), None, "hidden: no ticks");
    assert_eq!(app.scripts_tick_subscription().units(), 0);

    run_ended(&mut app, RunId(1));
    assert_eq!(app.scripts_tick_period(), None, "the run ended");
}

fn held_bar_sends(app: &App) -> usize {
    app.panels
        .host::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        .expect("the button bar panel")
        .held_sends()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_button_bar_delay_that_ends_under_the_paste_review_writes_once_it_closes() {
    use crate::panels::send_sink::SendSink;
    use crate::session::test_support::{RecordingTransport, wait_until};

    let dir = tempfile::tempdir().expect("tempdir");
    let transport = RecordingTransport::new();
    let mut app = app_linked_by(&dir, Box::new(SharedLink(transport.clone())));
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let session = crate::panels::send_sink::SendTabs::new(&app.windows, &app.sessions)
        .session(tab)
        .expect("a tab that takes sent text");
    let resume = || {
        Message::ButtonBar(button_bar_panel::Message::Resume(
            button_bar_panel::SendPlan::resuming(&session, "a{delay:1s}b", 2),
        ))
    };

    app.windows
        .terminal_mut(tab)
        .expect("terminal")
        .paste("one\ntwo");
    settle(&mut app);
    assert!(app.modal_open());
    let _ = app.update(resume());
    assert_eq!(held_bar_sends(&app), 1);
    // Written after the held send: had that gone out, it would come first.
    assert!(app.sessions.send(tab, b"z"));
    wait_until(|| transport.written() == b"z").await;

    let _ = app.update(Message::PasteReview(paste_review::Message::Cancel(tab)));
    assert!(!app.modal_open());
    assert_eq!(held_bar_sends(&app), 0);
    wait_until(|| transport.written() == b"zb").await;

    let _ = app.update(resume());
    wait_until(|| transport.written() == b"zbb").await;
    assert_eq!(held_bar_sends(&app), 0, "no modal: written at once");
}

#[test]
fn every_modal_reaches_the_button_bar_through_the_update() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_nested_folders(&dir);
    let session = ActiveSession {
        tab: TabId::test(9),
        focus: crate::panels::button_gate::FocusKind::Terminal,
        session: None,
        connected: true,
        context: transitus_core::variables::SessionContext {
            session: "gone".into(),
            host: None,
            port: None,
            user: None,
            now: transitus_core::variables::DateTime::from_unix(0),
        },
    };
    let resume = || {
        Message::ButtonBar(button_bar_panel::Message::Resume(
            button_bar_panel::SendPlan::resuming(&session, "a{delay:1s}b", 2),
        ))
    };

    ask_where_row_1_goes(&mut app);
    settle(&mut app);
    let _ = app.update(resume());
    assert_eq!(held_bar_sends(&app), 1, "the folder picker holds it");
    let _ = app.update(Message::FolderPicker(folder_picker::Message::Cancel));
    assert!(!app.modal_open());
    assert_eq!(held_bar_sends(&app), 0, "released as the picker closes");
}

#[test]
fn the_session_tree_is_docked_left_and_its_messages_reach_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let id = SessionTree::panel_id();
    assert_eq!(app.panels.dock().slot_of(&id), Some(Slot::Left));

    let _ = app.update(Message::SessionTree(session_tree::Message::SearchChanged(
        "core".to_owned(),
    )));

    let tree = app.panels.host::<SessionTree>(&id).expect("registered");
    assert_eq!(tree.search_text(), "core");
}

/// An app whose session tree is open and shown, as after boot.
fn app_with_tree(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    let _ = app.open_session_tree(dir.path());
    let _ = app.panels.sync();
    app
}

/// An app whose session tree holds two folders, the second inside the first.
fn app_with_nested_folders(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    app.panels
        .host_mut::<SessionTree>(&SessionTree::panel_id())
        .expect("registered")
        .open_loaded(dir.path());
    for name in ["Outer", "Inner"] {
        let _ = app.update(Message::SessionTree(session_tree::Message::NewFolder));
        for message in [
            session_tree::Message::RenameChanged(name.into()),
            session_tree::Message::RenameSubmit,
        ] {
            let _ = app.update(Message::SessionTree(message));
        }
    }
    assert_eq!(tree_depths(&app), [0, 1]);
    app
}

fn tree_depths(app: &App) -> Vec<usize> {
    app.panels
        .host::<SessionTree>(&SessionTree::panel_id())
        .expect("registered")
        .row_depths()
}

fn ask_where_row_1_goes(app: &mut App) {
    let request = app
        .panels
        .host::<SessionTree>(&SessionTree::panel_id())
        .and_then(|tree| tree.move_request_for_row(1))
        .expect("a second row");
    let _ = app.session_tree_action(session_tree::Action::ChooseFolder(request));
}

#[test]
fn the_folder_picker_is_a_modal_whose_answer_moves_the_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_nested_folders(&dir);
    assert!(!app.modal_open());

    ask_where_row_1_goes(&mut app);

    assert!(
        app.modal_open(),
        "the picker takes the keyboard like a dialog"
    );
    drop(app.main_view(app.active_theme().terminal_theme()));
    assert_eq!(tree_depths(&app), [0, 1], "asking moves nothing");

    let _ = app.update(Message::FolderPicker(folder_picker::Message::Pick(None)));
    let _ = app.update(Message::FolderPicker(folder_picker::Message::Confirm));

    assert!(!app.modal_open());
    assert_eq!(tree_depths(&app), [0, 0], "moved to the top level");
}

#[test]
fn cancelling_the_folder_picker_moves_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_nested_folders(&dir);
    ask_where_row_1_goes(&mut app);

    let _ = app.update(Message::FolderPicker(folder_picker::Message::Pick(None)));
    let _ = app.update(Message::FolderPicker(folder_picker::Message::Cancel));

    assert!(!app.modal_open());
    assert_eq!(tree_depths(&app), [0, 1]);
}

#[tokio::test]
async fn the_session_tree_hears_modifiers_and_releases_of_the_main_window_only() {
    use crate::workspace::test_support::deliver;

    let dir = tempfile::tempdir().expect("tempdir");
    let app = app_with_tree(&dir);
    let events = [
        iced::Event::Keyboard(iced::keyboard::Event::ModifiersChanged(
            iced::keyboard::Modifiers::SHIFT,
        )),
        iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
            iced::mouse::Button::Left,
        )),
    ];

    let own = deliver(
        app.session_tree_subscription(),
        app.windows.main_window(),
        &events,
    );
    let foreign = deliver(
        app.session_tree_subscription(),
        iced::window::Id::unique(),
        &events,
    );

    assert_eq!(own.len(), 2, "modifiers and release of the main window");
    assert!(foreign.is_empty(), "another window is not the tree's");
}

#[test]
fn the_session_tree_keeps_its_ticker_across_window_mode_switches() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_tree(&dir);
    // Two listeners and the poll timer.
    let ticking = app.session_tree_subscription().units();
    assert_eq!(ticking, 3);

    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    assert_eq!(app.windows.mode(), WindowMode::SessionList);
    let _ = app.panels.sync();
    assert_eq!(app.session_tree_subscription().units(), ticking);

    pick_mode(&mut app, WindowMode::Central);
    let _ = app.panels.sync();
    assert_eq!(app.session_tree_subscription().units(), ticking);
}
