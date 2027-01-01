use super::*;

pub(super) fn warnings_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::SessionWarnings)
        .collect()
}

fn pill_texts(app: &App, window: window::Id) -> Vec<String> {
    let pill = strings::session_warnings_pill(1);
    status_texts(app, window, true)
        .into_iter()
        .filter(|text| text.contains("Warning"))
        .inspect(|text| assert_eq!(*text, pill))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_warnings_shows_one_pill_and_no_warning_text_in_the_bar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    assert!(app.warnings_pill(main).is_none(), "no session, no pill");

    let tab = quick_telnet(&mut app, 23);

    let lines = app.session_warnings_of(tab);
    assert_eq!(lines.len(), 1);
    assert_eq!(pill_texts(&app, main).len(), 1);
    assert!(!status_texts(&app, main, true).contains(&lines[0]));
    assert_eq!(
        strings::session_warnings_pill(1),
        "1 Warning for this session"
    );
    assert_eq!(
        strings::session_warnings_pill(3),
        "3 Warnings for this session"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pill_opens_one_warnings_window_per_tab_that_lists_every_warning() {
    use crate::credential_origin::probe::texts;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);

    let _ = app.update(Message::OpenSessionWarnings(tab));
    let windows = warnings_windows(&app);
    assert_eq!(windows.len(), 1);
    let window = windows[0];
    assert_eq!(
        app.title(window),
        strings::session_warnings_window_title(app.find_tab(tab).expect("tab").title())
    );
    let shown = texts(app.view(window));
    for line in app.session_warnings_of(tab) {
        assert!(shown.contains(&line), "{line}: {shown:?}");
    }
    assert!(!app.modal_open(), "a window, not a modal");

    let _ = app.update(Message::OpenSessionWarnings(tab));
    assert_eq!(
        warnings_windows(&app),
        [window],
        "asking again only focuses it"
    );

    let _ = app.update(Message::SessionWarnings(
        window,
        session_warnings::Message::Close,
    ));
    assert!(closing(&app, window));
    close_window(&mut app, window);
    assert!(warnings_windows(&app).is_empty());
    assert_eq!(
        app.session_warning_windows.tab(window),
        None,
        "its state is dropped"
    );
    let _ = app.update(Message::OpenSessionWarnings(tab));
    assert_eq!(warnings_windows(&app).len(), 1, "a closed one opens again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_closes_the_warnings_window_and_a_tab_without_warnings_opens_none() {
    use crate::dialogs::keys::harness::Ui;
    use iced::keyboard::key::Named;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let (plain, _received) = main_terminal(&mut app);
    let _ = app.update(Message::OpenSessionWarnings(plain));
    assert!(warnings_windows(&app).is_empty(), "nothing to list");

    let tab = quick_telnet(&mut app, 23);
    let _ = app.update(Message::OpenSessionWarnings(tab));
    let window = warnings_windows(&app)[0];
    let mut ui = Ui::new(app.view(window));
    let sent = ui.tap(Named::Escape);
    assert!(matches!(
        sent.as_slice(),
        [Message::SessionWarnings(shown, session_warnings::Message::Close)] if *shown == window
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_tab_closes_its_warnings_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let tab = quick_telnet(&mut app, 23);
    let _ = app.update(Message::OpenSessionWarnings(tab));
    let window = warnings_windows(&app)[0];

    assert!(
        app.windows
            .workspace_mut(main)
            .expect("workspace")
            .close_tab(tab)
    );
    settle(&mut app);

    assert!(closing(&app, window));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_warnings_window_of_a_tab_with_no_warnings_left_is_closed_by_the_next_update() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let (plain, _received) = main_terminal(&mut app);
    let (window, _open) = app.open_child(ChildKind::SessionWarnings);
    app.session_warning_windows.open(window, plain);
    assert!(app.session_warnings_of(plain).is_empty());
    assert!(!closing(&app, window));

    let _ = app.update(Message::ConnectTick);

    assert!(closing(&app, window), "the sync runs in every update");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_tab_and_a_vnc_tab_feed_the_pill_and_the_window() {
    use crate::credential_origin::probe::texts;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let mut files = crate::files::FilesTab::new(
        "alice:22",
        "FTP",
        std::sync::Arc::new(crate::file_browser::OsFs),
        None,
    );
    files.set_warnings(vec!["Plain FTP sends everything unencrypted".to_owned()]);
    let (placement, _) = app.windows.open_session(
        "files",
        None,
        crate::workspace::Content::Files(Box::new(files)),
    );
    assert_eq!(
        app.windows
            .workspace(main)
            .and_then(|w| w.active_tab())
            .map(|t| t.id()),
        Some(placement.tab)
    );

    assert_eq!(
        app.session_warnings_of(placement.tab),
        ["Plain FTP sends everything unencrypted"]
    );
    assert!(
        status_texts(&app, main, true).contains(&strings::session_warnings_pill(1)),
        "a file tab shows the pill"
    );
    let _ = app.update(Message::OpenSessionWarnings(placement.tab));
    let window = warnings_windows(&app)[0];
    assert!(texts(app.view(window)).contains(&"Plain FTP sends everything unencrypted".to_owned()));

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
    let vnc_tab = app
        .windows
        .workspaces()
        .flat_map(|(_, workspace)| workspace.tabs())
        .find(|tab| tab.kind() == crate::vnc::tab::KIND)
        .map(workspace::Tab::id)
        .expect("the VNC tab");
    assert!(
        app.session_warnings_of(vnc_tab).is_empty(),
        "nothing before it connects"
    );
    let (display, vnc) = app
        .windows
        .display_tab_mut::<VncTab>(vnc_tab)
        .expect("the VNC tab");
    let generation = (0..16).find(|n| vnc.is_current(*n)).expect("a generation");
    vnc.negotiated(
        display,
        generation,
        transitus_rfb::security::NegotiatedSecurity::Tight(
            transitus_rfb::security::TightAuth::None,
        ),
    );

    assert_eq!(app.session_warnings_of(vnc_tab).len(), 2);
    let window = app.windows.find_tab(vnc_tab).expect("its window");
    let _ = app.update(Message::OpenSessionWarnings(vnc_tab));
    assert!(
        status_texts(&app, window, true).contains(&strings::session_warnings_pill(2)),
        "unencrypted plus the tunnel hint"
    );

    vnc_tab_negotiates_tls(&mut app, vnc_tab, generation);
    assert!(
        app.session_warnings_of(vnc_tab).is_empty(),
        "a TLS session has none"
    );
}

fn vnc_tab_negotiates_tls(app: &mut App, tab: TabId, generation: u64) {
    let (display, vnc) = app
        .windows
        .display_tab_mut::<VncTab>(tab)
        .expect("a VNC tab");
    vnc.negotiated(
        display,
        generation,
        transitus_rfb::security::NegotiatedSecurity::VeNCrypt(
            transitus_rfb::security::VencryptSubtype::X509Vnc,
        ),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_window_shows_the_pill_and_opens_the_same_window_kind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let tab = quick_telnet(&mut app, 23);
    let window = app.windows.find_tab(tab).expect("its window");
    assert_ne!(window, main);

    assert_eq!(pill_texts(&app, window).len(), 1);
    assert!(
        app.warnings_pill(main).is_none(),
        "the main window has no session tab"
    );
    let _ = app.update(Message::OpenSessionWarnings(tab));
    assert_eq!(warnings_windows(&app).len(), 1);
}

/// Verifies a host key for `tab` as its tunnel does, with one warning.
async fn warn_tunnel(app: &App, tab: TabId) -> String {
    use crate::session::prompt::TabVerifier;
    use crate::session::test_support::WarningVerifier;
    use transitus_ssh::russh::keys::ssh_key::Algorithm;
    use transitus_ssh::russh::keys::{PrivateKey, PublicKeyOrCertificate};
    use transitus_ssh::verifier::{HostKeyContext, HostKeyVerifier};

    let verifier = TabVerifier::new(
        tab,
        std::sync::Arc::new(WarningVerifier),
        app.sessions.tunnel_warnings().clone(),
    );
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
    let presented = PublicKeyOrCertificate::from(key.public_key().clone());
    let context = HostKeyContext {
        host: "bastion".into(),
        port: 22,
    };
    let _ = verifier.verify_noted(&context, &presented).await;
    crate::session::status_bar::Warning::Ssh(WarningVerifier::warning()).text()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_rdp_and_a_vnc_tab_show_a_tunnel_warning_until_they_close() {
    use crate::credential_origin::probe::texts;
    use session_tree::QuickProtocol;

    for protocol in [QuickProtocol::Rdp, QuickProtocol::Vnc] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let main = app.windows.main_window();
        let closed = crate::session::test_support::ClosedPort::reserve();
        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol,
                username: Some("alice".into()),
                host: "127.0.0.1".into(),
                port: closed.port(),
                port_typed: true,
            },
        ));
        // RDP asks for the password before it opens a tab.
        if app.rdp.has_prompt() {
            use crate::rdp_session::prompt::Message as Prompt;
            use crate::session::prompt::EntryMessage;
            for answer in [
                Prompt::Entry(EntryMessage::Password("pw".into())),
                Prompt::Submit,
            ] {
                let _ = app.update(Message::Rdp(crate::rdp_session::Message::Prompt(answer)));
            }
        }
        let tab = app
            .windows
            .workspace(main)
            .and_then(|workspace| workspace.active_tab())
            .map(workspace::Tab::id)
            .expect("the remote desktop tab");
        assert!(app.session_details_of(tab).is_some(), "{protocol:?}");
        assert!(app.session_warnings_of(tab).is_empty(), "{protocol:?}");

        let line = warn_tunnel(&app, tab).await;

        assert_eq!(
            app.session_warnings_of(tab),
            std::slice::from_ref(&line),
            "{protocol:?}"
        );
        assert_eq!(pill_texts(&app, main).len(), 1, "{protocol:?}");
        let _ = app.update(Message::OpenSessionWarnings(tab));
        let window = warnings_windows(&app)[0];
        assert!(texts(app.view(window)).contains(&line), "{protocol:?}");

        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            workspace::Message::CloseTab(tab),
        )));
        assert!(app.windows.find_tab(tab).is_none(), "{protocol:?}");
        assert!(
            app.sessions.tunnel_warnings().lines(tab).is_empty(),
            "{protocol:?}: closing the tab forgets its warnings"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_telnet_tunnel_tab_shows_the_tunnel_warning_once_beside_its_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);
    let own = app.session_warnings_of(tab);

    let line = warn_tunnel(&app, tab).await;
    let _ = warn_tunnel(&app, tab).await;

    assert_eq!(app.session_warnings_of(tab), [own, vec![line]].concat());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_terminal_ssh_tab_shows_a_warning_it_also_heard_only_once() {
    use crate::session::pump::PumpEvent;
    use crate::session::test_support::WarningVerifier;
    use transitus_ssh::events::SshEvent;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let before: Vec<_> = app.sessions.tabs().collect();
    let _ = app.session_tree_action(session_tree::Action::QuickConnect(
        session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Ssh,
            username: Some("alice".into()),
            host: "router".into(),
            port: 22,
            port_typed: true,
        },
    ));
    let tab = app
        .sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a session tab opened");
    let generation = crate::session::test_support::bounded(async {
        loop {
            for message in app.sessions.take_ready_pump_events() {
                if let crate::session::Message::Pump { generation, .. } = &message {
                    return *generation;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await;
    let _ = app.update(Message::Session(crate::session::Message::Pump {
        tab,
        generation,
        event: PumpEvent::Ssh(SshEvent::Warning(WarningVerifier::warning())),
    }));
    let heard = app.session_warnings_of(tab);

    let line = warn_tunnel(&app, tab).await;

    assert_eq!(heard, std::slice::from_ref(&line));
    assert_eq!(app.session_warnings_of(tab), [line]);
}
