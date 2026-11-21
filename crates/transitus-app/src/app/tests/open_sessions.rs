use super::*;

#[test]
fn a_quick_connect_opens_a_session_tab_that_closes_with_its_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let tabs_before = app.windows.main_workspace().map_or(0, |w| w.tabs().count());

    let _ = app.session_tree_action(session_tree::Action::QuickConnect(
        session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Telnet,
            username: None,
            host: "switch".into(),
            port: 23,
            port_typed: true,
        },
    ));

    let tab = app.sessions.tabs().next().expect("a session tab");
    assert_eq!(
        app.windows.main_workspace().map(|w| w.tabs().count()),
        Some(tabs_before + 1)
    );
    assert_eq!(app.windows.find_tab(tab), Some(main));
    // No connector outside `boot`: the tab says why instead of hanging in Connecting.
    assert!(
        app.sessions
            .state(tab)
            .is_some_and(session::connect::ConnectionState::is_disconnected)
    );
    drop(app.view(main));

    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::CloseTab(tab),
    )));

    assert_eq!(
        app.sessions.tabs().count(),
        0,
        "TabClosed tore the session down"
    );
}
