use super::*;

fn bar(app: &mut App, message: connect_bar::Message) {
    let _ = app.update(Message::ConnectBar(message));
}

#[test]
fn resizing_the_toolbar_bar_saves_its_width_in_the_panel_layout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    let saved = || std::fs::read_to_string(dir.path().join("panel-layout.toml")).ok();
    assert_eq!(app.connect_bar.width(), app.panels.connect_width());

    bar(&mut app, connect_bar::Message::ResizeStarted);
    bar(&mut app, connect_bar::Message::ResizeMoved(500.0));
    bar(&mut app, connect_bar::Message::ResizeMoved(560.0));
    assert!(
        saved().is_none_or(|text| !text.contains("connect_width")),
        "nothing is written while the handle is held"
    );
    bar(&mut app, connect_bar::Message::ResizeEnded);

    let expected = 960.0;
    assert_eq!(app.connect_bar.width(), expected);
    assert_eq!(app.panels.connect_width(), expected);
    let text = saved().expect("the layout file");
    assert!(text.contains("connect_width = 960.0"), "{text}");
    drop(app.view(app.windows.main_window()));
}

#[test]
fn resizing_the_profile_list_saves_its_share_in_the_panel_layout_and_the_next_open_uses_it() {
    use crate::dialogs::profile_editors::shell::ShellMessage;
    use crate::widgets::split::SplitChange;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    app.profile_editors.set_data_dir(dir.path());
    let saved = || std::fs::read_to_string(dir.path().join("panel-layout.toml")).ok();
    let resize = |app: &mut App, fraction, finished| {
        let change = SplitChange { fraction, finished };
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
            ShellMessage::ListSplit(change),
        )));
    };
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
        profile_editors::ProfileType::Color,
    )));

    resize(&mut app, 0.3, false);
    assert!(
        saved().is_none_or(|text| !text.contains("profile_list_split")),
        "nothing is written while the handle is held"
    );
    resize(&mut app, 0.3, true);
    assert_eq!(app.panels.profile_list_split(), 0.3);
    let text = saved().expect("the layout file");
    assert!(text.contains("profile_list_split = 0.3"), "{text}");

    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Switch(
        profile_editors::ProfileType::Highlight,
    )));
    let change = SplitChange {
        fraction: 0.4,
        finished: true,
    };
    let _ = app.update(Message::ProfileEditors(
        profile_editors::Message::Highlight(ShellMessage::ListSplit(change)),
    ));
    assert_eq!(app.panels.profile_list_split(), 0.4);
}

#[test]
fn the_divider_chord_sizes_the_focused_connect_bar_and_otherwise_the_panels() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    let chord = |app: &mut App, heading| {
        let _ = app.update(Message::Panels(panels::Message::ResizeDivider(heading)));
    };
    let start = app.connect_bar.width();

    chord(&mut app, panels::Heading::Left);
    assert_eq!(
        app.connect_bar.width(),
        start,
        "the bar does not have focus"
    );

    let _ = app.connect_bar.focus::<Message>();
    chord(&mut app, panels::Heading::Left);
    assert_eq!(app.connect_bar.width(), start - panels::RESIZE_STEP);
    assert_eq!(app.panels.connect_width(), start - panels::RESIZE_STEP);
    chord(&mut app, panels::Heading::Right);
    chord(&mut app, panels::Heading::Right);
    assert_eq!(app.connect_bar.width(), start + panels::RESIZE_STEP);
    chord(&mut app, panels::Heading::Up);
    assert_eq!(
        app.connect_bar.width(),
        start + panels::RESIZE_STEP,
        "up and down are for the drawer"
    );
}

fn tile_prompt(app: &mut App, message: crate::workspace::Message) {
    let main = app.windows.main_window();
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main, message,
    )));
}

/// The session keys of the open terminal tabs.
fn session_keys(app: &App) -> Vec<String> {
    app.sessions
        .tabs()
        .filter_map(|tab| Some(app.sessions.spec(tab)?.key.to_string()))
        .collect()
}

#[test]
fn the_toolbar_bar_connects_a_typed_user_without_asking_for_a_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());

    bar(
        &mut app,
        connect_bar::Message::Input("alice@db.example:2222".into()),
    );
    bar(&mut app, connect_bar::Message::Submit);

    assert_eq!(session_keys(&app), ["quick:ssh:alice@db.example:2222"]);
    assert!(!app.sessions.has_prompt(), "no username prompt");
    assert_eq!(app.connect_bar.input(), "");
}

#[test]
fn the_toolbar_bar_opens_a_local_shell_tab_for_bare_localhost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());

    bar(&mut app, connect_bar::Message::Input("localhost".into()));
    bar(&mut app, connect_bar::Message::Submit);

    assert_eq!(session_keys(&app), ["quick:local:localhost"]);
    assert!(!app.sessions.has_prompt(), "no username prompt");
    assert_eq!(app.connect_bar.input(), "");
}

#[test]
fn the_toolbar_bar_keeps_localhost_a_network_host_when_local_shells_are_off() {
    let dir = tempfile::tempdir().expect("tempdir");
    let locked = LockedFields {
        local_shell_sessions: true,
        ..LockedFields::default()
    };
    let mut app = app_in(&dir, locked);
    let mut effective = app.settings.effective().clone();
    effective.local_shells_allowed = false;
    app.settings =
        SettingsModel::from_resolved(dir.path().to_owned(), effective, locked, Vec::new());

    bar(&mut app, connect_bar::Message::Input("localhost".into()));
    bar(&mut app, connect_bar::Message::Submit);

    // The SSH meaning: the connect asks for a user name instead of starting a shell.
    assert!(app.sessions.has_prompt());
    assert!(
        session_keys(&app)
            .iter()
            .all(|key| key != "quick:local:localhost")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tile_prompt_opens_a_local_shell_for_bare_localhost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let other = central_with_second_window(&mut app);

    answer_tile_prompt(
        &mut app,
        other,
        vec![
            connect_bar::Message::Protocol(session_tree::QuickProtocol::Rdp),
            connect_bar::Message::Input("localhost".into()),
            connect_bar::Message::Submit,
        ],
    );

    assert_eq!(session_keys(&app), ["quick:local:localhost"]);
    assert_eq!(tab_count(&app, other), 2, "the placeholder and the shell");
}

#[test]
fn the_toolbar_bar_opens_a_picked_session_the_way_the_tree_does() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let gone = session_tree::ConnectMatch {
        id: transitus_core::model::SessionId::random(),
        name: "gone".into(),
        host: "h".into(),
        protocol: "SSH",
        parent: None,
    };

    bar(&mut app, connect_bar::Message::Input("gone".into()));
    app.connect_bar.set_matches(vec![gone]);
    bar(&mut app, connect_bar::Message::Submit);

    // The tree's connect of a session that is not in the store: its notice, no tab.
    assert!(app.sessions.has_prompt());
    assert_eq!(app.sessions.tabs().count(), 0);
}

#[test]
fn the_chord_focuses_the_toolbar_bar_which_keeps_keys_from_the_terminal_until_escape() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    assert!(main_terminal_focused(&app));

    let focus = app.update(Message::Chrome(Some(main), Chord::ConnectBar));

    assert!(focus.units() >= 1, "the focus operation");
    assert!(app.connect_bar.is_focused());
    assert!(!main_terminal_focused(&app));
    assert_eq!(
        app.keyboard_owner(),
        KeyboardOwner::Panel,
        "Tab moves focus"
    );

    bar(&mut app, connect_bar::Message::Escape);
    assert!(main_terminal_focused(&app));
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
}

#[test]
fn a_tile_prompt_opens_the_new_tab_in_its_tile() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let pane = app
        .windows
        .main_workspace()
        .expect("central")
        .focused_pane();

    tile_prompt(&mut app, crate::workspace::Message::NewTab(pane));
    assert!(!main_terminal_focused(&app));
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
    tile_prompt(
        &mut app,
        crate::workspace::Message::ConnectBar(connect_bar::Message::Input(
            "alice@db.example:2222".into(),
        )),
    );
    tile_prompt(
        &mut app,
        crate::workspace::Message::ConnectBar(connect_bar::Message::Submit),
    );

    assert_eq!(session_keys(&app), ["quick:ssh:alice@db.example:2222"]);
    let workspace = app.windows.main_workspace().expect("central");
    assert_eq!(workspace.prompt_pane(), None);
    assert_eq!(workspace.focused_pane(), pane);
    let tab = app.sessions.tabs().next().expect("the session tab");
    assert_eq!(
        workspace.active_tab().map(crate::workspace::Tab::id),
        Some(tab)
    );
}

#[test]
fn the_bar_is_in_the_toolbar_in_both_window_modes_and_the_chord_opens_a_window_prompt() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let has_bar = |app: &App| {
        collect::<ControlName, Message>(app.view(main))
            .iter()
            .any(|name| name.name == strings::connect_bar_name())
    };
    assert!(has_bar(&app), "Central");

    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    assert_eq!(app.windows.mode(), WindowMode::SessionList);
    assert!(has_bar(&app), "Session list");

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
    let window = app.windows.find_tab(tab).expect("its window");
    assert_ne!(window, main);

    let _ = app.update(Message::Chrome(Some(window), Chord::ConnectBar));

    assert!(!app.connect_bar.is_focused(), "not the main window's bar");
    assert!(
        app.windows
            .workspace(window)
            .and_then(crate::workspace::Workspace::prompt_pane)
            .is_some()
    );
}

#[test]
fn a_saved_session_that_is_gone_shows_a_notice_instead_of_a_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());

    let _ = app.session_tree_action(session_tree::Action::Connect(
        transitus_core::model::SessionId::random(),
    ));

    assert_eq!(app.sessions.tabs().count(), 0);
    assert!(app.sessions.has_prompt());
    drop(app.view(app.windows.main_window()));
}

#[test]
fn closing_the_main_window_shuts_the_app_down() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();

    let _ = app.update(Message::Windows(window_modes::Message::Window(
        windows::Message::Event(main, window::Event::Closed),
    )));

    assert!(app.windows.is_shutting_down());
    assert_eq!(app.windows.live_tracker().live(), 0);
    drop(app.view(main));
}
