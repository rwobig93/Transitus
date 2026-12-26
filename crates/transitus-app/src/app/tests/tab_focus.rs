use super::*;

#[test]
fn tab_belongs_to_the_terminal_unless_a_modal_or_a_panel_owns_the_keyboard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    let main = app.windows.main_window();
    let scope = |app: &App| FocusKeys::scope(app.keyboard_owner());

    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    assert_eq!(scope(&app), None, "the terminal gets Tab");
    drop(app.subscription());

    let _ = app.update(Message::OpenSettings);
    assert_eq!(
        app.keyboard_owner(),
        KeyboardOwner::Workspace,
        "the settings window keeps its Tab to itself (ModalKeys), the main window is unchanged"
    );

    let _ = app.panels.update(panels::Message::FocusNext);
    assert!(app.panels.dock().focus().is_some(), "F6 focused a panel");
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
    assert!(scope(&app).is_some());
    let _ = app.panels.focus_workspace();
    assert_eq!(
        app.keyboard_owner(),
        KeyboardOwner::Workspace,
        "clicking back into the workspace returns Tab to the terminal"
    );

    open_modal(&mut app);
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
    drop(app.view(main));
    drop(app.subscription());
    close_modal(&mut app);
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);

    let _ = app.session_tree_action(session_tree::Action::Connect(
        transitus_core::model::SessionId::random(),
    ));
    assert!(app.sessions.has_prompt());
    assert_eq!(
        app.keyboard_owner(),
        KeyboardOwner::Modal,
        "a session prompt is a modal too"
    );
}

#[test]
fn tab_moves_focus_in_a_workspace_window_whose_active_tab_is_a_file_manager() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
        "alice@files:22",
        "SFTP",
        std::sync::Arc::new(crate::file_browser::OsFs),
        None,
    )));
    let (placement, _) = app.windows.open_session("files", None, files);
    let window = placement.window;
    assert_ne!(window, main);

    // Another window has the keyboard, or nobody does: the window's tab is not asked.
    assert_eq!(app.tabbing_window(), None);
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    focus_window(&mut app, main);
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);

    focus_window(&mut app, window);
    assert_eq!(app.tabbing_window(), Some(window));
    let owner = app.keyboard_owner();
    assert_eq!(owner, KeyboardOwner::Window(window));
    assert_eq!(
        FocusKeys::scope(owner),
        Some(focus::FocusScope::Window(window)),
        "only that window's Tab moves focus"
    );
    assert_eq!(FocusKeys::subscription(owner, main).units(), 1);
    drop(app.subscription());
    drop(app.view(window));
    drop(app.view(main));

    focus_window(&mut app, main);
    assert_eq!(app.tabbing_window(), None, "the keyboard left the window");
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
}

#[test]
fn tab_moves_focus_in_a_workspace_window_whose_connect_prompt_has_focus() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let shell = crate::workspace::Content::Placeholder { kind: "x".into() };
    let (placement, _) = app.windows.open_session("shell", None, shell);
    let window = placement.window;
    assert_ne!(window, main);
    focus_window(&mut app, window);
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace, "no prompt");

    let _ = app.update(Message::Chrome(Some(window), Chord::ConnectBar));
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        window,
        crate::workspace::Message::ConnectBar(connect_bar::Message::Focused(true)),
    )));
    let workspace = app.windows.workspace(window).expect("the window's tabs");
    assert!(workspace.prompt_has_focus());
    let owner = app.keyboard_owner();
    assert_eq!(owner, KeyboardOwner::Window(window));
    assert_eq!(
        FocusKeys::scope(owner),
        Some(focus::FocusScope::Window(window)),
        "only that window's Tab moves focus"
    );
    assert_eq!(FocusKeys::subscription(owner, main).units(), 1);
    drop(app.subscription());
    drop(app.view(window));
    drop(app.view(main));

    focus_window(&mut app, main);
    assert_eq!(
        app.keyboard_owner(),
        KeyboardOwner::Workspace,
        "the prompt's window lost the keyboard"
    );
}

/// A Central-mode app with a workspace window next to the main workspace: the window is
/// made in Session list mode, which the app then leaves again.
pub(super) fn central_with_second_window(app: &mut App) -> window::Id {
    pick_mode(app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let shell = crate::workspace::Content::Placeholder { kind: "x".into() };
    let (placement, _) = app.windows.open_session("shell", None, shell);
    pick_mode(app, WindowMode::Central);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    assert_eq!(app.windows.mode(), WindowMode::Central);
    assert_ne!(placement.window, app.windows.main_window());
    placement.window
}

/// Opens the connect prompt of `window` and sends it `messages`.
pub(super) fn answer_tile_prompt(
    app: &mut App,
    window: window::Id,
    messages: Vec<connect_bar::Message>,
) {
    let _ = app.update(Message::Chrome(Some(window), Chord::ConnectBar));
    for message in messages {
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            window,
            crate::workspace::Message::ConnectBar(message),
        )));
    }
}

pub(super) fn tab_count(app: &App, window: window::Id) -> usize {
    app.windows
        .workspace(window)
        .map_or(0, |workspace| workspace.tabs().count())
}

fn file_tab_count(app: &App, window: window::Id) -> usize {
    app.windows.workspace(window).map_or(0, |workspace| {
        workspace
            .tabs()
            .filter(|tab| tab.content().files().is_some())
            .count()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tile_prompt_in_another_window_opens_terminal_sessions_in_that_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let other = central_with_second_window(&mut app);
    let saved = telnet_session(&dir);
    let windows_before = app.windows.workspaces().count();

    answer_tile_prompt(&mut app, other, vec![connect_bar::Message::Pick(saved)]);
    answer_tile_prompt(
        &mut app,
        other,
        vec![
            connect_bar::Message::Protocol(session_tree::QuickProtocol::Telnet),
            connect_bar::Message::Input("switch:23".into()),
            connect_bar::Message::Submit,
        ],
    );

    assert_eq!(app.sessions.tabs().count(), 2);
    assert_eq!(
        tab_count(&app, other),
        3,
        "the placeholder and both sessions"
    );
    assert_eq!(tab_count(&app, main), 0, "the main window gained none");
    assert_eq!(
        app.windows.workspaces().count(),
        windows_before,
        "no new window"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tile_prompt_in_another_window_opens_file_sessions_in_that_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let other = central_with_second_window(&mut app);

    answer_tile_prompt(
        &mut app,
        other,
        vec![
            connect_bar::Message::Protocol(session_tree::QuickProtocol::Ftp),
            connect_bar::Message::Input("alice@files.example".into()),
            connect_bar::Message::Submit,
        ],
    );

    assert_eq!(file_tab_count(&app, other), 1);
    assert_eq!(file_tab_count(&app, main), 0);
    assert_eq!(tab_count(&app, main), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_open_target_does_not_outlive_the_tile_prompt_connect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let other = central_with_second_window(&mut app);

    answer_tile_prompt(
        &mut app,
        other,
        vec![
            connect_bar::Message::Protocol(session_tree::QuickProtocol::Telnet),
            connect_bar::Message::Input("switch:23".into()),
            connect_bar::Message::Submit,
        ],
    );
    let _ = quick_telnet(&mut app, 23);

    assert_eq!(tab_count(&app, other), 2);
    assert_eq!(
        tab_count(&app, main),
        1,
        "a toolbar connect opens in the main window"
    );
}

#[test]
fn tab_keeps_moving_focus_while_any_toolbar_control_has_it() {
    use iced_runtime::user_interface::Cache;

    use crate::panels::focus_probe::Probe;
    use crate::widgets::connect_bar::Placement;
    use crate::widgets::focus_ops::unfocus_all;
    use crate::workspace::test_support::key_press;

    // Runs `task` on the main window's view, then lets the view see an event so focus
    // changes are reported, and hands what it published to the app.
    fn step(app: &mut App, cache: Cache, task: Task<Message>) -> (Cache, Option<usize>) {
        let main = app.windows.main_window();
        let mut probe = Probe::with_cache(app.view(main), cache);
        probe.apply(task);
        let ping = key_press(
            iced::keyboard::Key::Named(iced::keyboard::key::Named::Shift),
            iced::keyboard::Modifiers::empty(),
            None,
        );
        let messages = probe.send(&[ping]);
        let position = probe.focused_position();
        let cache = probe.into_cache();
        for message in messages {
            let _ = app.update(message);
        }
        (cache, position)
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let controls = Probe::new(
        app.connect_bar
            .view(Placement::Toolbar)
            .map(Message::ConnectBar),
    )
    .focusable_count();
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    // The chord focuses the connect bar's input, the second of its controls.
    let focus = app.update(Message::Chrome(Some(main), Chord::ConnectBar));
    let (mut cache, position) = step(&mut app, Cache::default(), focus);
    assert_eq!(position, Some(1));
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
    // The connect bar's own controls, then the Profiles button after them.
    for index in 2..=controls {
        let (next, position) = step(&mut app, cache, iced::widget::operation::focus_next());
        cache = next;
        assert_eq!(position, Some(index));
        assert_eq!(
            app.keyboard_owner(),
            KeyboardOwner::Panel,
            "Tab keeps moving focus at toolbar control {index}"
        );
    }
    assert!(
        !app.connect_bar.is_focused(),
        "focus is on the Profiles button, outside the connect bar"
    );
    assert!(
        !main_terminal_focused(&app),
        "the terminal takes no keys while a toolbar button has focus"
    );

    let (_, position) = step(&mut app, cache, unfocus_all());
    assert_eq!(position, None);
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    assert!(
        main_terminal_focused(&app),
        "the keys go back to the terminal"
    );
}

/// The main window's app with the session list as a collapsed-to-overlay panel that the
/// pointer has just opened by hovering its edge tab.
pub(super) fn app_with_hover_opened_session_list(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    let tree = SessionTree::panel_id();
    if app.panels.dock().is_pinned(&tree) {
        let _ = app.update(Message::Panels(panels::Message::TogglePinned(tree.clone())));
    }
    let _ = app.panels.focus_workspace();
    let _ = app.update(Message::Panels(panels::Message::TabHovered(tree.clone())));
    assert_eq!(app.panels.dock().overlay(), Some(&tree), "opened by hover");
    app
}

#[test]
fn opening_a_session_from_a_hover_opened_session_list_slides_the_list_away() {
    use session_tree::QuickProtocol::{Rdp, Telnet, Vnc};

    for protocol in [Telnet, Rdp, Vnc] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_hover_opened_session_list(&dir);
        let closed = crate::session::test_support::ClosedPort::reserve();

        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol,
                username: None,
                host: "127.0.0.1".into(),
                port: closed.port(),
                port_typed: true,
            },
        ));

        assert_eq!(app.panels.dock().overlay(), None, "{protocol:?}");
    }
}

fn quick_telnet_request(port: u16) -> session_tree::Action {
    session_tree::Action::QuickConnect(session_tree::QuickConnect {
        protocol: session_tree::QuickProtocol::Telnet,
        username: None,
        host: "127.0.0.1".into(),
        port,
        port_typed: true,
    })
}

#[test]
fn opening_a_session_from_a_click_opened_session_list_closes_it_and_frees_the_panel_focus() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_hover_opened_session_list(&dir);
    let tree = SessionTree::panel_id();
    let _ = app.update(Message::Panels(panels::Message::TabClicked(tree.clone())));
    assert_eq!(app.panels.dock().focus(), Some(&tree), "the list has focus");
    let closed = crate::session::test_support::ClosedPort::reserve();

    let _ = app.session_tree_action(quick_telnet_request(closed.port()));

    assert_eq!(app.panels.dock().overlay(), None);
    assert_eq!(app.panels.dock().focus(), None);
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
}

#[test]
fn opening_a_session_slides_the_list_away_in_every_window_mode() {
    for mode in [WindowMode::SessionList, WindowMode::Central] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_hover_opened_session_list(&dir);
        pick_mode(&mut app, mode);
        let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
        let tree = SessionTree::panel_id();
        let _ = app.update(Message::Panels(panels::Message::TabHovered(tree.clone())));
        assert_eq!(app.panels.dock().overlay(), Some(&tree), "{mode:?}");
        let closed = crate::session::test_support::ClosedPort::reserve();

        let _ = app.session_tree_action(quick_telnet_request(closed.port()));

        assert_eq!(app.panels.dock().overlay(), None, "{mode:?}");
    }
}

#[test]
fn a_connect_that_opens_no_tab_leaves_the_session_list_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_hover_opened_session_list(&dir);
    let tree = SessionTree::panel_id();

    let _ = app.session_tree_action(session_tree::Action::Connect(
        transitus_core::model::SessionId::random(),
    ));

    assert_eq!(app.sessions.tabs().count(), 0);
    assert_eq!(app.panels.dock().overlay(), Some(&tree));
}

#[test]
fn a_pinned_session_list_stays_when_a_session_opens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let tree = SessionTree::panel_id();
    assert!(app.panels.dock().is_pinned(&tree));
    let closed = crate::session::test_support::ClosedPort::reserve();

    let _ = app.session_tree_action(quick_telnet_request(closed.port()));

    assert!(app.panels.dock().is_pinned(&tree));
    assert!(app.panels.dock().is_docked(&tree));
}

#[test]
fn the_pointer_reaching_the_toolbar_closes_a_hover_opened_session_list() {
    use crate::panels::focus_probe::Probe;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_hover_opened_session_list(&dir);
    let main = app.windows.main_window();
    let at = iced::Point::new(12.0, 6.0);
    let moved = iced::Event::Mouse(iced::mouse::Event::CursorMoved { position: at });

    let sent = Probe::new(app.view(main)).send_at(&[moved], at);

    assert!(
        sent.iter()
            .any(|message| matches!(message, Message::Panels(panels::Message::OverlayLeft))),
        "the toolbar did not report the pointer entering it"
    );
    for message in sent {
        let _ = app.update(message);
    }
    assert_eq!(app.panels.dock().overlay(), None);
}

#[test]
fn the_main_window_losing_focus_blurs_the_panels_unless_an_app_window_took_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let unfocused = |window| {
        window_modes::Message::Window(windows::Message::Event(window, window::Event::Unfocused))
    };
    let _ = app.update(Message::OpenSettings);
    let settings = settings_windows(&app)[0];

    assert_eq!(
        app.blur_after(&unfocused(main)).units(),
        1,
        "the main window"
    );
    assert_eq!(
        app.blur_after(&unfocused(settings)).units(),
        0,
        "a dialog losing focus is no blur"
    );

    let tree = SessionTree::panel_id();
    let _ = app.update(Message::Panels(panels::Message::FocusNext));
    assert_eq!(app.panels.dock().focus(), Some(&tree));

    let _ = app.update(Message::Windows(unfocused(main)));
    focus_window(&mut app, settings);
    let _ = app.update(Message::Blur(panels::BlurCause::WindowUnfocus));
    assert_eq!(
        app.panels.dock().focus(),
        Some(&tree),
        "focus went to a window of the app"
    );

    let _ = app.update(Message::Windows(unfocused(settings)));
    let _ = app.update(Message::Blur(panels::BlurCause::WindowUnfocus));
    assert_eq!(
        app.panels.dock().focus(),
        None,
        "focus went to another application"
    );
}

#[test]
fn the_pointer_reaching_a_tab_strip_closes_a_hover_opened_session_list_and_a_focused_one_stays() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_hover_opened_session_list(&dir);
    let main = app.windows.main_window();
    let entered = |window| {
        Message::Windows(window_modes::Message::Workspace(
            window,
            workspace::Message::TabStripEntered,
        ))
    };

    let _ = app.update(entered(window::Id::unique()));
    assert!(
        app.panels.dock().overlay().is_some(),
        "another window's strip is not the main window's"
    );

    let _ = app.update(entered(main));
    assert_eq!(app.panels.dock().overlay(), None);

    let tree = SessionTree::panel_id();
    let _ = app.update(Message::Panels(panels::Message::TabHovered(tree.clone())));
    let _ = app.update(Message::Panels(panels::Message::PanelPressed(tree.clone())));
    let _ = app.update(entered(main));
    assert_eq!(
        app.panels.dock().overlay(),
        Some(&tree),
        "a pressed overlay stays"
    );
}

#[test]
fn a_progress_tick_of_a_browser_skips_the_window_pass() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let passes = |app: &App| app.window_passes;

    let before = passes(&app);
    let _ = app.update(Message::Sftp(sftp_panel::Event::Tick));
    let _ = app.update(Message::FilesHost(None, HostEvent::Tick));
    assert_eq!(
        passes(&app),
        before,
        "the timers leave windows and tabs alone"
    );

    let _ = app.update(Message::Sftp(sftp_panel::Event::Released));
    assert_eq!(passes(&app), before + 1, "other drawer events still run it");
}

/// Opens a modal over the main window: the question before the window mode switches.
pub(super) fn open_modal(app: &mut App) {
    let _ = app.update(Message::Settings(
        settings_screen::Message::WindowModeSelected(WindowMode::SessionList),
    ));
    assert!(app.modal_open());
}

pub(super) fn close_modal(app: &mut App) {
    let _ = app.update(Message::Windows(window_modes::Message::CancelModeSwitch));
    assert!(!app.modal_open());
}

#[test]
fn the_focus_message_runs_a_focus_operation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    for focus in [FocusMove::Next, FocusMove::Previous] {
        // The move, then the scroll that brings the focused widget into view.
        assert_eq!(app.update(Message::Focus(focus)).units(), 2, "{focus:?}");
    }
}

/// Opens the unpinned session list on `app` as a click does (`click`) or as the pointer does.
fn open_session_list(app: &mut App, click: bool) {
    let tree = SessionTree::panel_id();
    if app.panels.dock().is_pinned(&tree) {
        let _ = app.update(Message::Panels(panels::Message::TogglePinned(tree.clone())));
    }
    let _ = app.panels.focus_workspace();
    let _ = app.update(Message::Panels(panels::Message::TabHovered(tree.clone())));
    if click {
        let _ = app.update(Message::Panels(panels::Message::TabClicked(tree.clone())));
        assert_eq!(app.panels.dock().focus(), Some(&tree), "the list has focus");
    }
    assert_eq!(app.panels.dock().overlay(), Some(&tree));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_double_clicked_saved_session_slides_an_unpinned_list_away_in_every_mode() {
    for mode in [WindowMode::Central, WindowMode::SessionList] {
        for click in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_with_links(&dir);
            let saved = telnet_session(&dir);
            if mode != WindowMode::Central {
                pick_mode(&mut app, mode);
                let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
            }
            open_session_list(&mut app, click);

            let _ = app.unlock_or_session_tree_action(session_tree::Action::Connect(saved));

            let what = format!("{mode:?}, click opened: {click}");
            assert_eq!(app.sessions.tabs().count(), 1, "{what}");
            assert_eq!(app.panels.dock().overlay(), None, "{what}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_press_that_double_clicks_a_session_does_not_reopen_the_list_it_collapsed() {
    for mode in [WindowMode::Central, WindowMode::SessionList] {
        for click in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_with_links(&dir);
            let saved = telnet_session(&dir);
            if mode != WindowMode::Central {
                pick_mode(&mut app, mode);
                let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
            }
            open_session_list(&mut app, click);

            let _ = app.unlock_or_session_tree_action(session_tree::Action::Connect(saved));
            let _ = app.update(Message::Panels(panels::Message::PanelPressed(
                SessionTree::panel_id(),
            )));

            let what = format!("{mode:?}, click opened: {click}");
            assert_eq!(app.panels.dock().overlay(), None, "{what}");
            assert_eq!(app.panels.dock().focus(), None, "{what}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_collapsing_off_an_opened_session_leaves_the_session_list_open() {
    for mode in [WindowMode::Central, WindowMode::SessionList] {
        for click in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_with_links(&dir);
            let saved = telnet_session(&dir);
            if mode != WindowMode::Central {
                pick_mode(&mut app, mode);
                let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
            }
            let _ = app.update(Message::Settings(
                settings_screen::Message::CollapseSessionListOnOpenToggled(false),
            ));
            assert!(!app.settings.effective().collapse_session_list_on_open);
            open_session_list(&mut app, click);

            let _ = app.unlock_or_session_tree_action(session_tree::Action::Connect(saved));

            let what = format!("{mode:?}, click opened: {click}");
            assert_eq!(app.sessions.tabs().count(), 1, "{what}");
            assert_eq!(
                app.panels.dock().overlay(),
                Some(&SessionTree::panel_id()),
                "{what}"
            );
            if mode == WindowMode::Central {
                assert_eq!(app.panels.dock().focus(), None, "{what}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_opened_once_its_username_prompt_is_answered_slides_the_list_away() {
    for mode in [WindowMode::Central, WindowMode::SessionList] {
        for click in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_with_links(&dir);
            if mode != WindowMode::Central {
                pick_mode(&mut app, mode);
                let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
            }
            open_session_list(&mut app, click);
            let what = format!("{mode:?}, click opened: {click}");

            let _ = app.session_tree_action(session_tree::Action::QuickConnect(
                session_tree::QuickConnect {
                    protocol: session_tree::QuickProtocol::Ssh,
                    username: None,
                    host: "unnamed.lan".into(),
                    port: 22,
                    port_typed: true,
                },
            ));
            assert!(app.sessions.has_prompt(), "{what}: asks for the username");
            assert_eq!(app.sessions.tabs().count(), 0, "{what}");

            for message in [
                session::prompt::Message::Input(0, "carol".into()),
                session::prompt::Message::Submit,
            ] {
                let _ = app.update(Message::Session(session::Message::Prompt(message)));
            }

            assert_eq!(app.sessions.tabs().count(), 1, "{what}");
            assert_eq!(app.panels.dock().overlay(), None, "{what}");
        }
    }
}
