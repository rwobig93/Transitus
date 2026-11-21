use super::*;

#[tokio::test]
async fn a_connected_session_gets_an_sftp_panel_in_the_bottom_slot_until_it_closes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let key = sftp_panel::SftpKey::new("tab-1");
    let id = key.panel_id();
    let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> =
        std::sync::Arc::new(transitus_ssh::sftp::MemoryFs::new());
    let spec = sftp_panel::OpenSpec {
        key: key.clone(),
        tab: TabId::test(1),
        session_name: "prod".to_owned(),
        remote,
        queue: transitus_ssh::transfer::TransferQueue::current(),
        protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
        local_start: Some(dir.path().to_owned()),
    };

    let _ = app.open_sftp_for_session(spec).expect("registers");

    assert_eq!(app.panels.dock().slot_of(&id), Some(Slot::Bottom));
    drop(app.view(main));
    drop(app.subscription());
    let typed = sftp_panel::Message::PathEdited(sftp_panel::Side::Local, "typed".to_owned());
    let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(id.clone(), typed)));
    let panel = app
        .panels
        .host::<sftp_panel::SftpPanel>(&id)
        .expect("the message went to the session's panel");
    assert_eq!(panel.pane(sftp_panel::Side::Local).input(), "typed");

    assert!(app.close_sftp_for_session(&key).is_some());
    assert!(app.panels.host::<sftp_panel::SftpPanel>(&id).is_none());
    assert_eq!(app.panels.dock().slot_of(&id), None);
    drop(app.view(main));
    assert!(app.close_sftp_for_session(&key).is_none());
}

#[tokio::test]
async fn starting_a_name_edit_in_the_sftp_drawer_takes_the_keys_from_the_terminal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let key = sftp_panel::SftpKey::new("tab-1");
    let id = key.panel_id();
    let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> =
        std::sync::Arc::new(transitus_ssh::sftp::MemoryFs::new());
    let _ = app
        .open_sftp_for_session(sftp_panel::OpenSpec {
            key,
            tab: TabId::test(1),
            session_name: "prod".to_owned(),
            remote,
            queue: transitus_ssh::transfer::TransferQueue::current(),
            protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
            local_start: Some(dir.path().to_owned()),
        })
        .expect("registers");
    let keyboard = |app: &App| {
        app.windows
            .main_workspace()
            .map(crate::workspace::Workspace::has_keyboard_focus)
    };
    assert_eq!(app.panels.dock().drawer(), Some(&id), "the drawer is open");
    assert_eq!(app.panels.dock().focus(), None, "opening it takes no focus");
    assert_eq!(keyboard(&app), Some(true));

    let click_workspace = |app: &mut App| {
        let main = app.windows.main_window();
        let pane = app
            .windows
            .main_workspace()
            .expect("central")
            .focused_pane();
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            crate::workspace::Message::Focus(pane),
        )));
    };

    for start in [
        sftp_panel::Message::NewFolderStart(sftp_panel::Side::Remote),
        sftp_panel::Message::RenameStart(sftp_panel::Side::Remote),
        sftp_panel::Message::ChmodFocus,
    ] {
        click_workspace(&mut app);
        let _ = app.panels.open_drawer(&id);
        assert_eq!(keyboard(&app), Some(true), "keys are back before {start:?}");

        let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(id.clone(), start)));

        assert_eq!(app.panels.dock().focus(), Some(&id));
        assert_eq!(keyboard(&app), Some(false));
    }

    click_workspace(&mut app);
    assert_eq!(
        keyboard(&app),
        Some(true),
        "a click in the workspace returns the keys"
    );
}

#[tokio::test]
async fn a_modal_dialog_loses_file_drops_and_ends_a_drag_in_flight() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    let key = sftp_panel::SftpKey::new("tab-1");
    let id = key.panel_id();
    let _ = app
        .sftp
        .open_typed_for_session(
            &mut app.panels,
            sftp_panel::TypedSpec {
                key,
                tab: TabId::test(1),
                session_name: "router".to_owned(),
                queue: transitus_ssh::transfer::TransferQueue::current(),
                local_start: Some(dir.path().to_owned()),
                probe: None,
            },
        )
        .expect("registers");
    let notice = |app: &App| {
        app.panels
            .host::<sftp_panel::SftpPanel>(&id)
            .and_then(|panel| panel.notice().map(ToOwned::to_owned))
    };
    let drop_file = |app: &mut App| {
        let _ = app.update(Message::Sftp(sftp_panel::Event::FileDropped(
            dir.path().join("a.txt"),
        )));
    };
    // No typed folder yet: a drop that reaches the panel says so in its notice.
    let before = notice(&app);
    drop_file(&mut app);
    assert_ne!(notice(&app), before, "a drop is acted on without a dialog");

    let pressed = sftp_panel::Message::Pressed(sftp_panel::Side::Local, "a.txt".to_owned());
    let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(id.clone(), pressed)));
    let dragging = |app: &App| {
        app.panels
            .host::<sftp_panel::SftpPanel>(&id)
            .is_some_and(sftp_panel::SftpPanel::drag_active)
    };
    assert!(dragging(&app));
    let _ = app.update(Message::SessionTree(session_tree::Message::NewSession));
    assert!(dragging(&app), "a properties window is no modal");
    open_modal(&mut app);
    assert!(!dragging(&app), "a drag started before the dialog ends");

    let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(
        id.clone(),
        sftp_panel::Message::DismissNotice,
    )));
    let quiet = notice(&app);
    drop_file(&mut app);
    assert_eq!(notice(&app), quiet, "a drop under the dialog is lost");

    close_modal(&mut app);
    drop_file(&mut app);
    assert_ne!(notice(&app), quiet, "closing the dialog restores drops");
}

#[tokio::test]
async fn a_visible_scripts_panel_takes_the_file_drop_from_the_sftp_panel_and_a_dialog_ends_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    let key = sftp_panel::SftpKey::new("tab-1");
    let sftp_id = key.panel_id();
    let _ = app
        .sftp
        .open_typed_for_session(
            &mut app.panels,
            sftp_panel::TypedSpec {
                key,
                tab: TabId::test(1),
                session_name: "router".to_owned(),
                queue: transitus_ssh::transfer::TransferQueue::current(),
                local_start: Some(dir.path().to_owned()),
                probe: None,
            },
        )
        .expect("registers");
    let scripts = ScriptsPanel::panel_id();
    let notice = |app: &App| {
        app.panels
            .host::<sftp_panel::SftpPanel>(&sftp_id)
            .and_then(|panel| panel.notice().map(ToOwned::to_owned))
    };
    let drop_file = |app: &mut App| {
        let _ = app.update(Message::Sftp(sftp_panel::Event::FileDropped(
            dir.path().join("a.txt"),
        )));
    };
    assert!(!app.scripts_take_drop(), "the SFTP drawer is the one open");
    drop_file(&mut app);
    let acted = notice(&app);
    assert!(acted.is_some(), "the SFTP panel acts on a drop");

    let _ = app.update(Message::Panels(panels::Message::TabClicked(
        scripts.clone(),
    )));
    assert!(app.scripts_take_drop());
    let _ = app.update(Message::Sftp(sftp_panel::Event::Panel(
        sftp_id.clone(),
        sftp_panel::Message::DismissNotice,
    )));
    drop_file(&mut app);
    assert_eq!(notice(&app), None, "the open Scripts drawer takes the drop");

    open_modal(&mut app);
    assert!(!app.scripts_take_drop(), "a dialog takes drops away");
    close_modal(&mut app);

    let _ = app.update(Message::Panels(panels::Message::CloseDrawer));
    assert!(!app.scripts_take_drop(), "a closed drawer takes none");
    let _ = app.update(Message::Panels(panels::Message::TabClicked(
        sftp_id.clone(),
    )));
    assert!(!app.scripts_take_drop(), "the SFTP drawer is open again");
    drop_file(&mut app);
    assert_eq!(notice(&app), acted, "the SFTP panel gets drops again");
}

#[tokio::test]
async fn closing_a_session_tab_closes_its_sftp_panel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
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
    let key = sftp_panel::SftpKey::new("tab-panel");
    let id = key.panel_id();
    let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> =
        std::sync::Arc::new(transitus_ssh::sftp::MemoryFs::new());
    let _ = app
        .open_sftp_for_session(sftp_panel::OpenSpec {
            key: key.clone(),
            tab: TabId::test(1),
            session_name: "switch".to_owned(),
            remote,
            queue: transitus_ssh::transfer::TransferQueue::current(),
            protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
            local_start: Some(dir.path().to_owned()),
        })
        .expect("registers");
    app.session_sftp.adopt(tab, key, std::sync::Weak::new());
    assert!(app.session_sftp.is_open(tab));
    drop(app.view(main));

    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::CloseTab(tab),
    )));

    assert!(!app.session_sftp.is_open(tab));
    assert!(app.panels.host::<sftp_panel::SftpPanel>(&id).is_none());
    assert_eq!(app.panels.dock().slot_of(&id), None);
}

/// A quick SSH tab to `name`.
fn quick_ssh(app: &mut App, name: &str) -> TabId {
    let before: Vec<_> = app.sessions.tabs().collect();
    let _ = app.session_tree_action(session_tree::Action::QuickConnect(
        session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Ssh,
            username: Some("alice".into()),
            host: name.into(),
            port: 22,
            port_typed: true,
        },
    ));
    app.sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a session tab opened")
}

/// Opens an SFTP panel for `tab` and records it as the tab's, as a finished open does.
fn adopt_sftp_panel(app: &mut App, dir: &Path, tab: TabId, name: &str) -> sftp_panel::SftpKey {
    let key = sftp_panel::SftpKey::new(name);
    let remote: std::sync::Arc<dyn transitus_ssh::sftp::RemoteFs> =
        std::sync::Arc::new(transitus_ssh::sftp::MemoryFs::new());
    let _ = app
        .open_sftp_for_session(sftp_panel::OpenSpec {
            key: key.clone(),
            tab,
            session_name: name.to_owned(),
            remote,
            queue: transitus_ssh::transfer::TransferQueue::current(),
            protocol: transitus_ssh::transfer::TransferProtocol::Sftp,
            local_start: Some(dir.to_owned()),
        })
        .expect("registers");
    app.session_sftp
        .adopt(tab, key.clone(), std::sync::Weak::new());
    app.sync_sftp_launcher();
    key
}

fn launcher_target(app: &App) -> Option<sftp_launcher::Target> {
    app.panels
        .host::<SftpLauncher>(&SftpLauncher::panel_id())
        .expect("registered")
        .target()
        .cloned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sftp_launcher_is_the_fourth_bottom_tab_and_sftp_panels_come_after_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let bottom = |app: &App| -> Vec<panels::PanelId> {
        app.panels
            .dock()
            .plan(Slot::Bottom)
            .tabs
            .into_iter()
            .map(|tab| tab.id)
            .collect()
    };
    let launcher = SftpLauncher::panel_id();
    assert_eq!(bottom(&app).iter().position(|id| *id == launcher), Some(3));

    let tab = quick_ssh(&mut app, "switch");
    let key = adopt_sftp_panel(&mut app, dir.path(), tab, "switch");

    let order = bottom(&app);
    assert_eq!(order.iter().position(|id| *id == launcher), Some(3));
    assert_eq!(order.last(), Some(&key.panel_id()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sftp_launcher_follows_the_active_tab_of_the_focused_window() {
    use crate::session::status_bar::SftpButton;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    assert_eq!(launcher_target(&app), None, "no tab, no target");

    let telnet = quick_telnet(&mut app, 23);
    let target = launcher_target(&app).expect("the active tab");
    assert_eq!((target.tab, target.button), (telnet, SftpButton::Hidden));

    let ssh = quick_ssh(&mut app, "switch");
    adopt_sftp_panel(&mut app, dir.path(), ssh, "switch");
    let target = launcher_target(&app).expect("the active tab");
    assert_eq!((target.tab, target.button), (ssh, SftpButton::Close));
    assert_eq!(target.panel.as_deref(), Some("SFTP - switch"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sftp_launcher_acts_on_the_focused_window_and_never_on_another_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let [(alpha, alpha_window), (bravo, bravo_window)] =
        session_windows(&mut app, ["alpha", "bravo"]);
    let acts_on = |app: &App| launcher_target(app).map(|target| target.tab);

    focus_window(&mut app, alpha_window);
    assert_eq!(acts_on(&app), Some(alpha));
    focus_window(&mut app, bravo_window);
    assert_eq!(acts_on(&app), Some(bravo));
    focus_window(&mut app, main);
    assert_eq!(
        acts_on(&app),
        None,
        "the main window has no tab: no fall-through"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_sftp_from_the_launcher_or_a_panel_header_unregisters_only_that_panel() {
    use crate::session::status_bar::SftpButton;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let first = quick_ssh(&mut app, "alpha");
    let second = quick_ssh(&mut app, "bravo");
    let first_key = adopt_sftp_panel(&mut app, dir.path(), first, "alpha");
    let second_key = adopt_sftp_panel(&mut app, dir.path(), second, "bravo");

    // The header Close SFTP of the panel of `first` while `second` is the active tab.
    let pressed = {
        let header = app
            .panels
            .host::<SftpPanel>(&first_key.panel_id())
            .expect("panel")
            .header_actions()
            .expect("a header control");
        crate::panels::focus_probe::Probe::new(header)
            .activate_each(iced::keyboard::key::Named::Enter)
    };
    let [messages] = &pressed[..] else {
        panic!("one control: {pressed:?}");
    };
    for message in messages.clone() {
        let _ = app.update(message);
    }

    assert!(!app.session_sftp.is_open(first));
    assert!(
        app.panels
            .host::<SftpPanel>(&first_key.panel_id())
            .is_none()
    );
    assert!(app.session_sftp.is_open(second), "the other panel stays");
    assert!(
        app.panels
            .host::<SftpPanel>(&second_key.panel_id())
            .is_some()
    );
    assert!(
        app.panels
            .host::<SftpLauncher>(&SftpLauncher::panel_id())
            .is_some(),
        "the launcher stays"
    );

    // The launcher's own Close SFTP closes the panel of the tab it names.
    let target = launcher_target(&app).expect("the active tab");
    assert_eq!(target.tab, second);
    assert_eq!(target.button, SftpButton::Close);
    let _ = app.update(Message::Session(session::Message::Bar(
        second,
        BarAction::Sftp,
    )));
    assert!(!app.session_sftp.is_open(second));
    assert_eq!(
        launcher_target(&app).map(|target| target.button),
        Some(SftpButton::Hidden)
    );
    assert!(
        app.panels
            .host::<SftpLauncher>(&SftpLauncher::panel_id())
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sftp_chord_opens_nothing_while_the_drawer_is_hidden_but_still_closes_a_panel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let tab = quick_ssh(&mut app, "switch");
    connected(&mut app, tab).await;
    let sftp = |app: &App| app.status_bar_message(tab, BarAction::Sftp);
    let toggle_drawer = |app: &mut App| {
        let _ = app.update(Message::Panels(panels::Message::ToggleView(
            ViewItem::Drawer,
        )));
    };
    assert!(sftp(&app).is_some(), "the drawer is shown: the chord opens");

    toggle_drawer(&mut app);
    assert!(sftp(&app).is_none(), "hidden: nothing to open");
    assert_eq!(
        app.update(Message::Chrome(Some(main), Chord::Sftp)).units(),
        0
    );
    assert!(!app.session_sftp.is_open(tab));
    assert!(!app.sessions.has_prompt(), "it does not even try");

    let key = adopt_sftp_panel(&mut app, dir.path(), tab, "switch");
    assert!(
        sftp(&app).is_some(),
        "an open panel can be closed with the drawer hidden"
    );
    let _ = app.update(Message::Chrome(Some(main), Chord::Sftp));
    assert!(!app.session_sftp.is_open(tab));
    assert!(app.panels.host::<SftpPanel>(&key.panel_id()).is_none());

    toggle_drawer(&mut app);
    assert!(sftp(&app).is_some(), "shown again: the chord opens");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sftp_panel_opened_while_the_drawer_is_shown_is_listed_again_after_hiding_and_showing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let tab = quick_ssh(&mut app, "switch");
    let key = adopt_sftp_panel(&mut app, dir.path(), tab, "switch");
    let id = key.panel_id();
    assert!(app.panels.host::<SftpPanel>(&id).is_some(), "registered");
    // The panel layer alone: the app would also drop a panel whose connection is a stand-in.
    let toggle_drawer = |app: &mut App| {
        let _ = app
            .panels
            .update(panels::Message::ToggleView(ViewItem::Drawer));
    };

    toggle_drawer(&mut app);
    toggle_drawer(&mut app);

    assert!(app.panels.host::<SftpPanel>(&id).is_some());
    assert_eq!(app.panels.dock().slot_of(&id), Some(Slot::Bottom));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_ssh_tab_takes_the_launcher_off_it() {
    use crate::session::status_bar::SftpButton;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let tab = quick_ssh(&mut app, "switch");
    adopt_sftp_panel(&mut app, dir.path(), tab, "switch");
    assert_eq!(
        launcher_target(&app).map(|target| target.button),
        Some(SftpButton::Close)
    );

    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::CloseTab(tab),
    )));

    let target = launcher_target(&app);
    assert!(target.is_none_or(|target| target.tab != tab));
}
