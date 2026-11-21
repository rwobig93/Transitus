use super::*;

#[test]
fn the_send_panel_is_docked_at_the_bottom_and_its_sends_reach_the_session_registry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let id = CommandPanel::panel_id();
    assert_eq!(app.panels.dock().slot_of(&id), Some(Slot::Bottom));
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

    let route = |app: &mut App, message| {
        let _ = app.update(Message::CommandPanel(message));
    };
    route(
        &mut app,
        command_panel::Message::TargetChosen(command_panel::TargetChoice::Window),
    );
    route(
        &mut app,
        command_panel::Message::InputChanged(command_panel::Typed("show".to_owned())),
    );
    route(&mut app, command_panel::Message::Send);

    // Without a connector the tab is disconnected, so the registry refused the write.
    assert!(!app.sessions.is_connected(tab));
    let panel = app.panels.host::<CommandPanel>(&id).expect("registered");
    assert_eq!(panel.notice(), Some(strings::command_sent(0, 1).as_str()));
    drop(app.view(app.windows.main_window()));
}

#[test]
fn a_send_that_needs_confirming_opens_a_popup_and_focuses_its_cancel_button() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let id = CommandPanel::panel_id();
    app.panels
        .host_mut::<CommandPanel>(&id)
        .expect("registered")
        .open(dir.path(), &dir.path().join("data"));
    // A question is only drawn for a panel that is on screen.
    let _ = app.panels.open_drawer(&id);
    for host in ["one", "two"] {
        let _ = app.session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol: session_tree::QuickProtocol::Telnet,
                username: None,
                host: host.into(),
                port: 23,
                port_typed: true,
            },
        ));
    }
    let _ = app.update(Message::Settings(
        settings_screen::Message::SendThresholdEdited("1".to_owned()),
    ));
    let _ = app.update(Message::Settings(
        settings_screen::Message::SendThresholdSubmitted,
    ));
    let mut route = |message| app.update(Message::CommandPanel(message));
    let _ = route(command_panel::Message::TargetChosen(
        command_panel::TargetChoice::Window,
    ));
    let _ = route(command_panel::Message::InputChanged(command_panel::Typed(
        "show".to_owned(),
    )));
    assert!(!app.panels.has_popup());

    let task = app.update(Message::CommandPanel(command_panel::Message::Send));

    assert!(app.panels.has_popup(), "the question is a popup");
    assert_eq!(task.units(), 1, "its safe button takes focus");
    let task = app.update(Message::CommandPanel(command_panel::Message::Cancel));
    assert!(!app.panels.has_popup());
    assert_eq!(task.units(), 0);
}

#[test]
fn a_key_chip_press_hands_focus_back_to_the_send_text_box() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::CommandPanel(command_panel::Message::RawToggled(
        true,
    )));

    let chip = app.update(Message::CommandPanel(command_panel::Message::InsertKey(
        transitus_core::button_bar::KeyToken::Tab,
    )));
    let typing = app.update(Message::CommandPanel(command_panel::Message::InputChanged(
        command_panel::Typed("x".to_owned()),
    )));

    assert_eq!(chip.units(), 1, "the text box takes focus back");
    assert_eq!(typing.units(), 0, "typing leaves focus alone");
}

/// Switches Close on action of the send drawer on, opens the drawer and types `show`.
fn arm_the_send_drawer(app: &mut App, close_on_action: bool) {
    let id = CommandPanel::panel_id();
    if app.panels.dock().close_on_action(&id) != close_on_action {
        let _ = app.update(Message::Panels(panels::Message::ToggleCloseOnAction(
            id.clone(),
        )));
    }
    let _ = app.panels.open_drawer(&id);
    for message in [
        command_panel::Message::TargetChosen(command_panel::TargetChoice::Window),
        command_panel::Message::InputChanged(command_panel::Typed("show".to_owned())),
    ] {
        let _ = app.update(Message::CommandPanel(message));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_closes_the_send_drawer_only_with_close_on_action_and_even_when_it_failed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let id = CommandPanel::panel_id();
    let tab = quick_telnet(&mut app, 23);
    assert!(!app.sessions.is_connected(tab), "the write will fail");

    arm_the_send_drawer(&mut app, false);
    let _ = app.update(Message::CommandPanel(command_panel::Message::Send));
    assert_eq!(app.panels.dock().drawer(), Some(&id), "off: stays open");

    arm_the_send_drawer(&mut app, true);
    let _ = app.update(Message::CommandPanel(command_panel::Message::Send));
    assert_eq!(
        app.panels.dock().drawer(),
        None,
        "on: an attempted send closes it"
    );
    let panel = app.panels.host::<CommandPanel>(&id).expect("registered");
    assert_eq!(
        panel.notice(),
        Some(strings::command_sent(0, 1).as_str()),
        "the failure stays readable after the drawer closed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_that_needs_confirming_closes_the_drawer_only_after_the_confirm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let id = CommandPanel::panel_id();
    app.panels
        .host_mut::<CommandPanel>(&id)
        .expect("registered")
        .open(dir.path(), &dir.path().join("data"));
    for port in [23, 24] {
        let _ = quick_telnet(&mut app, port);
    }
    for message in [
        settings_screen::Message::SendThresholdEdited("1".to_owned()),
        settings_screen::Message::SendThresholdSubmitted,
    ] {
        let _ = app.update(Message::Settings(message));
    }
    arm_the_send_drawer(&mut app, true);

    let _ = app.update(Message::CommandPanel(command_panel::Message::Send));
    assert!(app.panels.has_popup(), "the question is up");
    assert_eq!(app.panels.dock().drawer(), Some(&id), "nothing sent yet");

    let _ = app.update(Message::CommandPanel(command_panel::Message::Cancel));
    assert_eq!(app.panels.dock().drawer(), Some(&id), "a declined confirm");

    let _ = app.update(Message::CommandPanel(command_panel::Message::Send));
    let _ = app.update(Message::CommandPanel(command_panel::Message::Confirm));
    assert_eq!(
        app.panels.dock().drawer(),
        None,
        "the confirmed send closes it"
    );
}
