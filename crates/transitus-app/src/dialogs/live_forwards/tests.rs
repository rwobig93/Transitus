use iced::keyboard::key::Named;
use transitus_core::model::ForwardingFeature;
use transitus_ssh::forward::ForwardKind as Running;

use super::*;
use crate::credential_origin::probe::texts;
use crate::dialogs::keys::harness::Ui;

fn tab() -> TabId {
    TabId::test(4)
}

fn open() -> LiveForwards {
    LiveForwards::new(tab())
}

fn running(key: u64, port: u16) -> ActiveForwardInfo {
    ActiveForwardInfo {
        key: ForwardKey::from_number(key),
        kind: Running::local(port, "db.internal", 5432),
    }
}

fn fill(window: &mut LiveForwards, bind_port: &str, host: &str, port: &str) {
    let gate = SshForwardingGate::default();
    for edit in [
        RowEdit::BindPort(bind_port.to_owned()),
        RowEdit::TargetHost(host.to_owned()),
        RowEdit::TargetPort(port.to_owned()),
    ] {
        window.update(Message::Row(edit), gate);
    }
}

fn shown(
    window: &LiveForwards,
    active: &[ActiveForwardInfo],
    gate: SshForwardingGate,
) -> Vec<String> {
    let context = Context {
        active,
        gate,
        credentials: &[],
        vault_unopened: false,
    };
    texts(window.view(&context))
}

#[test]
fn an_invalid_port_shows_the_editors_message_and_asks_for_nothing() {
    let gate = SshForwardingGate::default();
    let mut window = open();
    fill(&mut window, "not a port", "db.internal", "5432");

    assert_eq!(window.update(Message::Add, gate), Action::None);
    let lines = shown(&window, &[], gate);
    assert!(
        lines.contains(&strings::forward_problem(ForwardProblem::BindPort).to_owned()),
        "{lines:?}"
    );

    // Editing the row takes the message away.
    window.update(Message::Row(RowEdit::BindPort(String::new())), gate);
    assert!(
        !shown(&window, &[], gate)
            .contains(&strings::forward_problem(ForwardProblem::BindPort).to_owned())
    );
}

#[test]
fn a_valid_form_asks_for_the_forward_once_and_clears_when_it_started() {
    let gate = SshForwardingGate::default();
    let mut window = open();
    fill(&mut window, "8080", "db.internal", "5432");

    let Action::Add(spec) = window.update(Message::Add, gate) else {
        panic!("a valid form adds");
    };
    assert_eq!(
        spec,
        PortForwardSpec::Local {
            bind_addr: "127.0.0.1".into(),
            bind_port: 8080,
            remote_host: "db.internal".into(),
            remote_port: 5432,
            allow_non_loopback_bind: false,
        }
    );
    assert_eq!(
        window.update(Message::Add, gate),
        Action::None,
        "one request at a time"
    );

    window.update(Message::Added(Ok(())), gate);
    assert_eq!(window.row(), &ForwardRow::new(ForwardKind::Local));
    assert_eq!(window.error(), None);
}

#[test]
fn the_error_of_the_session_stays_under_the_form_and_keeps_what_was_typed() {
    let gate = SshForwardingGate::default();
    let mut window = open();
    fill(&mut window, "8080", "db.internal", "5432");
    let typed = window.row().clone();
    window.update(Message::Add, gate);

    window.update(
        Message::Added(Err("could not bind 127.0.0.1:8080".into())),
        gate,
    );

    assert_eq!(window.error(), Some("could not bind 127.0.0.1:8080"));
    assert_eq!(window.row(), &typed);
    assert!(shown(&window, &[], gate).contains(&"could not bind 127.0.0.1:8080".to_owned()));
    assert!(
        matches!(window.update(Message::Add, gate), Action::Add(_)),
        "the form can be sent again"
    );
}

#[test]
fn every_running_forward_is_listed_with_its_own_stop_button() {
    let gate = SshForwardingGate::default();
    let mut window = open();
    let active = [running(3, 8080), running(9, 8081)];

    let lines = shown(&window, &active, gate);
    for info in &active {
        assert!(
            lines.contains(&strings::session_forward_detail(&info.kind)),
            "{lines:?}"
        );
    }
    let stops = lines
        .iter()
        .filter(|line| line.as_str() == strings::LIVE_FORWARDS_STOP)
        .count();
    assert_eq!(stops, 2);
    assert!(shown(&window, &[], gate).contains(&strings::LIVE_FORWARDS_NONE.to_owned()));

    assert_eq!(
        window.update(Message::Stop(ForwardKey::from_number(9)), gate),
        Action::Stop(ForwardKey::from_number(9))
    );
    window.update(
        Message::Stopped(Err("no active forward fwd-9".into())),
        gate,
    );
    assert_eq!(window.error(), Some("no active forward fwd-9"));
}

#[test]
fn the_window_says_changes_last_for_this_connection_only() {
    let lines = shown(&open(), &[], SshForwardingGate::default());
    assert!(
        lines.contains(&strings::LIVE_FORWARDS_NOTE.to_owned()),
        "{lines:?}"
    );
}

#[test]
fn forbidden_port_forwarding_shows_the_lock_and_disables_add() {
    let gate = SshForwardingGate {
        port_forwarding: false,
        ..SshForwardingGate::default()
    };
    let mut window = open();
    fill(&mut window, "8080", "db.internal", "5432");

    assert_eq!(window.update(Message::Add, gate), Action::None);
    let lines = shown(&window, &[], gate);
    assert!(
        lines.contains(&strings::forwarding_denied(ForwardingFeature::PortForwarding).to_owned()),
        "{lines:?}"
    );

    let context = Context {
        active: &[],
        gate,
        credentials: &[],
        vault_unopened: false,
    };
    let mut ui = Ui::new(window.view(&context));
    assert!(ui.tap(Named::Enter).is_empty(), "Enter adds nothing");
    drop(ui);
    let mut ui = Ui::new(window.view(&context));
    ui.focus(ADD_ID);
    assert!(
        ui.tap(Named::Enter).is_empty(),
        "the Add button is disabled"
    );
}

#[test]
fn forbidden_binds_beyond_loopback_show_the_lock_and_refuse_an_exposed_row() {
    let gate = SshForwardingGate {
        non_loopback_binds: false,
        ..SshForwardingGate::default()
    };
    let mut window = open();
    fill(&mut window, "8080", "db.internal", "5432");
    window.update(Message::Row(RowEdit::BindAddr("0.0.0.0".into())), gate);
    window.update(Message::Row(RowEdit::AllowNonLoopback(true)), gate);

    assert_eq!(window.update(Message::Add, gate), Action::None);
    let lines = shown(&window, &[], gate);
    assert!(
        lines.contains(&strings::EDITOR_FORWARD_BINDS_LOCKED.to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&strings::forward_problem(ForwardProblem::NonLoopbackForbidden).to_owned()),
        "{lines:?}"
    );
}

#[test]
fn enter_adds_and_escape_and_close_end_the_window() {
    let gate = SshForwardingGate::default();
    let context = Context {
        active: &[],
        gate,
        credentials: &[],
        vault_unopened: false,
    };
    let window = open();

    let mut ui = Ui::new(window.view(&context));
    assert_eq!(ui.tap(Named::Escape), [Message::Close]);
    drop(ui);
    let mut ui = Ui::new(window.view(&context));
    assert_eq!(ui.tap(Named::Enter), [Message::Add]);
    drop(ui);
    let mut ui = Ui::new(window.view(&context));
    ui.focus(CLOSE_ID);
    assert_eq!(ui.tap(Named::Enter), [Message::Close]);
}

#[test]
fn a_tab_has_one_window_and_a_closed_window_is_dropped() {
    let mut windows = LiveForwardWindows::default();
    let window = window::Id::unique();
    windows.open(window, tab());

    assert_eq!(windows.windows_for(tab()).collect::<Vec<_>>(), [window]);
    assert_eq!(windows.windows_for(TabId::test(5)).count(), 0);
    assert_eq!(windows.tab(window), Some(tab()));
    let context = Context {
        active: &[],
        gate: SshForwardingGate::default(),
        credentials: &[],
        vault_unopened: false,
    };
    assert!(texts(windows.view(window::Id::unique(), &context)).is_empty());

    windows.retain_open(|_| false);
    assert_eq!(windows.tab(window), None);
}
