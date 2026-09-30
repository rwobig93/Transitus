use transitus_core::model::{FolderId, ProxyRef, RdpDisplaySettings, RdpSessionConfig};
use transitus_core::settings::{ProxyConfig, ProxyKind, WindowMode};
use transitus_proto::transport::{ErrorKind, TransportState};

use super::*;
use crate::session::connect::DisconnectReason;
use crate::session::spec::SessionKey;
use crate::session::test_support::policy;

fn windows() -> WindowModes {
    let (mut windows, _) = WindowModes::new(WindowMode::Central, policy());
    if let Some(workspace) = windows.workspace_mut(windows.main_window()) {
        workspace.close_all();
        workspace.take_events();
    }
    windows.take_events();
    windows
}

fn saved(protocol: ProtocolConfig) -> Session {
    Session {
        id: SessionId::random(),
        name: "win-desk".into(),
        folder: FolderId::random(),
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
    }
}

fn rdp(security: RdpSecurity, proxy: Option<ProxyRef>) -> ProtocolConfig {
    ProtocolConfig::Rdp(RdpSessionConfig {
        host: "win.example".into(),
        port: 3390,
        display: RdpDisplaySettings {
            scale_percent: Some(150),
        },
        credential: None,
        proxy,
        security,
        reconnect_attempts: 3,
    })
}

fn target(security: RdpSecurity) -> RdpTarget {
    RdpTarget::from_session(&saved(rdp(security, None)), &ProxyMode::System)
        .expect("an RDP session")
        .expect("connectable")
}

/// Goes through the account dialog for `target` and returns the tab it opened.
fn connect(rdp: &mut RdpSessions, windows: &mut WindowModes, target: RdpTarget) -> TabId {
    let _ = rdp.ask_account(Ok(target), None);
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Username("alice".into())),
        windows,
    );
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Password("pw".into())),
        windows,
    );
    let _ = rdp.update(Message::Prompt(prompt::Message::Submit), windows);
    assert!(!rdp.has_prompt(), "the dialog closed");
    let tab = windows
        .main_workspace()
        .and_then(|workspace| workspace.active_tab())
        .map(|tab| tab.id())
        .expect("a tab opened");
    assert!(rdp.contains(tab));
    tab
}

#[test]
fn keys_round_trip_and_are_never_terminal_session_keys() {
    let keys = [
        RdpKey::Saved(SessionId::random()),
        RdpKey::Quick {
            host: "::1".into(),
            port: 3389,
        },
    ];
    for key in keys {
        let text = key.to_string();
        assert_eq!(text.parse::<RdpKey>(), Ok(key));
        assert!(text.parse::<SessionKey>().is_err(), "{text}");
    }
    for bad in [
        "rdp:quick::3389",
        "rdp:saved:nope",
        "quick:rdp:h:1",
        "rdp:quick:h:x",
    ] {
        assert!(bad.parse::<RdpKey>().is_err(), "{bad}");
    }
}

#[test]
fn a_saved_rdp_session_becomes_a_target_and_other_protocols_are_left_alone() {
    let session = saved(rdp(RdpSecurity::TlsOnly, None));
    let target = RdpTarget::from_session(&session, &ProxyMode::System)
        .expect("RDP")
        .expect("connectable");
    assert_eq!(target.key, RdpKey::Saved(session.id));
    assert_eq!(target.endpoint(), "win.example:3390");
    assert_eq!(
        (
            target.security,
            target.scale_percent,
            target.reconnect_attempts
        ),
        (RdpSecurity::TlsOnly, Some(150), 3)
    );

    let telnet = saved(ProtocolConfig::Telnet(
        transitus_core::model::TelnetSessionConfig {
            host: "h".into(),
            port: 23,
            terminal_type: "xterm".into(),
            credential: None,
            proxy: None,
        },
    ));
    assert!(RdpTarget::from_session(&telnet, &ProxyMode::System).is_none());
}

#[test]
fn sessions_behind_a_proxy_are_refused_instead_of_connected_directly() {
    let proxy = ProxyRef::Http {
        host: "proxy".into(),
        port: 3128,
        credential: None,
    };
    let session = saved(rdp(RdpSecurity::Nla, Some(proxy)));
    assert!(matches!(
        RdpTarget::from_session(&session, &ProxyMode::System),
        Some(Err(_))
    ));
    let app_proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "proxy".into(),
        port: 1080,
        credential: None,
    });
    let quick = QuickConnect {
        protocol: QuickProtocol::Rdp,
        host: "h".into(),
        port: 3389,
    };
    assert!(matches!(RdpTarget::quick(&quick, &app_proxy), Some(Err(_))));
    assert!(matches!(
        RdpTarget::quick(&quick, &ProxyMode::System),
        Some(Ok(_))
    ));
}

#[test]
fn the_nla_opt_out_shows_a_standing_warning_and_nla_does_not() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();

    let legacy = connect(&mut rdp, &mut windows, target(RdpSecurity::TlsOnly));
    let (summary, warnings) = rdp.status(legacy).expect("status");
    assert_eq!(warnings, [strings::RDP_NLA_OFF_WARNING]);
    assert!(summary.contains(strings::rdp_security_label(RdpSecurity::TlsOnly)));

    let nla = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    assert_eq!(rdp.status(nla).expect("status").1, Vec::<&str>::new());

    // The warning stays through every state.
    let _ = rdp.update(
        Message::Event {
            tab: legacy,
            generation: 1,
            event: RdpEvent::State(TransportState::Failed(ErrorKind::Io)),
        },
        &mut windows,
    );
    assert_eq!(
        rdp.status(legacy).expect("status").1,
        [strings::RDP_NLA_OFF_WARNING]
    );
}

#[test]
fn session_events_drive_the_shared_state_machine_and_stale_ones_are_ignored() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let event = |generation, event| Message::Event {
        tab,
        generation,
        event,
    };

    let _ = rdp.update(
        event(1, RdpEvent::State(TransportState::Connected)),
        &mut windows,
    );
    assert_eq!(rdp.state(tab), Some(&ConnectionState::Connected));
    let _ = rdp.update(
        event(
            1,
            RdpEvent::Desktop {
                width: 1920,
                height: 1080,
                scale: 1.5,
            },
        ),
        &mut windows,
    );
    let _ = rdp.update(
        event(1, RdpEvent::State(TransportState::Reconnecting)),
        &mut windows,
    );
    let _ = rdp.update(
        event(
            1,
            RdpEvent::Reconnecting {
                attempt: 2,
                max_attempts: 3,
                delay: Duration::from_secs(1),
            },
        ),
        &mut windows,
    );
    let (summary, _) = rdp.status(tab).expect("status");
    assert!(
        summary.contains(&strings::rdp_desktop(1920, 1080, 1.5)),
        "{summary}"
    );
    assert!(
        summary.contains(&strings::rdp_reconnect_attempt(2, 3)),
        "{summary}"
    );

    // A previous session's late events change nothing.
    let _ = rdp.update(
        event(0, RdpEvent::State(TransportState::Closed)),
        &mut windows,
    );
    assert_eq!(rdp.state(tab), Some(&ConnectionState::Reconnecting));

    let _ = rdp.update(event(1, RdpEvent::Error("link down".into())), &mut windows);
    let _ = rdp.update(Message::Ended { tab, generation: 1 }, &mut windows);
    assert!(matches!(
        rdp.state(tab),
        Some(ConnectionState::Disconnected(DisconnectReason::ConnectionLost { detail: Some(d) }))
            if d == "link down"
    ));
}

#[test]
fn a_user_disconnect_is_final_and_closing_the_tab_forgets_the_session() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));

    let _ = rdp.update(Message::Bar(tab, BarAction::Disconnect), &mut windows);
    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 1,
            event: RdpEvent::State(TransportState::Failed(ErrorKind::Io)),
        },
        &mut windows,
    );
    assert_eq!(
        rdp.state(tab),
        Some(&ConnectionState::Disconnected(
            DisconnectReason::ClosedByUser
        ))
    );

    let window = windows.main_window();
    let dir = tempfile::tempdir().expect("tempdir");
    let (effective, _, _) =
        transitus_core::settings::load_effective(dir.path()).expect("default settings");
    let _ = rdp.on_workspace_event(
        window,
        workspace::Event::TabClosed { tab, session: None },
        &effective,
        &mut windows,
    );
    assert!(!rdp.contains(tab));
}

#[test]
fn a_manual_reconnect_asks_for_the_account_again_with_the_user_name_remembered() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));

    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);
    assert!(rdp.has_prompt());
    // Only the password is typed again; the remembered user name is prefilled.
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Password("pw".into())),
        &mut windows,
    );
    let _ = rdp.update(Message::Prompt(prompt::Message::Submit), &mut windows);
    assert!(!rdp.has_prompt());
    assert!(rdp.contains(tab), "the same tab is reused");
    let tabs = windows
        .main_workspace()
        .map(|workspace| workspace.tabs().count())
        .unwrap_or_default();
    assert_eq!(tabs, 1);
}
