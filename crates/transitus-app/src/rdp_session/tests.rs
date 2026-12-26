use std::borrow::Cow;
use std::sync::Mutex;

use iced::window;
use transitus_core::logging::Secret;
use transitus_core::model::{
    ConnectAttemptsSettings, CredentialRef, Folder, FolderId, ProtocolConfig, ProxyRef,
    RdpDisplayOverrides, RdpScale, RdpSecurity, RdpSessionConfig, RdpShare, Session, SocksVersion,
    SshAuthMethod, SshSessionConfig, TerminalSettings,
};
use transitus_core::settings::{ProxyConfig, ProxyKind, WindowMode};
use transitus_core::storage::TypedStore;
use transitus_core::tab_title::TabTitleMode;
use transitus_display::Monitor;
use transitus_proto::transport::{ErrorKind, TransportState};
use transitus_rdp::{Dialer, SessionEnv};
use transitus_vault::{EntryKind, Vault};

use super::account::AccountPrint;
use super::status::segment_view;
use super::tab::Body;
use super::*;
use crate::session::connect::DisconnectReason;
use crate::session::spec::SessionKey;
use crate::session::test_support::policy;
use crate::widgets::remote_display;
use crate::workspace::{self, Content};

mod attempts;
mod gateway;
mod links;
mod profiles;
mod resume;
mod retry;
mod tunnel;
mod webauthn;

const STORE_BACKUPS: usize = 5;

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
        accent: None,
        id: SessionId::random(),
        name: "win-desk".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

fn rdp(security: RdpSecurity, proxy: Option<ProxyRef>) -> ProtocolConfig {
    ProtocolConfig::Rdp(RdpSessionConfig {
        host: "win.example".into(),
        port: Some(3390),
        display: RdpDisplayOverrides {
            scale_percent: Some(RdpScale::Percent(150)),
            ..Default::default()
        },
        credential: None,
        proxy: proxy.map(Into::into),
        security: Some(security),
        connect_timeout_secs: None,
        connect_attempts: Some(3),
        channels: Default::default(),
        action_bar: None,
        action_bar_position: None,
        gateway: None,
    })
}

/// `RdpTarget::from_session` with `session` the only saved session.
fn resolve(
    session: &Session,
    proxy: &ProxyMode,
    locked_proxy: bool,
) -> Option<Result<RdpTarget, String>> {
    let only: HashMap<SessionId, Session> = [(session.id, session.clone())].into();
    RdpTarget::from_session(session, &only, proxy, locked_proxy)
}

fn target(security: RdpSecurity) -> RdpTarget {
    resolve(&saved(rdp(security, None)), &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable")
}

/// Goes through the account dialog for `target` and returns the tab it opened.
fn connect(rdp: &mut RdpSessions, windows: &mut WindowModes, target: RdpTarget) -> TabId {
    let _ = rdp.ask_account(Ok(target), None, false);
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Username("alice".into())),
        windows,
    );
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Entry(
            crate::session::prompt::EntryMessage::Password("pw".into()),
        )),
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
            username: None,
        },
        RdpKey::Quick {
            host: "win".into(),
            port: 3389,
            username: Some(r"CORP\alice".into()),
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
        "rdp:quick:@h:3389",
    ] {
        assert!(bad.parse::<RdpKey>().is_err(), "{bad}");
    }
}

#[test]
fn a_saved_rdp_session_becomes_a_target_and_other_protocols_are_left_alone() {
    let session = saved(rdp(RdpSecurity::TlsOnly, None));
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("RDP")
        .expect("connectable");
    assert_eq!(target.key, RdpKey::Saved(session.id));
    assert_eq!(target.endpoint(), "win.example:3390");
    assert_eq!(
        (
            target.security,
            target.scale_percent,
            target.connect.max_attempts()
        ),
        (RdpSecurity::TlsOnly, Some(150), 3)
    );

    let telnet = saved(ProtocolConfig::Telnet(
        transitus_core::model::TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".into(),
            port: Some(23),
            terminal_type: Some("xterm".into()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        },
    ));
    assert!(resolve(&telnet, &ProxyMode::System, false).is_none());
}

fn jump_host(name: &str, port: u16, proxy: Option<ProxyRef>) -> Session {
    let mut session = saved(ProtocolConfig::Ssh(SshSessionConfig {
        host: "127.0.0.1".into(),
        port: Some(port),
        auth_method: Some(SshAuthMethod::Password),
        proxy: proxy.map(Into::into),
        ..Default::default()
    }));
    session.name = name.into();
    session
}

#[test]
fn a_session_behind_a_jump_host_or_proxy_resolves_its_chain() {
    let jump = jump_host("bastion", 22, None);
    let session = saved(rdp(RdpSecurity::Nla, Some(ProxyRef::Session(jump.id))));
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (session.id, session.clone())].into();
    let jumped = RdpTarget::from_session(&session, &store, &ProxyMode::System, false)
        .expect("RDP")
        .expect("resolves");
    assert_eq!(jumped.route().as_deref(), Some("bastion -> win-desk"));
    assert_eq!(
        (jumped.host.as_str(), jumped.port),
        ("win.example", 3390),
        "the server stays the destination"
    );

    let own_proxy = saved(rdp(
        RdpSecurity::Nla,
        Some(ProxyRef::http("proxy", 3128, None)),
    ));
    let proxied = resolve(&own_proxy, &ProxyMode::System, false)
        .expect("RDP")
        .expect("resolves");
    assert!(proxied.chain.is_some());

    let direct = resolve(
        &saved(rdp(RdpSecurity::Nla, None)),
        &ProxyMode::System,
        false,
    )
    .expect("RDP")
    .expect("resolves");
    assert!(direct.chain.is_none() && direct.route().is_none());
}

#[test]
fn the_app_wide_proxy_applies_to_saved_and_quick_sessions() {
    let app_proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "proxy".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    });
    let saved = resolve(&saved(rdp(RdpSecurity::Nla, None)), &app_proxy, false)
        .expect("RDP")
        .expect("resolves");
    assert!(saved.chain.is_some());

    let quick = QuickConnect {
        protocol: QuickProtocol::Rdp,
        username: None,
        host: "h".into(),
        port: 3389,
        port_typed: true,
    };
    let proxied = RdpTarget::quick(
        &quick,
        &QuickProfile::builtin(ProfileProtocol::Rdp),
        &app_proxy,
    )
    .expect("RDP")
    .expect("resolves");
    assert!(proxied.chain.is_some());
    let direct = RdpTarget::quick(
        &quick,
        &QuickProfile::builtin(ProfileProtocol::Rdp),
        &ProxyMode::System,
    )
    .expect("RDP")
    .expect("resolves");
    assert!(direct.chain.is_none());
}

#[test]
fn a_jump_host_loop_is_an_error_not_a_connection() {
    let mut jump = jump_host("bastion", 22, None);
    let session = saved(rdp(RdpSecurity::Nla, Some(ProxyRef::Session(jump.id))));
    if let ProtocolConfig::Ssh(ssh) = &mut jump.protocol {
        ssh.proxy = Some(ProxyRef::Session(session.id).into());
    }
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (session.id, session.clone())].into();
    assert!(matches!(
        RdpTarget::from_session(&session, &store, &ProxyMode::System, false),
        Some(Err(_))
    ));
}

#[test]
fn a_locked_proxy_ignores_the_jump_host_of_the_session_but_not_the_app_wide_proxy() {
    let session = saved(rdp(
        RdpSecurity::Nla,
        Some(ProxyRef::http("own-proxy", 3128, None)),
    ));
    let app_proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "app-proxy".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    });

    let direct = resolve(&session, &ProxyMode::System, true)
        .expect("RDP")
        .expect("resolves");
    assert!(direct.chain.is_none(), "the session's own proxy is ignored");
    let policy = resolve(&session, &app_proxy, true)
        .expect("RDP")
        .expect("resolves");
    let route = policy.route().expect("through the app-wide proxy");
    assert!(
        route.contains("app-proxy") && !route.contains("own-proxy"),
        "{route}"
    );
}

#[test]
fn a_chained_session_shows_its_route_and_never_dials_without_a_chain_source() {
    let jump = jump_host("bastion", 22, None);
    let session = saved(rdp(RdpSecurity::Nla, Some(ProxyRef::Session(jump.id))));
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (session.id, session.clone())].into();
    let chained = RdpTarget::from_session(&session, &store, &ProxyMode::System, false)
        .expect("RDP")
        .expect("resolves");

    assert!(
        chained.dialer(None, TabId::test(1), None).is_err(),
        "no direct fallback when the chain cannot be opened"
    );
    assert!(
        target(RdpSecurity::Nla)
            .dialer(None, TabId::test(1), None)
            .is_ok()
    );

    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, chained);
    let (summary, _) = rdp.status(tab).expect("status");
    assert!(summary.contains("via bastion -> win-desk"), "{summary}");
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
    assert_eq!(
        rdp.details(legacy).expect("details").warning_lines(),
        [strings::RDP_NLA_OFF_WARNING]
    );
    assert!(
        rdp.details(nla)
            .expect("details")
            .warning_lines()
            .is_empty()
    );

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
fn a_redirect_shows_where_the_session_went_until_it_connects_to_the_saved_server_again() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let saved_endpoint = rdp.entries.get(&tab).expect("entry").target.endpoint();
    let event = |generation, event| Message::Event {
        tab,
        generation,
        event,
    };
    let connected_to = |endpoint: &str| {
        RdpEvent::Connected(transitus_rdp::ConnectionInfo {
            security: RdpSecurity::Nla,
            certificate: transitus_rdp::Fingerprint::of(b"certificate"),
            endpoint: endpoint.to_owned(),
            gateway_limits: None,
            graphics_pipeline_failed: None,
        })
    };
    let summary = |rdp: &RdpSessions| rdp.status(tab).expect("status").0;
    assert!(!summary(&rdp).contains(&strings::rdp_redirected("")));

    let _ = rdp.update(
        event(
            1,
            RdpEvent::Redirecting {
                endpoint: "host1:3389".into(),
            },
        ),
        &mut windows,
    );
    assert!(summary(&rdp).contains(&strings::rdp_redirected("host1:3389")));
    assert!(
        summary(&rdp).contains(&saved_endpoint),
        "the saved server stays named"
    );

    let _ = rdp.update(event(1, connected_to("host1:3389")), &mut windows);
    assert!(summary(&rdp).contains(&strings::rdp_redirected("host1:3389")));

    // After a lost link the reconnect starts at the saved server.
    let _ = rdp.update(event(1, connected_to(&saved_endpoint)), &mut windows);
    assert!(!summary(&rdp).contains(&strings::rdp_redirected("host1:3389")));

    // A manual reconnect is a new session: nothing of the redirect stays.
    let _ = rdp.update(
        event(
            1,
            RdpEvent::Redirecting {
                endpoint: "host2:3389".into(),
            },
        ),
        &mut windows,
    );
    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);
    for message in [
        prompt::Message::Entry(crate::session::prompt::EntryMessage::Password("pw".into())),
        prompt::Message::Submit,
    ] {
        let _ = rdp.update(Message::Prompt(message), &mut windows);
    }
    assert!(!summary(&rdp).contains(&strings::rdp_redirected("host2:3389")));
}

#[test]
fn the_certificate_of_the_current_connection_is_kept_and_a_redirect_target_replaces_it() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let saved_endpoint = rdp.entries.get(&tab).expect("entry").target.endpoint();
    let connected = |endpoint: &str, certificate: &[u8]| Message::Event {
        tab,
        generation: 1,
        event: RdpEvent::Connected(transitus_rdp::ConnectionInfo {
            security: RdpSecurity::Nla,
            certificate: transitus_rdp::Fingerprint::of(certificate),
            endpoint: endpoint.to_owned(),
            gateway_limits: None,
            graphics_pipeline_failed: None,
        }),
    };
    let shown = |rdp: &RdpSessions| {
        rdp.entries
            .get(&tab)
            .expect("entry")
            .certificate_fingerprint()
    };
    assert_eq!(shown(&rdp), None);

    let _ = rdp.update(connected(&saved_endpoint, b"saved"), &mut windows);
    let saved = format!("{:?}", transitus_rdp::Fingerprint::of(b"saved"));
    assert!(saved.starts_with("sha256:"));
    assert_eq!(shown(&rdp), Some(saved));

    let _ = rdp.update(connected("host1:3389", b"target"), &mut windows);
    let target = format!("{:?}", transitus_rdp::Fingerprint::of(b"target"));
    assert_eq!(shown(&rdp), Some(target));
}

#[test]
fn the_details_show_the_certificate_fingerprint_once_connected() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let endpoint = rdp.entries.get(&tab).expect("entry").target.endpoint();
    let fingerprint_row = |rdp: &RdpSessions| {
        rdp.details(tab)
            .expect("details")
            .lines_of(strings::SESSION_DETAILS_SECURITY)
            .map(<[String]>::to_vec)
            .unwrap_or_default()
            .into_iter()
            .find(|line| line.starts_with(strings::SESSION_DETAIL_CERTIFICATE_FINGERPRINT))
    };
    assert_eq!(fingerprint_row(&rdp), None, "no row before a connection");

    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 1,
            event: RdpEvent::Connected(transitus_rdp::ConnectionInfo {
                security: RdpSecurity::Nla,
                certificate: transitus_rdp::Fingerprint::of(b"saved"),
                endpoint,
                gateway_limits: None,
                graphics_pipeline_failed: None,
            }),
        },
        &mut windows,
    );
    let expected = strings::session_detail_row(
        strings::SESSION_DETAIL_CERTIFICATE_FINGERPRINT,
        &format!("{:?}", transitus_rdp::Fingerprint::of(b"saved")),
    );
    assert_eq!(fingerprint_row(&rdp), Some(expected));
}

/// A connection that draws with the classic codecs because the graphics pipeline failed on an
/// earlier connection of the session says so, for as long as that lasts.
#[test]
fn a_graphics_pipeline_fallback_is_a_warning_while_it_lasts() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let endpoint = rdp.entries.get(&tab).expect("entry").target.endpoint();
    let connected = |failed: Option<&str>| Message::Event {
        tab,
        generation: 1,
        event: RdpEvent::Connected(transitus_rdp::ConnectionInfo {
            security: RdpSecurity::Nla,
            certificate: transitus_rdp::Fingerprint::of(b"saved"),
            endpoint: endpoint.clone(),
            gateway_limits: None,
            graphics_pipeline_failed: failed.map(str::to_owned),
        }),
    };
    let warning = strings::rdp_graphics_pipeline_failed("bad PDU");
    let warned = |rdp: &RdpSessions| {
        rdp.entries[&tab]
            .warnings()
            .iter()
            .any(|shown| shown.as_ref() == warning)
    };

    let _ = rdp.update(connected(Some("bad PDU")), &mut windows);
    assert!(warned(&rdp));

    let _ = rdp.update(connected(None), &mut windows);
    assert!(!warned(&rdp));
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
    let (effective, locked, _) =
        transitus_core::settings::load_effective(dir.path()).expect("default settings");
    let _ = rdp.on_workspace_event(
        window,
        workspace::Event::TabClosed { tab, session: None },
        &effective,
        &locked,
        &mut windows,
    );
    assert!(!rdp.contains(tab));
}

/// Two local monitors: a 150 % primary and a 100 % one to its left, 200 px lower.
fn two_monitors() -> Vec<Monitor> {
    let monitor = |name: &str, x: i32, y: i32, scale: f32| Monitor {
        name: name.into(),
        x,
        y,
        width: 1920,
        height: 1080,
        scale,
        primary: x == 0,
    };
    vec![
        monitor("\\\\.\\DISPLAY1", 0, 0, 1.5),
        monitor("\\\\.\\DISPLAY2", -1920, 200, 1.0),
    ]
}

fn monitor_windows(windows: &WindowModes) -> Vec<window::Id> {
    windows
        .registry()
        .ids_with_role(crate::windows::WindowRole::RemoteMonitor)
        .filter(|id| {
            windows
                .registry()
                .info(*id)
                .is_some_and(|info| info.lifecycle != crate::windows::Lifecycle::Closing)
        })
        .collect()
}

#[test]
fn a_multi_monitor_session_opens_a_window_per_monitor_and_ends_with_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    // Real trust store so the session starts (it dials a closed local port and fails).
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    rdp.monitor_source = two_monitors;
    let mut windows = windows();
    let target = RdpTarget::quick(
        &QuickConnect {
            protocol: QuickProtocol::Rdp,
            username: None,
            host: "127.0.0.1".into(),
            port: 1,
            port_typed: true,
        },
        &QuickProfile::builtin(ProfileProtocol::Rdp),
        &ProxyMode::System,
    )
    .expect("RDP")
    .expect("connectable");

    let _ = rdp.ask_account(Ok(target.clone()), None, false);
    for message in [
        prompt::Message::Username("alice".into()),
        prompt::Message::Entry(crate::session::prompt::EntryMessage::Password("pw".into())),
        prompt::Message::Monitors(monitor_picker::Message::OnMonitors(true)),
        prompt::Message::Submit,
    ] {
        let _ = rdp.update(Message::Prompt(message), &mut windows);
    }
    let tab = windows
        .main_workspace()
        .and_then(|workspace| workspace.active_tab())
        .map(|tab| tab.id())
        .expect("a tab opened");

    // Connected at once, without waiting for the tab's size, on both monitors.
    assert_eq!(monitor_windows(&windows).len(), 2);
    let (summary, _) = rdp.status(tab).expect("status");
    assert!(
        summary.contains(&strings::rdp_on_monitors(2, false)),
        "{summary}"
    );
    // The tab's own size requests do not reach a multi-monitor session.
    let _ = rdp.on_display(
        tab,
        remote_display::Event::Resize(DisplayRequest {
            width: 800,
            height: 600,
            scale: 1.0,
        }),
        &mut windows,
    );

    // The user closes the monitor windows: the session is disconnected, the tab stays.
    let group = rdp
        .entries
        .get(&tab)
        .and_then(|entry| entry.group)
        .expect("group");
    let _ = windows.close_monitor_windows(group);
    rdp.monitor_groups_closed(&[group]);
    assert_eq!(
        rdp.state(tab),
        Some(&ConnectionState::Disconnected(
            DisconnectReason::ClosedByUser
        ))
    );
    assert!(rdp.contains(tab));

    // A reconnect remembers the choice; the session ending closes its windows.
    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);
    for message in [
        prompt::Message::Entry(crate::session::prompt::EntryMessage::Password("pw".into())),
        prompt::Message::Submit,
    ] {
        let _ = rdp.update(Message::Prompt(message), &mut windows);
    }
    let reopened = monitor_windows(&windows);
    assert_eq!(reopened.len(), 2, "{reopened:?}");
    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 2,
            event: RdpEvent::State(TransportState::Failed(ErrorKind::Connect)),
        },
        &mut windows,
    );
    assert!(monitor_windows(&windows).is_empty());
}

/// Acceptance: the account dialog starts from the monitors the session saved; a change made
/// there is for the run only and never written to the session.
#[test]
fn the_account_dialog_starts_from_the_saved_monitors_and_a_change_is_for_the_run_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    let left_out = two_monitors()[1].name.clone();
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "127.0.0.1".into();
        config.port = Some(1);
        config.display.monitors = Some(RdpMonitorChoice {
            on_monitors: true,
            left_out: [left_out.clone()].into(),
            span: false,
        });
    }
    TypedStore::<Session>::open(dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");

    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    rdp.monitor_source = two_monitors;
    let mut windows = windows();
    let account = |rdp: &mut RdpSessions, windows: &mut WindowModes, more: Vec<prompt::Message>| {
        for message in [
            prompt::Message::Username("alice".into()),
            prompt::Message::Entry(crate::session::prompt::EntryMessage::Password("pw".into())),
        ]
        .into_iter()
        .chain(more)
        .chain([prompt::Message::Submit])
        {
            let _ = rdp.update(Message::Prompt(message), windows);
        }
    };

    // Untouched: only the monitor that was not left out, and nothing kept for the run.
    let _ = rdp.ask_account(Ok(target.clone()), None, false);
    account(&mut rdp, &mut windows, Vec::new());
    assert_eq!(monitor_windows(&windows).len(), 1);
    assert!(rdp.monitor_choices.is_empty());

    // Changed in the dialog: both monitors this time, and again on the next connect.
    let tab = windows
        .main_workspace()
        .and_then(|workspace| workspace.active_tab())
        .map(|tab| tab.id())
        .expect("a tab opened");
    let group = rdp
        .entries
        .get(&tab)
        .and_then(|entry| entry.group)
        .expect("group");
    let _ = windows.close_monitor_windows(group);
    rdp.monitor_groups_closed(&[group]);
    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);
    let more = vec![prompt::Message::Monitors(monitor_picker::Message::Select(
        left_out.clone(),
        true,
    ))];
    account(&mut rdp, &mut windows, more);
    assert_eq!(monitor_windows(&windows).len(), 2);
    assert_eq!(rdp.monitor_choices.len(), 1);

    let stored = TypedStore::<Session>::open(dir.path(), STORE_BACKUPS)
        .expect("store")
        .load(session.id)
        .expect("session")
        .into_value();
    assert_eq!(stored, session, "the session keeps its saved monitors");
}

#[test]
fn a_saved_monitor_choice_beyond_the_limits_starts_the_dialog_on_a_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.display.monitors = Some(RdpMonitorChoice {
            on_monitors: true,
            left_out: (0..33).map(|n| format!("DP-{n}")).collect(),
            span: false,
        });
    }
    TypedStore::<Session>::open(dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    assert_eq!(
        rdp.saved_monitors(&RdpKey::Saved(session.id)),
        RdpMonitorChoice::default()
    );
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
        Message::Prompt(prompt::Message::Entry(
            crate::session::prompt::EntryMessage::Password("pw".into()),
        )),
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

/// A saved RDP session in a store under `dir`, and a registry that reads that store.
fn stored_session(dir: &Path) -> (Session, TypedStore<Session>, RdpSessions) {
    let session = saved(rdp(RdpSecurity::Nla, None));
    let store = TypedStore::<Session>::open(dir, STORE_BACKUPS).expect("store");
    store.save(&session).expect("save");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir, VaultSlot::default(), false);
    (session, store, rdp)
}

/// Answers the account dialog a reconnect opened (only the password is typed again).
fn finish_reconnect(rdp: &mut RdpSessions, windows: &mut WindowModes) {
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Entry(
            crate::session::prompt::EntryMessage::Password("pw".into()),
        )),
        windows,
    );
    let _ = rdp.update(Message::Prompt(prompt::Message::Submit), windows);
    assert!(!rdp.has_prompt(), "the dialog closed");
}

#[test]
fn a_manual_reconnect_reads_the_saved_session_again_so_edits_apply() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut session, store, mut rdp) = stored_session(dir.path());
    let mut windows = windows();
    let tab = connect(
        &mut rdp,
        &mut windows,
        resolve(&session, &ProxyMode::System, false)
            .expect("an RDP session")
            .expect("connectable"),
    );
    assert_eq!(rdp.entries[&tab].target.endpoint(), "win.example:3390");
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "new.example".into();
        config.port = Some(3391);
    }
    store.save(&session).expect("edit");

    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);
    finish_reconnect(&mut rdp, &mut windows);

    assert_eq!(rdp.entries[&tab].target.endpoint(), "new.example:3391");
}

/// A tab of `session` whose connect failed, so its body offers Retry and Edit credentials. The
/// target dials a closed local port, which the failure event stands in for.
fn failed_tab(rdp: &mut RdpSessions, windows: &mut WindowModes, session: &Session) -> TabId {
    let tab = connect(
        rdp,
        windows,
        local(
            resolve(session, &ProxyMode::System, false)
                .expect("an RDP session")
                .expect("connectable"),
        ),
    );
    report_size(rdp, windows, tab);
    send(
        rdp,
        windows,
        tab,
        RdpEvent::State(TransportState::Failed(ErrorKind::Io)),
    );
    assert!(
        rdp.entries[&tab]
            .snapshot()
            .actions()
            .contains(&TabAction::Retry),
        "the body offers a retry"
    );
    tab
}

#[test]
fn retry_and_edit_credentials_read_the_saved_session_again_so_edits_apply() {
    for action in [TabAction::Retry, TabAction::EditCredentials] {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut session, store, mut rdp) = stored_session(dir.path());
        let mut windows = windows();
        let tab = failed_tab(&mut rdp, &mut windows, &session);
        assert_eq!(rdp.entries[&tab].target.endpoint(), "127.0.0.1:1");
        if let ProtocolConfig::Rdp(config) = &mut session.protocol {
            config.host = "new.example".into();
            config.port = Some(3391);
        }
        store.save(&session).expect("edit");

        let _ = rdp.update(Message::Tab(tab, action), &mut windows);
        finish_reconnect(&mut rdp, &mut windows);

        assert_eq!(
            rdp.entries[&tab].target.endpoint(),
            "new.example:3391",
            "{action:?}"
        );
    }
}

#[test]
fn retry_of_a_deleted_session_keeps_the_target_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (session, store, mut rdp) = stored_session(dir.path());
    let mut windows = windows();
    let tab = failed_tab(&mut rdp, &mut windows, &session);
    store.delete(session.id).expect("delete");

    let _ = rdp.update(Message::Tab(tab, TabAction::Retry), &mut windows);

    let _ = rdp.update(Message::Prompt(prompt::Message::Dismiss), &mut windows);
    assert!(rdp.has_prompt(), "the notice was there, the dialog follows");
    finish_reconnect(&mut rdp, &mut windows);
    assert_eq!(rdp.entries[&tab].target.endpoint(), "127.0.0.1:1");
}

#[test]
fn a_manual_reconnect_of_a_deleted_session_keeps_the_target_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (session, store, mut rdp) = stored_session(dir.path());
    let mut windows = windows();
    let tab = connect(
        &mut rdp,
        &mut windows,
        resolve(&session, &ProxyMode::System, false)
            .expect("an RDP session")
            .expect("connectable"),
    );
    store.delete(session.id).expect("delete");

    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);

    // The notice comes first; dismissing it leaves the account dialog.
    let _ = rdp.update(Message::Prompt(prompt::Message::Dismiss), &mut windows);
    assert!(rdp.has_prompt(), "the notice was there, the dialog follows");
    finish_reconnect(&mut rdp, &mut windows);
    assert_eq!(rdp.entries[&tab].target.endpoint(), "win.example:3390");
}

#[test]
fn a_manual_reconnect_of_a_quick_tab_keeps_its_target_without_a_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (_, _, mut rdp) = stored_session(dir.path());
    let mut windows = windows();
    let request = QuickConnect {
        protocol: QuickProtocol::Rdp,
        username: None,
        host: "quick.example".into(),
        port: 3389,
        port_typed: true,
    };
    let quick = RdpTarget::quick(
        &request,
        &QuickProfile::builtin(ProfileProtocol::Rdp),
        &ProxyMode::System,
    )
    .expect("RDP")
    .expect("connectable");
    let tab = connect(&mut rdp, &mut windows, quick);

    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);

    finish_reconnect(&mut rdp, &mut windows);
    assert_eq!(rdp.entries[&tab].target.endpoint(), "quick.example:3389");
}

fn title_choice(mode: TabTitleMode, template: &str) -> TabTitle {
    TabTitle {
        mode,
        template: template.to_owned(),
    }
}

/// The text the tab strip draws for `tab` and the secondary-style suffix.
fn label_of(windows: &WindowModes, tab: TabId) -> (String, Option<String>) {
    let tab = windows
        .main_workspace()
        .and_then(|workspace| workspace.tabs().find(|candidate| candidate.id() == tab))
        .expect("the tab");
    let parts = tab.label_parts();
    (parts.main.to_owned(), parts.host_suffix.map(str::to_owned))
}

#[test]
fn a_tab_title_template_is_applied_when_the_session_opens_and_again_on_reconnect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut session, store, mut rdp) = stored_session(dir.path());
    TypedStore::<Folder>::open(dir.path(), STORE_BACKUPS)
        .expect("folder store")
        .save(&Folder {
            id: session.folder.expect("in a folder"),
            name: "Lab".into(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        })
        .expect("save the folder");
    session.terminal.tab_title = title_choice(
        TabTitleMode::Template,
        "{user}@{host}:{port} {protocol} {folder}",
    );
    store.save(&session).expect("save");
    let mut windows = windows();
    let target = rdp
        .saved_target(session.id, &ProxyMode::System, false)
        .expect("RDP")
        .expect("connectable");
    let tab = connect(&mut rdp, &mut windows, target);

    assert_eq!(
        label_of(&windows, tab),
        ("alice@win.example:3390 rdp Lab".to_owned(), None)
    );
    let name = windows
        .main_workspace()
        .and_then(|workspace| workspace.active_tab())
        .map(|tab| tab.title());
    assert_eq!(name, Some("win-desk"), "the tab keeps the session name");

    session.terminal.tab_title = title_choice(TabTitleMode::Template, "{host}");
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "new.example".into();
    }
    store.save(&session).expect("edit");
    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);
    finish_reconnect(&mut rdp, &mut windows);

    assert_eq!(label_of(&windows, tab).0, "new.example", "the reused tab");
}

#[test]
fn rdp_has_no_host_title_so_host_and_name_and_host_show_the_name() {
    for mode in [
        TabTitleMode::Host,
        TabTitleMode::NameAndHost,
        TabTitleMode::Name,
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut session, store, mut rdp) = stored_session(dir.path());
        session.terminal.tab_title = title_choice(mode, "");
        store.save(&session).expect("save");
        let mut windows = windows();
        let target = rdp
            .saved_target(session.id, &ProxyMode::System, false)
            .expect("RDP")
            .expect("connectable");
        let tab = connect(&mut rdp, &mut windows, target);

        assert_eq!(
            label_of(&windows, tab),
            ("win-desk".to_owned(), None),
            "{mode:?}"
        );
    }
}

#[test]
fn a_quick_rdp_connect_and_an_inheriting_session_follow_the_default_profile() {
    use transitus_core::model::RdpProtocolProfile;
    use transitus_core::profiles::Profiles;

    let dir = tempfile::tempdir().expect("tempdir");
    let (session, _, mut rdp) = stored_session(dir.path());
    let mut profile = RdpProtocolProfile::empty("Default".into());
    profile.tab_title.tab_title = title_choice(TabTitleMode::Template, "{protocol}://{host}");
    let mut profiles = Profiles::<RdpProtocolProfile>::open(dir.path()).expect("profiles");
    profiles.store.save(&profile).expect("save");
    profiles.set_default(Some(profile.id)).expect("default");
    let mut windows = windows();
    let request = QuickConnect {
        protocol: QuickProtocol::Rdp,
        username: None,
        host: "quick.example".into(),
        port: 3389,
        port_typed: true,
    };
    let quick = rdp
        .quick_target(&request, true, &ProxyMode::System)
        .expect("RDP")
        .expect("connectable");
    let quick_tab = connect(&mut rdp, &mut windows, quick);
    assert_eq!(label_of(&windows, quick_tab).0, "rdp://quick.example");

    let target = rdp
        .saved_target(session.id, &ProxyMode::System, false)
        .expect("RDP")
        .expect("connectable");
    let saved_tab = connect(&mut rdp, &mut windows, target);
    assert_eq!(label_of(&windows, saved_tab).0, "rdp://win.example");
}

/// A saved session on a closed local port (the connection fails fast) redirecting a reader,
/// signing in with it when `sign_in` is set.
fn smartcard_session(dir: &Path, sign_in: bool) -> RdpTarget {
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "127.0.0.1".into();
        config.port = Some(1);
        config.channels.smartcard = Some(RdpShare::On(transitus_core::model::RdpSmartCardShare {
            reader: "Reader 0".into(),
            sign_in_without_nla: sign_in,
        }));
    }
    TypedStore::<Session>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable")
}

/// Goes through the account dialog (typing a user name and `password` when it asks for one)
/// and starts the session as the tab's first size report does.
fn start_saved(
    rdp: &mut RdpSessions,
    windows: &mut WindowModes,
    target: RdpTarget,
    password: Option<&str>,
) -> TabId {
    let _ = rdp.ask_account(Ok(target), None, false);
    if let Some(password) = password {
        for message in [
            prompt::Message::Username("alice".into()),
            prompt::Message::Entry(crate::session::prompt::EntryMessage::Password(
                password.into(),
            )),
        ] {
            let _ = rdp.update(Message::Prompt(message), windows);
        }
    }
    let _ = rdp.update(Message::Prompt(prompt::Message::Submit), windows);
    assert!(!rdp.has_prompt(), "the dialog closed");
    let tab = windows
        .main_workspace()
        .and_then(|workspace| workspace.active_tab())
        .map(|tab| tab.id())
        .expect("a tab opened");
    let _ = rdp.on_display(
        tab,
        remote_display::Event::Resize(DisplayRequest {
            width: 800,
            height: 600,
            scale: 1.0,
        }),
        windows,
    );
    assert!(
        rdp.entries
            .get(&tab)
            .is_some_and(|entry| entry.session.is_some()),
        "the session started"
    );
    tab
}

/// Acceptance: a session with smart card sign-in connects without NLA and without a
/// password, shows the standing warnings in every state, and changes no other session; under
/// the admin policy the same session keeps NLA and asks for its password.
#[test]
fn smart_card_sign_in_turns_nla_off_for_that_session_only_unless_the_policy_forbids_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let signing_in = smartcard_session(dir.path(), true);
    let plain = smartcard_session(dir.path(), false);

    // Neither a password nor a user name is asked for.
    let tab = start_saved(&mut rdp, &mut windows, signing_in.clone(), None);
    let (summary, warnings) = rdp.status(tab).expect("status");
    assert!(
        summary.contains(strings::rdp_security_label(RdpSecurity::TlsOnly)),
        "{summary}"
    );
    for warning in [
        strings::RDP_NLA_OFF_WARNING,
        strings::RDP_SMARTCARD_SIGN_IN_WARNING,
        strings::RDP_SMARTCARD_SHARED_WARNING,
    ] {
        assert!(
            warnings.iter().any(|shown| *shown == warning),
            "{warnings:?}"
        );
    }
    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 1,
            event: RdpEvent::State(TransportState::Failed(ErrorKind::Connect)),
        },
        &mut windows,
    );
    let (_, after) = rdp.status(tab).expect("status");
    assert_eq!(after, warnings, "the warnings stay in every state");

    // Another session redirecting a reader keeps NLA.
    let other = start_saved(&mut rdp, &mut windows, plain, Some("pw"));
    let (summary, warnings) = rdp.status(other).expect("status");
    assert!(
        summary.contains(strings::rdp_security_label(RdpSecurity::Nla)),
        "{summary}"
    );
    assert_eq!(warnings, [strings::RDP_SMARTCARD_SHARED_WARNING]);

    // The admin policy forbids the fallback: the per-session choice does not turn NLA off,
    // and the password is asked for again.
    rdp.gate = RdpChannelGate {
        smartcard_nla_fallback: false,
        ..RdpChannelGate::default()
    };
    let forbidden = start_saved(&mut rdp, &mut windows, signing_in, Some("pw"));
    let (summary, warnings) = rdp.status(forbidden).expect("status");
    assert!(
        summary.contains(strings::rdp_security_label(RdpSecurity::Nla)),
        "{summary}"
    );
    assert_eq!(warnings, [strings::RDP_SMARTCARD_SHARED_WARNING]);
}

/// Decision N24: the policy forbidding the fallback blocks only the per-session sign-in; a
/// session whose own security is TLS-only keeps its redirected reader.
#[test]
fn a_tls_only_session_keeps_its_reader_when_the_policy_forbids_the_fallback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    rdp.gate = RdpChannelGate {
        smartcard_nla_fallback: false,
        ..RdpChannelGate::default()
    };
    let mut windows = windows();
    let mut tls_only = smartcard_session(dir.path(), false);
    tls_only.security = RdpSecurity::TlsOnly;

    let tab = start_saved(&mut rdp, &mut windows, tls_only, Some("pw"));
    let (summary, warnings) = rdp.status(tab).expect("status");
    assert!(
        summary.contains(strings::rdp_security_label(RdpSecurity::TlsOnly)),
        "{summary}"
    );
    assert_eq!(
        warnings,
        [
            strings::RDP_NLA_OFF_WARNING,
            strings::RDP_SMARTCARD_SHARED_WARNING
        ]
    );
}

/// A saved session on a closed local port sharing `folder`, read-only when `read_only` is set.
fn shared_folder_session(dir: &Path, folder: &Path, read_only: bool) -> RdpTarget {
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "127.0.0.1".into();
        config.port = Some(1);
        let mut share = transitus_core::model::RdpDriveShare::new(folder);
        share.read_only = read_only;
        config.channels.drive = Some(RdpShare::On(share));
    }
    TypedStore::<Session>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable")
}

/// The standing warning of a shared folder says what the server may do with it: a read-only
/// share is not described as one the server can change.
#[test]
fn the_drive_warning_follows_the_share_mode() {
    let dir = tempfile::tempdir().expect("tempdir");
    let folder = tempfile::tempdir().expect("folder");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();

    let read_only = shared_folder_session(dir.path(), folder.path(), true);
    let tab = start_saved(&mut rdp, &mut windows, read_only, Some("pw"));
    let (_, warnings) = rdp.status(tab).expect("status");
    assert_eq!(warnings, [strings::RDP_DRIVE_SHARED_READ_ONLY_WARNING]);

    let read_write = shared_folder_session(dir.path(), folder.path(), false);
    let tab = start_saved(&mut rdp, &mut windows, read_write, Some("pw"));
    let (_, warnings) = rdp.status(tab).expect("status");
    assert_eq!(warnings, [strings::RDP_DRIVE_SHARED_WARNING]);
}

fn tls_only_forbidden() -> RdpChannelGate {
    RdpChannelGate {
        tls_only: false,
        ..RdpChannelGate::default()
    }
}

fn not_started(detail: &str) -> ConnectionState {
    ConnectionState::Disconnected(DisconnectReason::NotStarted {
        detail: detail.to_owned(),
    })
}

/// A session that would run without NLA is refused with a notice before it asks for an
/// account, so no tab opens and nothing is sent.
#[test]
fn a_policy_forbidding_tls_only_refuses_such_a_session_before_the_account_dialog() {
    let mut rdp = RdpSessions {
        gate: tls_only_forbidden(),
        ..RdpSessions::default()
    };
    let mut windows = windows();

    let _ = rdp.ask_account(Ok(target(RdpSecurity::TlsOnly)), None, false);
    for message in [
        prompt::Message::Username("alice".into()),
        prompt::Message::Entry(crate::session::prompt::EntryMessage::Password("pw".into())),
        prompt::Message::Submit,
    ] {
        let _ = rdp.update(Message::Prompt(message), &mut windows);
    }
    assert!(rdp.has_prompt(), "a notice, not an account dialog");
    let tabs = |windows: &WindowModes| {
        windows
            .main_workspace()
            .map_or(0, |workspace| workspace.tabs().count())
    };
    assert_eq!(tabs(&windows), 0, "nothing was opened");

    let _ = rdp.update(Message::Prompt(prompt::Message::Dismiss), &mut windows);
    assert!(!rdp.has_prompt());

    // NLA is not affected.
    let _ = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    assert_eq!(tabs(&windows), 1);
}

/// Fail closed at the start itself: a TLS-only session whose dialog was answered before the
/// policy applied is not connected, with TLS only or with NLA instead.
#[test]
fn a_tls_only_session_is_not_started_while_the_policy_forbids_it() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tls = connect(&mut rdp, &mut windows, target(RdpSecurity::TlsOnly));
    let nla = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    rdp.gate = tls_only_forbidden();

    // The first tab is hidden by the second, so it starts with the size of its first showing.
    report_size(&mut rdp, &mut windows, tls);
    let _ = rdp.update(
        Message::StartDue {
            tab: nla,
            generation: 1,
        },
        &mut windows,
    );

    assert_eq!(
        rdp.state(tls),
        Some(&not_started(strings::RDP_TLS_ONLY_FORBIDDEN))
    );
    assert!(rdp.entries[&tls].session.is_none());
    assert!(
        rdp.entries[&tls].waiting.is_none(),
        "the credentials are dropped"
    );
    assert_eq!(
        rdp.state(nla),
        Some(&not_started(strings::SESSION_NOT_AVAILABLE)),
        "NLA passes the gate (this registry has no certificate trust to go on)"
    );
}

/// The status bar says whether the display holds the keyboard once the session is up
/// and the display is the tab body, and says nothing before that.
#[test]
fn the_status_bar_shows_whether_the_display_holds_the_keyboard_while_connected() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let main = windows.main_window();
    let cue = |rdp: &RdpSessions, windows: &WindowModes| {
        let display = windows
            .workspace(main)
            .and_then(|workspace| workspace.tabs().find(|t| t.id() == tab))
            .and_then(|tab| tab.content().display());
        rdp.entries
            .get(&tab)
            .and_then(|entry| entry.keyboard_cue(display))
    };
    assert_eq!(cue(&rdp, &windows), None, "not connected yet");

    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 1,
            event: RdpEvent::State(TransportState::Connected),
        },
        &mut windows,
    );
    assert_eq!(cue(&rdp, &windows), None, "the desktop is not drawn yet");
    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 1,
            event: RdpEvent::Frame,
        },
        &mut windows,
    );
    assert_eq!(cue(&rdp, &windows), Some(false));

    let display = windows
        .workspace_mut(main)
        .and_then(|workspace| workspace.display_mut(tab))
        .expect("display");
    let claim = display.claim_message(transitus_display::Modifiers::default());
    let _ = display.update(claim);
    assert_eq!(cue(&rdp, &windows), Some(true), "captured");

    let display = windows
        .workspace_mut(main)
        .and_then(|workspace| workspace.display_mut(tab))
        .expect("display");
    let _ = display.release_keyboard();
    assert_eq!(cue(&rdp, &windows), Some(false), "released");

    // The segment itself builds with the cue.
    assert!(rdp.segment(&windows, main).is_some());
}

/// The segment draws no Disconnect and no Reconnect button, before or after the session ended;
/// the chord and the tab menu keep offering both.
#[test]
fn the_rdp_segment_has_no_disconnect_or_reconnect_button() {
    use crate::credential_origin::probe::texts;

    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let main = windows.main_window();
    let state = |rdp: &mut RdpSessions, windows: &mut WindowModes, state| {
        let _ = rdp.update(
            Message::Event {
                tab,
                generation: 1,
                event: RdpEvent::State(state),
            },
            windows,
        );
    };

    state(&mut rdp, &mut windows, TransportState::Connected);
    assert!(
        rdp.offered_actions(tab)
            .contains(&crate::session::status_bar::BarAction::Disconnect),
        "the chord and the tab menu still disconnect"
    );
    let shown = texts(rdp.segment(&windows, main).expect("segment"));
    assert!(
        !shown.contains(&strings::TAB_MENU_DISCONNECT.to_owned()),
        "{shown:?}"
    );
    assert!(!shown.contains(&"Reconnect".to_owned()), "{shown:?}");

    state(&mut rdp, &mut windows, TransportState::Closed);
    let shown = texts(rdp.segment(&windows, main).expect("segment"));
    assert!(!shown.contains(&"Reconnect".to_owned()), "{shown:?}");
    assert!(
        rdp.offered_actions(tab)
            .contains(&crate::session::status_bar::BarAction::Reconnect),
        "the chord and the tab menu still reconnect"
    );
}

/// A certificate question of `tab`'s session and the receiver its session waits on.
fn trust_ask(tab: TabId) -> (TrustAsk, tokio::sync::oneshot::Receiver<TrustDecision>) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let ask = TrustAsk {
        certificate: UntrustedCertificate {
            info: transitus_rdp::CertificateInfo {
                endpoint: "win:3389".into(),
                fingerprint: transitus_rdp::Fingerprint::of(b"cert"),
                subject: "CN=win".into(),
                issuer: "CN=win".into(),
                not_after: "2030".into(),
            },
            problem: transitus_rdp::TrustProblem::Unknown {
                reason: "self-signed".into(),
            },
            role: transitus_rdp::CertificateRole::Server,
        },
        reply: TrustReply::new(tx),
        tab,
        sign_in: None,
    };
    (ask, rx)
}

#[test]
fn a_certificate_question_the_session_gave_up_on_leaves_the_dialog_queue() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let (ask, rx) = trust_ask(tab);
    let _ = rdp.update(Message::Trust(ask), &mut windows);
    assert!(rdp.has_prompt());
    assert_eq!(rdp.tabs_waiting().collect::<Vec<_>>(), [tab]);

    // The session's question timed out: its future, and with it the receiver, is gone.
    drop(rx);
    assert_eq!(rdp.tabs_waiting().count(), 0, "nobody waits for it");
    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 1,
            event: RdpEvent::Error("the certificate question timed out".into()),
        },
        &mut windows,
    );
    assert!(!rdp.has_prompt(), "the abandoned dialog is withdrawn");
}

/// The answer a changed-certificate question gets when the user presses "update the pin".
fn answer_to_update(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId) -> TrustDecision {
    let (mut ask, mut rx) = trust_ask(tab);
    ask.certificate.problem = transitus_rdp::TrustProblem::Changed {
        pinned: transitus_rdp::Fingerprint::of(b"old"),
    };
    let _ = rdp.update(Message::Trust(ask), windows);
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Trust(TrustDecision::AcceptAndStore)),
        windows,
    );
    rx.try_recv().expect("the question was answered")
}

#[test]
fn the_changed_certificate_policy_applies_to_the_questions_asked_after_it_changes() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    assert_eq!(
        answer_to_update(&mut rdp, &mut windows, tab),
        TrustDecision::AcceptAndStore,
        "allowed at first"
    );

    rdp.set_forbid_changed_update(true);
    assert_eq!(
        answer_to_update(&mut rdp, &mut windows, tab),
        TrustDecision::Reject,
        "the update is refused after the policy turned on"
    );

    rdp.set_forbid_changed_update(false);
    assert_eq!(
        answer_to_update(&mut rdp, &mut windows, tab),
        TrustDecision::AcceptAndStore,
        "and offered again when it turns off"
    );
}

fn sync_clocks(rdp: &mut RdpSessions) {
    rdp.sync_connect_clocks(std::time::Instant::now(), |_| false);
}

#[test]
fn a_certificate_question_whose_session_vanished_goes_on_the_next_periodic_update() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let (ask, rx) = trust_ask(tab);
    let _ = rdp.update(Message::Trust(ask), &mut windows);
    assert!(rdp.has_trust_question());

    sync_clocks(&mut rdp);
    assert!(rdp.has_prompt(), "its session still waits for the answer");

    drop(rx);
    sync_clocks(&mut rdp);
    assert!(!rdp.has_prompt(), "no RDP event was needed to withdraw it");
    assert!(!rdp.has_trust_question());
}

/// A tab with a blank display for `target`, as a restored layout leaves it.
fn placeholder_tab(windows: &mut WindowModes, target: &RdpTarget) -> TabId {
    let (placement, _) = windows.open_session(
        target.title.clone(),
        Some(target.key.to_string()),
        Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
    );
    placement.tab
}

fn cancel_dialog(rdp: &mut RdpSessions, windows: &mut WindowModes) {
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), windows);
}

#[test]
fn cancelling_the_dialog_of_a_restored_tab_leaves_the_failure_body_with_retry_and_edit() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let target = target(RdpSecurity::Nla);
    let tab = placeholder_tab(&mut windows, &target);
    assert!(body_of(&mut windows, tab).is_none(), "no chrome yet");

    let _ = rdp.ask_account(Ok(target.clone()), Some(tab), false);
    assert!(rdp.has_prompt());
    cancel_dialog(&mut rdp, &mut windows);

    assert!(!rdp.has_prompt());
    assert!(rdp.contains(tab));
    assert_eq!(
        rdp.state(tab),
        Some(&ConnectionState::Disconnected(
            DisconnectReason::ClosedByUser
        ))
    );
    let shown = body_of(&mut windows, tab).expect("the tab body is attached");
    assert_eq!(shown.body(), Body::Failure, "not the black display");
    assert_eq!(
        shown.actions(),
        [TabAction::Retry, TabAction::EditCredentials]
    );

    let _ = rdp.update(Message::Tab(tab, TabAction::Retry), &mut windows);
    assert_eq!(
        rdp.prompts.account_request().map(|request| request.tab),
        Some(Some(tab)),
        "retry asks for the account again"
    );
}

#[test]
fn cancelling_a_dialog_without_a_tab_creates_no_entry_and_cancelling_a_retry_keeps_the_entry() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let _ = rdp.ask_account(Ok(target(RdpSecurity::Nla)), None, false);
    cancel_dialog(&mut rdp, &mut windows);
    assert!(rdp.entries.is_empty());

    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    rdp.disconnect(tab);
    let generation = rdp.entries[&tab].generation;
    let _ = rdp.update(Message::Tab(tab, TabAction::Retry), &mut windows);
    cancel_dialog(&mut rdp, &mut windows);
    assert_eq!(rdp.entries[&tab].generation, generation, "the entry stays");
    assert!(rdp.entries[&tab].connection.state().is_disconnected());
}

#[test]
fn a_certificate_question_marks_only_its_own_tab_until_it_is_answered() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let asking = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let other = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let (ask, mut rx) = trust_ask(asking);

    let _ = rdp.update(Message::Trust(ask), &mut windows);
    assert_eq!(rdp.tabs_waiting().collect::<Vec<_>>(), [asking]);
    assert_ne!(asking, other);

    let _ = rdp.update(
        Message::Prompt(prompt::Message::Trust(TrustDecision::Reject)),
        &mut windows,
    );
    assert_eq!(rx.try_recv(), Ok(TrustDecision::Reject));
    assert_eq!(rdp.tabs_waiting().count(), 0, "answered");
}

#[test]
fn a_dialog_is_for_the_tab_that_asked_and_a_notice_for_nobody() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    assert_eq!(rdp.dialog_owner(), None, "nothing is shown");
    let asking = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let _other = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let (ask, _rx) = trust_ask(asking);

    let _ = rdp.update(Message::Trust(ask), &mut windows);
    assert_eq!(rdp.dialog_owner(), Some(DialogOwner::Tab(asking)));

    let _ = rdp.update(
        Message::Prompt(prompt::Message::Trust(TrustDecision::Reject)),
        &mut windows,
    );
    rdp.prompts.notice("careful".into());
    assert_eq!(rdp.dialog_owner(), Some(DialogOwner::Recent));
}

#[test]
fn a_frame_marks_a_background_rdp_tab_as_changed_and_not_the_one_in_view() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let background = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let shown = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let changed = |windows: &WindowModes, id: TabId| {
        windows
            .main_workspace()
            .and_then(|workspace| workspace.tabs().find(|tab| tab.id() == id))
            .is_some_and(workspace::Tab::changed)
    };

    for tab in [background, shown] {
        let _ = rdp.update(
            Message::Event {
                tab,
                generation: 1,
                event: RdpEvent::Frame,
            },
            &mut windows,
        );
    }

    assert!(changed(&windows, background));
    assert!(!changed(&windows, shown), "the active tab is in view");
}

/// A saved session on a closed local port sharing the clipboard as `sharing`.
fn clipboard_session(dir: &Path, sharing: transitus_core::model::ClipboardSharing) -> RdpTarget {
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "127.0.0.1".into();
        config.port = Some(1);
        config.channels.clipboard = Some(sharing);
    }
    TypedStore::<Session>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable")
}

#[test]
fn the_display_regaining_the_keyboard_offers_the_clipboard_once_when_sending_is_on() {
    use transitus_core::model::ClipboardSharing;

    let dir = tempfile::tempdir().expect("tempdir");
    let (effective, locked, _) =
        transitus_core::settings::load_effective(dir.path()).expect("default settings");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let window = windows.main_window();
    let regained = |rdp: &mut RdpSessions, windows: &mut WindowModes, tab| {
        rdp.on_workspace_event(
            window,
            workspace::Event::KeyboardGained { tab },
            &effective,
            &locked,
            windows,
        )
        .task
        .units()
    };

    let sending = start_saved(
        &mut rdp,
        &mut windows,
        clipboard_session(dir.path(), ClipboardSharing::Both),
        Some("pw"),
    );
    assert_eq!(regained(&mut rdp, &mut windows, sending), 1, "one read");
    assert_eq!(
        regained(&mut rdp, &mut windows, sending),
        0,
        "a focus event right after is the same gesture"
    );

    for sharing in [ClipboardSharing::FromRemote, ClipboardSharing::Off] {
        let tab = start_saved(
            &mut rdp,
            &mut windows,
            clipboard_session(dir.path(), sharing),
            Some("pw"),
        );
        assert_eq!(regained(&mut rdp, &mut windows, tab), 0, "{sharing:?}");
    }
}

/// A click into a monitor window raises its input and the keyboard gain together.
#[test]
fn a_click_that_also_refocuses_a_monitor_window_offers_the_clipboard_once() {
    use transitus_core::model::ClipboardSharing;
    use transitus_display::{PointerButton, RemoteInputEvent};

    let dir = tempfile::tempdir().expect("tempdir");
    let (effective, locked, _) =
        transitus_core::settings::load_effective(dir.path()).expect("default settings");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let window = windows.main_window();
    let tab = start_saved(
        &mut rdp,
        &mut windows,
        clipboard_session(dir.path(), ClipboardSharing::Both),
        Some("pw"),
    );
    let click = workspace::Event::RemoteDisplay {
        tab,
        event: remote_display::Event::Input(vec![RemoteInputEvent::PointerButton {
            button: PointerButton::Left,
            pressed: true,
            x: 1,
            y: 1,
        }]),
    };
    let mut reads = 0;
    for event in [click, workspace::Event::KeyboardGained { tab }] {
        reads += rdp
            .on_workspace_event(window, event, &effective, &locked, &mut windows)
            .task
            .units();
    }
    assert_eq!(reads, 1);
}

/// A paste chord in the display reads the clipboard for it and schedules the fallback; plain
/// typing does neither, and input held without the keyboard on the display goes at once.
#[test]
fn a_paste_chord_reads_the_clipboard_and_never_holds_without_the_keyboard() {
    use transitus_core::model::ClipboardSharing;
    use transitus_display::{KeyEvent, RemoteInputEvent, Scancode};

    let key = |code, text, pressed| {
        RemoteInputEvent::Key(KeyEvent {
            scancode: Some(Scancode::new(code)),
            text,
            altgraph: false,
            pressed,
        })
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let input = |rdp: &mut RdpSessions, windows: &mut WindowModes, tab, events| {
        rdp.on_display(tab, remote_display::Event::Input(events), windows)
            .task
            .units()
    };

    let paste = vec![key(0x1D, None, true), key(0x2F, Some('v'), true)];
    let typing = vec![key(0x1E, Some('a'), true), key(0x1E, Some('a'), false)];
    let tab = start_saved(
        &mut rdp,
        &mut windows,
        clipboard_session(dir.path(), ClipboardSharing::Both),
        Some("pw"),
    );
    assert_eq!(input(&mut rdp, &mut windows, tab, typing), 0);
    assert_eq!(
        input(&mut rdp, &mut windows, tab, paste.clone()),
        2,
        "read and fallback"
    );
    assert!(
        !rdp.entries[&tab].channels.holds_input(),
        "the display does not hold the keyboard"
    );
    let _ = rdp.update(
        Message::PasteDue {
            tab,
            generation: rdp.entries[&tab].generation,
            hold: 1,
        },
        &mut windows,
    );

    let tab = start_saved(
        &mut rdp,
        &mut windows,
        clipboard_session(dir.path(), ClipboardSharing::FromRemote),
        Some("pw"),
    );
    assert_eq!(
        input(&mut rdp, &mut windows, tab, paste),
        0,
        "sending is off"
    );
}

/// `target` on a closed local port, so a started session fails fast and offline.
fn local(target: RdpTarget) -> RdpTarget {
    RdpTarget {
        host: "127.0.0.1".into(),
        port: 1,
        ..target
    }
}

/// What the body of RDP tab `tab` shows; `None` without an [`RdpTab`].
fn body_of(windows: &mut WindowModes, tab: TabId) -> Option<Snapshot> {
    windows
        .display_tab_mut::<RdpTab>(tab)
        .map(|(_, chrome)| chrome.snapshot())
}

/// The display reports its first size, which starts the waiting session.
fn report_size(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId) {
    let _ = rdp.on_display(
        tab,
        remote_display::Event::Resize(DisplayRequest {
            width: 800,
            height: 600,
            scale: 1.0,
        }),
        windows,
    );
}

#[test]
fn cancel_during_the_first_connect_leaves_the_retry_panel_and_no_live_connection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, local(target(RdpSecurity::Nla)));
    report_size(&mut rdp, &mut windows, tab);
    let body = body_of(&mut windows, tab).expect("an RDP tab body");
    assert_eq!(body.body(), Body::Connecting);
    assert_eq!(body.actions(), [TabAction::Cancel]);

    let _ = rdp.update(Message::Tab(tab, TabAction::Cancel), &mut windows);
    assert_eq!(
        rdp.state(tab),
        Some(&ConnectionState::Disconnected(
            DisconnectReason::ClosedByUser
        ))
    );
    assert_eq!(
        body_of(&mut windows, tab).expect("body").body(),
        Body::Failure
    );
}

fn send(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId, event: RdpEvent) {
    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 1,
            event,
        },
        windows,
    );
}

/// Whether the account dialog asks for the password.
fn asks_for_password(rdp: &RdpSessions) -> bool {
    rdp.prompts
        .account_request()
        .expect("the account dialog")
        .needs_password
}

#[test]
fn the_display_stays_until_the_start_and_shows_again_once_a_frame_arrived() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, local(target(RdpSecurity::Nla)));
    let body = |windows: &mut WindowModes| body_of(windows, tab).expect("an RDP tab body").body();

    assert_eq!(
        body(&mut windows),
        Body::Display,
        "its size report starts it"
    );
    report_size(&mut rdp, &mut windows, tab);
    assert!(rdp.entries[&tab].session.is_some(), "the session started");
    assert_eq!(body(&mut windows), Body::Connecting);

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Connected),
    );
    assert_eq!(body(&mut windows), Body::Connecting, "nothing drawn yet");
    send(&mut rdp, &mut windows, tab, RdpEvent::Frame);
    assert_eq!(body(&mut windows), Body::Display);

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Reconnecting),
    );
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::Reconnecting {
            attempt: 1,
            max_attempts: 5,
            delay: Duration::from_secs(1),
        },
    );
    let reconnecting = body_of(&mut windows, tab).expect("body");
    assert_eq!(reconnecting.body(), Body::Reconnecting);
    assert!(
        reconnecting
            .lines()
            .contains(&strings::rdp_reconnect_attempt(1, 5))
    );
    let _ = rdp.update(Message::Tab(tab, TabAction::Cancel), &mut windows);
    assert_eq!(
        rdp.state(tab),
        Some(&ConnectionState::Disconnected(
            DisconnectReason::ClosedByUser
        ))
    );
    assert_eq!(body(&mut windows), Body::Failure);
}

#[test]
fn a_refused_sign_in_shows_why_with_retry_and_edit_credentials_instead_of_the_display() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, local(target(RdpSecurity::Nla)));
    report_size(&mut rdp, &mut windows, tab);

    let error = transitus_rdp::RdpError::Authentication(
        "[connect_finalize @ connector.rs:12] logon denied: os error 5".into(),
    );
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::Error((&error).into()),
    );
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Failed(ErrorKind::Auth)),
    );
    assert!(matches!(
        rdp.state(tab),
        Some(ConnectionState::Disconnected(
            DisconnectReason::AuthFailed { .. }
        ))
    ));
    let shown = body_of(&mut windows, tab).expect("an RDP tab body");
    assert_eq!(shown.body(), Body::Failure, "not the black display");
    let report = shown.failure().expect("the failure panel");
    assert_eq!(report.short, strings::rdp_server_reason("Sign-in failed"));
    assert!(!report.short.contains("os error"), "{}", report.short);
    assert_eq!(
        report.detail,
        error.to_string(),
        "the detail keeps the whole reason"
    );
    assert!(report.detail.contains("os error 5"));
    assert_eq!(shown.hint(), Some(strings::RDP_TAB_HINT_CREDENTIALS));
    assert_eq!(
        shown.actions(),
        [TabAction::Retry, TabAction::EditCredentials]
    );
}

#[test]
fn edit_credentials_and_any_retry_after_a_refused_sign_in_ask_for_the_password_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kek = transitus_vault::MasterPasswordKek::for_tests(Secret::new("vault pass".to_owned()))
        .expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let entry = transitus_vault::VaultEntry::new(EntryKind::Password(Secret::new("pw".into())));
    vault.put_entry(&entry).expect("store the password");
    // Saved, so the status bar's reconnect finds the session to read again.
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.credential = Some(entry.id.into());
    }
    let mut rdp = RdpSessions::default();
    rdp.open_system(
        dir.path(),
        VaultSlot::filled(Arc::new(Mutex::new(vault))),
        false,
    );
    let mut windows = windows();
    TypedStore::<Session>::open(dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    let target = local(
        resolve(&session, &ProxyMode::System, false)
            .expect("an RDP session")
            .expect("connectable"),
    );

    let _ = rdp.ask_account(Ok(target), None, false);
    assert!(!asks_for_password(&rdp), "the vault has it");
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Username("alice".into())),
        &mut windows,
    );
    let _ = rdp.update(Message::Prompt(prompt::Message::Submit), &mut windows);
    let tab = windows
        .main_workspace()
        .and_then(|workspace| workspace.active_tab())
        .map(|tab| tab.id())
        .expect("a tab opened");
    report_size(&mut rdp, &mut windows, tab);
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Failed(ErrorKind::Io)),
    );
    let cancel = |rdp: &mut RdpSessions, windows: &mut WindowModes| {
        let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), windows);
        assert!(!rdp.has_prompt());
    };

    let _ = rdp.update(Message::Tab(tab, TabAction::Retry), &mut windows);
    assert!(
        !asks_for_password(&rdp),
        "a retry reuses the vault password"
    );
    cancel(&mut rdp, &mut windows);
    let _ = rdp.update(Message::Tab(tab, TabAction::EditCredentials), &mut windows);
    assert!(asks_for_password(&rdp), "edit credentials always asks");
    cancel(&mut rdp, &mut windows);

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Failed(ErrorKind::Auth)),
    );
    let _ = rdp.update(Message::Tab(tab, TabAction::Retry), &mut windows);
    assert!(asks_for_password(&rdp), "the vault password was refused");
    cancel(&mut rdp, &mut windows);
    let _ = rdp.update(Message::Bar(tab, BarAction::Reconnect), &mut windows);
    assert!(asks_for_password(&rdp), "the status bar's reconnect too");
}

/// A tab opened behind another reports no size, so connecting it at the fallback time would
/// start the desktop at the default size and resize it the first time the tab is shown.
#[test]
fn a_tab_that_is_not_shown_is_not_started_at_the_default_size() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, local(target(RdpSecurity::Nla)));
    let main = windows.main_window();
    let _other = windows
        .workspace_mut(main)
        .expect("the main workspace")
        .open_content(
            "other",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
    assert!(!is_shown(&windows, tab), "the new tab covers it");

    let _ = rdp.update(Message::StartDue { tab, generation: 1 }, &mut windows);
    assert!(rdp.entries[&tab].session.is_none(), "not started blind");
    assert!(rdp.entries[&tab].waiting.is_some(), "still waiting");

    // Its first showing reports the real size, which starts it with that size.
    report_size(&mut rdp, &mut windows, tab);
    assert!(rdp.entries[&tab].session.is_some());
    assert_eq!(
        rdp.entries[&tab].request,
        Some(DisplayRequest {
            width: 800,
            height: 600,
            scale: 1.0
        })
    );
}

#[test]
fn a_size_equal_to_the_last_one_is_not_sent_to_the_session_again() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    let entry = rdp.entries.get_mut(&tab).expect("the entry");
    let request = DisplayRequest {
        width: 800,
        height: 600,
        scale: 1.0,
    };
    assert!(entry.note_request(request), "the first size is new");
    assert!(!entry.note_request(request), "the same size again");
    assert!(entry.note_request(DisplayRequest {
        width: 801,
        ..request
    }));
}

/// The segment of an RDP tab has the same height with and without a standing warning and with or
/// without the keyboard cue pill, so the status bar and the desktop never change size.
/// Both tabs have ended, so each draws the Reconnect button (a connected one draws none).
#[test]
fn the_segment_of_an_rdp_tab_has_the_same_height_in_every_state() {
    use crate::dialogs::keys::harness::natural_height;

    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, target(RdpSecurity::TlsOnly));
    let nla = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    for ended in [tab, nla] {
        let _ = rdp.update(
            Message::Event {
                tab: ended,
                generation: 1,
                event: RdpEvent::State(TransportState::Closed),
            },
            &mut windows,
        );
    }
    let entry = &rdp.entries[&tab];
    assert_eq!(entry.warnings(), [strings::RDP_NLA_OFF_WARNING]);

    let bare = natural_height(segment_view(tab, entry, None));
    let cued = natural_height(segment_view(tab, entry, Some(true)));
    assert!(
        (cued - bare).abs() < 0.01,
        "the cue pill adds no line: {cued} with it, {bare} without"
    );

    let entry = &rdp.entries[&nla];
    assert!(entry.warnings().is_empty());
    let quiet = natural_height(segment_view(nla, entry, None));
    assert!(
        (quiet - bare).abs() < 0.01,
        "a warning adds no line: {bare} with one, {quiet} without"
    );

    for cue in [None, Some(false), Some(true)] {
        let height = natural_height(segment_view(tab, &rdp.entries[&tab], cue));
        assert!((height - bare).abs() < 0.01, "{cue:?}: {height} for {bare}");
    }
}

/// The username the account dialog for `target` opens with, asked for again with `force_password`;
/// the dialog is cancelled again.
fn prefilled_username(
    rdp: &mut RdpSessions,
    windows: &mut WindowModes,
    target: RdpTarget,
    force_password: bool,
) -> String {
    let _ = rdp.ask_account(Ok(target), None, force_password);
    let name = rdp
        .prompts
        .account_username()
        .expect("the account dialog")
        .to_owned();
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), windows);
    name
}

#[test]
fn a_quick_connect_user_starts_the_account_dialog_and_names_the_tab() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let request = |username: Option<&str>| QuickConnect {
        protocol: QuickProtocol::Rdp,
        username: username.map(str::to_owned),
        host: "win".into(),
        port: 3389,
        port_typed: true,
    };
    let target = |username| {
        RdpTarget::quick(
            &request(username),
            &QuickProfile::builtin(ProfileProtocol::Rdp),
            &ProxyMode::System,
        )
        .expect("RDP")
        .expect("resolves")
    };

    assert_eq!(target(Some("alice")).title, "alice@win:3389");
    assert_eq!(
        prefilled_username(&mut rdp, &mut windows, target(Some("alice")), false),
        "alice"
    );
    assert_eq!(
        prefilled_username(&mut rdp, &mut windows, target(None), false),
        "",
        "the same host without a user is another key"
    );
}

#[test]
fn the_account_dialog_prefills_the_credential_username_before_a_name_typed_this_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kek = transitus_vault::MasterPasswordKek::for_tests(Secret::new("vault pass".to_owned()))
        .expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let password = || EntryKind::Password(Secret::new("pw".into()));
    let named = transitus_vault::VaultEntry::new(password())
        .with_username("alice")
        .expect("a valid username");
    let bare = transitus_vault::VaultEntry::new(password());
    vault.put_entry(&named).expect("store the named credential");
    vault.put_entry(&bare).expect("store the bare credential");
    let vault = Arc::new(Mutex::new(vault));
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::filled(vault.clone()), false);
    let mut windows = windows();
    let base = local(target(RdpSecurity::Nla));
    let using = |credential: CredentialRef| RdpTarget {
        credential: Some(credential),
        ..base.clone()
    };
    rdp.usernames.insert(base.key.to_string(), "bob".into());

    assert_eq!(
        prefilled_username(&mut rdp, &mut windows, using(named.id), true),
        "alice",
        "the credential's username beats the one typed this run"
    );
    assert_eq!(
        prefilled_username(&mut rdp, &mut windows, using(bare.id), false),
        "bob",
        "the typed one is the fallback"
    );

    // Signing in as somebody else is for this connect only; the credential keeps its name.
    let _ = rdp.ask_account(Ok(using(named.id)), None, true);
    let _ = rdp.update(
        Message::Prompt(prompt::Message::Username("dave".into())),
        &mut windows,
    );
    let _ = rdp.update(Message::Prompt(prompt::Message::Submit), &mut windows);
    let stored = vault
        .lock()
        .expect("vault")
        .username(named.id)
        .expect("read the username");
    assert_eq!(stored.as_deref(), Some("alice"));
    assert_eq!(
        prefilled_username(&mut rdp, &mut windows, using(named.id), true),
        "alice"
    );

    // A locked vault reads nothing: the name typed this run, else an empty field.
    vault.lock().expect("vault").lock();
    assert_eq!(
        prefilled_username(&mut rdp, &mut windows, using(named.id), false),
        "dave"
    );
    rdp.usernames.clear();
    assert_eq!(
        prefilled_username(&mut rdp, &mut windows, using(named.id), false),
        ""
    );
}

/// The messages `task` yields without waiting for a timer.
fn outputs(task: Task<Message>) -> Vec<Message> {
    use std::task::{Context, Poll, Waker};

    use iced::futures::StreamExt;

    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut messages = Vec::new();
    let mut idle = 0;
    loop {
        let next = std::pin::pin!(stream.next());
        match std::future::Future::poll(next, &mut context) {
            Poll::Ready(Some(iced_runtime::Action::Output(message))) => messages.push(message),
            Poll::Ready(Some(_)) => {}
            Poll::Ready(None) => return messages,
            Poll::Pending if idle < 8 => idle += 1,
            Poll::Pending => return messages,
        }
    }
}

/// An unlocked vault with a named password, a bare password and a key file credential.
struct VaultFixture {
    dir: tempfile::TempDir,
    vault: Arc<Mutex<Vault>>,
    named: CredentialRef,
    bare: CredentialRef,
    key_file: CredentialRef,
}

impl VaultFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek =
            transitus_vault::MasterPasswordKek::for_tests(Secret::new("vault pass".to_owned()))
                .expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("vault");
        let password = || EntryKind::Password(Secret::new("pw".into()));
        let named = transitus_vault::VaultEntry::new(password())
            .with_username("alice")
            .expect("a valid username");
        let bare = transitus_vault::VaultEntry::new(password());
        let key_file = transitus_vault::VaultEntry::new(EntryKind::KeyFileRef("/keys/id".into()))
            .with_username("alice")
            .expect("a valid username");
        for entry in [&named, &bare, &key_file] {
            vault.put_entry(entry).expect("store the credential");
        }
        Self {
            dir,
            vault: Arc::new(Mutex::new(vault)),
            named: named.id,
            bare: bare.id,
            key_file: key_file.id,
        }
    }

    fn sessions(&self) -> RdpSessions {
        let mut rdp = RdpSessions::default();
        rdp.open_system(
            self.dir.path(),
            VaultSlot::filled(self.vault.clone()),
            false,
        );
        rdp
    }
}

/// Runs the task of `effects` and feeds the messages it yields back in.
fn settle(rdp: &mut RdpSessions, windows: &mut WindowModes, effects: Effects) {
    for message in outputs(effects.task) {
        let _ = rdp.update(message, windows);
    }
}

fn connect_with(
    rdp: &mut RdpSessions,
    windows: &mut WindowModes,
    target: RdpTarget,
    force_password: bool,
) {
    let effects = rdp.ask_account(Ok(target), None, force_password);
    settle(rdp, windows, effects);
}

fn with_credential(base: &RdpTarget, credential: Option<CredentialRef>) -> RdpTarget {
    RdpTarget {
        credential,
        ..base.clone()
    }
}

fn first_tab(windows: &WindowModes) -> TabId {
    windows
        .main_workspace()
        .and_then(|workspace| workspace.active_tab())
        .map(|tab| tab.id())
        .expect("a tab opened")
}

#[test]
fn a_credential_with_a_username_and_a_password_connects_without_the_account_dialog() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();
    let base = local(target(RdpSecurity::Nla));

    connect_with(
        &mut rdp,
        &mut windows,
        with_credential(&base, Some(fixture.named)),
        false,
    );

    assert!(rdp.prompts.account_request().is_none(), "no account dialog");
    assert!(!rdp.has_prompt());
    let tab = first_tab(&windows);
    let waiting = rdp.entries[&tab]
        .waiting
        .as_ref()
        .expect("waiting to start");
    assert_eq!(waiting.username(), "alice");
    assert_eq!(rdp.usernames[&base.key.to_string()], "alice");
}

#[test]
fn a_vault_created_after_the_registry_opened_answers_the_account_dialog() {
    let fixture = VaultFixture::new();
    let slot = VaultSlot::default();
    let mut rdp = RdpSessions::default();
    rdp.open_system(fixture.dir.path(), slot.clone(), false);
    let mut windows = windows();
    let base = local(target(RdpSecurity::Nla));

    let _ = rdp.ask_account(Ok(with_credential(&base, Some(fixture.named))), None, false);
    assert!(asks_for_password(&rdp), "no vault yet");
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);

    assert!(slot.fill(Arc::clone(&fixture.vault)));
    connect_with(
        &mut rdp,
        &mut windows,
        with_credential(&base, Some(fixture.named)),
        false,
    );

    assert!(rdp.prompts.account_request().is_none(), "no account dialog");
    let waiting = rdp.entries[&first_tab(&windows)]
        .waiting
        .as_ref()
        .expect("waiting to start");
    assert_eq!(waiting.username(), "alice");
}

#[test]
fn the_account_dialog_still_asks_when_the_credential_does_not_answer_everything() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();
    let base = local(target(RdpSecurity::Nla));

    // Edit credentials, and Retry after a refused sign in, force the password.
    connect_with(
        &mut rdp,
        &mut windows,
        with_credential(&base, Some(fixture.named)),
        true,
    );
    let request = rdp.prompts.account_request().expect("the dialog");
    assert!(request.needs_password);
    assert_eq!(rdp.prompts.account_username(), Some("alice"));
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);

    // No username on the credential, no credential, a credential without a password.
    for (credential, username) in [
        (Some(fixture.bare), ""),
        (None, ""),
        (Some(fixture.key_file), "alice"),
    ] {
        connect_with(
            &mut rdp,
            &mut windows,
            with_credential(&base, credential),
            false,
        );
        assert!(
            rdp.prompts.account_request().is_some(),
            "{credential:?} asks"
        );
        assert_eq!(rdp.prompts.account_username(), Some(username));
        let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);
    }

    // A locked vault reads neither the username nor the password.
    fixture.vault.lock().expect("vault").lock();
    connect_with(
        &mut rdp,
        &mut windows,
        with_credential(&base, Some(fixture.named)),
        false,
    );
    assert!(
        rdp.prompts.account_request().is_some(),
        "a locked vault asks"
    );
    assert!(rdp.entries.is_empty(), "nothing connected");
}

#[test]
fn a_reconnect_connects_directly_unless_the_sign_in_was_refused() {
    let fixture = VaultFixture::new();
    let mut windows = windows();
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.credential = Some(fixture.named.into());
    }
    let mut rdp = fixture.sessions();
    TypedStore::<Session>::open(fixture.dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    let target = local(
        resolve(&session, &ProxyMode::System, false)
            .expect("an RDP session")
            .expect("connectable"),
    );
    connect_with(&mut rdp, &mut windows, target, false);
    let tab = first_tab(&windows);
    assert!(!rdp.has_prompt());

    let effects = rdp.reconnect(tab);
    settle(&mut rdp, &mut windows, effects);
    assert!(!rdp.has_prompt(), "a manual reconnect connects directly");
    assert_eq!(rdp.entries[&tab].generation, 2);

    rdp.entries.get_mut(&tab).expect("entry").auth_failed = true;
    let effects = rdp.reconnect(tab);
    settle(&mut rdp, &mut windows, effects);
    assert!(
        rdp.prompts
            .account_request()
            .is_some_and(|request| request.needs_password),
        "after a refused sign in the password is asked for"
    );
}

/// `fixture`'s saved session on a closed loopback port that signs in with its named credential,
/// stored so a reconnect reads it again.
fn stored_credential_session(fixture: &VaultFixture) -> RdpTarget {
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "127.0.0.1".into();
        config.port = Some(1);
        config.credential = Some(fixture.named.into());
    }
    TypedStore::<Session>::open(fixture.dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable")
}

/// Stores `user` and `password` in vault entry `id`, as editing the credential does.
fn edit_credential(fixture: &VaultFixture, id: CredentialRef, user: &str, password: &str) {
    let mut entry =
        transitus_vault::VaultEntry::new(EntryKind::Password(Secret::new(password.into())))
            .with_username(user)
            .expect("a valid username");
    entry.id = id;
    fixture
        .vault
        .lock()
        .expect("vault")
        .put_entry(&entry)
        .expect("store the credential");
}

/// The current session of `tab` reports `state`.
fn report_state(
    rdp: &mut RdpSessions,
    windows: &mut WindowModes,
    tab: TabId,
    state: TransportState,
) {
    let generation = rdp.entries[&tab].generation;
    let _ = rdp.update(
        Message::Event {
            tab,
            generation,
            event: RdpEvent::State(state),
        },
        windows,
    );
}

fn print(user: &str, password: &str) -> AccountPrint {
    AccountPrint::of(user, &Secret::new(password.into()))
}

#[test]
fn a_retry_connects_with_an_edited_credential_and_asks_again_for_a_refused_one() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();
    let target = stored_credential_session(&fixture);
    let key = target.key.to_string();
    connect_with(&mut rdp, &mut windows, target, false);
    let tab = first_tab(&windows);
    report_size(&mut rdp, &mut windows, tab);
    report_state(
        &mut rdp,
        &mut windows,
        tab,
        TransportState::Failed(ErrorKind::Auth),
    );
    assert!(rdp.entries[&tab].auth_failed);

    let retry = |rdp: &mut RdpSessions, windows: &mut WindowModes| {
        let effects = rdp.update(Message::Tab(tab, TabAction::Retry), windows);
        settle(rdp, windows, effects);
    };
    retry(&mut rdp, &mut windows);
    assert!(
        asks_for_password(&rdp),
        "the refused password is not sent again"
    );
    assert_eq!(rdp.prompts.account_username(), Some("alice"));
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);

    // A case change is the same account to the server.
    edit_credential(&fixture, fixture.named, "ALICE", "pw");
    retry(&mut rdp, &mut windows);
    assert!(asks_for_password(&rdp), "the same account");
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);

    edit_credential(&fixture, fixture.named, "bob", "pw2");
    let effects = rdp.update(Message::Tab(tab, TabAction::EditCredentials), &mut windows);
    settle(&mut rdp, &mut windows, effects);
    assert!(asks_for_password(&rdp), "Edit credentials always asks");
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);

    retry(&mut rdp, &mut windows);
    assert!(!rdp.has_prompt(), "the edited credential connects at once");
    let entry = &rdp.entries[&tab];
    assert_eq!(entry.generation, 2);
    assert_eq!(entry.server_sign_in.current, Some(print("bob", "pw2")));
    assert_eq!(rdp.usernames[&key], "bob");

    // Refused too: neither it nor the account refused before is sent again.
    report_state(
        &mut rdp,
        &mut windows,
        tab,
        TransportState::Failed(ErrorKind::Auth),
    );
    retry(&mut rdp, &mut windows);
    assert!(asks_for_password(&rdp), "the edited one was refused too");
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);
    edit_credential(&fixture, fixture.named, "alice", "pw");
    retry(&mut rdp, &mut windows);
    assert!(asks_for_password(&rdp), "the first one was refused before");
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);

    // Connecting forgets the refusals.
    edit_credential(&fixture, fixture.named, "carol", "pw3");
    retry(&mut rdp, &mut windows);
    assert!(!rdp.has_prompt());
    assert_eq!(rdp.entries[&tab].generation, 3);
    report_state(&mut rdp, &mut windows, tab, TransportState::Connected);
    let entry = &rdp.entries[&tab];
    assert_eq!(entry.connection.state(), &ConnectionState::Connected);
    assert!(!entry.auth_failed && !entry.gateway_refused);
    assert!(entry.server_sign_in.refused.is_empty());
    assert!(entry.gateway_sign_in.refused.is_empty());
}

#[test]
fn the_sign_in_guard_asks_for_refused_and_unknown_accounts_only() {
    let mut guard = SignInGuard::default();
    let (refused, edited) = (print("alice", "pw"), print("alice", "pw2"));
    assert!(!guard.asks_again(false, Some(&refused)), "nothing refused");

    guard.signing_in(Some(refused.clone()));
    guard.refuse();
    assert!(guard.asks_again(true, Some(&refused)));
    assert!(!guard.asks_again(true, Some(&edited)), "an edited password");
    assert!(
        !guard.asks_again(true, Some(&print("bob", "pw"))),
        "another user"
    );
    assert!(guard.asks_again(true, None), "nothing in the vault to send");

    guard.connected();
    assert!(!guard.asks_again(false, Some(&refused)));

    // A refusal of an account it does not know (a smart card sign-in) asks for any.
    guard.signing_in(None);
    guard.refuse();
    assert!(guard.asks_again(true, Some(&edited)));
}

#[test]
fn an_account_print_is_salted_and_shows_neither_password_nor_digest() {
    use sha2::Digest as _;

    let account = print(r"CORP\alice", "hunter2-secret");
    assert_eq!(account, print(r" corp\ALICE ", "hunter2-secret"));
    assert_ne!(account, print(r"CORP\alice", "hunter2-Secret"));
    assert_ne!(
        account.0,
        <[u8; 32]>::from(sha2::Sha256::digest(b"corp\\alicehunter2-secret")),
        "not the bare digest"
    );

    let mut guard = SignInGuard::default();
    guard.signing_in(Some(account));
    guard.refuse();
    let shown = format!("{guard:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(!shown.contains("alice"), "{shown}");
    assert!(shown.contains("AccountPrint(..)"), "{shown}");
}

fn connected(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId) {
    let _ = rdp.update(
        Message::Event {
            tab,
            generation: 1,
            event: RdpEvent::State(TransportState::Connected),
        },
        windows,
    );
}

fn policy_warning(warnings: &[Cow<'static, str>], gate: Tightened) -> bool {
    warnings
        .iter()
        .any(|warning| *warning == strings::policy_tightened(gate))
}

/// A policy that forbids a feature warns the connected tabs that hold it and nobody else, and
/// disconnects none.
#[test]
fn a_stricter_policy_warns_only_the_connected_tabs_that_hold_the_feature() {
    let dir = tempfile::tempdir().expect("tempdir");
    let folder = tempfile::tempdir().expect("folder");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let sharing = start_saved(
        &mut rdp,
        &mut windows,
        shared_folder_session(dir.path(), folder.path(), false),
        Some("pw"),
    );
    let plain = start_saved(&mut rdp, &mut windows, target(RdpSecurity::Nla), Some("pw"));

    // A tab that is not connected yet has nothing to warn about.
    rdp.policy_tightened(&[Tightened::RdpDrive]);
    assert!(!policy_warning(
        &rdp.status(sharing).expect("status").1,
        Tightened::RdpDrive
    ));

    connected(&mut rdp, &mut windows, sharing);
    connected(&mut rdp, &mut windows, plain);
    rdp.policy_tightened(&[Tightened::RdpDrive, Tightened::RdpSmartCard]);
    rdp.policy_tightened(&[Tightened::RdpDrive]);

    let (_, warnings) = rdp.status(sharing).expect("status");
    assert!(
        policy_warning(&warnings, Tightened::RdpDrive),
        "{warnings:?}"
    );
    assert!(
        !policy_warning(&warnings, Tightened::RdpSmartCard),
        "a tab without a reader is not warned: {warnings:?}"
    );
    assert_eq!(
        warnings
            .iter()
            .filter(|warning| ***warning == strings::policy_tightened(Tightened::RdpDrive))
            .count(),
        1,
        "once, however often the policy is checked"
    );
    let (_, plain_warnings) = rdp.status(plain).expect("status");
    assert!(
        !plain_warnings
            .iter()
            .any(|warning| *warning == strings::policy_tightened(Tightened::RdpDrive)),
        "{plain_warnings:?}"
    );
    for tab in [sharing, plain] {
        assert_eq!(rdp.state(tab), Some(&ConnectionState::Connected));
    }
}

#[test]
fn a_tls_only_tab_is_warned_when_the_policy_forbids_tls_only() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let legacy = connect(&mut rdp, &mut windows, target(RdpSecurity::TlsOnly));
    let nla = connect(&mut rdp, &mut windows, target(RdpSecurity::Nla));
    connected(&mut rdp, &mut windows, legacy);
    connected(&mut rdp, &mut windows, nla);

    rdp.policy_tightened(&[Tightened::RdpTlsOnly]);

    assert!(policy_warning(
        &rdp.status(legacy).expect("status").1,
        Tightened::RdpTlsOnly
    ));
    assert!(rdp.status(nla).expect("status").1.is_empty());
}

#[test]
fn a_quick_tab_rebound_to_a_saved_session_keeps_its_entry_and_reads_the_store_on_reconnect() {
    let dir = tempfile::tempdir().expect("data");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let quick = RdpKey::Quick {
        host: "127.0.0.1".into(),
        port: 1,
        username: None,
    };
    let target = RdpTarget {
        key: quick.clone(),
        ..local(target(RdpSecurity::Nla))
    };
    let tab = connect(&mut rdp, &mut windows, target);
    rdp.usernames.insert(quick.to_string(), "bob".into());
    assert!(
        rdp.saved_retry(tab, RdpChannelSettings::default())
            .is_none(),
        "a quick tab keeps its target"
    );
    let id = SessionId::random();

    assert!(rdp.rebind(tab, id));

    assert!(rdp.contains(tab), "the entry is kept");
    let key = RdpKey::Saved(id);
    assert_eq!(rdp.entries[&tab].target.key, key);
    assert_eq!(
        rdp.usernames.get(&key.to_string()).map(String::as_str),
        Some("bob")
    );
    assert!(!rdp.usernames.contains_key(&quick.to_string()));
    assert!(
        rdp.saved_retry(tab, RdpChannelSettings::default())
            .is_some(),
        "the automatic reconnect reads the saved session"
    );
}

#[test]
fn each_tab_keeps_its_own_certificate_trust_across_its_connects() {
    let shared = CertificateTrust::pins_only(Arc::new(transitus_rdp::MemoryPinStore::default()));
    let (mut first, mut second) = (TabTrust::default(), TabTrust::default());

    let server = first.server(&shared);
    assert!(
        Arc::ptr_eq(&server, &first.server(&shared)),
        "a reconnect of the tab keeps what it trusted for the session"
    );
    assert!(
        !Arc::ptr_eq(&server, &second.server(&shared)),
        "another tab starts with nothing trusted for the session"
    );

    let gateway = first.gateway(&shared);
    assert!(Arc::ptr_eq(&gateway, &first.gateway(&shared)));
    assert!(!Arc::ptr_eq(&gateway, &server));
    assert!(!Arc::ptr_eq(&gateway, &second.gateway(&shared)));
}

impl RdpSessions {
    /// The status summary and standing warnings of `tab` (tests and diagnostics).
    fn status(&self, tab: TabId) -> Option<(String, Vec<Cow<'static, str>>)> {
        let entry = self.entries.get(&tab)?;
        Some((entry.summary(), entry.warnings()))
    }
}

impl RdpSessions {
    /// Whether `tab` is an RDP tab.
    pub fn contains(&self, tab: TabId) -> bool {
        self.entries.contains_key(&tab)
    }
}

/// Opens the account dialog of a saved session without a credential and answers it with `saved`
/// in the Saved method.
fn choose_saved(rdp: &mut RdpSessions, windows: &mut WindowModes, saved: CredentialRef) {
    use crate::session::prompt::{EntryMessage, EntryMethod};
    let base = local(target(RdpSecurity::Nla));
    connect_with(rdp, windows, with_credential(&base, None), false);
    assert!(
        rdp.prompts
            .account_request()
            .is_some_and(|request| request.needs_password),
        "no credential: the dialog asks for the password"
    );
    for message in [
        prompt::Message::Entry(EntryMessage::Method(EntryMethod::Saved)),
        prompt::Message::Entry(EntryMessage::Saved(saved)),
        prompt::Message::Submit,
    ] {
        let _ = rdp.update(Message::Prompt(message), windows);
    }
}

#[test]
fn a_saved_credential_chosen_in_the_account_dialog_signs_in_without_typing_anything() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();

    choose_saved(&mut rdp, &mut windows, fixture.named);

    assert!(!rdp.has_prompt(), "the dialog closed and nothing else asks");
    let tab = first_tab(&windows);
    let waiting = rdp.entries[&tab]
        .waiting
        .as_ref()
        .expect("waiting to start");
    assert_eq!(waiting.username(), "alice");
}

#[test]
fn a_saved_credential_that_is_not_a_password_ends_in_a_notice_instead_of_asking_again() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();

    choose_saved(&mut rdp, &mut windows, fixture.key_file);

    assert!(rdp.prompts.account_request().is_none(), "no second dialog");
    assert!(rdp.has_prompt(), "a notice says why");
    assert!(rdp.entries.is_empty(), "nothing connected");
}

#[test]
fn a_saved_credential_without_a_user_name_ends_in_a_notice() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();

    choose_saved(&mut rdp, &mut windows, fixture.bare);

    assert!(rdp.prompts.account_request().is_none());
    assert!(rdp.has_prompt(), "a notice says why");
    assert!(rdp.entries.is_empty(), "nothing connected");
}

/// A tab that signed in with the password typed in its account dialog (or a one-time connect's
/// typed one) and was refused.
fn refused_typed_tab(
    rdp: &mut RdpSessions,
    windows: &mut WindowModes,
    one_time: bool,
) -> (TabId, u64) {
    let base = local(target(RdpSecurity::Nla));
    let tab = if one_time {
        use crate::session::prompt::EnteredCredential;
        use crate::session::spec::OneTimeLogin;
        let login = OneTimeLogin {
            credential: Some(EnteredCredential::Password {
                username: "alice".into(),
                password: zeroize::Zeroizing::new("typed".into()),
            }),
            transient: false,
            unsaved: None,
            source: None,
        };
        connect_with(rdp, windows, base.with_one_time(login), false);
        first_tab(windows)
    } else {
        connect(rdp, windows, base)
    };
    report_size(rdp, windows, tab);
    report_state(rdp, windows, tab, TransportState::Failed(ErrorKind::Auth));
    assert!(rdp.entries[&tab].auth_failed);
    (tab, rdp.entries[&tab].generation)
}

#[test]
fn retry_after_a_refused_typed_password_asks_with_the_user_name_and_no_password() {
    for one_time in [false, true] {
        let mut rdp = RdpSessions::default();
        let mut windows = windows();
        let (tab, generation) = refused_typed_tab(&mut rdp, &mut windows, one_time);

        let effects = rdp.update(Message::Tab(tab, TabAction::Retry), &mut windows);
        settle(&mut rdp, &mut windows, effects);

        assert!(asks_for_password(&rdp), "one-time: {one_time}");
        assert_eq!(rdp.prompts.account_username(), Some("alice"));
        assert_eq!(
            rdp.entries[&tab].generation, generation,
            "nothing was sent before the dialog was answered (one-time: {one_time})"
        );
        let _ = rdp.update(
            Message::Prompt(prompt::Message::Entry(
                crate::session::prompt::EntryMessage::Password("again".into()),
            )),
            &mut windows,
        );
        let _ = rdp.update(Message::Prompt(prompt::Message::Submit), &mut windows);
        assert_eq!(rdp.entries[&tab].generation, generation + 1);
        assert_eq!(
            rdp.entries[&tab].server_sign_in.current,
            Some(print("alice", "again")),
            "the new password went, not the refused one (one-time: {one_time})"
        );
    }
}

/// What the server announcing a copy in `tab` asks of the app: one unit requests the text.
fn server_copies(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId) -> usize {
    let generation = rdp.entries[&tab].generation;
    let message = Message::Event {
        tab,
        generation,
        event: RdpEvent::ClipboardOffered,
    };
    rdp.update(message, windows).task.units()
}

#[test]
fn a_background_rdp_tab_does_not_request_the_server_clipboard() {
    use transitus_core::model::ClipboardSharing;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let [background, shown] = [(); 2].map(|()| {
        let target = clipboard_session(dir.path(), ClipboardSharing::Both);
        start_saved(&mut rdp, &mut windows, target, Some("pw"))
    });
    let window = windows.main_window();
    let display = windows
        .workspace_mut(window)
        .and_then(|workspace| workspace.display_mut(shown))
        .expect("a display");
    display.update(display.click_message());

    assert_eq!(server_copies(&mut rdp, &mut windows, background), 0);
    assert_eq!(server_copies(&mut rdp, &mut windows, shown), 1);
}

#[test]
fn a_monitor_window_with_the_keyboard_admits_the_copy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    rdp.monitor_source = two_monitors;
    let mut windows = windows();
    let target = RdpTarget::quick(
        &QuickConnect {
            protocol: QuickProtocol::Rdp,
            username: None,
            host: "127.0.0.1".into(),
            port: 1,
            port_typed: true,
        },
        &QuickProfile::builtin(ProfileProtocol::Rdp),
        &ProxyMode::System,
    )
    .expect("RDP")
    .expect("connectable");
    let _ = rdp.ask_account(Ok(target), None, false);
    for message in [
        prompt::Message::Username("alice".into()),
        prompt::Message::Entry(crate::session::prompt::EntryMessage::Password("pw".into())),
        prompt::Message::Monitors(monitor_picker::Message::OnMonitors(true)),
        prompt::Message::Submit,
    ] {
        let _ = rdp.update(Message::Prompt(message), &mut windows);
    }
    let tab = windows
        .main_workspace()
        .and_then(|workspace| workspace.active_tab())
        .map(|tab| tab.id())
        .expect("a tab opened");
    assert_eq!(server_copies(&mut rdp, &mut windows, tab), 0);

    let group = rdp.entries[&tab].group.expect("monitor windows");
    let display = windows
        .monitor_displays_mut(group)
        .into_iter()
        .next()
        .expect("a monitor display");
    display.update(display.click_message());
    assert_eq!(server_copies(&mut rdp, &mut windows, tab), 1);
}
