//! The admin policy on SSH forwarding holds on the wire: a session that stores forwards, agent
//! forwarding or X11 connects without what the policy forbids, whatever way the session got
//! there, and the status bar says so. The in-process SSH server logs the requests it receives.

use std::collections::HashMap;
use std::time::Duration;

use tokio::net::TcpStream;
use transitus_core::model::{
    ForwardingFeature, PortForwardSpec, ProtocolConfig, Session, SessionId, SshAuthMethod,
    SshForwardingGate, SshSessionConfig, SshSessionOptions, X11Mode, X11Settings,
};
use transitus_core::settings::ProxyMode;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::events::SshWarning;
use transitus_ssh::forward::ForwardKind;

use super::{
    BarAction, ConnectSpec, Harness, SshServer, TabId, Warning, bar, close_tab, connect,
    is_connected, saved, states_until, system_harness, wait_for_screen,
};
use crate::session::test_support::{ClosedPort, FakeXServer, wait_until};

pub(super) fn spec_with(server: &SshServer, options: SshSessionOptions) -> ConnectSpec {
    let config = ProtocolConfig::Ssh(SshSessionConfig {
        host: "127.0.0.1".into(),
        port: Some(server.addr.port()),
        auth_method: Some(SshAuthMethod::Password),
        options,
        ..SshSessionConfig::default()
    });
    ConnectSpec::from_session(
        &saved("router", config),
        &crate::session::spec::no_profiles(),
        &HashMap::<SessionId, Session>::new(),
        &ProxyMode::System,
        false,
    )
    .expect("spec")
    .with_username("alice")
}

pub(super) fn local(
    bind_addr: &str,
    bind_port: u16,
    allow_non_loopback_bind: bool,
) -> PortForwardSpec {
    PortForwardSpec::Local {
        bind_addr: bind_addr.into(),
        bind_port,
        remote_host: "127.0.0.1".into(),
        remote_port: 9,
        allow_non_loopback_bind,
    }
}

fn remote() -> PortForwardSpec {
    PortForwardSpec::Remote {
        remote_bind_addr: "localhost".into(),
        remote_bind_port: 0,
        local_host: "127.0.0.1".into(),
        local_port: 9,
        allow_non_loopback_bind: false,
    }
}

fn dynamic(bind_addr: &str) -> PortForwardSpec {
    PortForwardSpec::Dynamic {
        bind_addr: bind_addr.into(),
        bind_port: 0,
        allow_non_loopback_bind: true,
        socks_auth_required: false,
        credential: None,
    }
}

pub(super) fn forwarding(forwards: Vec<PortForwardSpec>) -> SshSessionOptions {
    SshSessionOptions {
        forwards: Some(forwards),
        ..SshSessionOptions::default()
    }
}

fn x11(mode: X11Mode, display: String) -> SshSessionOptions {
    SshSessionOptions {
        x11: Some(X11Settings {
            mode,
            screen: 0,
            display_override: Some(display),
        }),
        ..SshSessionOptions::default()
    }
}

/// A harness whose admin policy gates SSH forwarding with `gate`.
pub(super) fn harness(server: &SshServer, gate: SshForwardingGate) -> Harness {
    let mut h = system_harness(Some(server), FakeBackend::new());
    h.effective.ssh_forwarding_gate = gate;
    h
}

pub(super) async fn connected(h: &mut Harness, spec: ConnectSpec) -> TabId {
    let tab = connect(h, spec);
    states_until(h, tab, is_connected).await;
    wait_for_screen(h, tab, "welcome").await;
    tab
}

pub(super) fn warnings(h: &Harness, tab: TabId) -> Vec<Warning> {
    h.sessions
        .status(tab)
        .map(|status| status.warnings().to_vec())
        .unwrap_or_default()
}

fn forwards(h: &Harness, tab: TabId) -> Vec<ForwardKind> {
    h.sessions
        .status(tab)
        .map(|status| status.forwards().to_vec())
        .unwrap_or_default()
}

fn logged(server: &SshServer, prefix: &str) -> Vec<String> {
    server
        .log()
        .into_iter()
        .filter(|entry| entry.starts_with(prefix))
        .collect()
}

fn denied(feature: ForwardingFeature) -> Warning {
    Warning::ForwardingDenied(feature)
}

/// Gives a forward driver, were there one, time to start what it would start.
pub(super) async fn settle(h: &mut Harness) {
    for _ in 0..50 {
        h.pump();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turning_port_forwarding_off_starts_no_forward_and_says_so_once() {
    let server = SshServer::start().await;
    // Held (bound, never listening) until the forward must bind it, so no parallel test can be
    // handed the port in between.
    let closed = ClosedPort::reserve();
    let port = closed.port();
    let options = forwarding(vec![
        local("127.0.0.1", port, false),
        remote(),
        dynamic("127.0.0.1"),
    ]);
    let gate = SshForwardingGate {
        port_forwarding: false,
        ..SshForwardingGate::default()
    };
    let mut h = harness(&server, gate);

    let tab = connected(&mut h, spec_with(&server, options.clone())).await;
    settle(&mut h).await;

    assert!(forwards(&h, tab).is_empty());
    assert!(
        logged(&server, "tcpip-forward:").is_empty(),
        "no remote forward"
    );
    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "no local listener"
    );
    assert_eq!(
        warnings(&h, tab),
        [denied(ForwardingFeature::PortForwarding)],
        "one notice, not one warning per forward"
    );
    assert_eq!(
        denied(ForwardingFeature::PortForwarding).text(),
        "Port forwarding is turned off by your administrator"
    );

    // A reconnect keeps the policy.
    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    settle(&mut h).await;
    assert!(forwards(&h, tab).is_empty());
    assert!(logged(&server, "tcpip-forward:").is_empty());
    close_tab(&mut h, tab);

    drop(closed);
    // The same session under no policy does forward.
    let mut open = harness(&server, SshForwardingGate::default());
    let tab = connected(&mut open, spec_with(&server, options)).await;
    open.pump_until(|h| forwards(h, tab).len() == 3).await;
    assert_eq!(logged(&server, "tcpip-forward:").len(), 1);
    assert!(
        warnings(&open, tab).is_empty(),
        "{:?}",
        warnings(&open, tab)
    );
    close_tab(&mut open, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forbidding_binds_beyond_loopback_refuses_them_even_with_the_forwards_opt_in() {
    let server = SshServer::start().await;
    let options = forwarding(vec![
        local("127.0.0.1", 0, false),
        local("0.0.0.0", 0, true),
        dynamic("0.0.0.0"),
    ]);
    let gate = SshForwardingGate {
        non_loopback_binds: false,
        ..SshForwardingGate::default()
    };
    let mut h = harness(&server, gate);

    let tab = connected(&mut h, spec_with(&server, options.clone())).await;
    h.pump_until(|h| {
        forwards(h, tab).len() == 1
            && warnings(h, tab)
                .iter()
                .filter(|warning| matches!(warning, Warning::Forward { .. }))
                .count()
                == 2
    })
    .await;

    assert!(matches!(
        forwards(&h, tab)[..],
        [ForwardKind::Local { ref bind_addr, .. }] if bind_addr.is_loopback()
    ));
    let texts: Vec<String> = warnings(&h, tab).iter().map(Warning::text).collect();
    for needle in ["L 0.0.0.0:auto", "D 0.0.0.0:auto"] {
        let text = texts
            .iter()
            .find(|text| text.contains(needle))
            .unwrap_or_else(|| panic!("no warning about {needle}: {texts:?}"));
        assert!(text.contains("which policy forbids"), "{text}");
    }
    close_tab(&mut h, tab);

    // Without the policy the opt-in is enough, and nothing warns about the policy.
    let mut open = harness(&server, SshForwardingGate::default());
    let tab = connected(&mut open, spec_with(&server, options)).await;
    open.pump_until(|h| forwards(h, tab).len() == 3).await;
    assert!(
        !warnings(&open, tab)
            .iter()
            .any(|warning| matches!(warning, Warning::Forward { .. })),
        "{:?}",
        warnings(&open, tab)
    );
    close_tab(&mut open, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turning_agent_forwarding_off_sends_no_agent_request_and_says_so() {
    let server = SshServer::start().await;
    let options = SshSessionOptions {
        agent_forwarding: Some(true),
        ..SshSessionOptions::default()
    };
    let gate = SshForwardingGate {
        agent: false,
        ..SshForwardingGate::default()
    };
    let mut h = harness(&server, gate);

    let tab = connected(&mut h, spec_with(&server, options.clone())).await;
    settle(&mut h).await;

    assert!(logged(&server, "agent-req").is_empty());
    assert_eq!(
        warnings(&h, tab),
        [denied(ForwardingFeature::AgentForwarding)],
        "the agent warning of an enabled agent never appears"
    );
    assert_eq!(
        denied(ForwardingFeature::AgentForwarding).text(),
        "Agent forwarding is turned off by your administrator"
    );
    assert!(h.sessions.send(tab, b"still-here"));
    wait_for_screen(&mut h, tab, "still-here").await;
    close_tab(&mut h, tab);

    let mut open = harness(&server, SshForwardingGate::default());
    let tab = connected(&mut open, spec_with(&server, options)).await;
    open.pump_until(|h| {
        warnings(h, tab).contains(&Warning::Ssh(SshWarning::AgentForwardingEnabled))
    })
    .await;
    assert_eq!(logged(&server, "agent-req"), ["agent-req"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turning_x11_off_requests_no_x11_in_either_mode_and_says_so() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let display = || format!("tcp:127.0.0.1:{}", x.port);
    let gate = SshForwardingGate {
        x11: false,
        ..SshForwardingGate::default()
    };

    for mode in [X11Mode::Untrusted, X11Mode::Trusted] {
        let mut h = harness(&server, gate);
        // A user who would allow trusted forwarding is never even asked.
        h.x11_answer = Some(true);
        let tab = connected(&mut h, spec_with(&server, x11(mode, display()))).await;
        settle(&mut h).await;

        assert!(
            h.x11_asked.is_empty(),
            "{mode:?}: no question under the policy"
        );
        assert!(logged(&server, "x11-req:").is_empty(), "{mode:?}");
        assert!(
            x.trust_levels().is_empty(),
            "{mode:?}: the X server is untouched"
        );
        assert_eq!(
            warnings(&h, tab),
            [denied(ForwardingFeature::X11Forwarding)],
            "{mode:?}: the policy is named, not a declined confirmation"
        );
        close_tab(&mut h, tab);
    }

    let mut open = harness(&server, SshForwardingGate::default());
    let tab = connected(
        &mut open,
        spec_with(&server, x11(X11Mode::Untrusted, display())),
    )
    .await;
    wait_until(|| !logged(&server, "x11-req:").is_empty()).await;
    assert_eq!(x.trust_levels(), [1]);
    close_tab(&mut open, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_feature_the_policy_leaves_alone_still_works_beside_a_forbidden_one() {
    let server = SshServer::start().await;
    let mut options = forwarding(vec![remote()]);
    options.agent_forwarding = Some(true);
    let gate = SshForwardingGate {
        agent: false,
        ..SshForwardingGate::default()
    };
    let mut h = harness(&server, gate);

    let tab = connected(&mut h, spec_with(&server, options)).await;
    h.pump_until(|h| forwards(h, tab).len() == 1).await;

    assert!(logged(&server, "agent-req").is_empty());
    assert_eq!(logged(&server, "tcpip-forward:").len(), 1);
    assert_eq!(
        warnings(&h, tab),
        [denied(ForwardingFeature::AgentForwarding)]
    );
    close_tab(&mut h, tab);
}
