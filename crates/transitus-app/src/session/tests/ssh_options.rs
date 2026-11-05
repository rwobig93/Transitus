//! The SSH options a saved session stores take effect on the wire when it connects: port
//! forwards (started on every connect, stopped with the connection), agent forwarding,
//! untrusted X11, a custom algorithm set under the admin policy. The in-process SSH server logs
//! the requests it receives.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, InlineAlgorithms, InlineCompression, PortForwardSpec, ProtocolConfig, ProxyRef,
    Session, SessionId, SshAuthMethod, SshSessionConfig, SshSessionOptions, X11Mode, X11Settings,
};
use transitus_core::settings::ProxyMode;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::events::SshWarning;
use transitus_ssh::forward::ForwardKind;
use transitus_ssh::profile::{AlgorithmPolicy, AlgorithmProfile, MODERN_PROFILE_ID};
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use super::{
    BarAction, ConnectSpec, ConnectionState, Harness, PromptHub, SSH_PASSWORD, SshServer, TabId,
    Warning, bar, close_tab, connect, is_connected, refusal, rules, saved, states_until,
    system_harness, system_harness_with, system_harness_x11_timeout, system_with, wait_for_screen,
};
use transitus_ssh::x11::X11ForwardConfig;

use crate::session::prompt::Message as PromptMessage;
use crate::session::test_support::{ClosedPort, FakeXServer, bounded, wait_until};
use crate::session::transports::AlgorithmRules;
use crate::session_lock::VaultSlot;

/// A saved SSH session on `server` with `options`, optionally behind `proxy`.
fn ssh_session(
    name: &str,
    server: &SshServer,
    options: SshSessionOptions,
    proxy: Option<ProxyRef>,
) -> Session {
    saved(
        name,
        ProtocolConfig::Ssh(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(server.addr.port()),
            auth_method: Some(SshAuthMethod::Password),
            proxy: proxy.map(Into::into),
            options,
            ..SshSessionConfig::default()
        }),
    )
}

/// A saved SSH session on `server` with `options`, connecting as alice.
pub(super) fn spec_with(server: &SshServer, options: SshSessionOptions) -> ConnectSpec {
    ConnectSpec::from_session(
        &ssh_session("router", server, options, None),
        &crate::session::spec::no_profiles(),
        &HashMap::<SessionId, Session>::new(),
        &ProxyMode::System,
        false,
    )
    .expect("spec")
    .with_username("alice")
}

/// The destination `inner` reached through the jump host `bastion`; both are the one test
/// server and each keeps its own saved options.
fn chain_spec(
    server: &SshServer,
    hop: SshSessionOptions,
    destination: SshSessionOptions,
) -> ConnectSpec {
    let bastion = ssh_session("bastion", server, hop, None);
    let inner = ssh_session(
        "inner",
        server,
        destination,
        Some(ProxyRef::Session(bastion.id)),
    );
    let store: HashMap<SessionId, Session> =
        [(bastion.id, bastion), (inner.id, inner.clone())].into();
    ConnectSpec::from_session(
        &inner,
        &crate::session::spec::no_profiles(),
        &store,
        &ProxyMode::System,
        false,
    )
    .expect("chain")
    .with_username("alice")
}

pub(super) fn forwarding(forwards: Vec<PortForwardSpec>) -> SshSessionOptions {
    SshSessionOptions {
        forwards: Some(forwards),
        ..SshSessionOptions::default()
    }
}

pub(super) fn local(bind_addr: &str, bind_port: u16, remote_port: u16) -> PortForwardSpec {
    PortForwardSpec::Local {
        bind_addr: bind_addr.into(),
        bind_port,
        remote_host: "127.0.0.1".into(),
        remote_port,
        allow_non_loopback_bind: false,
    }
}

fn remote(local_port: u16) -> PortForwardSpec {
    PortForwardSpec::Remote {
        remote_bind_addr: "localhost".into(),
        remote_bind_port: 0,
        local_host: "127.0.0.1".into(),
        local_port,
        allow_non_loopback_bind: false,
    }
}

pub(super) fn dynamic(socks_auth_required: bool) -> PortForwardSpec {
    PortForwardSpec::Dynamic {
        bind_addr: "127.0.0.1".into(),
        bind_port: 0,
        allow_non_loopback_bind: false,
        socks_auth_required,
        credential: None,
    }
}

/// A TCP service on 127.0.0.1 that echoes what it reads.
pub(super) async fn echo_service() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = tcp.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    addr
}

pub(super) async fn connected(h: &mut Harness, spec: ConnectSpec) -> TabId {
    let tab = connect(h, spec);
    states_until(h, tab, is_connected).await;
    tab
}

pub(super) fn forwards(h: &Harness, tab: TabId) -> Vec<ForwardKind> {
    h.sessions
        .status(tab)
        .map(|status| status.forwards().to_vec())
        .unwrap_or_default()
}

pub(super) fn warnings(h: &Harness, tab: TabId) -> Vec<Warning> {
    h.sessions
        .status(tab)
        .map(|status| status.warnings().to_vec())
        .unwrap_or_default()
}

fn logged(server: &SshServer, prefix: &str) -> Vec<String> {
    server
        .log()
        .into_iter()
        .filter(|entry| entry.starts_with(prefix))
        .collect()
}

/// The port the session's local forward listens on.
pub(super) fn local_port(h: &Harness, tab: TabId) -> u16 {
    forwards(h, tab)
        .iter()
        .find_map(|forward| match forward {
            ForwardKind::Local { bind_port, .. } => Some(*bind_port),
            _ => None,
        })
        .expect("a local forward runs")
}

pub(super) async fn round_trip(port: u16) {
    let mut tcp = bounded(TcpStream::connect(("127.0.0.1", port)))
        .await
        .expect("the forward listens");
    tcp.write_all(b"ping").await.expect("write");
    let mut answer = [0u8; 4];
    bounded(tcp.read_exact(&mut answer))
        .await
        .expect("echoed through the tunnel");
    assert_eq!(&answer, b"ping");
}

// ---- Port forwards ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_start_on_connect_carry_bytes_and_close_with_the_tab() {
    let server = SshServer::start().await;
    let service = echo_service().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let spec = spec_with(
        &server,
        forwarding(vec![local("127.0.0.1", 0, service.port()), remote(80)]),
    );

    let tab = connected(&mut h, spec).await;
    h.pump_until(|h| forwards(h, tab).len() == 2).await;

    assert_eq!(
        logged(&server, "tcpip-forward:"),
        ["tcpip-forward:localhost:0"]
    );
    let port = local_port(&h, tab);
    round_trip(port).await;
    assert!(
        server
            .log()
            .contains(&format!("direct-tcpip:127.0.0.1:{}", service.port()))
    );
    assert!(warnings(&h, tab).is_empty(), "{:?}", warnings(&h, tab));

    let probe = h.sessions.ssh_probe(tab).expect("probe");
    close_tab(&mut h, tab);
    wait_until(|| probe.is_idle()).await;
    wait_until(|| h.windows.live_tracker().live() == 0).await;
    assert!(
        TcpStream::connect(("127.0.0.1", port)).await.is_err(),
        "the listener closed with the tab"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_starts_the_forwards_again_without_duplicates() {
    let server = SshServer::start().await;
    let service = echo_service().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let spec = spec_with(
        &server,
        forwarding(vec![local("127.0.0.1", 0, service.port()), remote(80)]),
    );
    let tab = connected(&mut h, spec).await;
    h.pump_until(|h| forwards(h, tab).len() == 2).await;
    let first = local_port(&h, tab);

    bar(&mut h, tab, BarAction::Disconnect);
    assert!(
        forwards(&h, tab).is_empty(),
        "nothing runs while disconnected"
    );
    wait_until(|| std::net::TcpStream::connect(("127.0.0.1", first)).is_err()).await;
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    h.pump_until(|h| forwards(h, tab).len() == 2).await;

    assert_eq!(
        logged(&server, "tcpip-forward:").len(),
        2,
        "once per connection"
    );
    round_trip(local_port(&h, tab)).await;
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_that_cannot_start_is_a_warning_and_the_rest_carry_on() {
    let server = SshServer::start().await;
    let taken = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let taken_port = taken.local_addr().expect("addr").port();
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let spec = spec_with(
        &server,
        forwarding(vec![
            local("127.0.0.1", taken_port, 5432),
            // Beyond loopback without the forward's own opt-in.
            local("0.0.0.0", 0, 5432),
            // Asks for a SOCKS login and names no credential, so it cannot start open.
            dynamic(true),
            dynamic(false),
        ]),
    );

    let tab = connected(&mut h, spec).await;
    h.pump_until(|h| {
        forwards(h, tab).len() == 1
            && warnings(h, tab)
                .iter()
                .filter(|w| matches!(w, Warning::Forward { .. }))
                .count()
                == 3
    })
    .await;

    assert!(matches!(
        forwards(&h, tab)[..],
        [ForwardKind::Dynamic { .. }]
    ));
    let texts: Vec<String> = warnings(&h, tab).iter().map(Warning::text).collect();
    let about = |needle: &str| {
        texts
            .iter()
            .find(|text| text.contains(needle))
            .unwrap_or_else(|| panic!("no warning about {needle}: {texts:?}"))
            .clone()
    };
    assert!(about(&format!("L 127.0.0.1:{taken_port} -> 127.0.0.1:5432")).contains("bind"));
    assert!(about("L 0.0.0.0:auto").contains("opt-in"));
    assert!(about("D 127.0.0.1:auto").contains("credentials"));
    assert_eq!(h.sessions.state(tab), Some(&ConnectionState::Connected));
    wait_for_screen(&mut h, tab, "welcome").await;
    drop(taken);
}

// ---- Agent and X11 forwarding ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_forwarding_is_requested_only_when_the_session_asks_and_is_warned_about() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());

    let plain = connected(&mut h, spec_with(&server, SshSessionOptions::default())).await;
    wait_for_screen(&mut h, plain, "welcome").await;
    assert!(logged(&server, "agent-req").is_empty(), "off by default");
    close_tab(&mut h, plain);

    let options = SshSessionOptions {
        agent_forwarding: Some(true),
        ..SshSessionOptions::default()
    };
    let tab = connected(&mut h, spec_with(&server, options)).await;
    h.pump_until(|h| warnings(h, tab).contains(&Warning::Ssh(SshWarning::AgentForwardingEnabled)))
        .await;
    assert_eq!(logged(&server, "agent-req"), ["agent-req"]);
}

fn x11(mode: X11Mode, display_override: String) -> SshSessionOptions {
    SshSessionOptions {
        x11: Some(X11Settings {
            mode,
            screen: 3,
            display_override: Some(display_override),
        }),
        ..SshSessionOptions::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_x11_reaches_the_server_with_a_substitute_cookie() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let options = x11(X11Mode::Untrusted, format!("tcp:127.0.0.1:{}", x.port));

    let tab = connected(&mut h, spec_with(&server, options)).await;
    wait_for_screen(&mut h, tab, "welcome").await;

    let requests = logged(&server, "x11-req:");
    let [request] = &requests[..] else {
        panic!("{requests:?}");
    };
    let fields: Vec<&str> = request.split(':').collect();
    assert_eq!(fields[1], "MIT-MAGIC-COOKIE-1");
    assert_eq!(fields[2].len(), 32, "a 16-byte cookie");
    assert_ne!(
        fields[2],
        "5a".repeat(16),
        "never the local server's cookie"
    );
    assert_eq!(fields[3], "3", "the session's screen");
    assert_eq!(x.trust_levels(), [1], "an untrusted authorization");
    assert!(warnings(&h, tab).is_empty(), "{:?}", warnings(&h, tab));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_x11_without_a_local_server_warns_and_the_shell_works() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    // Bound but never listening, so no parallel test can be handed the port.
    let closed = ClosedPort::reserve();
    let options = x11(
        X11Mode::Untrusted,
        format!("tcp:127.0.0.1:{}", closed.port()),
    );

    let tab = connected(&mut h, spec_with(&server, options)).await;
    h.pump_until(|h| {
        warnings(h, tab).iter().any(|w| {
            matches!(w, Warning::Ssh(SshWarning::X11ForwardingUnavailable(reason))
                if reason.contains("unreachable"))
        })
    })
    .await;

    assert!(h.sessions.send(tab, b"still-here"));
    wait_for_screen(&mut h, tab, "still-here").await;
    assert!(logged(&server, "x11-req:").is_empty());
}

const X11_NOT_ALLOWED: Warning = Warning::Ssh(SshWarning::X11TrustedNotAllowed);
const X11_TRUSTED: Warning = Warning::Ssh(SshWarning::X11TrustedForwardingEnabled);

fn trusted_x11_requests(server: &SshServer) -> usize {
    logged(server, "x11-req:").len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_x11_is_requested_only_after_the_user_allows_it() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let options = x11(X11Mode::Trusted, format!("tcp:127.0.0.1:{}", x.port));

    let tab = connect(&mut h, spec_with(&server, options));
    h.pump_until(|h| !h.x11_asked.is_empty()).await;

    // The question names the destination and carries the engine's warning; nothing is sent yet.
    let [asked] = &h.x11_asked[..] else {
        panic!("{:?}", h.x11_asked);
    };
    assert_eq!(asked.host, "127.0.0.1");
    assert_eq!(asked.port, server.addr.port());
    assert_eq!(asked.warning, X11ForwardConfig::TRUSTED_WARNING);
    assert_eq!(trusted_x11_requests(&server), 0, "waiting for the answer");
    assert!(x.trust_levels().is_empty());
    assert_ne!(h.sessions.state(tab), Some(&ConnectionState::Connected));

    h.prompt(PromptMessage::TrustedX11(true));
    states_until(&mut h, tab, is_connected).await;
    wait_for_screen(&mut h, tab, "welcome").await;

    assert_eq!(trusted_x11_requests(&server), 1);
    assert!(
        x.trust_levels().is_empty(),
        "trusted: no restricted authorization was generated"
    );
    let shown = warnings(&h, tab);
    assert!(shown.contains(&X11_TRUSTED), "{shown:?}");
    assert!(!shown.contains(&X11_NOT_ALLOWED), "{shown:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declining_trusted_x11_connects_without_any_x11_and_says_so() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    h.x11_answer = Some(false);
    let options = x11(X11Mode::Trusted, format!("tcp:127.0.0.1:{}", x.port));

    let tab = connected(&mut h, spec_with(&server, options)).await;
    wait_for_screen(&mut h, tab, "welcome").await;
    h.pump_until(|h| warnings(h, tab).contains(&X11_NOT_ALLOWED))
        .await;

    assert_eq!(h.x11_asked.len(), 1);
    assert_eq!(trusted_x11_requests(&server), 0, "no X11 at all");
    assert!(
        x.trust_levels().is_empty(),
        "and no untrusted fallback: the X server was not touched"
    );
    assert!(!warnings(&h, tab).contains(&X11_TRUSTED));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_asks_the_trusted_x11_question_again() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    h.x11_answer = Some(true);
    let options = x11(X11Mode::Trusted, format!("tcp:127.0.0.1:{}", x.port));

    let tab = connected(&mut h, spec_with(&server, options)).await;
    wait_for_screen(&mut h, tab, "welcome").await;
    assert_eq!(h.x11_asked.len(), 1);
    assert_eq!(trusted_x11_requests(&server), 1);

    h.sessions.disconnect(tab);
    h.x11_answer = Some(false);
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    h.pump_until(|h| warnings(h, tab).contains(&X11_NOT_ALLOWED))
        .await;

    assert_eq!(h.x11_asked.len(), 2, "the first allow was not remembered");
    assert_eq!(
        trusted_x11_requests(&server),
        1,
        "nothing new was requested"
    );
    assert_eq!(
        warnings(&h, tab)
            .iter()
            .filter(|w| **w == X11_TRUSTED || **w == X11_NOT_ALLOWED)
            .collect::<Vec<_>>(),
        [&X11_NOT_ALLOWED],
        "the old allow notice is gone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowing_after_a_declined_reconnect_leaves_only_the_allowed_notice() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    h.x11_answer = Some(false);
    let options = x11(X11Mode::Trusted, format!("tcp:127.0.0.1:{}", x.port));

    let tab = connected(&mut h, spec_with(&server, options)).await;
    h.pump_until(|h| warnings(h, tab).contains(&X11_NOT_ALLOWED))
        .await;

    h.sessions.disconnect(tab);
    h.x11_answer = Some(true);
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    h.pump_until(|h| warnings(h, tab).contains(&X11_TRUSTED))
        .await;

    assert_eq!(trusted_x11_requests(&server), 1);
    assert!(!warnings(&h, tab).contains(&X11_NOT_ALLOWED));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_trusted_x11_question_times_out_into_no_forwarding() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let mut h = system_harness_x11_timeout(&server, Duration::from_millis(100));
    let options = x11(X11Mode::Trusted, format!("tcp:127.0.0.1:{}", x.port));

    // Nobody answers the dialog; the connection's own wait ends it.
    let tab = connected(&mut h, spec_with(&server, options)).await;
    h.pump_until(|h| warnings(h, tab).contains(&X11_NOT_ALLOWED))
        .await;
    wait_for_screen(&mut h, tab, "welcome").await;

    assert_eq!(h.x11_asked.len(), 1);
    assert_eq!(trusted_x11_requests(&server), 0, "no x11-req was sent");
    assert!(x.trust_levels().is_empty(), "the X server was not touched");
    assert!(!warnings(&h, tab).contains(&X11_TRUSTED));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_x11_questions_of_two_tabs_are_separate() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let options = x11(X11Mode::Trusted, format!("tcp:127.0.0.1:{}", x.port));

    let first = connect(&mut h, spec_with(&server, options.clone()));
    h.pump_until(|h| h.x11_asked.len() == 1).await;

    // The second tab's login queues behind the question on screen and waits its turn.
    let second = connect(&mut h, spec_with(&server, options));
    h.pump_until(|h| h.sessions.prompts.len() == 2).await;
    assert_eq!(h.x11_asked.len(), 1);
    assert_eq!(
        logged(&server, "auth:").len(),
        1,
        "second tab still waiting"
    );
    assert_eq!(trusted_x11_requests(&server), 0);

    // Allowing the first tab answers its question only; the second tab then asks its own.
    h.prompt(PromptMessage::TrustedX11(true));
    h.pump_until(|h| h.x11_asked.len() == 2).await;
    assert_eq!(h.sessions.prompts.len(), 1, "one dialog per connection");
    h.pump_until(|_| trusted_x11_requests(&server) == 1).await;

    h.prompt(PromptMessage::TrustedX11(false));
    assert!(h.sessions.prompts.is_empty());
    h.pump_until(|h| {
        warnings(h, first).contains(&X11_TRUSTED) && warnings(h, second).contains(&X11_NOT_ALLOWED)
    })
    .await;
    assert!(!warnings(&h, first).contains(&X11_NOT_ALLOWED));
    assert!(!warnings(&h, second).contains(&X11_TRUSTED));
    assert_eq!(trusted_x11_requests(&server), 1, "only the allowed tab");
}

// ---- Custom algorithms under the admin policy ----

fn custom(profile: &AlgorithmProfile) -> InlineAlgorithms {
    let stored = profile.to_core();
    InlineAlgorithms {
        compression: InlineCompression::of_names(&stored.compression),
        kex: stored.kex,
        host_key_algorithms: stored.host_key_algorithms,
        ciphers: stored.ciphers,
        macs: stored.macs,
        allow_legacy: stored.allow_legacy,
    }
}

fn with_algorithms(algorithms: InlineAlgorithms) -> SshSessionOptions {
    SshSessionOptions {
        algorithm_override: Some(algorithms),
        ..SshSessionOptions::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_algorithm_set_is_what_the_connection_negotiates() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut only_ctr = custom(&AlgorithmProfile::modern());
    only_ctr.ciphers = vec!["aes256-ctr".into()];

    let tab = connected(&mut h, spec_with(&server, with_algorithms(only_ctr))).await;
    h.pump_until(|h| {
        h.sessions
            .status(tab)
            .is_some_and(|status| status.negotiated().is_some())
    })
    .await;

    let negotiated = h
        .sessions
        .status(tab)
        .and_then(|status| status.negotiated().cloned())
        .expect("negotiated");
    assert_eq!(negotiated.cipher, "aes256-ctr");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_algorithm_set_cannot_bypass_the_admin_algorithm_policy() {
    let server = SshServer::start().await;
    let forbid_legacy = || {
        rules(AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        })
    };
    let only_modern = || {
        rules(AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(vec![MODERN_PROFILE_ID]),
        })
    };
    let legacy = || with_algorithms(custom(&AlgorithmProfile::legacy_network_gear()));
    let modern = || with_algorithms(custom(&AlgorithmProfile::modern()));

    let refused = refusal(&server, forbid_legacy(), spec_with(&server, legacy()))
        .await
        .expect("a legacy custom set is refused");
    assert!(
        refused.contains("forbids legacy SSH algorithms")
            && refused.contains(AlgorithmProfile::INLINE_NAME),
        "{refused}"
    );
    let refused = refusal(&server, only_modern(), spec_with(&server, modern()))
        .await
        .expect("a custom set is not a listed profile");
    assert!(
        refused.contains("does not allow SSH algorithm profile")
            && refused.contains(AlgorithmProfile::INLINE_NAME),
        "{refused}"
    );

    for (policy, label) in [
        (forbid_legacy(), "forbid legacy"),
        (only_modern(), "allowed list"),
    ] {
        assert_eq!(
            refusal(
                &server,
                policy,
                spec_with(&server, SshSessionOptions::default())
            )
            .await,
            None,
            "{label}: the session without a custom set still connects"
        );
    }
    assert_eq!(
        refusal(
            &server,
            super::AlgorithmRules::default(),
            spec_with(&server, legacy())
        )
        .await,
        None,
        "without a policy the legacy custom set connects"
    );
}

// ---- Jump-host chains: each hop keeps to its own saved session ----

/// Why the chain did not start, or `None` when it connected.
async fn chain_refusal(
    server: &SshServer,
    rules: AlgorithmRules,
    spec: ConnectSpec,
) -> Option<String> {
    let mut h = system_harness_with(Some(server), FakeBackend::new(), rules);
    let tab = connect(&mut h, spec);
    let seen = states_until(&mut h, tab, |state| {
        is_connected(state) || matches!(state, ConnectionState::Disconnected(_))
    })
    .await;
    let refused = match seen.last() {
        Some(ConnectionState::Disconnected(reason)) => Some(reason.text()),
        _ => None,
    };
    close_tab(&mut h, tab);
    refused
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_jump_hops_agent_and_x11_options_never_reach_the_destination() {
    let server = SshServer::start().await;
    let x = FakeXServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let everything = SshSessionOptions {
        agent_forwarding: Some(true),
        ..x11(X11Mode::Untrusted, format!("tcp:127.0.0.1:{}", x.port))
    };

    let tab = connected(
        &mut h,
        chain_spec(&server, everything.clone(), SshSessionOptions::default()),
    )
    .await;
    wait_for_screen(&mut h, tab, "welcome").await;
    assert!(logged(&server, "agent-req").is_empty(), "the hop's agent");
    assert!(logged(&server, "x11-req:").is_empty(), "the hop's X11");
    assert!(x.trust_levels().is_empty(), "the X server was not touched");
    assert!(warnings(&h, tab).is_empty(), "{:?}", warnings(&h, tab));
    close_tab(&mut h, tab);

    let tab = connected(
        &mut h,
        chain_spec(&server, SshSessionOptions::default(), everything),
    )
    .await;
    h.pump_until(|h| warnings(h, tab).contains(&Warning::Ssh(SshWarning::AgentForwardingEnabled)))
        .await;
    wait_until(|| !logged(&server, "x11-req:").is_empty()).await;
    assert_eq!(logged(&server, "agent-req"), ["agent-req"], "once");
    assert_eq!(logged(&server, "x11-req:").len(), 1, "once");
    assert_eq!(x.trust_levels(), [1], "untrusted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_jump_hops_own_algorithm_set_is_subject_to_the_admin_policy() {
    let server = SshServer::start().await;
    let forbid_legacy = || {
        rules(AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        })
    };
    let only_modern = || {
        rules(AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(vec![MODERN_PROFILE_ID]),
        })
    };
    let legacy = || with_algorithms(custom(&AlgorithmProfile::legacy_network_gear()));
    let modern = || with_algorithms(custom(&AlgorithmProfile::modern()));
    // The destination is a plain session, so only the hop can be what the policy refuses.
    let via = |hop: SshSessionOptions| chain_spec(&server, hop, SshSessionOptions::default());

    let refused = chain_refusal(&server, forbid_legacy(), via(legacy()))
        .await
        .expect("a legacy set on the hop is refused");
    assert!(
        refused.contains("forbids legacy SSH algorithms")
            && refused.contains(AlgorithmProfile::INLINE_NAME),
        "{refused}"
    );
    let refused = chain_refusal(&server, only_modern(), via(modern()))
        .await
        .expect("a custom set on the hop is not a listed profile");
    assert!(
        refused.contains("does not allow SSH algorithm profile")
            && refused.contains(AlgorithmProfile::INLINE_NAME),
        "{refused}"
    );

    for (policy, label) in [
        (forbid_legacy(), "forbid legacy"),
        (only_modern(), "allowed list"),
    ] {
        assert_eq!(
            chain_refusal(&server, policy, via(SshSessionOptions::default())).await,
            None,
            "{label}: a hop without a custom set still connects"
        );
    }
    assert_eq!(
        chain_refusal(&server, AlgorithmRules::default(), via(legacy())).await,
        None,
        "without a policy the hop's legacy set connects"
    );
}

// ---- SOCKS login from the vault ----

const SOCKS_USER: &str = "carol";
const SOCKS_PASSWORD: &str = "s3cret";

/// An unlocked vault holding `entry`.
pub(super) fn vault_holding(entry: &VaultEntry) -> (tempfile::TempDir, Arc<Mutex<Vault>>) {
    let dir = tempfile::tempdir().expect("vault folder");
    let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    vault.put_entry(entry).expect("entry");
    (dir, Arc::new(Mutex::new(vault)))
}

pub(super) fn socks_login_entry() -> VaultEntry {
    VaultEntry::new(EntryKind::Password(Secret::new(SOCKS_PASSWORD.to_owned())))
        .with_username(SOCKS_USER)
        .expect("username")
}

/// A harness whose connections read credentials from `vault` and answer the SSH password.
pub(super) fn vault_harness(server: &SshServer, vault: Arc<Mutex<Vault>>) -> Harness {
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> =
        Arc::new(PinnedHostKeys::new(Some(server.host_key.clone())));
    let mut connector = system_with(verifier, hub, FakeBackend::new(), AlgorithmRules::default());
    connector.env.auth.vault = VaultSlot::filled(vault);
    Harness::new(connector).answering(rx, Some(SSH_PASSWORD))
}

pub(super) fn socks_forward(credential: Option<CredentialRef>) -> PortForwardSpec {
    PortForwardSpec::Dynamic {
        bind_addr: "127.0.0.1".into(),
        bind_port: 0,
        allow_non_loopback_bind: false,
        socks_auth_required: true,
        credential,
    }
}

fn socks_port(h: &Harness, tab: TabId) -> u16 {
    forwards(h, tab)
        .iter()
        .find_map(|forward| match forward {
            ForwardKind::Dynamic { bind_port, .. } => Some(*bind_port),
            _ => None,
        })
        .expect("a SOCKS forward runs")
}

/// Offers the SOCKS5 login `user`/`password` on `port`; whether the proxy accepted it.
async fn socks_login(port: u16, user: &str, password: &str) -> (TcpStream, bool) {
    let mut tcp = bounded(TcpStream::connect(("127.0.0.1", port)))
        .await
        .expect("the proxy listens");
    tcp.write_all(&[5, 1, 2]).await.expect("greeting");
    let mut chosen = [0u8; 2];
    bounded(tcp.read_exact(&mut chosen)).await.expect("method");
    assert_eq!(chosen, [5, 2], "the proxy asks for a login");
    let mut login = vec![1, user.len() as u8];
    login.extend_from_slice(user.as_bytes());
    login.push(password.len() as u8);
    login.extend_from_slice(password.as_bytes());
    tcp.write_all(&login).await.expect("login");
    let mut status = [0u8; 2];
    bounded(tcp.read_exact(&mut status)).await.expect("status");
    (tcp, status == [1, 0])
}

/// Connects through the logged in proxy connection to the echo service and checks the bytes
/// come back.
async fn echo_through_socks(mut tcp: TcpStream, echo: u16) {
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&echo.to_be_bytes());
    tcp.write_all(&request).await.expect("connect request");
    let mut reply = [0u8; 10];
    bounded(tcp.read_exact(&mut reply)).await.expect("reply");
    assert_eq!(reply[1], 0, "connected");
    tcp.write_all(b"ping").await.expect("write");
    let mut answer = [0u8; 4];
    bounded(tcp.read_exact(&mut answer)).await.expect("echo");
    assert_eq!(&answer, b"ping");
}

async fn assert_login_works(h: &Harness, tab: TabId, echo: u16) {
    let port = socks_port(h, tab);
    let (tcp, accepted) = socks_login(port, SOCKS_USER, SOCKS_PASSWORD).await;
    assert!(accepted, "the stored login is accepted");
    echo_through_socks(tcp, echo).await;
    let (_, accepted) = socks_login(port, SOCKS_USER, "wrong").await;
    assert!(!accepted, "another password is refused");
    let (_, accepted) = socks_login(port, "mallory", SOCKS_PASSWORD).await;
    assert!(!accepted, "another user name is refused");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socks_forward_starts_with_its_vault_login_after_connect_and_after_a_reconnect() {
    let server = SshServer::start().await;
    let echo = echo_service().await;
    let entry = socks_login_entry();
    let (_dir, vault) = vault_holding(&entry);
    let mut h = vault_harness(&server, vault);
    let spec = spec_with(&server, forwarding(vec![socks_forward(Some(entry.id))]));

    let tab = connected(&mut h, spec).await;
    h.pump_until(|h| forwards(h, tab).len() == 1).await;
    assert_login_works(&h, tab, echo.port()).await;
    assert!(warnings(&h, tab).is_empty(), "{:?}", warnings(&h, tab));

    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    h.pump_until(|h| forwards(h, tab).len() == 1).await;

    assert_login_works(&h, tab, echo.port()).await;
    assert!(warnings(&h, tab).is_empty(), "{:?}", warnings(&h, tab));
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

/// Connects a session with `socks` beside an open SOCKS forward and a local one, checks that
/// only `socks` failed and returns its warning text.
async fn socks_refusal(vault: Arc<Mutex<Vault>>, socks: PortForwardSpec) -> String {
    let server = SshServer::start().await;
    let service = echo_service().await;
    let mut h = vault_harness(&server, vault);
    let spec = spec_with(
        &server,
        forwarding(vec![
            socks,
            dynamic(false),
            local("127.0.0.1", 0, service.port()),
        ]),
    );
    let tab = connected(&mut h, spec).await;
    h.pump_until(|h| {
        forwards(h, tab).len() == 2
            && warnings(h, tab)
                .iter()
                .any(|warning| matches!(warning, Warning::Forward { .. }))
    })
    .await;

    let texts: Vec<String> = warnings(&h, tab).iter().map(Warning::text).collect();
    assert_eq!(texts.len(), 1, "only the SOCKS forward failed: {texts:?}");
    assert!(texts[0].contains("D 127.0.0.1:auto"), "{texts:?}");
    assert_eq!(h.sessions.state(tab), Some(&ConnectionState::Connected));
    round_trip(local_port(&h, tab)).await;
    texts.into_iter().next().expect("one warning")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_vault_fails_only_the_socks_forward_without_asking() {
    let entry = socks_login_entry();
    let (_dir, vault) = vault_holding(&entry);
    vault.lock().expect("vault").lock();

    let text = socks_refusal(vault, socks_forward(Some(entry.id))).await;

    assert!(text.contains("locked"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_that_is_not_a_password_fails_only_the_socks_forward() {
    let entry = VaultEntry::new(EntryKind::KeyFileRef("key.pem".into()))
        .with_username(SOCKS_USER)
        .expect("username");
    let (_dir, vault) = vault_holding(&entry);

    let text = socks_refusal(vault, socks_forward(Some(entry.id))).await;

    assert!(text.contains("not a password"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_credential_or_user_name_fails_only_the_socks_forward() {
    let nameless = VaultEntry::new(EntryKind::Password(Secret::new(SOCKS_PASSWORD.to_owned())));
    let (_dir, vault) = vault_holding(&nameless);

    let text = socks_refusal(vault.clone(), socks_forward(Some(nameless.id))).await;
    assert!(text.contains("no user name"), "{text}");

    let text = socks_refusal(vault, socks_forward(Some(CredentialRef::random()))).await;
    assert!(text.contains("no longer in the vault"), "{text}");
}
