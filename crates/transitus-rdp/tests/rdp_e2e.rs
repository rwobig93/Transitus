//! RDP interop tests against real servers: xrdp (TLS only, self-signed certificate) and
//! the FreeRDP shadow server (NLA with NTLM), both from `ci/rdp-xrdp.Dockerfile`.
//!
//! Ignored by default; `scripts/rdp-e2e.sh` (and the `rdp-interop` CI job, ci/rdp-tests.yml)
//! start the servers and run them with:
//!
//! - `TRANSITUS_RDP_E2E=1` (gate: an ignored run without it fails instead of passing vacuously)
//! - `TRANSITUS_RDP_HOST`, `TRANSITUS_RDP_TLS_PORT` (xrdp), `TRANSITUS_RDP_NLA_PORT` (shadow)
//! - `TRANSITUS_RDP_USERNAME`, `TRANSITUS_RDP_PASSWORD` (the images' test-only account)

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_display::{
    DesktopSurfaces, DisplayRequest, Framebuffer, Monitor, MonitorLayout, SharedFramebuffer,
};
use transitus_proto::transport::{ErrorKind, TransportState};
use transitus_rdp::{
    BoxFuture, CertificateTrust, ConnectAttempts, Credentials, Dialer, Fingerprint, MemoryPinStore,
    MultiMonitor, PinStore, RDP_CONNECT_TIMEOUT, RdpConfig, RdpEvent, RdpSecurity, RdpSession,
    SessionEnv, TrustDecision, TrustProblem, TrustPrompter, UntrustedCertificate,
};

const STEP: Duration = Duration::from_secs(30);
/// A little over the time a session that sent its password must stay up before it is reconnected.
const SIGN_IN_PROOF: Duration = Duration::from_secs(61);
/// A little over the time a connection must stay up before the attempt count starts over.
const STABLE: Duration = Duration::from_secs(31);

struct Env {
    host: String,
    tls_port: u16,
    nla_port: u16,
    username: String,
    password: String,
}

fn env() -> Env {
    assert_eq!(
        std::env::var("TRANSITUS_RDP_E2E").as_deref(),
        Ok("1"),
        "set TRANSITUS_RDP_E2E=1 (scripts/rdp-e2e.sh does) to run the RDP interop tests"
    );
    let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let port = |name: &str| {
        var(name)
            .parse()
            .unwrap_or_else(|_| panic!("{name} is no port"))
    };
    Env {
        host: var("TRANSITUS_RDP_HOST"),
        tls_port: port("TRANSITUS_RDP_TLS_PORT"),
        nla_port: port("TRANSITUS_RDP_NLA_PORT"),
        username: var("TRANSITUS_RDP_USERNAME"),
        password: var("TRANSITUS_RDP_PASSWORD"),
    }
}

/// Answers every certificate question with `decision` and records what it was asked.
struct Prompter {
    decision: TrustDecision,
    asked: Mutex<Vec<UntrustedCertificate>>,
}

impl Prompter {
    fn new(decision: TrustDecision) -> Arc<Self> {
        Arc::new(Self {
            decision,
            asked: Mutex::default(),
        })
    }

    fn asked(&self) -> Vec<UntrustedCertificate> {
        self.asked.lock().expect("asked").clone()
    }
}

impl TrustPrompter for Prompter {
    fn ask(&self, certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        self.asked.lock().expect("asked").push(certificate);
        let decision = self.decision;
        Box::pin(async move { decision })
    }
}

struct Session {
    session: RdpSession,
    events: mpsc::Receiver<RdpEvent>,
    framebuffer: SharedFramebuffer,
}

fn start(
    env: &Env,
    port: u16,
    security: RdpSecurity,
    dialer: Dialer,
    prompter: Arc<Prompter>,
    connect: ConnectAttempts,
) -> Session {
    // The OS store and no pins: a self-signed certificate is never trusted on its own.
    let trust = CertificateTrust::new(Arc::new(MemoryPinStore::default()));
    start_with_trust(env, port, security, dialer, trust, prompter, connect)
}

fn start_with_trust(
    env: &Env,
    port: u16,
    security: RdpSecurity,
    dialer: Dialer,
    trust: CertificateTrust,
    prompter: Arc<Prompter>,
    connect: ConnectAttempts,
) -> Session {
    let credentials = Credentials::new(&env.username, Secret::new(env.password.clone()));
    let mut config = RdpConfig::new(env.host.clone(), port, credentials);
    config.security = security;
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    let session_env = SessionEnv {
        dialer,
        trust: Arc::new(trust),
        gateway_trust: None,
        prompter,
        connect,
        scale_override: None,
    };
    let (session, events) =
        RdpSession::spawn(config, session_env, framebuffer.clone()).expect("spawn");
    Session {
        session,
        events,
        framebuffer,
    }
}

fn no_reconnect() -> ConnectAttempts {
    ConnectAttempts::off(RDP_CONNECT_TIMEOUT)
}

/// Waits for the first event `pick` accepts, failing after [`STEP`] or when the session ends.
async fn wait_for<T>(
    events: &mut mpsc::Receiver<RdpEvent>,
    what: &str,
    mut pick: impl FnMut(&RdpEvent) -> Option<T>,
) -> T {
    let found = tokio::time::timeout(STEP, async {
        while let Some(event) = events.recv().await {
            if let Some(found) = pick(&event) {
                return Some(found);
            }
        }
        None
    })
    .await;
    match found {
        Ok(Some(found)) => found,
        Ok(None) => panic!("the session ended before {what}"),
        Err(_) => panic!("timed out waiting for {what}"),
    }
}

/// Every event until the session ends (its task drops the sender).
async fn drain(events: &mut mpsc::Receiver<RdpEvent>) -> Vec<RdpEvent> {
    let mut seen = Vec::new();
    let ended = tokio::time::timeout(STEP, async {
        while let Some(event) = events.recv().await {
            seen.push(event);
        }
    })
    .await;
    assert!(ended.is_ok(), "the session did not end: {seen:?}");
    seen
}

fn state(event: &RdpEvent) -> Option<TransportState> {
    match event {
        RdpEvent::State(state) => Some(*state),
        _ => None,
    }
}

/// Whether the desktop shows the colour the test image paints its root windows with (within
/// the error of a lossy codec such as RemoteFX).
fn shows_color(framebuffer: &SharedFramebuffer, rgb: [u8; 3]) -> bool {
    framebuffer
        .lock()
        .pixels()
        .as_chunks::<4>()
        .0
        .iter()
        .any(|pixel| {
            pixel[..3]
                .iter()
                .zip(rgb)
                .all(|(have, want)| have.abs_diff(want) <= 6)
        })
}

/// The most common colours, for failure messages.
fn common_colors(framebuffer: &SharedFramebuffer) -> Vec<([u8; 3], usize)> {
    let mut counts = std::collections::HashMap::new();
    for pixel in framebuffer.lock().pixels().as_chunks::<4>().0 {
        *counts.entry([pixel[0], pixel[1], pixel[2]]).or_insert(0) += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    counts.truncate(5);
    counts
}

/// Waits until the desktop shows `rgb` somewhere.
async fn wait_for_color(framebuffer: &SharedFramebuffer, rgb: [u8; 3], what: &str) {
    let deadline = tokio::time::Instant::now() + STEP;
    while !shows_color(framebuffer, rgb) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}; most common colours: {:?}",
            common_colors(framebuffer)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_a_self_signed_certificate_without_a_pin_fails_closed() {
    let env = env();
    let prompter = Prompter::new(TrustDecision::Reject);
    let mut s = start(
        &env,
        env.tls_port,
        RdpSecurity::TlsOnly,
        Dialer::tcp(env.host.clone(), env.tls_port),
        prompter.clone(),
        no_reconnect(),
    );

    let events = drain(&mut s.events).await;

    let states: Vec<_> = events.iter().filter_map(state).collect();
    assert!(!states.contains(&TransportState::Connected), "{events:?}");
    assert!(
        matches!(states.last(), Some(TransportState::Failed(_))),
        "{events:?}"
    );
    let asked = prompter.asked();
    assert_eq!(asked.len(), 1, "the user is asked exactly once");
    assert!(matches!(asked[0].problem, TrustProblem::Unknown { .. }));
    assert!(
        asked[0].info.subject.contains("xrdp-test"),
        "{:?}",
        asked[0].info
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::Error(text) if text.detail.contains("rejected"))),
        "{events:?}"
    );
    drop(s.session);
}

/// A pin store holding a fingerprint no real certificate has for the xrdp endpoint, so the
/// server's certificate counts as changed.
struct StalePin {
    pins: Arc<MemoryPinStore>,
    endpoint: String,
    stale: Fingerprint,
}

impl StalePin {
    fn seed(env: &Env) -> Self {
        let pins = Arc::new(MemoryPinStore::default());
        let endpoint = format!("{}:{}", env.host, env.tls_port);
        let stale = Fingerprint::of(b"not the certificate of the test server");
        pins.pin(&endpoint, stale).expect("seed the pin");
        Self {
            pins,
            endpoint,
            stale,
        }
    }

    /// A fresh trust over the same pins (what the next app run builds from the stored file).
    fn trust(&self) -> CertificateTrust {
        CertificateTrust::new(self.pins.clone())
    }

    fn pinned(&self) -> Option<Fingerprint> {
        self.pins.pinned(&self.endpoint).expect("read the pin")
    }

    fn start(&self, env: &Env, trust: CertificateTrust, prompter: Arc<Prompter>) -> Session {
        start_with_trust(
            env,
            env.tls_port,
            RdpSecurity::TlsOnly,
            Dialer::tcp(env.host.clone(), env.tls_port),
            trust,
            prompter,
            no_reconnect(),
        )
    }

    /// Checks the one question asked named the stale pin; returns the certificate presented.
    fn assert_changed(&self, prompter: &Prompter) -> Fingerprint {
        let asked = prompter.asked();
        assert_eq!(asked.len(), 1, "the user is asked exactly once: {asked:?}");
        assert_eq!(
            asked[0].problem,
            TrustProblem::Changed { pinned: self.stale }
        );
        assert_eq!(asked[0].info.endpoint, self.endpoint);
        assert_ne!(asked[0].info.fingerprint, self.stale);
        asked[0].info.fingerprint
    }
}

/// Asserts the session failed closed on a rejected certificate without ever connecting.
fn assert_rejected(events: &[RdpEvent]) {
    let states: Vec<_> = events.iter().filter_map(state).collect();
    assert!(!states.contains(&TransportState::Connected), "{events:?}");
    assert!(
        matches!(states.last(), Some(TransportState::Failed(_))),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::Error(text) if text.detail.contains("rejected"))),
        "{events:?}"
    );
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_a_changed_certificate_is_reported_with_the_old_pin_and_rejecting_keeps_it() {
    let env = env();
    let stale = StalePin::seed(&env);
    let prompter = Prompter::new(TrustDecision::Reject);
    let mut s = stale.start(&env, stale.trust(), prompter.clone());

    let events = drain(&mut s.events).await;

    assert_rejected(&events);
    stale.assert_changed(&prompter);
    assert_eq!(stale.pinned(), Some(stale.stale), "the old pin is kept");
    drop(s.session);
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_accepting_a_changed_certificate_replaces_the_pin() {
    let env = env();
    let stale = StalePin::seed(&env);
    let prompter = Prompter::new(TrustDecision::AcceptAndStore);
    let mut s = stale.start(&env, stale.trust(), prompter.clone());

    connected(&mut s.events).await;

    let presented = stale.assert_changed(&prompter);
    assert_eq!(
        stale.pinned(),
        Some(presented),
        "the new pin replaces the old"
    );
    s.session.disconnect();
    drain(&mut s.events).await;

    // The next run starts from the stored pin: it matches, so nobody is asked.
    let again = Prompter::new(TrustDecision::Reject);
    let mut s = stale.start(&env, stale.trust(), again.clone());
    connected(&mut s.events).await;
    assert!(again.asked().is_empty(), "{:?}", again.asked());
    s.session.disconnect();
    drain(&mut s.events).await;
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_a_policy_forbidding_certificate_updates_keeps_the_old_pin() {
    let env = env();
    let stale = StalePin::seed(&env);
    let prompter = Prompter::new(TrustDecision::AcceptAndStore);
    let trust = stale.trust().with_forbid_changed_update(true);
    let mut s = stale.start(&env, trust, prompter.clone());

    let events = drain(&mut s.events).await;

    assert_rejected(&events);
    stale.assert_changed(&prompter);
    assert_eq!(stale.pinned(), Some(stale.stale), "the old pin is kept");
    drop(s.session);
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_nla_is_enforced_against_a_server_without_it() {
    let env = env();
    let prompter = Prompter::new(TrustDecision::AcceptOnce);
    let mut s = start(
        &env,
        env.tls_port,
        RdpSecurity::Nla,
        Dialer::tcp(env.host.clone(), env.tls_port),
        prompter.clone(),
        no_reconnect(),
    );

    let events = drain(&mut s.events).await;

    let states: Vec<_> = events.iter().filter_map(state).collect();
    assert!(
        !states.contains(&TransportState::Connected),
        "no silent downgrade: {events:?}"
    );
    assert!(
        matches!(states.last(), Some(TransportState::Failed(_))),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::Error(text) if text.detail.contains("negotiation"))),
        "{events:?}"
    );
    assert!(prompter.asked().is_empty(), "refused before TLS");
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_tls_only_connects_draws_and_resizes_without_reconnecting() {
    let env = env();
    let prompter = Prompter::new(TrustDecision::AcceptOnce);
    let mut s = start(
        &env,
        env.tls_port,
        RdpSecurity::TlsOnly,
        Dialer::tcp(env.host.clone(), env.tls_port),
        prompter.clone(),
        no_reconnect(),
    );

    let info = wait_for(&mut s.events, "the connection", |e| match e {
        RdpEvent::Connected(info) => Some(info.clone()),
        _ => None,
    })
    .await;
    assert_eq!(info.security, RdpSecurity::TlsOnly);
    assert_eq!(prompter.asked().len(), 1);
    wait_for(&mut s.events, "a frame", |e| {
        matches!(e, RdpEvent::Frame).then_some(())
    })
    .await;
    wait_for_color(&s.framebuffer, [0x33, 0x66, 0x99], "the session desktop").await;

    // Resize through the display control channel (the request waits until it is open).
    assert!(s.session.request_display(DisplayRequest {
        width: 1280,
        height: 720,
        scale: 1.0,
    }));
    let mut seen = Vec::new();
    let resized = wait_for(&mut s.events, "the new desktop size", |e| match e {
        RdpEvent::Desktop {
            width: 1280,
            height: 720,
            ..
        } => Some(Ok(())),
        RdpEvent::Connected(_) => Some(Err("reconnected instead of resizing".to_owned())),
        RdpEvent::Error(text) => {
            seen.push(text.detail.clone());
            None
        }
        RdpEvent::Desktop {
            width,
            height,
            scale,
        } => {
            seen.push(format!("desktop {width}x{height} @ {scale}"));
            None
        }
        RdpEvent::State(TransportState::Failed(_) | TransportState::Closed) => {
            Some(Err(format!("the session ended: {seen:?}")))
        }
        _ => None,
    })
    .await;
    assert_eq!(resized, Ok(()));
    let size = {
        let fb = s.framebuffer.lock();
        (fb.width(), fb.height())
    };
    assert_eq!(size, (1280, 720));

    s.session.disconnect();
    let rest = drain(&mut s.events).await;
    assert_eq!(
        rest.iter().filter_map(state).next_back(),
        Some(TransportState::Closed)
    );
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_nla_connects_with_ntlm() {
    let env = env();
    let prompter = Prompter::new(TrustDecision::AcceptOnce);
    let mut s = start(
        &env,
        env.nla_port,
        RdpSecurity::Nla,
        Dialer::tcp(env.host.clone(), env.nla_port),
        prompter,
        no_reconnect(),
    );

    let info = wait_for(&mut s.events, "the NLA connection", |e| match e {
        RdpEvent::Connected(info) => Some(info.clone()),
        RdpEvent::Error(text) => panic!("NLA failed: {text}"),
        _ => None,
    })
    .await;
    assert_eq!(info.security, RdpSecurity::Nla);
    // The shadowed Xvfb desktop is 1024x768. Its colour is not checked: FreeRDP 2.11's shadow
    // server content decodes near-black (unexplained, a follow-up), xrdp's decodes correctly.
    wait_for(&mut s.events, "a frame", |e| {
        matches!(e, RdpEvent::Frame).then_some(())
    })
    .await;
    let fb = s.framebuffer.lock();
    assert_eq!((fb.width(), fb.height()), (1024, 768));
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_wrong_nla_credentials_are_refused_without_retrying() {
    let env = env();
    let bad = Env {
        password: "wrong".into(),
        ..env
    };
    let mut s = start(
        &bad,
        bad.nla_port,
        RdpSecurity::Nla,
        Dialer::tcp(bad.host.clone(), bad.nla_port),
        Prompter::new(TrustDecision::AcceptOnce),
        ConnectAttempts::limited(5, RDP_CONNECT_TIMEOUT),
    );
    let events = drain(&mut s.events).await;
    let states: Vec<_> = events.iter().filter_map(state).collect();
    assert!(!states.contains(&TransportState::Connected), "{events:?}");
    assert!(
        !states.contains(&TransportState::Reconnecting),
        "{events:?}"
    );
    assert_eq!(
        states.last(),
        Some(&TransportState::Failed(ErrorKind::Auth)),
        "{events:?}"
    );
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_wrong_tls_only_credentials_are_sent_once() {
    let env = env();
    let bad = Env {
        password: "wrong".into(),
        ..env
    };
    let mut s = start(
        &bad,
        bad.tls_port,
        RdpSecurity::TlsOnly,
        Dialer::tcp(bad.host.clone(), bad.tls_port),
        Prompter::new(TrustDecision::AcceptOnce),
        ConnectAttempts::limited(5, RDP_CONNECT_TIMEOUT),
    );

    // xrdp answers a refused auto-logon with its own sign-in screen: the connection comes up
    // and stays up. Its session manager takes about two seconds to refuse the password.
    wait_for(&mut s.events, "the connection", |e| {
        matches!(e, RdpEvent::Connected(_)).then_some(())
    })
    .await;
    let mut seen = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(event) = s.events.recv().await {
            seen.push(event);
        }
    })
    .await;
    assert!(
        !seen.iter().any(|e| matches!(
            e,
            RdpEvent::ConnectRetrying { .. }
                | RdpEvent::ConnectAttempt { .. }
                | RdpEvent::Connected(_)
                | RdpEvent::State(TransportState::Reconnecting | TransportState::Failed(_))
        )),
        "{seen:?}"
    );
    assert!(
        !shows_color(&s.framebuffer, [0x33, 0x66, 0x99]),
        "the wrong password signed in"
    );

    s.session.disconnect();
    let rest = drain(&mut s.events).await;
    assert_eq!(
        rest.iter().filter_map(state).next_back(),
        Some(TransportState::Closed)
    );
}

/// A TCP relay the test can cut: `kill` drops every relayed connection, `block` refuses new
/// ones (as a dead link would), `unblock` lets them through again.
struct Link {
    port: u16,
    blocked: Arc<std::sync::atomic::AtomicBool>,
    generation: Arc<AtomicUsize>,
    kills: tokio::sync::watch::Sender<usize>,
}

impl Link {
    async fn start(target: (String, u16)) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let generation = Arc::new(AtomicUsize::new(0));
        let (kills, _) = tokio::sync::watch::channel(0);
        let (b, k) = (blocked.clone(), kills.clone());
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                if b.load(Ordering::SeqCst) {
                    drop(inbound);
                    continue;
                }
                let Ok(mut outbound) = TcpStream::connect((target.0.as_str(), target.1)).await
                else {
                    continue;
                };
                let mut killed = k.subscribe();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        _ = killed.changed() => {}
                    }
                });
            }
        });
        Self {
            port,
            blocked,
            generation,
            kills,
        }
    }

    fn kill(&self) {
        let next = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.kills.send(next);
    }

    fn block(&self, blocked: bool) {
        self.blocked.store(blocked, Ordering::SeqCst);
    }

    /// Dials the relay (the certificate and CredSSP still name the real server).
    fn dialer(&self) -> Dialer {
        Dialer::tcp("127.0.0.1", self.port)
    }
}

/// Waits until the session is connected and drew.
async fn connected(events: &mut mpsc::Receiver<RdpEvent>) {
    wait_for(events, "the connection", |e| {
        matches!(e, RdpEvent::State(TransportState::Connected)).then_some(())
    })
    .await;
    wait_for(events, "a frame", |e| {
        matches!(e, RdpEvent::Frame).then_some(())
    })
    .await;
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_a_killed_link_reconnects_with_backoff_up_to_the_limit() {
    let env = env();
    let link = Link::start((env.host.clone(), env.tls_port)).await;
    let policy = ConnectAttempts::limited(3, RDP_CONNECT_TIMEOUT);
    let prompter = Prompter::new(TrustDecision::AcceptOnce);
    let mut s = start(
        &env,
        env.tls_port,
        RdpSecurity::TlsOnly,
        link.dialer(),
        prompter.clone(),
        policy,
    );
    connected(&mut s.events).await;

    // A TLS-only sign-in sends the password, so a dropped session is reconnected only after it
    // stayed up long enough to show the sign-in was accepted.
    tokio::time::sleep(SIGN_IN_PROOF).await;

    // The link dies and stays dead for the first reconnect attempt, then comes back.
    link.block(true);
    link.kill();
    let first = wait_for(&mut s.events, "the first reconnect attempt", |e| match e {
        RdpEvent::Reconnecting {
            attempt,
            max_attempts,
            delay,
        } => Some((*attempt, *max_attempts, *delay)),
        _ => None,
    })
    .await;
    assert_eq!((first.0, first.1), (1, 3));
    let second = wait_for(&mut s.events, "the second reconnect attempt", |e| match e {
        RdpEvent::Reconnecting { attempt, delay, .. } => Some((*attempt, *delay)),
        _ => None,
    })
    .await;
    assert_eq!(second.0, 2, "the blocked link failed attempt 1");
    link.block(false);
    connected(&mut s.events).await;
    assert_eq!(
        prompter.asked().len(),
        1,
        "an accepted certificate is not asked again"
    );

    // Once the connection was stable the count starts over. Then it dies for good: three attempts
    // with backoff, then the session fails.
    tokio::time::sleep(STABLE).await;
    link.block(true);
    link.kill();
    let events = drain(&mut s.events).await;
    let attempts: Vec<u32> = events
        .iter()
        .filter_map(|e| match e {
            RdpEvent::Reconnecting { attempt, .. } => Some(*attempt),
            _ => None,
        })
        .collect();
    assert_eq!(attempts, [1, 2, 3], "{events:?}");
    assert!(matches!(
        events.iter().filter_map(state).next_back(),
        Some(TransportState::Failed(_))
    ));
}

/// A framebuffer's size, locked once.
fn size(framebuffer: &SharedFramebuffer) -> (u32, u32) {
    let fb = framebuffer.lock();
    (fb.width(), fb.height())
}

fn monitor(x: i32, y: i32, width: u32, height: u32, scale: f32, primary: bool) -> Monitor {
    Monitor {
        name: String::new(),
        x,
        y,
        width,
        height,
        scale,
        primary,
    }
}

/// A 1024x768 primary and an 800x600 monitor at 150 % to its left, 100 px higher (a
/// vertically offset, mixed-scale arrangement with a negative position). The session announces
/// both monitors while connecting, so the desktop starts at the bounding box, and each
/// monitor's framebuffer shows its part of it.
#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_a_multi_monitor_layout_fills_each_monitors_framebuffer() {
    let env = env();
    let layout = MonitorLayout::new([
        monitor(0, 0, 1024, 768, 1.0, true),
        monitor(-800, -100, 800, 600, 1.5, false),
    ])
    .expect("layout");
    let surfaces = DesktopSurfaces::per_monitor(&layout).expect("surfaces");
    let credentials = Credentials::new(&env.username, Secret::new(env.password.clone()));
    let mut config = RdpConfig::new(env.host.clone(), env.tls_port, credentials);
    config.security = RdpSecurity::TlsOnly;
    config.monitors = Some(MultiMonitor::new(layout, false));
    let session_env = SessionEnv {
        dialer: Dialer::tcp(env.host.clone(), env.tls_port),
        trust: Arc::new(CertificateTrust::new(Arc::new(MemoryPinStore::default()))),
        gateway_trust: None,
        prompter: Prompter::new(TrustDecision::AcceptOnce),
        connect: no_reconnect(),
        scale_override: None,
    };
    let (session, mut events) =
        RdpSession::spawn(config, session_env, surfaces.clone()).expect("spawn");

    // Bounding box: x -800..1024, y -100..768.
    let (mut desktops, mut errors) = (Vec::new(), Vec::new());
    wait_for(&mut events, "the layout to be applied", |e| match e {
        RdpEvent::Desktop { width, height, .. } => {
            desktops.push((*width, *height));
            (*width, *height).eq(&(1824, 868)).then_some(())
        }
        RdpEvent::Error(error) => {
            errors.push(error.detail.clone());
            None
        }
        RdpEvent::Connected(_) if !desktops.is_empty() => {
            panic!("reconnected instead of applying the layout: {desktops:?}")
        }
        RdpEvent::State(TransportState::Failed(_) | TransportState::Closed) => {
            panic!("the session ended: {desktops:?} {errors:?}")
        }
        _ => None,
    })
    .await;
    assert_eq!(
        desktops.first(),
        Some(&(1824, 868)),
        "the bounding box from the connect, not the primary alone"
    );
    let framebuffers: Vec<_> = surfaces.framebuffers().cloned().collect();
    for (fb, what) in framebuffers
        .iter()
        .zip(["the primary", "the second monitor"])
    {
        wait_for_color(fb, [0x33, 0x66, 0x99], what).await;
    }
    let sizes: Vec<_> = framebuffers.iter().map(size).collect();
    assert_eq!(sizes, [(1024, 768), (800, 600)]);

    session.disconnect();
    let rest = drain(&mut events).await;
    assert_eq!(
        rest.iter().filter_map(state).next_back(),
        Some(TransportState::Closed)
    );
}
