use std::collections::VecDeque;
use std::sync::Mutex;

use transitus_core::model::ConnectAttemptsSettings;
use transitus_display::{Framebuffer, SharedFramebuffer};

use super::*;
use crate::pins::{MemoryPinStore, PinStore as _};
use crate::tls::{
    CertificateInfo, RejectUntrusted, TrustDecision, TrustProblem, UntrustedCertificate,
};

/// A scripted connection: each `connect` pops the next outcome; a successful one is
/// followed by the next `run` outcome.
struct FakeDriver {
    connects: VecDeque<Result<(), RdpError>>,
    /// How long each connect takes before its outcome; none left is instant.
    delays: VecDeque<Duration>,
    runs: VecDeque<Run>,
    attempts: Arc<Mutex<Vec<Instant>>>,
    /// The endpoint the attempts go to, as `retarget` sets it.
    endpoint: String,
    /// The endpoint of each attempt.
    endpoints: Arc<Mutex<Vec<String>>>,
    /// Where the next attempt goes after a mid-session redirect.
    redirected: Option<String>,
}

impl FakeDriver {
    fn new(connects: Vec<Result<(), RdpError>>, delays: Vec<Duration>, runs: Vec<Run>) -> Self {
        Self {
            connects: connects.into(),
            delays: delays.into(),
            runs: runs.into(),
            attempts: Arc::default(),
            endpoint: "h:3389".into(),
            endpoints: Arc::default(),
            redirected: None,
        }
    }
}

impl Driver for FakeDriver {
    async fn connect(&mut self, _cx: &mut Context) -> Result<(), RdpError> {
        self.attempts.lock().expect("attempts").push(Instant::now());
        let endpoint = self
            .redirected
            .take()
            .unwrap_or_else(|| self.endpoint.clone());
        self.endpoints.lock().expect("endpoints").push(endpoint);
        if let Some(delay) = self.delays.pop_front() {
            tokio::time::sleep(delay).await;
        }
        self.connects
            .pop_front()
            .unwrap_or_else(|| Err(RdpError::Io("script ended".into())))
    }

    async fn run(&mut self, cx: &mut Context) -> Ended {
        let run = self.runs.pop_front().unwrap_or(Run {
            ended: Ended::Closed,
            shown: false,
        });
        cx.shown = run.shown;
        run.ended
    }

    fn retarget(&mut self, target: RetryTarget) {
        self.endpoint = format!("{}:{}", target.host, target.port);
    }

    fn redirect(&mut self, hop: RedirectHop) {
        self.redirected = Some(hop.endpoint());
    }
}

/// A scripted `run`: how it ends, and whether it drew the desktop first.
struct Run {
    ended: Ended,
    shown: bool,
}

fn drawn(ended: Ended) -> Run {
    Run { ended, shown: true }
}

fn blank(ended: Ended) -> Run {
    Run {
        ended,
        shown: false,
    }
}

fn lost() -> RdpError {
    RdpError::Io("link down".into())
}

fn refused() -> RdpError {
    RdpError::Connect {
        endpoint: "h:3389".into(),
        source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
    }
}

struct Prompter(TrustDecision, Arc<Mutex<usize>>);

impl TrustPrompter for Prompter {
    fn ask(&self, _: UntrustedCertificate) -> crate::BoxFuture<'static, TrustDecision> {
        *self.1.lock().expect("count") += 1;
        let decision = self.0;
        Box::pin(async move { decision })
    }
}

fn untrusted() -> RdpError {
    RdpError::Untrusted(Box::new(UntrustedCertificate {
        info: CertificateInfo {
            endpoint: "h:3389".into(),
            fingerprint: Fingerprint::of(b"cert"),
            subject: "CN=h".into(),
            issuer: "CN=h".into(),
            not_after: "2030".into(),
        },
        problem: TrustProblem::Unknown {
            reason: "self-signed".into(),
        },
        role: CertificateRole::Server,
    }))
}

/// Runs the supervisor over `driver` and returns the states it reported and the attempt
/// times.
async fn supervise(
    connects: Vec<Result<(), RdpError>>,
    runs: Vec<Run>,
    max_attempts: u32,
    prompter: Arc<dyn TrustPrompter>,
) -> (Vec<RdpEvent>, Vec<Instant>) {
    supervise_within(connects, runs, max_attempts, prompter, RDP_PROMPT_TIMEOUT).await
}

/// [`supervise`] with each connect taking the next of `delays`.
async fn supervise_slow(
    connects: Vec<Result<(), RdpError>>,
    delays: Vec<Duration>,
    prompter: Arc<dyn TrustPrompter>,
) -> (Vec<RdpEvent>, Vec<Instant>) {
    let driver = FakeDriver::new(connects, delays, vec![drawn(Ended::Closed)]);
    run_supervisor(driver, 0, prompter, RDP_PROMPT_TIMEOUT).await
}

/// [`supervise`] with the certificate question timing out after `prompt_timeout`.
async fn supervise_within(
    connects: Vec<Result<(), RdpError>>,
    runs: Vec<Run>,
    max_attempts: u32,
    prompter: Arc<dyn TrustPrompter>,
    prompt_timeout: Duration,
) -> (Vec<RdpEvent>, Vec<Instant>) {
    let driver = FakeDriver::new(connects, Vec::new(), runs);
    run_supervisor(driver, max_attempts, prompter, prompt_timeout).await
}

async fn run_supervisor(
    driver: FakeDriver,
    max_attempts: u32,
    prompter: Arc<dyn TrustPrompter>,
    prompt_timeout: Duration,
) -> (Vec<RdpEvent>, Vec<Instant>) {
    run_refreshing(driver, max_attempts, prompter, prompt_timeout, None).await
}

/// [`run_supervisor`] with `refresh` asked before every reconnect.
async fn run_refreshing(
    driver: FakeDriver,
    max_attempts: u32,
    prompter: Arc<dyn TrustPrompter>,
    prompt_timeout: Duration,
    refresh: Option<Box<dyn RetryRefresh>>,
) -> (Vec<RdpEvent>, Vec<Instant>) {
    let supervisor = Supervisor {
        trust: Arc::new(CertificateTrust::pins_only(Arc::new(
            MemoryPinStore::default(),
        ))),
        gateway_trust: None,
        prompter,
        prompt_timeout,
        reconnector: Reconnector::new(ConnectAttempts::limited(max_attempts, RDP_CONNECT_TIMEOUT)),
        refresh,
    };
    run_supervised(driver, supervisor).await
}

/// Runs `supervisor` over `driver`.
async fn run_supervised(
    driver: FakeDriver,
    supervisor: Supervisor,
) -> (Vec<RdpEvent>, Vec<Instant>) {
    run_closing(driver, supervisor, None).await
}

/// [`run_supervised`] with the user disconnecting after `close_after`.
async fn run_closing(
    driver: FakeDriver,
    supervisor: Supervisor,
    close_after: Option<Duration>,
) -> (Vec<RdpEvent>, Vec<Instant>) {
    let attempts = driver.attempts.clone();
    let (_commands, command_rx) = mpsc::channel(8);
    let (events, mut event_rx) = mpsc::channel(256);
    let close = CancellationToken::new();
    let mut cx = Context {
        commands: command_rx,
        events,
        negotiator: ResizeNegotiator::new(DesktopLayout::default(), None),
        close: close.clone(),
        shown: false,
    };
    let closer = async {
        if let Some(wait) = close_after {
            tokio::time::sleep(wait).await;
            close.cancel();
        }
    };
    tokio::join!(supervisor.run(driver, &mut cx), closer);
    drop(cx);
    let mut seen = Vec::new();
    while let Some(event) = event_rx.recv().await {
        seen.push(event);
    }
    let attempts = attempts.lock().expect("attempts").clone();
    (seen, attempts)
}

fn states(events: &[RdpEvent]) -> Vec<TransportState> {
    events
        .iter()
        .filter_map(|event| match event {
            RdpEvent::State(state) => Some(*state),
            _ => None,
        })
        .collect()
}

/// Answers each reconnect with the next of `answers` (then `Keep`) and counts the calls.
struct ScriptedRefresh {
    answers: VecDeque<Refreshed>,
    calls: Arc<Mutex<usize>>,
}

impl RetryRefresh for ScriptedRefresh {
    fn refresh(&mut self) -> Refreshed {
        *self.calls.lock().expect("calls") += 1;
        self.answers.pop_front().unwrap_or(Refreshed::Keep)
    }
}

/// Runs the supervisor with `answers` as its refresh hook; returns the events, the endpoint
/// of each attempt and the number of refreshes.
async fn supervise_refreshing(
    connects: Vec<Result<(), RdpError>>,
    runs: Vec<Run>,
    max_attempts: u32,
    answers: Vec<Refreshed>,
) -> (Vec<RdpEvent>, Vec<String>, usize) {
    let driver = FakeDriver::new(connects, Vec::new(), runs);
    let endpoints = driver.endpoints.clone();
    let calls = Arc::new(Mutex::new(0));
    let refresh = ScriptedRefresh {
        answers: answers.into(),
        calls: calls.clone(),
    };
    let (events, _) = run_refreshing(
        driver,
        max_attempts,
        Arc::new(RejectUntrusted),
        RDP_PROMPT_TIMEOUT,
        Some(Box::new(refresh)),
    )
    .await;
    let endpoints = endpoints.lock().expect("endpoints").clone();
    let calls = *calls.lock().expect("calls");
    (events, endpoints, calls)
}

fn edited(max_attempts: u32) -> Refreshed {
    Refreshed::Update(RetryTarget {
        host: "edited".into(),
        port: 3391,
        security: RdpSecurity::Nla,
        dialer: Dialer::tcp("edited", 3391),
        connect: ConnectAttempts::limited(max_attempts, RDP_CONNECT_TIMEOUT),
    })
}

#[tokio::test(start_paused = true)]
async fn an_update_sends_the_reconnect_to_the_new_endpoint_under_the_new_policy() {
    let (events, endpoints, calls) = supervise_refreshing(
        vec![Ok(()), Err(refused()), Err(refused())],
        vec![drawn(Ended::Lost(lost()))],
        5,
        vec![edited(1)],
    )
    .await;

    assert_eq!(endpoints, ["h:3389", "edited:3391"]);
    assert_eq!(
        calls, 1,
        "asked once per reconnect, never for the first connect"
    );
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Connect)),
        "the new policy allows one attempt, which was made"
    );
}

#[tokio::test(start_paused = true)]
async fn keep_asks_before_every_reconnect_and_leaves_the_endpoint() {
    let (_, endpoints, calls) = supervise_refreshing(
        vec![Ok(()), Err(refused()), Err(refused())],
        vec![drawn(Ended::Lost(lost()))],
        2,
        Vec::new(),
    )
    .await;

    assert_eq!(endpoints, ["h:3389", "h:3389", "h:3389"]);
    assert_eq!(calls, 2);
}

#[tokio::test(start_paused = true)]
async fn a_stop_fails_the_session_with_its_reason_and_no_further_attempt() {
    let (events, endpoints, calls) = supervise_refreshing(
        vec![Ok(()), Ok(())],
        vec![drawn(Ended::Lost(lost())), drawn(Ended::Closed)],
        5,
        vec![Refreshed::Stop("the session was deleted".into())],
    )
    .await;

    assert_eq!(endpoints.len(), 1, "no attempt after the stop");
    assert_eq!(calls, 1);
    use TransportState::*;
    assert_eq!(
        states(&events),
        [
            Connecting,
            Connected,
            Reconnecting,
            Failed(ErrorKind::Connect)
        ]
    );
    let last_error = events.iter().rev().find_map(|event| match event {
        RdpEvent::Error(reason) => Some(reason.detail.as_str()),
        _ => None,
    });
    assert_eq!(last_error, Some("the session was deleted"));
}

#[tokio::test(start_paused = true)]
async fn a_killed_link_is_retried_with_backoff_up_to_the_configured_count() {
    let (events, attempts) = supervise(
        vec![Ok(()), Err(refused()), Err(refused()), Err(refused())],
        vec![drawn(Ended::Lost(lost()))],
        3,
        Arc::new(RejectUntrusted),
    )
    .await;

    use TransportState::*;
    assert_eq!(
        states(&events),
        [
            Connecting,
            Connected,
            Reconnecting,
            Connecting,
            Reconnecting,
            Connecting,
            Reconnecting,
            Connecting,
            Failed(ErrorKind::Connect)
        ]
    );
    let reconnects: Vec<(u32, u32)> = events
        .iter()
        .filter_map(|event| match event {
            RdpEvent::Reconnecting {
                attempt,
                max_attempts,
                ..
            } => Some((*attempt, *max_attempts)),
            _ => None,
        })
        .collect();
    assert_eq!(reconnects, [(1, 3), (2, 3), (3, 3)]);
    // Four attempts: the first connect and three reconnects, spaced by growing backoff
    // (1 s base doubling per attempt, full jitter keeps each gap within [base/2, base]).
    assert_eq!(attempts.len(), 4);
    for (pair, base) in attempts.windows(2).zip([2, 4, 8]) {
        let gap = pair[1] - pair[0];
        let base = Duration::from_secs(base);
        assert!(gap >= base / 2 && gap <= base, "{gap:?} vs {base:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_reconnect_that_succeeds_goes_back_to_connected() {
    let (events, _) = supervise(
        vec![Ok(()), Err(refused()), Ok(())],
        vec![drawn(Ended::Lost(lost())), drawn(Ended::Closed)],
        5,
        Arc::new(RejectUntrusted),
    )
    .await;
    use TransportState::*;
    assert_eq!(
        states(&events),
        [
            Connecting,
            Connected,
            Reconnecting,
            Connecting,
            Reconnecting,
            Connecting,
            Connected,
            Closed
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_server_logoff_is_not_retried() {
    let (events, attempts) = supervise(
        vec![Ok(())],
        vec![drawn(Ended::Terminated("logged off".into()))],
        5,
        Arc::new(RejectUntrusted),
    )
    .await;
    assert_eq!(attempts.len(), 1);
    assert_eq!(states(&events).last(), Some(&TransportState::Closed));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::Error(reason) if reason.detail == "logged off"))
    );
}

/// A supervisor over a pin-only trust that rejects every unknown certificate.
fn supervisor_with(connect: ConnectAttempts) -> Supervisor {
    Supervisor {
        trust: Arc::new(CertificateTrust::pins_only(Arc::new(
            MemoryPinStore::default(),
        ))),
        gateway_trust: None,
        prompter: Arc::new(RejectUntrusted),
        prompt_timeout: RDP_PROMPT_TIMEOUT,
        reconnector: Reconnector::new(connect),
        refresh: None,
    }
}

fn connect_attempts_seen(events: &[RdpEvent]) -> Vec<(u32, u32)> {
    events
        .iter()
        .filter_map(|event| match event {
            RdpEvent::ConnectAttempt { attempt, of } => Some((*attempt, *of)),
            _ => None,
        })
        .collect()
}

fn gaps(starts: &[Instant]) -> Vec<Duration> {
    starts.windows(2).map(|pair| pair[1] - pair[0]).collect()
}

#[tokio::test(start_paused = true)]
async fn a_refused_first_connect_is_attempted_again_after_the_pause_up_to_the_attempts() {
    let (events, attempts) = supervise(
        vec![Err(refused()), Err(refused()), Err(refused()), Ok(())],
        vec![],
        3,
        Arc::new(RejectUntrusted),
    )
    .await;

    assert_eq!(attempts.len(), 3, "three attempts of three, not a fourth");
    assert_eq!(gaps(&attempts), [ConnectAttemptsSettings::PAUSE; 2]);
    assert_eq!(connect_attempts_seen(&events), [(1, 3), (2, 3), (3, 3)]);
    let retrying: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            RdpEvent::ConnectRetrying {
                failed,
                of,
                delay,
                reason,
            } => Some((*failed, *of, *delay, reason.detail.clone())),
            _ => None,
        })
        .collect();
    let why = refused().to_string();
    assert_eq!(
        retrying,
        [
            (1, 3, ConnectAttemptsSettings::PAUSE, why.clone()),
            (2, 3, ConnectAttemptsSettings::PAUSE, why)
        ],
        "each pause names the attempt that failed and why, and none follows the last"
    );
    let failures = events
        .iter()
        .filter(|event| matches!(event, RdpEvent::Error(_)))
        .count();
    assert_eq!(failures, 3, "each failed attempt reports its reason");
    assert!(events.iter().all(|event| match event {
        RdpEvent::Error(reason) | RdpEvent::ConnectRetrying { reason, .. } => {
            reason.summary == "Could not connect to h:3389"
        }
        _ => true,
    }));
    for (at, event) in events.iter().enumerate() {
        if let RdpEvent::ErrorSource { io, at: endpoint } = event {
            assert_eq!(*io, std::io::ErrorKind::ConnectionRefused);
            assert_eq!(endpoint.as_deref(), Some("h:3389"));
            assert!(
                matches!(events[at + 1], RdpEvent::Error(_)),
                "the source comes right before its error"
            );
        }
    }
    let sources = events
        .iter()
        .filter(|event| matches!(event, RdpEvent::ErrorSource { .. }))
        .count();
    assert_eq!(
        sources, 3,
        "each refused attempt names the I/O error behind it"
    );
    assert_eq!(
        states(&events),
        [
            TransportState::Connecting,
            TransportState::Failed(ErrorKind::Connect)
        ],
        "retried attempts are not reconnects"
    );
}

#[tokio::test(start_paused = true)]
async fn a_first_connect_that_times_out_is_attempted_again_with_the_configured_timeout() {
    let timeout = Duration::from_secs(7);
    let started = Instant::now();
    let driver = FakeDriver::new(
        vec![Ok(()), Ok(()), Ok(())],
        vec![timeout * 10; 3],
        Vec::new(),
    );
    let (events, attempts) = run_supervised(
        driver,
        supervisor_with(ConnectAttempts::limited(3, timeout)),
    )
    .await;

    assert_eq!(attempts.len(), 3);
    assert_eq!(
        gaps(&attempts),
        [timeout + ConnectAttemptsSettings::PAUSE; 2],
        "each attempt gets the configured timeout, then the pause"
    );
    assert_eq!(
        started.elapsed(),
        timeout * 3 + ConnectAttemptsSettings::PAUSE * 2
    );
    let timed_out = RdpError::ConnectTimedOut(timeout).to_string();
    assert!(events.iter().any(
        |e| matches!(e, RdpEvent::Error(reason) if reason.detail == timed_out
                && reason.summary == "Connecting timed out"
                && reason.kind == ErrorKind::Connect)
    ));
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Connect))
    );
}

#[tokio::test(start_paused = true)]
async fn a_first_connect_that_cannot_succeed_on_retry_is_made_once() {
    for fatal in [
        RdpError::Authentication("denied".into()),
        RdpError::GatewayAuthentication("denied".into()),
        RdpError::Tls("alert".into()),
        RdpError::Negotiation("no NLA".into()),
        untrusted(),
    ] {
        let (events, attempts) = supervise(
            vec![Err(fatal), Ok(())],
            vec![],
            5,
            Arc::new(RejectUntrusted),
        )
        .await;
        assert_eq!(attempts.len(), 1, "{events:?}");
        assert_eq!(connect_attempts_seen(&events), [(1, 5)]);
        assert!(matches!(
            states(&events).last(),
            Some(TransportState::Failed(_))
        ));
    }
}

#[tokio::test(start_paused = true)]
async fn disconnecting_during_the_pause_stops_the_attempts() {
    let driver = FakeDriver::new(
        (0..5).map(|_| Err(refused())).collect(),
        Vec::new(),
        Vec::new(),
    );
    let (events, attempts) = run_closing(
        driver,
        supervisor_with(ConnectAttempts::limited(5, RDP_CONNECT_TIMEOUT)),
        Some(ConnectAttemptsSettings::PAUSE / 2),
    )
    .await;

    assert_eq!(attempts.len(), 1, "no attempt after the cancel");
    assert_eq!(connect_attempts_seen(&events), [(1, 5)]);
    assert_eq!(states(&events).last(), Some(&TransportState::Closed));
}

#[tokio::test(start_paused = true)]
async fn a_reconnect_after_a_loss_makes_at_most_the_attempts_each_with_the_timeout() {
    let timeout = Duration::from_secs(7);
    // The first connect is instant; every reconnect try hangs until its timeout.
    let mut delays = vec![Duration::ZERO];
    delays.extend([timeout * 10; 4]);
    let driver = FakeDriver::new(
        (0..5).map(|_| Ok(())).collect(),
        delays,
        vec![drawn(Ended::Lost(lost()))],
    );
    let (events, attempts) = run_supervised(
        driver,
        supervisor_with(ConnectAttempts::limited(3, timeout)),
    )
    .await;

    assert_eq!(attempts.len(), 4, "the first connect and three tries");
    let tries: Vec<(u32, u32)> = events
        .iter()
        .filter_map(|event| match event {
            RdpEvent::Reconnecting {
                attempt,
                max_attempts,
                ..
            } => Some((*attempt, *max_attempts)),
            _ => None,
        })
        .collect();
    assert_eq!(tries, [(1, 3), (2, 3), (3, 3)]);
    // Backoff grows from 1 s (jittered) and a try that hangs ends at the timeout.
    for gap in gaps(&attempts).into_iter().skip(1) {
        assert!(gap >= timeout, "{gap:?}");
    }
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Connect))
    );
    assert_eq!(
        connect_attempts_seen(&events),
        [(1, 3)],
        "reconnects report as reconnects"
    );
}

#[tokio::test(start_paused = true)]
async fn a_loss_before_the_first_frame_is_not_retried() {
    let (events, attempts) = supervise(
        vec![Ok(()), Ok(())],
        vec![blank(Ended::Lost(lost()))],
        5,
        Arc::new(RejectUntrusted),
    )
    .await;
    assert_eq!(
        attempts.len(),
        1,
        "the same credentials are not tried again"
    );
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Io))
    );
    assert!(!states(&events).contains(&TransportState::Reconnecting));
}

#[tokio::test(start_paused = true)]
async fn a_reconnect_that_never_draws_does_not_start_the_count_over() {
    let (events, attempts) = supervise(
        vec![Ok(()), Ok(()), Ok(()), Ok(())],
        vec![
            drawn(Ended::Lost(lost())),
            blank(Ended::Lost(lost())),
            blank(Ended::Lost(lost())),
        ],
        2,
        Arc::new(RejectUntrusted),
    )
    .await;
    assert_eq!(attempts.len(), 3, "the first connect and two reconnects");
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Io))
    );
}

#[tokio::test(start_paused = true)]
async fn a_server_logon_denial_fails_without_retry() {
    use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};

    let denied =
        ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::ServerDeniedConnection)
            .description();
    let (events, attempts) = supervise(
        vec![Ok(()), Ok(())],
        vec![blank(Ended::Terminated(denied.clone()))],
        5,
        Arc::new(RejectUntrusted),
    )
    .await;
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Auth))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::Error(reason) if reason.detail == denied))
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, RdpEvent::GatewaySignInRefused)),
        "the server refused, not a gateway"
    );
}

#[tokio::test(start_paused = true)]
async fn an_untrusted_certificate_needs_an_explicit_accept_to_go_on() {
    let asked = Arc::new(Mutex::new(0));
    let (events, attempts) = supervise(
        vec![Err(untrusted()), Ok(())],
        vec![drawn(Ended::Closed)],
        5,
        Arc::new(Prompter(TrustDecision::Reject, asked.clone())),
    )
    .await;
    assert_eq!(*asked.lock().expect("count"), 1);
    assert_eq!(attempts.len(), 1, "a rejection never reconnects");
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Untrusted))
    );

    let asked = Arc::new(Mutex::new(0));
    let (events, attempts) = supervise(
        vec![Err(untrusted()), Ok(())],
        vec![drawn(Ended::Closed)],
        5,
        Arc::new(Prompter(TrustDecision::AcceptOnce, asked.clone())),
    )
    .await;
    assert_eq!(attempts.len(), 2, "accepted: retried at once");
    assert_eq!(attempts[1], attempts[0], "without backoff");
    assert!(states(&events).contains(&TransportState::Connected));
}

fn untrusted_gateway() -> RdpError {
    let RdpError::Untrusted(mut certificate) = untrusted() else {
        unreachable!("untrusted() builds an Untrusted error");
    };
    certificate.info.endpoint = "gw:443".into();
    certificate.role = CertificateRole::Gateway;
    RdpError::Untrusted(certificate)
}

#[tokio::test(start_paused = true)]
async fn a_gateway_certificate_is_decided_on_the_gateway_trust_and_an_accept_retries() {
    let server_pins = Arc::new(MemoryPinStore::default());
    let gateway_pins = Arc::new(MemoryPinStore::default());
    let asked = Arc::new(Mutex::new(0));
    let supervisor = Supervisor {
        trust: Arc::new(CertificateTrust::pins_only(server_pins.clone())),
        gateway_trust: Some(Arc::new(CertificateTrust::pins_only(gateway_pins.clone()))),
        prompter: Arc::new(Prompter(TrustDecision::AcceptAndRemember, asked.clone())),
        prompt_timeout: RDP_PROMPT_TIMEOUT,
        reconnector: Reconnector::new(ConnectAttempts::limited(5, RDP_CONNECT_TIMEOUT)),
        refresh: None,
    };
    let driver = FakeDriver::new(
        vec![Err(untrusted_gateway()), Ok(())],
        Vec::new(),
        vec![drawn(Ended::Closed)],
    );

    let (events, attempts) = run_supervised(driver, supervisor).await;

    assert_eq!(*asked.lock().expect("count"), 1);
    assert_eq!(attempts.len(), 2, "accepted: retried at once");
    assert!(states(&events).contains(&TransportState::Connected));
    assert_eq!(
        gateway_pins.pinned("gw:443").expect("pins"),
        Some(Fingerprint::of(b"cert"))
    );
    assert_eq!(server_pins.pinned("gw:443").expect("pins"), None);
}

#[tokio::test(start_paused = true)]
async fn a_gateway_certificate_without_a_gateway_trust_is_refused_without_asking() {
    let asked = Arc::new(Mutex::new(0));
    let (events, attempts) = supervise(
        vec![Err(untrusted_gateway()), Ok(())],
        vec![drawn(Ended::Closed)],
        5,
        Arc::new(Prompter(TrustDecision::AcceptAndRemember, asked.clone())),
    )
    .await;
    assert_eq!(*asked.lock().expect("count"), 0);
    assert_eq!(attempts.len(), 1);
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Untrusted))
    );
}

#[tokio::test(start_paused = true)]
async fn a_refused_gateway_sign_in_fails_as_auth_and_is_never_retried() {
    let (events, attempts) = supervise(
        vec![
            Ok(()),
            Err(RdpError::GatewayAuthentication(
                "gw:443 answered HTTP 401".into(),
            )),
            Ok(()),
        ],
        vec![drawn(Ended::Lost(lost()))],
        5,
        Arc::new(RejectUntrusted),
    )
    .await;
    assert_eq!(attempts.len(), 2, "the connect and one reconnect, no more");
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Auth))
    );
    let refused = events
        .iter()
        .position(|e| matches!(e, RdpEvent::GatewaySignInRefused))
        .expect("the gateway refusal is reported");
    assert!(
        matches!(&events[refused + 1], RdpEvent::Error(reason) if reason.detail.contains("RD Gateway")),
        "before its reason: {events:?}"
    );
}

/// Never answers; flags when the question is dropped.
struct Silent(Arc<AtomicBool>);

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl TrustPrompter for Silent {
    fn ask(&self, _: UntrustedCertificate) -> crate::BoxFuture<'static, TrustDecision> {
        let flag = DropFlag(self.0.clone());
        Box::pin(async move {
            let _flag = flag;
            std::future::pending().await
        })
    }
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_certificate_question_fails_closed_after_the_timeout() {
    let dropped = Arc::new(AtomicBool::new(false));
    let started = Instant::now();
    let (events, attempts) = supervise_within(
        vec![Err(untrusted()), Ok(())],
        vec![drawn(Ended::Closed)],
        5,
        Arc::new(Silent(dropped.clone())),
        Duration::from_secs(7),
    )
    .await;
    assert_eq!(started.elapsed(), Duration::from_secs(7));
    assert!(dropped.load(Ordering::SeqCst), "the question is withdrawn");
    assert_eq!(attempts.len(), 1, "a timeout never connects or reconnects");
    assert!(events.iter().any(
        |e| matches!(e, RdpEvent::Error(reason) if reason.detail == "the certificate question timed out")
    ));
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Untrusted))
    );
}

/// Answers after `.0` of (paused) time.
struct SlowPrompter(Duration, TrustDecision);

impl TrustPrompter for SlowPrompter {
    fn ask(&self, _: UntrustedCertificate) -> crate::BoxFuture<'static, TrustDecision> {
        let (wait, decision) = (self.0, self.1);
        Box::pin(async move {
            tokio::time::sleep(wait).await;
            decision
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_connect_that_never_finishes_fails_after_the_connect_timeout() {
    let started = Instant::now();
    let (events, attempts) = supervise_slow(
        vec![Ok(())],
        vec![RDP_CONNECT_TIMEOUT * 10],
        Arc::new(RejectUntrusted),
    )
    .await;
    assert_eq!(started.elapsed(), RDP_CONNECT_TIMEOUT);
    assert_eq!(attempts.len(), 1, "a single attempt is made");
    let timed_out = RdpError::ConnectTimedOut(RDP_CONNECT_TIMEOUT).to_string();
    assert!(timed_out.contains("timed out"));
    assert!(events.iter().any(
        |e| matches!(e, RdpEvent::Error(reason) if reason.detail == timed_out
                && reason.summary == "Connecting timed out"
                && reason.kind == ErrorKind::Connect)
    ));
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Connect))
    );
}

#[tokio::test(start_paused = true)]
async fn the_certificate_question_pauses_the_connect_timeout_but_connect_time_adds_up() {
    let third = RDP_CONNECT_TIMEOUT / 3;
    let accept = |wait| Arc::new(SlowPrompter(wait, TrustDecision::AcceptOnce));

    // Two thirds of the budget around a question far longer than the budget: connected.
    let (events, _) = supervise_slow(
        vec![Err(untrusted()), Ok(())],
        vec![third, third],
        accept(RDP_CONNECT_TIMEOUT * 3),
    )
    .await;
    assert_eq!(
        states(&events),
        [
            TransportState::Connecting,
            TransportState::Connected,
            TransportState::Closed
        ]
    );

    // Two thirds before the question and two thirds after it: over the budget.
    let (events, _) = supervise_slow(
        vec![Err(untrusted()), Ok(())],
        vec![third * 2, third * 2],
        accept(Duration::from_secs(1)),
    )
    .await;
    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Connect))
    );
}

#[test]
fn the_certificate_question_waits_as_long_as_the_ssh_and_vnc_prompts() {
    assert_eq!(RDP_PROMPT_TIMEOUT, Duration::from_secs(120));
}

#[tokio::test(start_paused = true)]
async fn a_changed_certificate_is_never_accepted_once_and_a_refusal_does_not_reconnect() {
    let changed = || {
        let RdpError::Untrusted(mut certificate) = untrusted() else {
            unreachable!("untrusted() builds an Untrusted error");
        };
        certificate.problem = TrustProblem::Changed {
            pinned: Fingerprint::of(b"old"),
        };
        RdpError::Untrusted(certificate)
    };
    for decision in [TrustDecision::AcceptOnce, TrustDecision::Reject] {
        let asked = Arc::new(Mutex::new(0));
        let (events, attempts) = supervise(
            vec![Err(changed()), Ok(())],
            vec![drawn(Ended::Closed)],
            5,
            Arc::new(Prompter(decision, asked.clone())),
        )
        .await;
        assert_eq!(*asked.lock().expect("count"), 1, "{decision:?}");
        assert_eq!(attempts.len(), 1, "{decision:?}: no reconnect");
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Untrusted)),
            "{decision:?}"
        );
    }

    let asked = Arc::new(Mutex::new(0));
    let (events, attempts) = supervise(
        vec![Err(changed()), Ok(())],
        vec![drawn(Ended::Closed)],
        5,
        Arc::new(Prompter(TrustDecision::AcceptAndRemember, asked)),
    )
    .await;
    assert_eq!(attempts.len(), 2, "the update connects at once");
    assert!(states(&events).contains(&TransportState::Connected));
}

fn indication(user_data: &[u8]) -> Vec<u8> {
    ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(
        ironrdp_pdu::mcs::SendDataIndication {
            initiator_id: 1002,
            channel_id: 1003,
            user_data: std::borrow::Cow::Borrowed(user_data),
        },
    ))
    .expect("encode")
}

fn hop_to(host: &str) -> RedirectHop {
    RedirectHop {
        host: host.into(),
        port: 3389,
        routing_token: None,
        session_id: 5,
        username: None,
        domain: None,
        password_cookie: None,
    }
}

fn redirection_to(host: &str) -> Box<ServerRedirectionPdu> {
    Box::new(ServerRedirectionPdu {
        session_id: 5,
        target_fqdn: Some(host.into()),
        ..ServerRedirectionPdu::default()
    })
}

fn test_context() -> (Context, mpsc::Receiver<RdpEvent>) {
    let (_commands, command_rx) = mpsc::channel(8);
    let (events, event_rx) = mpsc::channel(256);
    let cx = Context {
        commands: command_rx,
        events,
        negotiator: ResizeNegotiator::new(DesktopLayout::default(), None),
        close: CancellationToken::new(),
        shown: false,
    };
    (cx, event_rx)
}

fn redirecting(events: &mut mpsc::Receiver<RdpEvent>) -> Vec<String> {
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let RdpEvent::Redirecting { endpoint } = event {
            seen.push(endpoint);
        }
    }
    seen
}

/// Answers each attempt with the next scripted outcome and records its target.
struct ScriptedAttempts {
    script: VecDeque<Result<Attempted<String>, RdpError>>,
    targets: Vec<String>,
}

impl ScriptedAttempts {
    fn new(script: Vec<Result<Attempted<String>, RdpError>>) -> Self {
        Self {
            script: script.into(),
            targets: Vec::new(),
        }
    }
}

impl Attempt for ScriptedAttempts {
    type Connected = String;

    async fn attempt(
        &mut self,
        target: &Target,
        dialer: &Dialer,
        _cx: &mut Context,
    ) -> Result<Attempted<String>, RdpError> {
        self.targets.push(target.endpoint());
        // Records where the route points the dialer.
        let _ = dialer.dial().await;
        self.script
            .pop_front()
            .unwrap_or_else(|| Err(RdpError::Io("script ended".into())))
    }
}

fn redirected_to(host: &str) -> Result<Attempted<String>, RdpError> {
    Ok(Attempted::Redirected(redirection_to(host)))
}

fn reached() -> Result<Attempted<String>, RdpError> {
    Ok(Attempted::Connected("done".into()))
}

/// A dialer that records its destinations and never connects.
fn recording_dialer(dialled: &Arc<Mutex<Vec<String>>>) -> Dialer {
    let dialled = dialled.clone();
    Dialer::routed("farm", 3389, move |host, port| {
        dialled
            .lock()
            .expect("dialled")
            .push(format!("{host}:{port}"));
        Box::pin(async { Err(std::io::Error::other("closed")) })
    })
}

fn farm() -> Target {
    Target {
        host: "farm".into(),
        port: 3389,
        hop: None,
    }
}

#[tokio::test]
async fn redirects_are_followed_hop_by_hop_through_the_same_route() {
    let dialled = Arc::default();
    let mut attempts = ScriptedAttempts::new(vec![
        redirected_to("host1"),
        redirected_to("host2"),
        reached(),
    ]);
    let (mut cx, mut events) = test_context();

    let (connected, target) = Route::default()
        .connect(&mut attempts, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect("connected");

    assert_eq!(connected, "done");
    assert_eq!(target.endpoint(), "host2:3389");
    let hops = ["farm:3389", "host1:3389", "host2:3389"];
    assert_eq!(attempts.targets, hops);
    assert_eq!(*dialled.lock().expect("dialled"), hops, "the route follows");
    assert_eq!(redirecting(&mut events), ["host1:3389", "host2:3389"]);
}

#[tokio::test]
async fn the_fourth_redirect_of_a_connect_fails() {
    let dialled = Arc::default();
    let mut attempts = ScriptedAttempts::new(vec![
        redirected_to("a"),
        redirected_to("b"),
        redirected_to("c"),
        redirected_to("d"),
        reached(),
    ]);
    let (mut cx, _events) = test_context();

    let error = Route::default()
        .connect(&mut attempts, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect_err("too many redirects");

    assert!(
        matches!(&error, RdpError::Protocol(reason) if reason.contains("more than 3 times")),
        "{error:?}"
    );
    assert_eq!(
        attempts.targets.len(),
        4,
        "the fourth redirect is not followed"
    );
}

#[tokio::test]
async fn an_untrusted_certificate_at_a_target_keeps_it_for_the_retry() {
    let dialled = Arc::default();
    let mut route = Route::default();
    let (mut cx, _events) = test_context();
    let mut first = ScriptedAttempts::new(vec![redirected_to("host1"), Err(untrusted())]);
    let error = route
        .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect_err("untrusted");
    assert!(matches!(error, RdpError::Untrusted(_)));

    let mut retry = ScriptedAttempts::new(vec![reached()]);
    route
        .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect("connected");

    assert_eq!(retry.targets, ["host1:3389"], "straight to the target");
    assert_eq!(
        dialled.lock().expect("dialled").last().map(String::as_str),
        Some("host1:3389")
    );
}

#[tokio::test]
async fn any_other_failure_sends_the_next_attempt_to_the_saved_server() {
    let dialled = Arc::default();
    let mut route = Route::default();
    let (mut cx, _events) = test_context();
    let mut first = ScriptedAttempts::new(vec![redirected_to("host1"), Err(lost())]);
    route
        .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect_err("lost");

    let mut retry = ScriptedAttempts::new(vec![reached()]);
    route
        .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect("connected");

    assert_eq!(retry.targets, ["farm:3389"]);
}

#[tokio::test]
async fn an_untrusted_certificate_at_the_saved_server_leaves_no_target_behind() {
    let dialled = Arc::default();
    let mut route = Route::default();
    let (mut cx, _events) = test_context();
    let mut first = ScriptedAttempts::new(vec![Err(untrusted())]);
    route
        .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect_err("untrusted");

    let mut retry = ScriptedAttempts::new(vec![reached()]);
    route
        .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
        .await
        .expect("connected");

    assert_eq!(retry.targets, ["farm:3389"]);
}

#[tokio::test]
async fn a_redirect_through_a_fixed_route_fails_clearly() {
    let mut attempts = ScriptedAttempts::new(vec![redirected_to("host1"), reached()]);
    let fixed = Dialer::new(|| Box::pin(async { Err(std::io::Error::other("closed")) }));
    let (mut cx, _events) = test_context();

    let error = Route::default()
        .connect(&mut attempts, farm(), fixed, &mut cx)
        .await
        .expect_err("cannot follow");

    assert!(
        matches!(&error, RdpError::Protocol(reason) if reason.contains("cannot follow")),
        "{error:?}"
    );
    assert_eq!(attempts.targets, ["farm:3389"]);
}

#[test]
fn a_mid_session_redirect_needs_a_route_that_can_follow() {
    let pdu = redirection_to("host1");
    let fixed = Dialer::new(|| Box::pin(async { Err(std::io::Error::other("closed")) }));
    let routed = Dialer::tcp("farm", 3389);

    let fixed = Route::default().follow(&pdu, &farm(), &fixed);
    let routed = Route::default().follow(&pdu, &farm(), &routed);

    assert!(fixed.is_err());
    assert_eq!(routed.expect("followed").0.endpoint(), "host1:3389");
}

#[tokio::test(start_paused = true)]
async fn a_mid_session_redirect_reconnects_to_the_target_at_once() {
    let driver = FakeDriver::new(
        vec![Ok(()), Ok(())],
        Vec::new(),
        vec![
            drawn(Ended::Redirected(hop_to("target"))),
            drawn(Ended::Closed),
        ],
    );
    let endpoints = driver.endpoints.clone();

    let (events, attempts) =
        run_supervisor(driver, 3, Arc::new(RejectUntrusted), RDP_PROMPT_TIMEOUT).await;

    assert_eq!(
        *endpoints.lock().expect("endpoints"),
        ["h:3389", "target:3389"]
    );
    assert_eq!(attempts[0], attempts[1], "no backoff sleep");
    assert_eq!(
        states(&events),
        [
            TransportState::Connecting,
            TransportState::Connected,
            TransportState::Connecting,
            TransportState::Connected,
            TransportState::Closed,
        ]
    );
    assert!(events.iter().any(
        |event| matches!(event, RdpEvent::Redirecting { endpoint } if endpoint == "target:3389")
    ));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, RdpEvent::Reconnecting { .. }))
    );
}

#[tokio::test(start_paused = true)]
async fn a_redirect_does_not_use_up_a_reconnect_attempt() {
    // Two attempts allowed: the lost link is the first, the refused target the second.
    let driver = FakeDriver::new(
        vec![Ok(()), Ok(()), Err(refused()), Ok(())],
        Vec::new(),
        vec![
            drawn(Ended::Lost(lost())),
            blank(Ended::Redirected(hop_to("target"))),
        ],
    );

    let (events, _) =
        run_supervisor(driver, 2, Arc::new(RejectUntrusted), RDP_PROMPT_TIMEOUT).await;

    let counts: Vec<_> = events
        .iter()
        .filter_map(|event| match event {
            RdpEvent::Reconnecting { attempt, .. } => Some(*attempt),
            _ => None,
        })
        .collect();
    assert_eq!(
        counts,
        [1, 2],
        "the redirect between them counts for nothing"
    );
    assert_eq!(states(&events).last(), Some(&TransportState::Closed));
}

#[tokio::test(start_paused = true)]
async fn a_lost_link_after_a_redirect_reconnects_to_the_saved_server() {
    let driver = FakeDriver::new(
        vec![Ok(()), Ok(()), Ok(())],
        Vec::new(),
        vec![
            drawn(Ended::Redirected(hop_to("target"))),
            drawn(Ended::Lost(lost())),
        ],
    );
    let endpoints = driver.endpoints.clone();

    run_supervisor(driver, 3, Arc::new(RejectUntrusted), RDP_PROMPT_TIMEOUT).await;

    assert_eq!(
        *endpoints.lock().expect("endpoints"),
        ["h:3389", "target:3389", "h:3389"]
    );
}
#[test]
fn xrdps_short_deactivate_all_is_recognised_and_nothing_else() {
    // totalLength 6, pduType DEACTIVATEALL | version 1, pduSource 1002.
    assert!(is_short_deactivate_all(&indication(&[
        6, 0, 0x16, 0, 0xEA, 0x03
    ])));
    // A demand active (type 1) of the same size, a full-size header, and garbage.
    assert!(!is_short_deactivate_all(&indication(&[
        6, 0, 0x11, 0, 0xEA, 0x03
    ])));
    assert!(!is_short_deactivate_all(&indication(&[
        10, 0, 0x16, 0, 0xEA, 0x03, 1, 0, 0, 0
    ])));
    assert!(!is_short_deactivate_all(&[3, 0, 0, 4]));
}

/// Share Data of type `pdu_type2` carrying `payload`, laid out as xrdp sends it on the IO
/// channel (IronRDP cannot encode updates).
fn share_data(pdu_type2: u8, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(18 + payload.len()).expect("small");
    let mut data = Vec::new();
    data.extend(total.to_le_bytes());
    data.extend([0x17, 0x00, 0xEA, 0x03]); // PDUTYPE_DATAPDU, pduSource 1002
    data.extend(0x0001_03EA_u32.to_le_bytes()); // shareId
    data.extend([0, 1]); // pad1, STREAM_LOW
    data.extend(total.to_le_bytes()); // uncompressedLength
    data.extend([pdu_type2, 0, 0, 0]); // pduType2, no compression
    data.extend(payload);
    indication(&data)
}

#[test]
fn slow_path_updates_are_recognised_and_finalization_messages_are_not() {
    const UPDATE: u8 = 0x02;
    const POINTER: u8 = 0x1B;
    const SYNCHRONIZE: u8 = 0x1F;
    assert!(is_slow_path_update(&share_data(UPDATE, &[1, 0, 0, 0])));
    assert!(is_slow_path_update(&share_data(POINTER, &[1, 0, 0, 0])));
    // messageType SYNCMSGTYPE_SYNC, targetUser 1002.
    assert!(!is_slow_path_update(&share_data(
        SYNCHRONIZE,
        &[1, 0, 0xEA, 0x03]
    )));
    assert!(!is_slow_path_update(&[3, 0, 0, 4]));
}

#[test]
fn a_servers_monitor_layout_pdu_is_a_stage_output_and_no_error() {
    const MONITOR_LAYOUT: u8 = 0x37;
    // A monitor count of 1 followed by one 20-byte monitor definition: (0, 0) to
    // (1023, 767), primary.
    let mut one = 1_u32.to_le_bytes().to_vec();
    for edge in [0_i32, 0, 1023, 767] {
        one.extend(edge.to_le_bytes());
    }
    one.extend(1_u32.to_le_bytes());
    let frame = share_data(MONITOR_LAYOUT, &one);
    assert!(!is_slow_path_update(&frame));
    let mut stage = ActiveStageBuilder {
        static_channels: ironrdp_svc::StaticChannelSet::new(),
        user_channel_id: 1007,
        io_channel_id: 1003,
        message_channel_id: None,
        share_id: 0x0001_03EA,
        compression_type: None,
        enable_server_pointer: true,
        pointer_software_rendering: false,
    }
    .build();
    let mut image = DecodedImage::new(PixelFormat::RgbA32, 16, 16);

    let outputs = stage
        .process(&mut image, Action::X224, &frame, None)
        .expect("the stage takes the Monitor Layout PDU");

    assert!(
        matches!(outputs.as_slice(), [ActiveStageOutput::MonitorLayout(monitors)] if monitors.len() == 1),
        "{outputs:?}"
    );
}

#[tokio::test]
async fn dropping_the_session_ends_its_task() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let config = RdpConfig::new(
        "127.0.0.1",
        port,
        crate::Credentials::new("u", transitus_core::logging::Secret::new("p".to_owned())),
    );
    let env = SessionEnv {
        dialer: Dialer::tcp("127.0.0.1", port),
        trust: Arc::new(CertificateTrust::pins_only(Arc::new(
            MemoryPinStore::default(),
        ))),
        gateway_trust: None,
        prompter: Arc::new(RejectUntrusted),
        connect: ConnectAttempts::limited(3, RDP_CONNECT_TIMEOUT),
        scale_override: None,
    };
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("fb"));
    let (session, mut events) = RdpSession::spawn(config, env, framebuffer).expect("spawn");
    // The server accepts and never answers: the session hangs in the X.224 exchange.
    let _socket = listener.accept().await.expect("accept");
    assert!(matches!(
        events.recv().await,
        Some(RdpEvent::State(TransportState::Connecting))
    ));

    drop(session);

    assert!(
        tokio::time::timeout(Duration::from_secs(5), async {
            while events.recv().await.is_some() {}
        })
        .await
        .is_ok(),
        "the task ends and drops its event sender"
    );
}
