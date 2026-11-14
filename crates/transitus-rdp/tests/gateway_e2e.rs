//! The RD Gateway dialer against a fake gateway (`support/fake_gateway.rs`): TLS with a
//! self-signed certificate, Basic sign-in, a WebSocket tunnel and MS-TSGU packets, relaying to a
//! TCP backend. No Windows RD Gateway runs in CI; NTLM and Negotiate sign-in, the dual HTTP
//! fallback, reauthentication, consent and service messages are checked by hand against a real
//! one. RPC over HTTP is checked up to its HTTP layer (the channel requests, the certificate and
//! the sign-in); its RPC exchange and data path need a real legacy gateway.
//!
//! The fast tests relay to an echo server. The ignored ones put a whole `RdpSession` through the
//! fake to the xrdp server of `ci/rdp-xrdp.Dockerfile`: `scripts/rdp-e2e.sh` runs them with the
//! variables of `rdp_e2e.rs` (`TRANSITUS_RDP_E2E=1`, `TRANSITUS_RDP_HOST` as an IP address,
//! `TRANSITUS_RDP_TLS_PORT`, `TRANSITUS_RDP_USERNAME`, `TRANSITUS_RDP_PASSWORD`).

#[path = "support/fake_gateway.rs"]
mod fake_gateway;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fake_gateway::{
    E_PROXY_NAP_ACCESSDENIED, ERROR_GRACEFUL_DISCONNECT, EchoBackend, FakeGateway, GatewayOptions,
    REDIR_DISABLE_ALL, REDIR_DISABLE_CLIPBOARD, REDIR_DISABLE_DRIVE, REDIR_ENABLE_ALL,
    RequestedChannel,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_core::model::{ClipboardSharing, RdpGatewayTransport};
use transitus_display::{Framebuffer, SharedFramebuffer};
use transitus_proto::transport::{ErrorKind, TransportState};
use transitus_rdp::{
    BoxFuture, CertificateRole, CertificateTrust, ChannelConfig, ClipboardFailure, ConnectAttempts,
    Connection, ConnectionInfo, Credentials, Dialer, Fingerprint, GatewayCredentials,
    GatewayDialer, GatewayEndpoint, GatewayLimits, MemoryPinStore, PinStore as _,
    RDP_CONNECT_TIMEOUT, RdpConfig, RdpEvent, RdpSecurity, RdpSession, SessionEnv, TrustDecision,
    TrustPrompter, UntrustedCertificate,
};

/// How long a step may take before a test fails (nothing waits for it to pass).
const STEP: Duration = Duration::from_secs(30);
const CLIENT_NAME: &str = "transitus-test";
const SERVER: &str = "rdp.example.test";
const SERVER_PORT: u16 = 3389;

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(STEP, future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

/// A fake gateway and what a client needs to reach it.
struct Rig {
    endpoint: GatewayEndpoint,
    gateway: FakeGateway,
    account: String,
    password: String,
    pins: Arc<MemoryPinStore>,
    /// One trust for the dialer and the session, as the app shares it: an accept-once answer
    /// the session records is what the next dial checks.
    trust: Arc<CertificateTrust>,
}

impl Rig {
    /// A gateway that relays to an echo server, after `configure` changed its options.
    async fn start(configure: impl FnOnce(&mut GatewayOptions)) -> Self {
        Self::relaying_to(EchoBackend::start().await, configure).await
    }

    async fn relaying_to(backend: SocketAddr, configure: impl FnOnce(&mut GatewayOptions)) -> Self {
        let mut options = GatewayOptions::relaying_to(backend);
        configure(&mut options);
        let (account, password) = (options.account.clone(), options.password.clone());
        let (endpoint, gateway) = FakeGateway::start(options).await;
        let pins: Arc<MemoryPinStore> = Arc::default();
        Self {
            endpoint,
            gateway,
            account,
            password,
            pins: pins.clone(),
            trust: Arc::new(CertificateTrust::pins_only(pins)),
        }
    }

    /// Pins the gateway's certificate, as an accepted question does.
    fn pin_certificate(&self) {
        self.pins
            .pin(
                &self.endpoint.authority(),
                Fingerprint::of(self.gateway.certificate()),
            )
            .expect("pin");
    }

    fn pinned(&self) -> Option<Fingerprint> {
        self.pins
            .pinned(&self.endpoint.authority())
            .expect("read the pin")
    }

    /// The gateway's own trust: its pins only, so the OS store never decides.
    fn trust(&self) -> Arc<CertificateTrust> {
        self.trust.clone()
    }

    fn dialer_for(&self, server: &str, port: u16, password: &str) -> Dialer {
        self.dialer_over(RdpGatewayTransport::Http, server, port, password)
    }

    fn dialer_over(
        &self,
        transport: RdpGatewayTransport,
        server: &str,
        port: u16,
        password: &str,
    ) -> Dialer {
        GatewayDialer::dialer(
            self.endpoint.clone(),
            transport,
            GatewayCredentials::new(&self.account, Secret::new(password.to_owned())),
            self.trust(),
            CLIENT_NAME,
            server,
            port,
        )
    }

    fn rpch_dialer(&self, password: &str) -> Dialer {
        self.dialer_over(
            RdpGatewayTransport::RpcOverHttp,
            SERVER,
            SERVER_PORT,
            password,
        )
    }

    fn dialer(&self) -> Dialer {
        self.dialer_for(SERVER, SERVER_PORT, &self.password)
    }
}

async fn dial(dialer: &Dialer) -> Connection {
    match within("the gateway tunnel", dialer.dial()).await {
        Ok(connection) => connection,
        Err(error) => panic!("the gateway tunnel did not open: {error}"),
    }
}

/// Why the tunnel did not open; the text is the session's error for it.
async fn dial_error(dialer: &Dialer) -> String {
    match within("the gateway refusal", dialer.dial()).await {
        Ok(_) => panic!("the gateway tunnel opened"),
        Err(error) => error.to_string(),
    }
}

#[tokio::test]
async fn bytes_round_trip_through_a_gateway_with_a_pinned_certificate() {
    let rig = Rig::start(|_| {}).await;
    rig.pin_certificate();

    let mut connection = dial(&rig.dialer()).await;

    assert_eq!(connection.gateway_limits(), Some(GatewayLimits::default()));
    let sent: Vec<u8> = (0..3000u32)
        .map(|n| u8::try_from(n % 251).expect("byte"))
        .collect();
    connection.stream.write_all(&sent).await.expect("write");
    let mut echoed = vec![0; sent.len()];
    within("the echo", connection.stream.read_exact(&mut echoed))
        .await
        .expect("read");
    assert_eq!(echoed, sent);
    assert_eq!(rig.gateway.client_names(), [CLIENT_NAME]);
}

#[tokio::test]
async fn a_write_larger_than_one_data_packet_reaches_the_server_intact() {
    let rig = Rig::start(|_| {}).await;
    rig.pin_certificate();
    let mut connection = dial(&rig.dialer()).await;

    let sent: Vec<u8> = (0..20_000u32)
        .map(|n| u8::try_from(n % 251).expect("byte"))
        .collect();
    connection.stream.write_all(&sent).await.expect("write");
    let mut echoed = vec![0; sent.len()];
    within("the echo", connection.stream.read_exact(&mut echoed))
        .await
        .expect("read");
    assert_eq!(echoed, sent);
}

#[tokio::test]
async fn a_gateway_certificate_nothing_vouches_for_is_untrusted_until_pinned() {
    let rig = Rig::start(|_| {}).await;
    let dialer = rig.dialer();
    let untrusted = format!(
        "the RD Gateway certificate of {} is not trusted",
        rig.endpoint
    );

    assert_eq!(dial_error(&dialer).await, untrusted);
    // A pin of another certificate does not vouch for this one.
    rig.pins
        .pin(
            &rig.endpoint.authority(),
            Fingerprint::of(b"another certificate"),
        )
        .expect("pin");
    assert_eq!(dial_error(&dialer).await, untrusted);
    assert!(
        rig.gateway.channels().is_empty(),
        "nothing was asked of the gateway"
    );

    rig.pin_certificate();
    dial(&dialer).await;
    assert_eq!(rig.gateway.channels().len(), 1);
}

#[tokio::test]
async fn a_wrong_gateway_password_is_refused_before_any_tunnel() {
    let rig = Rig::start(|_| {}).await;
    rig.pin_certificate();

    let error = dial_error(&rig.dialer_for(SERVER, SERVER_PORT, "not the password")).await;

    assert_eq!(
        error,
        format!(
            "the RD Gateway refused the sign-in: {} answered HTTP 401, check the gateway account",
            rig.endpoint
        )
    );
    assert!(rig.gateway.client_names().is_empty());
    assert!(rig.gateway.channels().is_empty());
}

#[tokio::test]
async fn a_refused_tunnel_authorization_is_a_gateway_refusal() {
    let rig =
        Rig::start(|options| options.refuse_tunnel_auth = Some(E_PROXY_NAP_ACCESSDENIED)).await;
    rig.pin_certificate();

    let error = dial_error(&rig.dialer()).await;

    assert_eq!(
        error,
        format!(
            "the RD Gateway refused the sign-in: {} answered E_PROXY_NAP_ACCESSDENIED (0x800759db)",
            rig.endpoint
        )
    );
    assert_eq!(rig.gateway.client_names(), [CLIENT_NAME]);
    assert!(rig.gateway.channels().is_empty());
}

#[tokio::test]
async fn the_gateways_redirection_flags_reach_the_connection() {
    let off = |clipboard_off, drive_off| GatewayLimits {
        clipboard_off,
        drive_off,
        webauthn_off: clipboard_off && drive_off,
    };
    for (flags, limits) in [
        (REDIR_DISABLE_CLIPBOARD, off(true, false)),
        (REDIR_DISABLE_DRIVE, off(false, true)),
        (REDIR_DISABLE_ALL, off(true, true)),
        (REDIR_ENABLE_ALL | REDIR_DISABLE_DRIVE, off(false, false)),
        (0, off(false, false)),
    ] {
        let rig = Rig::start(|options| options.redirection_flags = Some(flags)).await;
        rig.pin_certificate();

        let connection = dial(&rig.dialer()).await;

        assert_eq!(
            connection.gateway_limits(),
            Some(limits),
            "flags {flags:#x}"
        );
    }
}

#[tokio::test]
async fn the_channel_names_the_server_and_a_redirect_moves_it_behind_the_same_gateway() {
    let rig = Rig::start(|_| {}).await;
    rig.pin_certificate();
    let dialer = rig.dialer();

    let _first = dial(&dialer).await;
    let redirected = dialer
        .redirected("other.example.test", 3390)
        .expect("a gateway route follows a redirect");
    let _second = dial(&redirected).await;

    let channel = |server: &str, port| RequestedChannel {
        server: server.to_owned(),
        port,
    };
    assert_eq!(
        rig.gateway.channels(),
        [
            channel(SERVER, SERVER_PORT),
            channel("other.example.test", 3390)
        ]
    );
    assert_eq!(rig.gateway.client_names(), [CLIENT_NAME, CLIENT_NAME]);
}

#[tokio::test]
async fn a_channel_the_gateway_closes_ends_the_stream() {
    let rig = Rig::start(|_| {}).await;
    rig.pin_certificate();
    let mut connection = dial(&rig.dialer()).await;
    // The echo proves the channel is up, so the close reaches an open one.
    connection.stream.write_all(b"up").await.expect("write");
    let mut echoed = [0; 2];
    within("the echo", connection.stream.read_exact(&mut echoed))
        .await
        .expect("read");

    rig.gateway.close_channels(ERROR_GRACEFUL_DISCONNECT);

    let ended = within("the end of the stream", connection.stream.read(&mut echoed)).await;
    assert_eq!(
        ended.expect_err("the stream ended").kind(),
        io::ErrorKind::UnexpectedEof
    );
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

/// Whether every request the fake saw opened an RPC over HTTP channel, and there were some.
fn only_rpc_channels(requests: &[String]) -> bool {
    !requests.is_empty()
        && requests.iter().all(|request| {
            request.starts_with("RPC_IN_DATA /rpc/rpcproxy.dll?")
                || request.starts_with("RPC_OUT_DATA /rpc/rpcproxy.dll?")
        })
}

#[tokio::test]
async fn rpc_over_http_opens_rpc_proxy_channels_and_never_the_http_transport() {
    let rig = Rig::start(|_| {}).await;
    rig.pin_certificate();

    let error = dial_error(&rig.rpch_dialer(&rig.password)).await;

    let requests = rig.gateway.requests();
    assert!(only_rpc_channels(&requests), "{requests:?}");
    assert!(
        requests
            .iter()
            .any(|request| request.starts_with("RPC_IN_DATA")),
        "{requests:?}"
    );
    assert!(
        error.starts_with(&format!(
            "could not connect to {SERVER}:{SERVER_PORT} through the RD Gateway {}",
            rig.endpoint
        )),
        "{error}"
    );
    assert!(rig.gateway.channels().is_empty(), "no MS-TSGU tunnel");
}

#[tokio::test]
async fn rpc_over_http_checks_the_gateway_certificate_before_any_request() {
    let rig = Rig::start(|_| {}).await;
    let dialer = rig.rpch_dialer(&rig.password);

    assert_eq!(
        dial_error(&dialer).await,
        format!(
            "the RD Gateway certificate of {} is not trusted",
            rig.endpoint
        )
    );
    assert!(rig.gateway.requests().is_empty(), "nothing was sent");

    rig.pin_certificate();
    let _ = dial_error(&dialer).await;
    assert!(only_rpc_channels(&rig.gateway.requests()));
}

#[tokio::test]
async fn rpc_over_http_refusals_are_gateway_sign_in_failures() {
    let rig = Rig::start(|options| options.rpch_status = "403 Forbidden").await;
    rig.pin_certificate();

    assert_eq!(
        dial_error(&rig.rpch_dialer("not the password")).await,
        format!(
            "the RD Gateway refused the sign-in: {} answered HTTP 401, check the gateway account",
            rig.endpoint
        )
    );
    assert_eq!(
        dial_error(&rig.rpch_dialer(&rig.password)).await,
        format!(
            "the RD Gateway refused the sign-in: {} answered HTTP 403, check the gateway account",
            rig.endpoint
        )
    );
}

fn no_reconnect() -> ConnectAttempts {
    ConnectAttempts::off(RDP_CONNECT_TIMEOUT)
}

/// A session toward `SERVER` through `dialer`, with the gateway's certificates decided on
/// `gateway_trust`.
fn spawn_session(
    config: RdpConfig,
    dialer: Dialer,
    trust: CertificateTrust,
    gateway_trust: Arc<CertificateTrust>,
    prompter: Arc<Prompter>,
) -> (RdpSession, mpsc::Receiver<RdpEvent>) {
    let env = SessionEnv {
        dialer,
        trust: Arc::new(trust),
        gateway_trust: Some(gateway_trust),
        prompter,
        connect: no_reconnect(),
        scale_override: None,
    };
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    RdpSession::spawn(config, env, framebuffer).expect("spawn")
}

/// Runs a session toward the echo server to its end: the gateway leg is all it can finish.
async fn run_to_the_end(rig: &Rig, dialer: Dialer, prompter: &Arc<Prompter>) -> Vec<RdpEvent> {
    let credentials = Credentials::new("rdp-user", Secret::new("rdp-password".to_owned()));
    let (session, mut events) = spawn_session(
        RdpConfig::new(SERVER, SERVER_PORT, credentials),
        dialer,
        CertificateTrust::pins_only(Arc::new(MemoryPinStore::default())),
        rig.trust(),
        prompter.clone(),
    );
    let mut seen = Vec::new();
    within("the session to end", async {
        while let Some(event) = events.recv().await {
            seen.push(event);
        }
    })
    .await;
    drop(session);
    seen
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

#[tokio::test]
async fn a_remembered_gateway_certificate_is_asked_once_on_the_gateway_trust() {
    let rig = Rig::start(|_| {}).await;
    let prompter = Prompter::new(TrustDecision::AcceptAndRemember);

    let events = run_to_the_end(&rig, rig.dialer(), &prompter).await;

    let asked = prompter.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].role, CertificateRole::Gateway);
    assert_eq!(asked[0].info.endpoint, rig.endpoint.authority());
    assert_eq!(
        asked[0].info.fingerprint,
        Fingerprint::of(rig.gateway.certificate())
    );
    assert_eq!(rig.pinned(), Some(asked[0].info.fingerprint));
    assert_eq!(
        rig.gateway.channels().len(),
        1,
        "the tunnel opened once the question was answered: {events:?}"
    );
    assert!(!states(&events).contains(&TransportState::Connected));
}

#[tokio::test]
async fn a_rejected_gateway_certificate_ends_the_session_before_the_gateway_sees_anything() {
    let rig = Rig::start(|_| {}).await;
    let prompter = Prompter::new(TrustDecision::Reject);

    let events = run_to_the_end(&rig, rig.dialer(), &prompter).await;

    assert_eq!(prompter.asked().len(), 1);
    assert_eq!(rig.pinned(), None);
    assert!(rig.gateway.client_names().is_empty());
    assert!(rig.gateway.channels().is_empty());
    assert!(
        matches!(states(&events).last(), Some(TransportState::Failed(_))),
        "{events:?}"
    );
}

#[tokio::test]
async fn a_refused_gateway_account_ends_the_session_as_an_authentication_failure() {
    let rig = Rig::start(|_| {}).await;
    rig.pin_certificate();
    let prompter = Prompter::new(TrustDecision::Reject);
    let dialer = rig.dialer_for(SERVER, SERVER_PORT, "not the password");

    let events = run_to_the_end(&rig, dialer, &prompter).await;

    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Auth)),
        "{events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            RdpEvent::Error(text) if text.detail.contains("answered HTTP 401")
        )),
        "{events:?}"
    );
    assert!(prompter.asked().is_empty());
}

#[tokio::test]
async fn a_gateway_policy_refusal_ends_the_session_as_an_authentication_failure() {
    let rig =
        Rig::start(|options| options.refuse_tunnel_auth = Some(E_PROXY_NAP_ACCESSDENIED)).await;
    rig.pin_certificate();
    let prompter = Prompter::new(TrustDecision::Reject);

    let events = run_to_the_end(&rig, rig.dialer(), &prompter).await;

    assert_eq!(
        states(&events).last(),
        Some(&TransportState::Failed(ErrorKind::Auth)),
        "{events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            RdpEvent::Error(text) if text.detail.contains("E_PROXY_NAP_ACCESSDENIED")
        )),
        "{events:?}"
    );
}

/// The xrdp test server of `scripts/rdp-e2e.sh`.
struct Xrdp {
    host: IpAddr,
    port: u16,
    username: String,
    password: String,
}

impl Xrdp {
    fn from_env() -> Self {
        assert_eq!(
            std::env::var("TRANSITUS_RDP_E2E").as_deref(),
            Ok("1"),
            "set TRANSITUS_RDP_E2E=1 (scripts/rdp-e2e.sh does) to run the RD Gateway interop tests"
        );
        let var = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        Self {
            host: var("TRANSITUS_RDP_HOST")
                .parse()
                .expect("TRANSITUS_RDP_HOST is an IP address"),
            port: var("TRANSITUS_RDP_TLS_PORT").parse().expect("TLS port"),
            username: var("TRANSITUS_RDP_USERNAME"),
            password: var("TRANSITUS_RDP_PASSWORD"),
        }
    }

    fn endpoint(&self) -> String {
        SocketAddr::new(self.host, self.port).to_string()
    }
}

/// A session to xrdp (TLS only) through the fake gateway; it waits for the desktop's first
/// frame and returns what the connection reported and the questions asked.
struct Through {
    session: RdpSession,
    info: ConnectionInfo,
    prompter: Arc<Prompter>,
    rig: Rig,
}

impl Through {
    async fn connect(redirection_flags: Option<u32>, channels: ChannelConfig) -> Self {
        let xrdp = Xrdp::from_env();
        let rig = Rig::relaying_to(SocketAddr::new(xrdp.host, xrdp.port), |options| {
            options.redirection_flags = redirection_flags;
        })
        .await;
        let host = xrdp.host.to_string();
        let mut config = RdpConfig::new(
            host.clone(),
            xrdp.port,
            Credentials::new(&xrdp.username, Secret::new(xrdp.password.clone())),
        );
        config.security = RdpSecurity::TlsOnly;
        config.channels = channels;
        // The gateway leg and the RDP leg each get their own question: neither certificate is
        // known, and a pin of one never stands in for the other.
        let prompter = Prompter::new(TrustDecision::AcceptOnce);
        let (session, mut events) = spawn_session(
            config,
            rig.dialer_for(&host, xrdp.port, &rig.password),
            CertificateTrust::new(Arc::new(MemoryPinStore::default())),
            rig.trust(),
            prompter.clone(),
        );
        let mut info = None;
        within("the desktop", async {
            while let Some(event) = events.recv().await {
                match event {
                    RdpEvent::Connected(connected) => info = Some(connected),
                    RdpEvent::Frame if info.is_some() => return,
                    RdpEvent::State(TransportState::Failed(kind)) => {
                        panic!("the session failed ({kind:?}) before the desktop drew")
                    }
                    _ => {}
                }
            }
            panic!("the session ended before the desktop drew");
        })
        .await;
        Self {
            session,
            info: info.expect("connected"),
            prompter,
            rig,
        }
    }

    /// The gateway's question and the RDP server's, each asked once.
    fn assert_one_question_per_certificate(&self, xrdp_endpoint: &str) {
        let asked = self.prompter.asked();
        let on = |role| {
            asked
                .iter()
                .filter(|certificate| certificate.role == role)
                .map(|certificate| certificate.info.endpoint.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            on(CertificateRole::Gateway),
            [self.rig.endpoint.authority()]
        );
        assert_eq!(on(CertificateRole::Server), [xrdp_endpoint]);
        assert_eq!(asked.len(), 2, "{asked:?}");
    }
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn gateway_e2e_a_session_connects_and_draws_through_the_gateway() {
    let connected = Through::connect(
        None,
        ChannelConfig {
            clipboard: ClipboardSharing::Both,
            drive: None,
            smartcard: None,
            webauthn: None,
            audio_output: false,
            h264: None,
        },
    )
    .await;

    connected.assert_one_question_per_certificate(&Xrdp::from_env().endpoint());
    assert_eq!(connected.info.endpoint, Xrdp::from_env().endpoint());
    assert_eq!(
        connected.info.gateway_limits,
        Some(GatewayLimits::default())
    );
    // The dial the server certificate question ended, then the one that connected; the
    // gateway certificate question ends its dial before any channel.
    let xrdp = Xrdp::from_env();
    let channel = RequestedChannel {
        server: xrdp.host.to_string(),
        port: xrdp.port,
    };
    assert_eq!(connected.rig.gateway.channels(), [channel.clone(), channel]);
    connected.session.disconnect();
}

#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn gateway_e2e_a_gateway_that_disables_the_clipboard_leaves_the_channel_off() {
    let connected = Through::connect(
        Some(REDIR_DISABLE_CLIPBOARD),
        ChannelConfig {
            clipboard: ClipboardSharing::Both,
            drive: None,
            smartcard: None,
            webauthn: None,
            audio_output: false,
            h264: None,
        },
    )
    .await;

    assert_eq!(
        connected.info.gateway_limits,
        Some(GatewayLimits {
            clipboard_off: true,
            drive_off: false,
            ..GatewayLimits::default()
        })
    );
    // With the channel attached the answer would be NotReady or an offer taken.
    assert_eq!(
        connected.session.send_clipboard("to-server".into()).await,
        Err(ClipboardFailure::NotAllowed)
    );
    connected.session.disconnect();
}
