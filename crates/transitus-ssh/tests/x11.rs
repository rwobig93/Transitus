//! X11 forwarding against the in-process russh server and a fake local X server: cookie
//! substitution, trust modes, unavailable-server handling, rejection of channels nobody asked
//! for, and teardown.

mod common;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use transitus_ssh::BoxFuture;
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::events::{SshEvent, SshWarning};
use transitus_ssh::forward::{ForwardKind, ForwardManager};
use transitus_ssh::prompt::{AuthPrompter, PromptRequest, PromptResponse, TrustedX11Request};
use transitus_ssh::pty::{PtyRequest, SessionRequest, SshSession};
use transitus_ssh::x11::proto::{self, ByteOrder, MIT_MAGIC_COOKIE, SetupRequest};
use transitus_ssh::x11::{
    LocalX11Server, TrustedPrompt, X11Endpoint, X11Environment, X11Error, X11ForwardConfig,
    X11Forwarder,
};

/// The local server's real cookie: must never reach the SSH server.
const REAL: [u8; 16] = [0x11; 16];
/// The untrusted cookie the fake server's SECURITY extension hands out.
const GENERATED: [u8; 16] = [0x5a; 16];
const AUTHORIZATION_ID: u32 = 0x1234_5678;

/// Authorization `n` (0-based) the fake server minted: the first uses the constants above.
fn generated_id(n: usize) -> u32 {
    AUTHORIZATION_ID + n as u32
}

fn generated_cookie(n: usize) -> [u8; 16] {
    [GENERATED[0] + n as u8; 16]
}
const SECURITY_OPCODE: u8 = 130;

// ---------------------------------------------------------------------------------------
// Fake local X server
// ---------------------------------------------------------------------------------------

#[derive(Default)]
struct XState {
    /// `(auth name, auth data)` of every connection setup the server received.
    setups: Vec<(Vec<u8>, Vec<u8>)>,
    /// Trust level of every GenerateAuthorization request.
    generates: Vec<u32>,
    revoked: Vec<u32>,
}

struct FakeXServer {
    endpoint: X11Endpoint,
    state: Arc<Mutex<XState>>,
    task: tokio::task::JoinHandle<()>,
    _dir: Option<tempfile::TempDir>,
}

impl FakeXServer {
    /// `security`: offer the SECURITY extension. `real`: the only cookie (besides the
    /// generated one) that is accepted; `None` accepts any connection.
    async fn start_tcp(security: bool, real: Option<[u8; 16]>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(XState::default()));
        let shared = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, security, real, shared.clone()));
            }
        });
        Self {
            endpoint: X11Endpoint::Tcp {
                host: "127.0.0.1".into(),
                port,
            },
            state,
            task,
            _dir: None,
        }
    }

    #[cfg(unix)]
    async fn start_unix(security: bool, real: Option<[u8; 16]>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("X9");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let state = Arc::new(Mutex::new(XState::default()));
        let shared = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, security, real, shared.clone()));
            }
        });
        Self {
            endpoint: X11Endpoint::Unix(path),
            state,
            task,
            _dir: Some(dir),
        }
    }

    fn setups(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.state.lock().unwrap().setups.clone()
    }

    fn revoked(&self) -> Vec<u32> {
        self.state.lock().unwrap().revoked.clone()
    }

    fn local(&self, cookie: Option<[u8; 16]>) -> LocalX11Server {
        LocalX11Server::new(self.endpoint.clone(), cookie.map(|c| c.to_vec()))
    }
}

impl Drop for FakeXServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve<S>(mut stream: S, security: bool, real: Option<[u8; 16]>, state: Arc<Mutex<XState>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(setup) = proto::read_setup_request(&mut stream).await else {
        return;
    };
    let accepted = {
        let mut state = state.lock().unwrap();
        state
            .setups
            .push((setup.auth_name.clone(), setup.auth_data.clone()));
        let generated_live = (0..state.generates.len()).any(|n| {
            !state.revoked.contains(&generated_id(n)) && setup.auth_data == generated_cookie(n)
        });
        real.is_none_or(|real| {
            setup.auth_name == MIT_MAGIC_COOKIE && (setup.auth_data == real || generated_live)
        })
    };
    if !accepted {
        let _ = stream
            .write_all(&[
                0, 6, 11, 0, 0, 0, 2, 0, b'd', b'e', b'n', b'i', b'e', b'd', 0, 0,
            ])
            .await;
        return;
    }
    if stream.write_all(&[1, 0, 11, 0, 0, 0, 0, 0]).await.is_err() {
        return;
    }
    let mut sequence = 0u16;
    let mut buffer = [0u8; 4096];
    loop {
        let Ok(n) = stream.read(&mut buffer).await else {
            return;
        };
        if n == 0 {
            return;
        }
        let request = &buffer[..n];
        if request[0] == 98 {
            sequence += 1;
            let mut reply = [0u8; 32];
            reply[0] = 1;
            reply[2..4].copy_from_slice(&sequence.to_le_bytes());
            reply[8] = u8::from(security);
            reply[9] = if security { SECURITY_OPCODE } else { 0 };
            let _ = stream.write_all(&reply).await;
        } else if request[0] == SECURITY_OPCODE && request[1] == 1 {
            sequence += 1;
            let name_len = usize::from(u16::from_le_bytes([request[4], request[5]]));
            let data_len = usize::from(u16::from_le_bytes([request[6], request[7]]));
            let mask = u32::from_le_bytes([request[8], request[9], request[10], request[11]]);
            assert_eq!(mask, 0b11, "timeout and trust level are set");
            let values = 12 + proto::pad4(name_len) + proto::pad4(data_len);
            let trust = u32::from_le_bytes(request[values + 4..values + 8].try_into().unwrap());
            let n = {
                let mut state = state.lock().unwrap();
                state.generates.push(trust);
                state.generates.len() - 1
            };
            let mut reply = [0u8; 48];
            reply[0] = 1;
            reply[2..4].copy_from_slice(&sequence.to_le_bytes());
            reply[4..8].copy_from_slice(&4u32.to_le_bytes());
            reply[8..12].copy_from_slice(&generated_id(n).to_le_bytes());
            reply[12..14].copy_from_slice(&(GENERATED.len() as u16).to_le_bytes());
            reply[32..48].copy_from_slice(&generated_cookie(n));
            let _ = stream.write_all(&reply).await;
        } else if request[0] == SECURITY_OPCODE && request[1] == 2 {
            let id = u32::from_le_bytes([request[4], request[5], request[6], request[7]]);
            state.lock().unwrap().revoked.push(id);
        } else if stream.write_all(request).await.is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// A little-endian setup request carrying `cookie` as `MIT-MAGIC-COOKIE-1`.
fn setup_with(cookie: &[u8]) -> Vec<u8> {
    SetupRequest {
        byte_order: ByteOrder::Little,
        protocol_major: 11,
        protocol_minor: 0,
        auth_name: Vec::new(),
        auth_data: Vec::new(),
        consumed: 0,
    }
    .rewrite(Some(cookie))
    .to_vec()
}

fn shell_with(forwarder: &X11Forwarder) -> SessionRequest {
    SessionRequest::shell(PtyRequest::default()).with_x11(forwarder)
}

async fn open(client: &SshClient, request: &SessionRequest) -> SshSession {
    bounded(client.open_session(request))
        .await
        .expect("session")
}

async fn open_x11(server: &TestServer) -> Result<russh::Channel<russh::server::Msg>, russh::Error> {
    bounded(server.last_handle().channel_open_x11("127.0.0.1", 6000)).await
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    bounded(async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Waits for the next warning `matches` accepts (consuming events up to it).
async fn next_warning(
    events: &mut broadcast::Receiver<SshEvent>,
    matches: impl Fn(&SshWarning) -> bool,
) -> SshWarning {
    bounded(async {
        loop {
            match events.recv().await {
                Ok(SshEvent::Warning(warning)) if matches(&warning) => return warning,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(err) => panic!("event stream ended: {err}"),
            }
        }
    })
    .await
}

fn warnings(events: &mut broadcast::Receiver<SshEvent>) -> Vec<SshWarning> {
    drain(events)
        .into_iter()
        .filter_map(|event| match event {
            SshEvent::Warning(warning) => Some(warning),
            _ => None,
        })
        .collect()
}

/// The fake cookies the client gave the SSH server in each `x11-req`, in order.
fn requested_cookies(server: &TestServer) -> Vec<Vec<u8>> {
    server
        .log_with("x11-req:")
        .iter()
        .map(|entry| {
            let fields: Vec<&str> = entry.split(':').collect();
            assert_eq!(fields[1], "MIT-MAGIC-COOKIE-1");
            assert_eq!(fields[3], "0", "screen");
            assert_eq!(fields[4], "false", "single connection");
            assert_eq!(fields[2].len(), 32, "16 bytes of hex");
            from_hex(fields[2])
        })
        .collect()
}

/// The fake cookie of the only `x11-req` so far.
fn requested_cookie(server: &TestServer) -> Vec<u8> {
    let mut cookies = requested_cookies(server);
    assert_eq!(cookies.len(), 1, "exactly one x11-req");
    cookies.remove(0)
}

/// Reads until EOF or an error; `true` if the stream ended without more than `limit` bytes.
async fn closes_without_data<R: AsyncRead + Unpin>(stream: &mut R) -> bool {
    let mut buf = [0u8; 64];
    match bounded(stream.read(&mut buf)).await {
        Ok(n) => n == 0,
        Err(_) => true,
    }
}

async fn connect_forwarded(
    server: &TestServer,
    mut config: SshConnectConfig,
    forwarder: &X11Forwarder,
) -> SshClient {
    forwarder.attach(&mut config);
    connect_with_password(server, config).await
}

/// Full untrusted round trip through `x`, shared by the TCP and Unix socket tests.
async fn assert_untrusted_relay(x: &FakeXServer) {
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    assert!(forwarder.availability().is_ok());
    assert!(!forwarder.is_trusted());
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;

    let fake = requested_cookie(&server);
    assert_ne!(fake, REAL, "the real cookie is never sent to the server");
    assert_ne!(fake, GENERATED, "neither is the untrusted one");
    {
        let state = x.state.lock().unwrap();
        assert_eq!(
            state.generates,
            [1],
            "one untrusted (level 1) authorization"
        );
    }
    assert_eq!(
        x.setups(),
        [(MIT_MAGIC_COOKIE.to_vec(), REAL.to_vec())],
        "the control connection authenticates with the real cookie"
    );

    let mut remote = open_x11(&server).await.expect("x11 accepted").into_stream();
    remote.write_all(&setup_with(&fake)).await.unwrap();
    let mut answer = [0u8; 8];
    bounded(remote.read_exact(&mut answer)).await.unwrap();
    assert_eq!(answer[0], 1, "the local server accepted the connection");
    remote.write_all(b"hello x").await.unwrap();
    let mut echoed = [0u8; 7];
    bounded(remote.read_exact(&mut echoed)).await.unwrap();
    assert_eq!(&echoed, b"hello x");

    let setups = x.setups();
    assert_eq!(setups.len(), 2, "one more connection per forwarded channel");
    assert_eq!(
        setups[1],
        (MIT_MAGIC_COOKIE.to_vec(), GENERATED.to_vec()),
        "the relayed setup carries the untrusted cookie"
    );
    assert!(
        setups.iter().all(|(_, data)| *data != fake),
        "the fake cookie never reaches the X server"
    );
    // Nothing the remote side saw or logged contains the real cookie.
    assert!(!answer.windows(REAL.len()).any(|w| w == REAL));
    assert!(
        server
            .log()
            .iter()
            .all(|entry| !entry.contains(&hex(&REAL)))
    );
    assert_eq!(forwarder.active_channels(), 1);
}

// ---------------------------------------------------------------------------------------
// Cookie substitution and relay
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn untrusted_forwarding_substitutes_the_cookie_and_relays_over_tcp() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    assert_untrusted_relay(&x).await;
}

#[cfg(unix)]
#[tokio::test]
async fn untrusted_forwarding_relays_to_a_unix_socket_display() {
    let x = FakeXServer::start_unix(true, Some(REAL)).await;
    assert_untrusted_relay(&x).await;
}

#[tokio::test]
async fn forwarding_uses_the_configured_screen_and_local_display_override() {
    let x = FakeXServer::start_tcp(true, None).await;
    let X11Endpoint::Tcp { port, .. } = &x.endpoint else {
        unreachable!()
    };
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let forwarder = X11Forwarder::new(
        X11ForwardConfig {
            screen: 2,
            display_override: Some(format!("tcp:127.0.0.1:{port}")),
            ..X11ForwardConfig::default()
        },
        X11Environment::default(),
        &config,
    )
    .await;
    assert!(forwarder.availability().is_ok());
    assert_eq!(forwarder.endpoint(), Some(x.endpoint.clone()));
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;
    let log = server.log_with("x11-req:");
    assert!(log[0].ends_with(":2:false"), "{log:?}");
    // An open server (no cookie needed) is connected to without authorization data.
    assert_eq!(x.setups()[0], (Vec::new(), Vec::new()));
}

#[tokio::test]
async fn a_deferred_forwarder_contacts_the_local_server_only_when_x11_is_requested() {
    let x = FakeXServer::start_tcp(true, None).await;
    let X11Endpoint::Tcp { port, .. } = &x.endpoint else {
        unreachable!()
    };
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let forwarder = X11Forwarder::deferred(
        X11ForwardConfig {
            display_override: Some(format!("tcp:127.0.0.1:{port}")),
            ..X11ForwardConfig::default()
        },
        X11Environment::default(),
        &config,
    );
    assert!(matches!(forwarder.availability(), Err(X11Error::Closed)));
    assert!(x.setups().is_empty(), "nothing is contacted up front");

    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;

    assert!(forwarder.availability().is_ok());
    assert_eq!(requested_cookies(&server).len(), 1);
    assert_eq!(x.state.lock().unwrap().generates, [1], "untrusted");
    let mut remote = open_x11(&server).await.expect("x11 accepted").into_stream();
    remote
        .write_all(&setup_with(&requested_cookie(&server)))
        .await
        .unwrap();
    let mut answer = [0u8; 8];
    bounded(remote.read_exact(&mut answer)).await.unwrap();
    assert_eq!(answer[0], 1, "relayed to the local server");
}

#[tokio::test]
async fn trusted_forwarding_relays_the_users_cookie_after_a_warning_and_still_spoofs() {
    let x = FakeXServer::start_tcp(false, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let forwarder = X11Forwarder::with_server(
        X11ForwardConfig::default().confirm_trusted(),
        x.local(Some(REAL)),
        &config,
    )
    .await;
    assert!(forwarder.is_trusted());
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;

    assert!(warnings(&mut events).contains(&SshWarning::X11TrustedForwardingEnabled));
    let fake = requested_cookie(&server);
    assert_ne!(
        fake, REAL,
        "even trusted forwarding never gives the server the real cookie"
    );
    assert!(x.state.lock().unwrap().generates.is_empty());

    let mut remote = open_x11(&server).await.expect("x11 accepted").into_stream();
    remote.write_all(&setup_with(&fake)).await.unwrap();
    let mut answer = [0u8; 8];
    bounded(remote.read_exact(&mut answer)).await.unwrap();
    assert_eq!(answer[0], 1);
    let setups = x.setups();
    assert_eq!(
        setups.last().unwrap(),
        &(MIT_MAGIC_COOKIE.to_vec(), REAL.to_vec())
    );
}

#[tokio::test]
async fn untrusted_forwarding_is_the_default_and_never_trusted_without_a_warning() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;
    assert!(warnings(&mut events).is_empty());
}

// ---------------------------------------------------------------------------------------
// Rejection
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn channels_with_a_wrong_or_malformed_setup_are_closed_without_reaching_the_x_server() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;
    let fake = requested_cookie(&server);
    assert_eq!(x.setups().len(), 1, "only the control connection so far");

    let mut wrong = fake.clone();
    wrong[0] ^= 0xff;
    let mut other_protocol = setup_with(&fake);
    other_protocol[12] = b'X'; // name becomes "XIT-MAGIC-COOKIE-1"
    let mut oversized = setup_with(&fake);
    oversized[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
    let mut short = fake.clone();
    short.pop();
    let attempts: [(&str, Vec<u8>); 6] = [
        ("wrong cookie", setup_with(&wrong)),
        ("truncated cookie", setup_with(&short)),
        ("other protocol", other_protocol),
        ("oversized field", oversized),
        ("unknown byte order", b"X\0\x0b\0\0\0\0\0\0\0\0\0".to_vec()),
        ("no authorization", setup_with(&[])),
    ];
    for (label, bytes) in attempts {
        let mut remote = open_x11(&server)
            .await
            .expect("channel opens")
            .into_stream();
        remote.write_all(&bytes).await.unwrap();
        assert!(closes_without_data(&mut remote).await, "{label}");
        let warning = next_warning(&mut events, |w| {
            matches!(w, SshWarning::X11ChannelRejected(_))
        })
        .await;
        let SshWarning::X11ChannelRejected(reason) = warning else {
            unreachable!()
        };
        assert!(
            !reason.contains(&hex(&fake)) && !reason.contains(&hex(&REAL)),
            "{label}"
        );
    }
    assert_eq!(
        x.setups().len(),
        1,
        "no rejected channel touched the X server"
    );
    wait_until(|| forwarder.active_channels() == 0).await;
}

#[tokio::test]
async fn x11_channels_are_rejected_for_sessions_that_did_not_request_forwarding() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &SessionRequest::shell(PtyRequest::default())).await;
    assert!(server.log_with("x11-req:").is_empty());

    assert!(open_x11(&server).await.is_err(), "no session asked for X11");
    next_warning(&mut events, |w| {
        *w == SshWarning::UnexpectedChannelRejected("x11".into())
    })
    .await;
}

#[tokio::test]
async fn x11_channels_are_rejected_when_no_forwarder_is_attached() {
    let server = TestServer::start(password_behavior()).await;
    let client = connect_with_password(&server, server.config("alice")).await;
    let _session = open(&client, &SessionRequest::shell(PtyRequest::default())).await;
    assert!(open_x11(&server).await.is_err());
}

#[tokio::test]
async fn trusted_forwarding_without_confirmation_is_unavailable() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let forwarder = X11Forwarder::with_server(
        X11ForwardConfig {
            trusted: true,
            ..X11ForwardConfig::default()
        },
        x.local(Some(REAL)),
        &config,
    )
    .await;
    assert!(!forwarder.is_trusted());
    assert!(matches!(
        forwarder.availability(),
        Err(X11Error::TrustedNotConfirmed)
    ));
    assert!(x.setups().is_empty(), "the X server is not even contacted");

    let client = connect_forwarded(&server, config, &forwarder).await;
    let mut session = open(&client, &shell_with(&forwarder)).await;
    let (mut reader, _writer) = session.take_io().unwrap();
    let mut greeting = [0u8; 7];
    bounded(reader.read_exact(&mut greeting)).await.unwrap();
    assert_eq!(&greeting, b"welcome", "the session itself is unaffected");

    let seen = warnings(&mut events);
    assert!(
        seen.iter().any(|w| matches!(
            w,
            SshWarning::X11ForwardingUnavailable(reason) if reason.contains("confirmation")
        )),
        "{seen:?}"
    );
    assert!(!seen.contains(&SshWarning::X11TrustedForwardingEnabled));
    assert!(server.log_with("x11-req:").is_empty());
    assert!(open_x11(&server).await.is_err());
}

/// Answers the trusted X11 question from a script and records what it was asked. `Some(answer)`
/// replies, `None` never does; an exhausted script refuses.
struct X11Prompter {
    script: Mutex<VecDeque<Option<bool>>>,
    seen: Mutex<Vec<TrustedX11Request>>,
}

impl X11Prompter {
    fn new(script: Vec<Option<bool>>) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(script.into()),
            seen: Mutex::default(),
        })
    }

    fn asked(&self) -> Vec<TrustedX11Request> {
        self.seen.lock().unwrap().clone()
    }
}

impl AuthPrompter for X11Prompter {
    fn prompt<'a>(&'a self, _request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        Box::pin(async { PromptResponse::Unavailable })
    }

    fn confirm_trusted_x11<'a>(&'a self, request: &'a TrustedX11Request) -> BoxFuture<'a, bool> {
        self.seen.lock().unwrap().push(request.clone());
        let next = self.script.lock().unwrap().pop_front();
        Box::pin(async move {
            match next {
                Some(Some(answer)) => answer,
                Some(None) => std::future::pending().await,
                None => false,
            }
        })
    }
}

/// A trusted but unconfirmed forwarder that asks `prompter` before every `x11-req`.
async fn asking_forwarder(
    x: &FakeXServer,
    config: &SshConnectConfig,
    prompter: &Arc<X11Prompter>,
) -> X11Forwarder {
    let prompt = TrustedPrompt::new(prompter.clone(), "dest.example", 2222)
        .with_timeout(Duration::from_millis(300));
    X11Forwarder::with_server(
        X11ForwardConfig {
            trusted: true,
            ..X11ForwardConfig::default()
        },
        x.local(Some(REAL)),
        config,
    )
    .await
    .with_trusted_prompt(prompt)
}

#[tokio::test]
async fn trusted_forwarding_waits_for_the_users_allow_before_the_x11_req() {
    let x = FakeXServer::start_tcp(false, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let prompter = X11Prompter::new(vec![Some(true)]);
    let forwarder = asking_forwarder(&x, &config, &prompter).await;
    assert!(
        !forwarder.is_trusted(),
        "nothing is trusted before the answer"
    );
    assert!(prompter.asked().is_empty());

    let client = connect_forwarded(&server, config, &forwarder).await;
    assert!(server.log_with("x11-req:").is_empty(), "nothing asked yet");
    let _session = open(&client, &shell_with(&forwarder)).await;

    let asked = prompter.asked();
    assert_eq!(
        asked,
        [TrustedX11Request {
            host: "dest.example".into(),
            port: 2222,
            warning: X11ForwardConfig::TRUSTED_WARNING,
        }]
    );
    assert!(forwarder.is_trusted());
    assert_eq!(server.log_with("x11-req:").len(), 1);
    assert!(warnings(&mut events).contains(&SshWarning::X11TrustedForwardingEnabled));
    assert!(
        x.state.lock().unwrap().generates.is_empty(),
        "no untrusted authorization"
    );

    let mut remote = open_x11(&server).await.expect("x11 accepted").into_stream();
    remote
        .write_all(&setup_with(&requested_cookie(&server)))
        .await
        .unwrap();
    let mut answer = [0u8; 8];
    bounded(remote.read_exact(&mut answer)).await.unwrap();
    assert_eq!(
        x.setups().last().unwrap(),
        &(MIT_MAGIC_COOKIE.to_vec(), REAL.to_vec()),
        "relayed with the user's own cookie"
    );
}

#[tokio::test]
async fn refusing_or_ignoring_the_trusted_question_runs_without_x11_not_untrusted() {
    for answer in [Some(false), None] {
        let x = FakeXServer::start_tcp(true, Some(REAL)).await;
        let server = TestServer::start(password_behavior()).await;
        let config = server.config("alice");
        let mut events = config.events.subscribe();
        let prompter = X11Prompter::new(vec![answer]);
        let forwarder = asking_forwarder(&x, &config, &prompter).await;

        let client = connect_forwarded(&server, config, &forwarder).await;
        let mut session = open(&client, &shell_with(&forwarder)).await;
        let (mut reader, _writer) = session.take_io().unwrap();
        let mut greeting = [0u8; 7];
        bounded(reader.read_exact(&mut greeting)).await.unwrap();
        assert_eq!(&greeting, b"welcome", "the session itself is unaffected");

        assert_eq!(prompter.asked().len(), 1, "{answer:?}");
        let seen = warnings(&mut events);
        assert!(
            seen.contains(&SshWarning::X11TrustedNotAllowed),
            "{answer:?}: {seen:?}"
        );
        assert!(!seen.contains(&SshWarning::X11TrustedForwardingEnabled));
        assert!(server.log_with("x11-req:").is_empty(), "{answer:?}");
        assert!(open_x11(&server).await.is_err(), "{answer:?}");
        assert!(!forwarder.is_trusted());
        assert!(x.setups().is_empty(), "the X server is never contacted");
        assert!(
            x.state.lock().unwrap().generates.is_empty(),
            "no untrusted fallback"
        );
    }
}

#[tokio::test]
async fn every_connection_asks_again_and_a_later_refusal_stops_forwarding() {
    let x = FakeXServer::start_tcp(false, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let first_config = server.config("alice");
    // A forwarder reports on the event stream of the config it was built with.
    let mut events = first_config.events.subscribe();
    let prompter = X11Prompter::new(vec![Some(true), Some(false)]);
    let forwarder = asking_forwarder(&x, &first_config, &prompter).await;

    let first = connect_forwarded(&server, first_config, &forwarder).await;
    let session = open(&first, &shell_with(&forwarder)).await;
    assert_eq!(server.log_with("x11-req:").len(), 1);
    drop(session);
    let _ = first.disconnect().await;

    let second_config = server.config("alice");
    let second = connect_forwarded(&server, second_config, &forwarder).await;
    let _session = open(&second, &shell_with(&forwarder)).await;

    assert_eq!(
        prompter.asked().len(),
        2,
        "the first allow is not remembered"
    );
    assert_eq!(
        server.log_with("x11-req:").len(),
        1,
        "no x11-req after the refusal"
    );
    assert!(warnings(&mut events).contains(&SshWarning::X11TrustedNotAllowed));
}

#[tokio::test]
async fn untrusted_forwarding_never_asks_the_trusted_question() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let prompter = X11Prompter::new(vec![Some(true)]);
    let prompt = TrustedPrompt::new(prompter.clone(), "dest.example", 22);
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config)
            .await
            .with_trusted_prompt(prompt);
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;

    assert!(prompter.asked().is_empty());
    assert!(!forwarder.is_trusted());
    assert_eq!(x.state.lock().unwrap().generates, [1], "untrusted");
    assert_eq!(server.log_with("x11-req:").len(), 1);
}

#[tokio::test]
async fn untrusted_forwarding_needs_the_security_extension_and_never_downgrades() {
    let x = FakeXServer::start_tcp(false, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    assert!(matches!(
        forwarder.availability(),
        Err(X11Error::UntrustedUnsupported)
    ));
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;
    assert!(warnings(&mut events).iter().any(|w| matches!(
        w,
        SshWarning::X11ForwardingUnavailable(reason) if reason.contains("SECURITY")
    )));
    assert!(server.log_with("x11-req:").is_empty());
    assert!(open_x11(&server).await.is_err());
}

#[tokio::test]
async fn a_server_refusing_x11_req_warns_and_leaves_the_session_working() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(Behavior {
        refuse_x11: true,
        ..password_behavior()
    })
    .await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    let client = connect_forwarded(&server, config, &forwarder).await;
    let mut session = open(&client, &shell_with(&forwarder)).await;
    let (mut reader, _writer) = session.take_io().unwrap();
    let mut greeting = [0u8; 7];
    bounded(reader.read_exact(&mut greeting)).await.unwrap();
    assert!(warnings(&mut events).contains(&SshWarning::X11ForwardingRefused));
    assert!(open_x11(&server).await.is_err(), "nothing was granted");
}

// ---------------------------------------------------------------------------------------
// Local server discovery failures
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn a_missing_display_is_a_clear_warning_not_a_failed_session() {
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let forwarder = X11Forwarder::new(
        X11ForwardConfig::default(),
        X11Environment::default(),
        &config,
    )
    .await;
    let Err(X11Error::NoLocalServer(_)) = forwarder.availability() else {
        panic!("expected NoLocalServer");
    };
    let client = connect_forwarded(&server, config, &forwarder).await;
    let mut session = open(&client, &shell_with(&forwarder)).await;
    let (mut reader, _writer) = session.take_io().unwrap();
    let mut greeting = [0u8; 7];
    bounded(reader.read_exact(&mut greeting)).await.unwrap();
    let seen = warnings(&mut events);
    assert!(
        seen.iter().any(|w| matches!(
            w,
            SshWarning::X11ForwardingUnavailable(reason) if reason.starts_with("no local X server")
        )),
        "{seen:?}"
    );
    assert!(open_x11(&server).await.is_err());
}

#[tokio::test]
async fn an_unreachable_x_server_fails_setup_before_any_channel_is_accepted() {
    // A port that was just free and has no listener.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let local = LocalX11Server::new(
        X11Endpoint::Tcp {
            host: "127.0.0.1".into(),
            port,
        },
        None,
    );
    let forwarder = X11Forwarder::with_server(X11ForwardConfig::default(), local, &config).await;
    let Err(err @ X11Error::LocalServerUnreachable { .. }) = forwarder.availability() else {
        panic!("expected LocalServerUnreachable");
    };
    assert!(err.to_string().contains(&port.to_string()), "{err}");

    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;
    assert!(warnings(&mut events).iter().any(|w| matches!(
        w,
        SshWarning::X11ForwardingUnavailable(reason) if reason.contains("unreachable")
    )));
    assert!(server.log_with("x11-req:").is_empty());
    assert!(open_x11(&server).await.is_err());
}

#[tokio::test]
async fn a_server_that_rejects_the_cookie_is_reported_at_setup() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let config = TestServer::start(password_behavior()).await.config("alice");
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some([9; 16])), &config)
            .await;
    let Err(X11Error::LocalServerRefused(reason)) = forwarder.availability() else {
        panic!("expected LocalServerRefused");
    };
    assert_eq!(reason, "denied");
}

// ---------------------------------------------------------------------------------------
// Teardown
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn closing_the_forwarder_closes_relays_revokes_the_cookie_and_stops_accepting() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let probe = config.probe.clone();
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    let client = connect_forwarded(&server, config, &forwarder).await;
    let session = open(&client, &shell_with(&forwarder)).await;
    let fake = requested_cookie(&server);

    let mut remotes = Vec::new();
    for _ in 0..3 {
        let mut remote = open_x11(&server).await.expect("accepted").into_stream();
        remote.write_all(&setup_with(&fake)).await.unwrap();
        let mut answer = [0u8; 8];
        bounded(remote.read_exact(&mut answer)).await.unwrap();
        remotes.push(remote);
    }
    assert_eq!(forwarder.active_channels(), 3);

    bounded(forwarder.close()).await;
    assert_eq!(forwarder.active_channels(), 0);
    for remote in &mut remotes {
        assert!(closes_without_data(remote).await, "relayed channel closed");
    }
    wait_until(|| x.revoked() == [AUTHORIZATION_ID]).await;
    assert!(
        open_x11(&server).await.is_err(),
        "closed forwarders accept nothing"
    );
    bounded(forwarder.close()).await;

    drop(session);
    bounded(client.disconnect()).await.unwrap();
    drop(client);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn ending_the_ssh_session_tears_everything_down() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let probe = config.probe.clone();
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    let client = connect_forwarded(&server, config, &forwarder).await;
    let session = open(&client, &shell_with(&forwarder)).await;
    let fake = requested_cookie(&server);

    let mut remote = open_x11(&server).await.expect("accepted").into_stream();
    remote.write_all(&setup_with(&fake)).await.unwrap();
    let mut answer = [0u8; 8];
    bounded(remote.read_exact(&mut answer)).await.unwrap();
    assert_eq!(forwarder.active_channels(), 1);

    drop(session);
    bounded(client.disconnect()).await.unwrap();
    drop(client);
    wait_idle(&probe).await;
    assert_eq!(forwarder.active_channels(), 0);
    wait_until(|| x.revoked() == [AUTHORIZATION_ID]).await;
}

#[tokio::test]
async fn a_reconnect_with_the_same_forwarder_starts_fresh_cookies_and_a_new_authorization() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;

    let first = connect_forwarded(&server, config.clone(), &forwarder).await;
    let session = open(&first, &shell_with(&forwarder)).await;
    let old_fake = requested_cookie(&server);
    drop(session);
    bounded(first.disconnect()).await.unwrap();
    drop(first);
    wait_until(|| x.revoked() == [AUTHORIZATION_ID]).await;
    wait_until(|| forwarder.active_channels() == 0).await;

    let second = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&second, &shell_with(&forwarder)).await;
    let cookies = requested_cookies(&server);
    assert_eq!(cookies.len(), 2);
    assert_ne!(
        cookies[0], cookies[1],
        "each connection gets its own fake cookie"
    );
    assert_eq!(
        x.state.lock().unwrap().generates,
        [1, 1],
        "and its own authorization"
    );

    let mut stale = open_x11(&server).await.expect("accepted").into_stream();
    stale.write_all(&setup_with(&old_fake)).await.unwrap();
    assert!(
        closes_without_data(&mut stale).await,
        "the old fake cookie is dead"
    );

    let mut remote = open_x11(&server).await.expect("accepted").into_stream();
    remote.write_all(&setup_with(&cookies[1])).await.unwrap();
    let mut answer = [0u8; 8];
    bounded(remote.read_exact(&mut answer)).await.unwrap();
    assert_eq!(answer[0], 1);
    assert_eq!(
        x.setups().last().unwrap(),
        &(MIT_MAGIC_COOKIE.to_vec(), generated_cookie(1).to_vec()),
        "the second authorization is the one in use"
    );
}

/// Manual check against a real X server (run with `--ignored`): needs `DISPLAY` (and
/// `XAUTHORITY`) pointing at a server with the SECURITY extension, for example
/// `xvfb-run -s "-screen 0 640x480x24 +extension SECURITY" cargo test -p transitus-ssh --test
/// x11 -- --ignored`. Verifies our SECURITY requests and cookie substitution against a real
/// implementation rather than the fake.
#[tokio::test]
#[ignore = "needs a real X server"]
async fn real_x_server_untrusted_relay() {
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let forwarder = X11Forwarder::new(
        X11ForwardConfig::default(),
        X11Environment::from_process(),
        &config,
    )
    .await;
    forwarder.availability().expect("real X server available");
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;
    let fake = requested_cookie(&server);

    let mut remote = open_x11(&server).await.expect("accepted").into_stream();
    remote.write_all(&setup_with(&fake)).await.unwrap();
    let mut head = [0u8; 8];
    bounded(remote.read_exact(&mut head)).await.unwrap();
    assert_eq!(
        head[0], 1,
        "the real X server accepted the untrusted cookie"
    );
    forwarder.close().await;
}

#[tokio::test]
async fn an_abruptly_killed_server_releases_all_x11_resources() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let probe = config.probe.clone();
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    let client = connect_forwarded(&server, config, &forwarder).await;
    let session = open(&client, &shell_with(&forwarder)).await;
    let fake = requested_cookie(&server);
    let mut remote = open_x11(&server).await.expect("accepted").into_stream();
    remote.write_all(&setup_with(&fake)).await.unwrap();
    let mut answer = [0u8; 8];
    bounded(remote.read_exact(&mut answer)).await.unwrap();

    server.kill();
    bounded(client.closed()).await;
    drop(session);
    drop(client);
    wait_idle(&probe).await;
    assert_eq!(forwarder.active_channels(), 0);
    wait_until(|| x.revoked() == [AUTHORIZATION_ID]).await;
}

// ---------------------------------------------------------------------------------------
// Composition with port forwarding (5-5)
// ---------------------------------------------------------------------------------------

/// The session-level `ForwardRouter` owns `forwarded-tcpip` and hands `x11` channels to the
/// attached forwarder: both kinds work on one connection, and neither serves the other's
/// channels.
#[tokio::test]
async fn x11_and_a_remote_forward_work_on_the_same_session() {
    let x = FakeXServer::start_tcp(true, Some(REAL)).await;
    let server = TestServer::start(Behavior {
        forwarding: true,
        ..password_behavior()
    })
    .await;
    let config = server.config("alice");
    let forwarder =
        X11Forwarder::with_server(X11ForwardConfig::default(), x.local(Some(REAL)), &config).await;
    let client = connect_forwarded(&server, config, &forwarder).await;
    let _session = open(&client, &shell_with(&forwarder)).await;
    let fake = requested_cookie(&server);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = listener.local_addr().unwrap().port();
    let service = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4];
        tcp.read_exact(&mut request).await.unwrap();
        tcp.write_all(b"pong").await.unwrap();
        request
    });
    let manager = ForwardManager::new(&client).expect("manager");
    let active = bounded(manager.add(ForwardKind::remote(0, "127.0.0.1", local_port)))
        .await
        .expect("remote forward");
    let port = active.remote_port().expect("server-chosen port");

    // The X11 channel reaches the forwarder through the router's fallback.
    let mut remote_x = open_x11(&server).await.expect("x11 accepted").into_stream();
    remote_x.write_all(&setup_with(&fake)).await.unwrap();
    let mut answer = [0u8; 8];
    bounded(remote_x.read_exact(&mut answer)).await.unwrap();
    assert_eq!(answer[0], 1, "the local server accepted the relayed setup");
    remote_x.write_all(b"hello x").await.unwrap();
    let mut echoed = [0u8; 7];
    bounded(remote_x.read_exact(&mut echoed)).await.unwrap();
    assert_eq!(&echoed, b"hello x");
    assert_eq!(forwarder.active_channels(), 1);

    // The forwarded-tcpip channel reaches the remote forward's local target.
    let mut remote_tcp = bounded(server.last_handle().channel_open_forwarded_tcpip(
        "localhost",
        u32::from(port),
        "203.0.113.5",
        4242,
    ))
    .await
    .expect("the requested forward's channel is accepted")
    .into_stream();
    remote_tcp.write_all(b"ping").await.unwrap();
    let mut pong = [0u8; 4];
    bounded(remote_tcp.read_exact(&mut pong)).await.unwrap();
    assert_eq!(&pong, b"pong");
    assert_eq!(bounded(service).await.unwrap(), *b"ping");

    // A forwarded-tcpip channel nobody asked for is still refused, and it never reached X11.
    assert!(
        bounded(server.last_handle().channel_open_forwarded_tcpip(
            "localhost",
            u32::from(port) + 1,
            "203.0.113.5",
            4243,
        ))
        .await
        .is_err()
    );
    assert_eq!(forwarder.active_channels(), 1, "X11 relays are unaffected");
}
