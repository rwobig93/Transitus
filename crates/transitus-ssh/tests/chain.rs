//! Jump-host and proxy chaining (5-4) against nested in-process russh servers and fake
//! HTTP CONNECT / SOCKS5 proxies: end-to-end data through three SSH servers, cycle rejection
//! before any connection, independent per-hop host key checks and credentials, proxy
//! authentication success/failure without hangs, mixed hop types, teardown to zero live
//! resources, and hops shared by the tunnels of a `ChainSession` (one login per hop,
//! reconnect after a hop closed or went silent).

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use transitus_core::model::{
    CredentialRef, FolderId, ProtocolConfig, ProxyRef, Session, SessionId, SocksVersion,
    SshAuthMethod, SshSessionConfig, TerminalSettings,
};
use transitus_core::settings::{ProxyConfig, ProxyKind, ProxyMode};
use transitus_ssh::BoxFuture;
use transitus_ssh::client::SshConnectConfig;
use transitus_ssh::credentials::CredentialError;
use transitus_ssh::error::SshError;
use transitus_ssh::jump::{
    ChainConnector, ChainEnvironment, ChainError, HopFailure, HopSetupError, JumpHop, ProxyChain,
    ProxyHop, ResolveOptions, SshHop, SshHopSetup,
};
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::proxy::{ProxyCredentials, ProxyError, ProxyProtocol};
use transitus_ssh::pty::SessionRequest;
use transitus_ssh::resources::Resource;
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};

// ---------------------------------------------------------------------------------------
// Environment and fixtures
// ---------------------------------------------------------------------------------------

struct HopAuth {
    password: &'static str,
    verifier: Arc<dyn HostKeyVerifier>,
}

/// Per-hop settings keyed by port (every fixture listens on 127.0.0.1). Records each request
/// so tests can check the connector asked once per hop, in dial order.
#[derive(Default)]
struct TestEnv {
    ssh: Mutex<HashMap<u16, HopAuth>>,
    proxy_vault: Option<Arc<MemoryCredentials>>,
    calls: Mutex<Vec<String>>,
}

impl TestEnv {
    fn with_server(self, server: &TestServer, password: &'static str) -> Self {
        self.with_verifier(server, password, server.verifier())
    }

    fn with_verifier(
        self,
        server: &TestServer,
        password: &'static str,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> Self {
        self.ssh
            .lock()
            .unwrap()
            .insert(server.addr.port(), HopAuth { password, verifier });
        self
    }

    fn with_proxy_vault(mut self, vault: Arc<MemoryCredentials>) -> Self {
        self.proxy_vault = Some(vault);
        self
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

/// An SSH setup whose registry holds only `password` and whose verifier pins one host key.
fn setup(
    host: &str,
    port: u16,
    password: &'static str,
    verifier: Arc<dyn HostKeyVerifier>,
) -> SshHopSetup {
    let mut config = SshConnectConfig::new(host, port, "alice");
    config.connect_timeout = Duration::from_secs(10);
    config.channel_request_timeout = Duration::from_secs(10);
    SshHopSetup::new(
        config,
        verifier,
        password_registry(password),
        Arc::new(NoPrompter),
    )
}

fn target_setup(server: &TestServer, password: &'static str) -> SshHopSetup {
    setup("127.0.0.1", server.addr.port(), password, server.verifier())
}

impl ChainEnvironment for TestEnv {
    fn ssh_hop<'a>(&'a self, hop: &'a SshHop) -> BoxFuture<'a, Result<SshHopSetup, HopSetupError>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("ssh:{}", hop.label()));
        let result = self
            .ssh
            .lock()
            .unwrap()
            .get(&hop.port)
            .map(|auth| setup(&hop.host, hop.port, auth.password, auth.verifier.clone()))
            .ok_or_else(|| HopSetupError(format!("no settings for {}", hop.label())));
        Box::pin(async move { result })
    }

    fn proxy_credentials<'a>(
        &'a self,
        hop: &'a ProxyHop,
    ) -> BoxFuture<'a, Result<Option<ProxyCredentials>, CredentialError>> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("proxy:{}", hop.label()));
        Box::pin(async move {
            let (Some(credential), Some(vault)) = (hop.credential, &self.proxy_vault) else {
                return Ok(None);
            };
            // The model has no proxy username; fixtures use `proxyuser` unless the hop says.
            let username = hop.username.clone().unwrap_or_else(|| "proxyuser".into());
            ProxyCredentials::from_vault(vault.as_ref(), credential, username)
                .await
                .map(Some)
        })
    }
}

fn ssh_session(name: &str, port: u16, proxy: Option<ProxyRef>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(port),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: Some(CredentialRef::random().into()),
            proxy: proxy.map(Into::into),
            transfer_mode: Some(transitus_core::model::TransferMode::default()),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

fn store(sessions: &[&Session]) -> HashMap<SessionId, Session> {
    sessions
        .iter()
        .map(|session| (session.id, (*session).clone()))
        .collect()
}

fn server_with_password(password: &str) -> Behavior {
    Behavior {
        password: Some(password.into()),
        ..password_behavior()
    }
}

async fn exec_output(client: &transitus_ssh::client::SshClient, command: &str) -> String {
    let mut session = bounded(client.open_session(&SessionRequest::exec(command)))
        .await
        .expect("exec session");
    let (mut reader, _writer) = session.take_io().unwrap();
    let mut output = String::new();
    bounded(reader.read_to_string(&mut output)).await.unwrap();
    output
}

/// A consumer that only knows `AsyncRead + AsyncWrite` - the shape RDP/VNC/telnet code sees.
async fn echo_roundtrip<S>(stream: &mut S, payload: &[u8]) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    echoed
}

/// TCP echo server counting accepted and finished connections.
struct EchoServer {
    addr: SocketAddr,
    finished: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl EchoServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let finished = Arc::new(AtomicUsize::new(0));
        let counter = finished.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let counter = counter.clone();
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    counter.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            addr,
            finished,
            task,
        }
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type ProxyLog = Arc<Mutex<Vec<String>>>;

/// HTTP CONNECT proxy. With `expected` (`user:password`), requires matching Basic auth and
/// answers anything else with 407 while keeping the connection open.
struct FakeHttpProxy {
    addr: SocketAddr,
    log: ProxyLog,
    task: tokio::task::JoinHandle<()>,
}

impl FakeHttpProxy {
    async fn start(expected: Option<&'static str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = ProxyLog::default();
        let conn_log = log.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(http_proxy_connection(socket, expected, conn_log.clone()));
            }
        });
        Self { addr, log, task }
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for FakeHttpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn http_proxy_connection(mut client: TcpStream, expected: Option<&str>, log: ProxyLog) {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 8192 || !matches!(client.read(&mut byte).await, Ok(1)) {
            return;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let target = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("CONNECT "))
        .and_then(|line| line.strip_suffix(" HTTP/1.1"))
        .unwrap_or_default()
        .to_owned();
    let auth = text
        .lines()
        .find_map(|line| line.strip_prefix("Proxy-Authorization: "))
        .map(str::to_owned);
    log.lock()
        .unwrap()
        .push(format!("CONNECT {target} auth={}", auth.is_some()));
    let authorized = expected.is_none_or(|expected| {
        auth.as_deref()
            == Some(&format!(
                "Basic {}",
                Base64::encode_string(expected.as_bytes())
            ))
    });
    if !authorized {
        let _ = client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"fixture\"\r\n\
                  Content-Length: 0\r\n\r\n",
            )
            .await;
        // Hold the connection open until the client goes away: it must not wait for EOF.
        let _ = client.read(&mut byte).await;
        return;
    }
    let Ok(mut upstream) = TcpStream::connect(target.as_str()).await else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };
    // Send the target's first bytes (the SSH banner) in the same write as the 200, as a real
    // proxy may, so the client must replay bytes read past the response head.
    let mut first = vec![0u8; 256];
    let read = tokio::time::timeout(Duration::from_millis(200), upstream.read(&mut first))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    let mut response = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
    response.extend_from_slice(&first[..read]);
    if client.write_all(&response).await.is_ok() {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    }
}

/// SOCKS5 proxy requiring username/password `expected`.
struct FakeSocks5Proxy {
    addr: SocketAddr,
    log: ProxyLog,
    task: tokio::task::JoinHandle<()>,
}

impl FakeSocks5Proxy {
    async fn start(expected: (&'static str, &'static str)) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = ProxyLog::default();
        let conn_log = log.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let log = conn_log.clone();
                tokio::spawn(async move {
                    let _ = socks5_connection(socket, expected, log).await;
                });
            }
        });
        Self { addr, log, task }
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for FakeSocks5Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_vec(stream: &mut TcpStream, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn socks5_connection(
    mut client: TcpStream,
    (user, password): (&str, &str),
    log: ProxyLog,
) -> std::io::Result<()> {
    let header = read_vec(&mut client, 2).await?;
    let methods = read_vec(&mut client, usize::from(header[1])).await?;
    if !methods.contains(&2) {
        client.write_all(&[5, 0xFF]).await?;
        return Ok(());
    }
    client.write_all(&[5, 2]).await?;
    let version_and_len = read_vec(&mut client, 2).await?;
    let got_user = read_vec(&mut client, usize::from(version_and_len[1])).await?;
    let password_len = read_vec(&mut client, 1).await?;
    let got_password = read_vec(&mut client, usize::from(password_len[0])).await?;
    if got_user != user.as_bytes() || got_password != password.as_bytes() {
        client.write_all(&[1, 1]).await?;
        return Ok(());
    }
    client.write_all(&[1, 0]).await?;
    let request = read_vec(&mut client, 4).await?;
    let host = match request[3] {
        1 => {
            let octets = read_vec(&mut client, 4).await?;
            format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
        }
        3 => {
            let len = read_vec(&mut client, 1).await?;
            String::from_utf8_lossy(&read_vec(&mut client, usize::from(len[0])).await?).into_owned()
        }
        _ => return Ok(()),
    };
    let port = read_vec(&mut client, 2).await?;
    let port = u16::from_be_bytes([port[0], port[1]]);
    log.lock()
        .unwrap()
        .push(format!("CONNECT {host}:{port} user={user}"));
    let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

/// SOCKS4/4a proxy: logs each CONNECT with the user id it received.
struct FakeSocks4Proxy {
    addr: SocketAddr,
    log: ProxyLog,
    task: tokio::task::JoinHandle<()>,
}

impl FakeSocks4Proxy {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = ProxyLog::default();
        let conn_log = log.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let log = conn_log.clone();
                tokio::spawn(async move {
                    let _ = socks4_connection(socket, log).await;
                });
            }
        });
        Self { addr, log, task }
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for FakeSocks4Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_until_nul(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    loop {
        let byte = read_vec(stream, 1).await?[0];
        if byte == 0 {
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.push(byte);
    }
}

async fn socks4_connection(mut client: TcpStream, log: ProxyLog) -> std::io::Result<()> {
    let head = read_vec(&mut client, 8).await?;
    if head[0] != 4 || head[1] != 1 {
        return Ok(());
    }
    let port = u16::from_be_bytes([head[2], head[3]]);
    let user = read_until_nul(&mut client).await?;
    let socks4a = head[4..7] == [0, 0, 0] && head[7] != 0;
    let host = if socks4a {
        read_until_nul(&mut client).await?
    } else {
        format!("{}.{}.{}.{}", head[4], head[5], head[6], head[7])
    };
    let version = if socks4a { "4a" } else { "4" };
    log.lock()
        .unwrap()
        .push(format!("CONNECT{version} {host}:{port} user={user}"));
    let mut upstream = TcpStream::connect((host.as_str(), port)).await?;
    client.write_all(&[0, 0x5A, 0, 0, 0, 0, 0, 0]).await?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn three_hop_chain_delivers_data_end_to_end() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let b = TestServer::start(server_with_password("bravo")).await;
    let c = TestServer::start(server_with_password("charlie")).await;
    let session_a = ssh_session("A", a.addr.port(), None);
    let session_b = ssh_session("B", b.addr.port(), Some(ProxyRef::Session(session_a.id)));
    let session_c = ssh_session("C", c.addr.port(), Some(ProxyRef::Session(session_b.id)));
    let sessions = store(&[&session_a, &session_b, &session_c]);

    // Every hop has its own password and pinned host key: handing any hop another hop's
    // registry or verifier would fail the chain.
    let env = Arc::new(
        TestEnv::default()
            .with_server(&a, "alpha")
            .with_server(&b, "bravo"),
    );
    let connector = ChainConnector::new(env.clone());
    let probe = connector.probe();
    let chain = ProxyChain::resolve(session_c.id, &sessions).unwrap();
    assert_eq!(chain.describe(), "A -> B -> C");

    let client = bounded(connector.open_ssh(&chain, target_setup(&c, "charlie")))
        .await
        .expect("chain connects");
    assert_eq!(
        exec_output(&client, "echo through-the-chain").await,
        "through-the-chain\n"
    );

    assert_eq!(
        env.calls(),
        ["ssh:A", "ssh:B"],
        "one setup per hop, in dial order"
    );
    assert_eq!(
        a.log_with("direct-tcpip"),
        [format!("direct-tcpip:127.0.0.1:{}", b.addr.port())]
    );
    assert_eq!(
        b.log_with("direct-tcpip"),
        [format!("direct-tcpip:127.0.0.1:{}", c.addr.port())]
    );
    assert!(c.log_with("direct-tcpip").is_empty());
    assert!(c.log().contains(&"exec:echo through-the-chain".to_owned()));
    for server in [&a, &b, &c] {
        assert_eq!(server.log_with("auth:password").len(), 1);
        assert!(server.log_with("channel:session").len() <= 1);
    }
    assert!(a.log_with("channel:session").is_empty() && b.log_with("channel:session").is_empty());

    // Disconnecting the target releases the tunnel, which tears down B then A.
    client.disconnect().await.unwrap();
    drop(client);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn tunnel_stream_carries_a_generic_consumer_through_three_jump_hops() {
    let servers = [
        TestServer::start(server_with_password("alpha")).await,
        TestServer::start(server_with_password("bravo")).await,
        TestServer::start(server_with_password("charlie")).await,
    ];
    let echo = EchoServer::start().await;
    let env = Arc::new(
        TestEnv::default()
            .with_server(&servers[0], "alpha")
            .with_server(&servers[1], "bravo")
            .with_server(&servers[2], "charlie"),
    );
    let connector = ChainConnector::new(env);
    let probe = connector.probe();
    let hops = servers
        .iter()
        .map(|server| JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", server.addr.port())))
        .collect();
    let chain = ProxyChain::new(hops, "127.0.0.1", echo.addr.port()).unwrap();

    let mut tunnel = bounded(connector.open(&chain)).await.expect("tunnel");
    assert_eq!(tunnel.hop_count(), 3);
    assert_eq!(
        (tunnel.target_host(), tunnel.target_port()),
        ("127.0.0.1", echo.addr.port())
    );
    let payload: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
    assert_eq!(
        bounded(echo_roundtrip(&mut tunnel, &payload)).await,
        payload
    );

    // close() waits for every hop to finish closing, last hop first.
    bounded(tunnel.close()).await;
    assert!(probe.is_idle(), "{probe:?}");
    bounded(async {
        while echo.finished.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn cycle_is_rejected_before_any_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = accepted.clone();
    let accept_task = tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    let mut session_a = ssh_session("A", port, None);
    let session_b = ssh_session("B", port, Some(ProxyRef::Session(session_a.id)));
    if let ProtocolConfig::Ssh(ssh) = &mut session_a.protocol {
        ssh.proxy = Some(ProxyRef::Session(session_b.id).into());
    }
    let sessions = store(&[&session_a, &session_b]);
    let env = Arc::new(TestEnv::default());
    let connector = ChainConnector::new(env.clone());

    let err = bounded(connector.open_session(session_a.id, &sessions, &ResolveOptions::default()))
        .await
        .unwrap_err();
    assert!(matches!(err, ChainError::Cycle { .. }), "{err}");
    assert_eq!(err.to_string(), "cycle detected: A -> B -> A");

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "no connection attempted"
    );
    assert!(env.calls().is_empty(), "no hop was prepared");
    assert!(connector.probe().is_idle());
    accept_task.abort();
}

#[tokio::test]
async fn changed_host_key_at_the_middle_hop_blocks_the_chain() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let b = TestServer::start(server_with_password("bravo")).await;
    let c = TestServer::start(server_with_password("charlie")).await;
    // Hop 2's pinned key no longer matches the server's (a changed host key); hops 1 and 3
    // are pinned correctly.
    let stale = Arc::new(PinnedHostKeys::new([ed25519_key().public_key().clone()]));
    let env = Arc::new(
        TestEnv::default()
            .with_server(&a, "alpha")
            .with_verifier(&b, "bravo", stale),
    );
    let connector = ChainConnector::new(env.clone());
    let probe = connector.probe();
    let chain = ProxyChain::new(
        vec![
            JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", a.addr.port())),
            JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", b.addr.port())),
        ],
        "127.0.0.1",
        c.addr.port(),
    )
    .unwrap();

    let err = bounded(connector.open_ssh(&chain, target_setup(&c, "charlie")))
        .await
        .unwrap_err();
    assert_eq!(err.hop_index(), Some(1), "{err}");
    assert!(
        matches!(
            err.hop_failure(),
            Some(HopFailure::Ssh(SshError::HostKeyRejected(_)))
        ),
        "{err}"
    );
    assert!(err.to_string().starts_with("hop 2 (127.0.0.1:"), "{err}");
    assert_eq!(a.log_with("auth:password").len(), 1);
    assert!(
        b.log_with("auth:").is_empty(),
        "no credentials sent to hop 2"
    );
    assert!(c.log().is_empty(), "hop 3 never contacted");
    assert_eq!(env.calls().len(), 2);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn http_proxy_with_vault_credentials_reaches_the_target() {
    let c = TestServer::start(server_with_password("charlie")).await;
    let proxy = FakeHttpProxy::start(Some("proxyuser:s3cret")).await;
    let (vault, credential) = MemoryCredentials::password("s3cret");
    let target = ssh_session(
        "C",
        c.addr.port(),
        Some(ProxyRef::http(
            "127.0.0.1",
            proxy.addr.port(),
            Some(credential),
        )),
    );
    let chain = ProxyChain::resolve(target.id, &store(&[&target])).unwrap();
    let env = Arc::new(TestEnv::default().with_proxy_vault(vault));
    let connector = ChainConnector::new(env.clone());
    let probe = connector.probe();

    let client = bounded(connector.open_ssh(&chain, target_setup(&c, "charlie")))
        .await
        .expect("connect through the proxy");
    assert_eq!(exec_output(&client, "echo via-http").await, "via-http\n");
    assert_eq!(
        proxy.log(),
        [format!("CONNECT 127.0.0.1:{} auth=true", c.addr.port())]
    );
    assert_eq!(
        env.calls(),
        [format!(
            "proxy:127.0.0.1:{} (HTTP CONNECT)",
            proxy.addr.port()
        )]
    );
    client.disconnect().await.unwrap();
    drop(client);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn http_proxy_with_wrong_or_missing_credentials_fails_without_hanging() {
    let c = TestServer::start(server_with_password("charlie")).await;
    let proxy = FakeHttpProxy::start(Some("proxyuser:s3cret")).await;
    let (vault, wrong) = MemoryCredentials::password("not-the-password");
    let env = Arc::new(TestEnv::default().with_proxy_vault(vault));
    // The default 20s connect timeout: a hang would far exceed the bound asserted below.
    let connector = ChainConnector::new(env);
    let probe = connector.probe();

    for (credential, rejected) in [(Some(wrong), true), (None, false)] {
        let mut hop = ProxyHop::new(ProxyProtocol::HttpConnect, "127.0.0.1", proxy.addr.port());
        hop.credential = credential;
        let chain = ProxyChain::new(vec![JumpHop::Proxy(hop)], "127.0.0.1", c.addr.port()).unwrap();
        let started = Instant::now();
        let err = bounded(connector.open_ssh(&chain, target_setup(&c, "charlie")))
            .await
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "failed promptly"
        );
        assert_eq!(err.hop_index(), Some(0), "{err}");
        match (err.hop_failure(), rejected) {
            (Some(HopFailure::Proxy(ProxyError::AuthRejected { schemes })), true)
            | (Some(HopFailure::Proxy(ProxyError::AuthRequired { schemes })), false) => {
                assert_eq!(schemes, &["Basic"]);
            }
            _ => panic!("unexpected error: {err}"),
        }
        assert!(!err.to_string().contains("not-the-password"));
    }
    assert!(c.log().is_empty(), "the target was never reached");
    wait_idle(&probe).await;
}

#[tokio::test]
async fn mixed_chain_runs_an_ssh_hop_then_a_socks5_proxy() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let c = TestServer::start(server_with_password("charlie")).await;
    let socks = FakeSocks5Proxy::start(("sockuser", "sockpass")).await;
    let (vault, credential) = MemoryCredentials::password("sockpass");
    let env = Arc::new(
        TestEnv::default()
            .with_server(&a, "alpha")
            .with_proxy_vault(vault),
    );
    let connector = ChainConnector::new(env.clone());
    let probe = connector.probe();
    // Configuration order: SSH hop A, then a SOCKS5 proxy reached through A, then target C.
    let chain = ProxyChain::new(
        vec![
            JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", a.addr.port())),
            JumpHop::Proxy(
                ProxyHop::new(ProxyProtocol::Socks5, "127.0.0.1", socks.addr.port())
                    .with_credential("sockuser", credential),
            ),
        ],
        "127.0.0.1",
        c.addr.port(),
    )
    .unwrap();

    let client = bounded(connector.open_ssh(&chain, target_setup(&c, "charlie")))
        .await
        .expect("mixed chain connects");
    assert_eq!(exec_output(&client, "echo mixed").await, "mixed\n");
    assert_eq!(
        a.log_with("direct-tcpip"),
        [format!("direct-tcpip:127.0.0.1:{}", socks.addr.port())]
    );
    assert_eq!(
        socks.log(),
        [format!("CONNECT 127.0.0.1:{} user=sockuser", c.addr.port())]
    );
    assert_eq!(env.calls().len(), 2);
    client.disconnect().await.unwrap();
    drop(client);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn dropping_the_tunnel_tears_down_every_hop() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let b = TestServer::start(server_with_password("bravo")).await;
    let echo = EchoServer::start().await;
    let env = Arc::new(
        TestEnv::default()
            .with_server(&a, "alpha")
            .with_server(&b, "bravo"),
    );
    let connector = ChainConnector::new(env);
    let probe = connector.probe();
    let chain = ProxyChain::new(
        vec![
            JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", a.addr.port())),
            JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", b.addr.port())),
        ],
        "127.0.0.1",
        echo.addr.port(),
    )
    .unwrap();
    let mut tunnel = bounded(connector.open(&chain)).await.unwrap();
    assert_eq!(bounded(echo_roundtrip(&mut tunnel, b"ping")).await, b"ping");

    drop(tunnel);
    wait_idle(&probe).await;
    // Each hop's server saw its direct-tcpip channel closed.
    b.wait_for_log("close").await;
    a.wait_for_log("close").await;
    bounded(async {
        while echo.finished.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn unreachable_next_hop_is_reported_and_earlier_hops_closed() {
    let a = TestServer::start(server_with_password("alpha")).await;
    // Bound but never listening, so no parallel test can be handed the port.
    let closed = ClosedPort::reserve();
    let env = Arc::new(TestEnv::default().with_server(&a, "alpha"));
    let connector = ChainConnector::new(env);
    let probe = connector.probe();
    let chain = ProxyChain::new(
        vec![JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", a.addr.port()))],
        "127.0.0.1",
        closed.port(),
    )
    .unwrap();
    let err = bounded(connector.open(&chain)).await.unwrap_err();
    assert_eq!(err.hop_index(), Some(1), "{err}");
    assert!(
        matches!(
            err.hop_failure(),
            Some(HopFailure::Ssh(SshError::Protocol(_)))
        ),
        "{err}"
    );
    // open() waits for the connected hops to close before returning the error.
    assert!(probe.is_idle(), "{probe:?}");
}

#[tokio::test]
async fn silent_proxy_times_out_instead_of_hanging() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let connector = ChainConnector::new(Arc::new(TestEnv::default()))
        .with_connect_timeout(Duration::from_millis(300));
    for protocol in [ProxyProtocol::HttpConnect, ProxyProtocol::Socks5] {
        let chain = ProxyChain::new(
            vec![JumpHop::Proxy(ProxyHop::new(protocol, "127.0.0.1", port))],
            "target.example",
            22,
        )
        .unwrap();
        let err = bounded(connector.open(&chain)).await.unwrap_err();
        assert_eq!(err.hop_index(), Some(0), "{err}");
        assert!(
            matches!(
                err.hop_failure(),
                Some(HopFailure::Proxy(ProxyError::Timeout(_)))
            ),
            "{err}"
        );
    }
    assert!(connector.probe().is_idle());
    hold.abort();
}

#[tokio::test]
async fn the_attempt_timeout_bounds_a_silent_ssh_hop_whatever_its_own_config_says() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let env = TestEnv::default();
    env.ssh.lock().unwrap().insert(
        port,
        HopAuth {
            password: "unused",
            verifier: Arc::new(PinnedHostKeys::new([])),
        },
    );
    let limit = Duration::from_millis(300);
    let connector = ChainConnector::new(Arc::new(env)).with_attempt_timeout(limit);
    let chain = ProxyChain::new(ssh_hops(&[port]), "target.example", 22).unwrap();

    let started = Instant::now();
    let err = bounded(connector.open(&chain)).await.unwrap_err();

    assert!(
        matches!(
            err.hop_failure(),
            Some(HopFailure::Ssh(SshError::Timeout { timeout, .. })) if *timeout == limit
        ),
        "{err}"
    );
    assert!(err.retryable(), "a silent hop may answer the next attempt");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "not the hop's 10 s"
    );
    hold.abort();
}

#[tokio::test]
async fn an_app_wide_socks4_proxy_sends_its_user_id_and_reaches_the_target() {
    // SOCKS4 needs an address; SOCKS4a hands the proxy a host name to resolve.
    for (version, tag, host) in [
        (SocksVersion::V4, "4", "127.0.0.1"),
        (SocksVersion::V4a, "4a", "localhost"),
    ] {
        let c = TestServer::start(server_with_password("charlie")).await;
        let proxy = FakeSocks4Proxy::start().await;
        let config = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "127.0.0.1".into(),
            port: proxy.addr.port(),
            credential: None,
            username: Some("svc-ident".into()),
            socks_version: version,
        });
        let mut target = ssh_session("C", c.addr.port(), None);
        if let ProtocolConfig::Ssh(ssh) = &mut target.protocol {
            ssh.host = host.into();
        }
        let chain = ProxyChain::resolve_with(
            target.id,
            &store(&[&target]),
            &ResolveOptions::from_proxy_mode(&config),
        )
        .unwrap();
        let env = Arc::new(TestEnv::default());
        let connector = ChainConnector::new(env.clone());
        let probe = connector.probe();

        let client = bounded(connector.open_ssh(&chain, target_setup(&c, "charlie")))
            .await
            .expect("connect through the SOCKS4 proxy");
        assert_eq!(
            exec_output(&client, "echo via-socks4").await,
            "via-socks4\n"
        );
        assert_eq!(
            proxy.log(),
            [format!(
                "CONNECT{tag} {host}:{} user=svc-ident",
                c.addr.port()
            )],
            "{version:?}"
        );
        let protocol = match version {
            SocksVersion::V4 => "SOCKS4",
            _ => "SOCKS4a",
        };
        assert_eq!(
            env.calls(),
            [format!(
                "proxy:proxy 127.0.0.1:{} ({protocol})",
                proxy.addr.port()
            )]
        );
        client.disconnect().await.unwrap();
        drop(client);
        wait_idle(&probe).await;
    }
}

// ---------------------------------------------------------------------------------------
// Shared hops (ChainSession)
// ---------------------------------------------------------------------------------------

fn ssh_hops(ports: &[u16]) -> Vec<JumpHop> {
    ports
        .iter()
        .map(|port| JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", *port)))
        .collect()
}

/// The `TestEnv` calls of one setup per hop at `ports`.
fn setups(ports: &[u16]) -> Vec<String> {
    ports
        .iter()
        .map(|port| format!("ssh:127.0.0.1:{port}"))
        .collect()
}

#[tokio::test]
async fn a_chain_session_logs_in_to_each_hop_once_for_many_tunnels() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let b = TestServer::start(server_with_password("bravo")).await;
    let echo = EchoServer::start().await;
    let env = Arc::new(
        TestEnv::default()
            .with_server(&a, "alpha")
            .with_server(&b, "bravo"),
    );
    let connector = ChainConnector::new(env.clone());
    let probe = connector.probe();
    let session = connector.session(ssh_hops(&[a.addr.port(), b.addr.port()]));
    assert!(
        !session.is_connected(),
        "nothing connects before the first open"
    );

    // Three opens at once share one login per hop.
    let port = echo.addr.port();
    let (first, second, third) = bounded(async {
        tokio::join!(
            session.open("127.0.0.1", port),
            session.open("127.0.0.1", port),
            session.open("127.0.0.1", port),
        )
    })
    .await;
    let mut tunnels = [first.unwrap(), second.unwrap(), third.unwrap()];
    assert!(session.is_connected());
    for (index, tunnel) in tunnels.iter_mut().enumerate() {
        assert_eq!(tunnel.hop_count(), 2);
        let payload = format!("tunnel {index}").into_bytes();
        assert_eq!(bounded(echo_roundtrip(tunnel, &payload)).await, payload);
    }
    let [first, second, third] = tunnels;

    // Closing one tunnel leaves the hops up for the others and for the next open.
    bounded(first.close()).await;
    let mut fourth = bounded(session.open("127.0.0.1", port)).await.unwrap();
    assert_eq!(
        bounded(echo_roundtrip(&mut fourth, b"again")).await,
        b"again"
    );

    assert_eq!(env.calls(), setups(&[a.addr.port(), b.addr.port()]));
    for server in [&a, &b] {
        assert_eq!(server.log_with("auth:password").len(), 1);
    }
    assert_eq!(
        a.log_with("direct-tcpip"),
        [format!("direct-tcpip:127.0.0.1:{}", b.addr.port())]
    );
    assert_eq!(
        b.log_with("direct-tcpip").len(),
        4,
        "one channel per tunnel"
    );

    drop((second, third, fourth));
    assert!(session.is_connected(), "the session keeps the hops");
    drop(session);
    wait_idle(&probe).await;
    a.wait_for_log("close").await;
}

#[tokio::test]
async fn a_tunnel_outlives_its_chain_session_and_then_takes_the_hops_down() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let b = TestServer::start(server_with_password("bravo")).await;
    let echo = EchoServer::start().await;
    let env = Arc::new(
        TestEnv::default()
            .with_server(&a, "alpha")
            .with_server(&b, "bravo"),
    );
    let connector = ChainConnector::new(env);
    let probe = connector.probe();
    let session = connector.session(ssh_hops(&[a.addr.port(), b.addr.port()]));
    let mut tunnel = bounded(session.open("127.0.0.1", echo.addr.port()))
        .await
        .unwrap();

    drop(session);
    assert_eq!(
        bounded(echo_roundtrip(&mut tunnel, b"still")).await,
        b"still"
    );
    assert_eq!(probe.count(Resource::Client), 2, "{probe:?}");

    // The last holder closes the hops itself and waits for them.
    bounded(tunnel.close()).await;
    assert!(probe.is_idle(), "{probe:?}");
}

#[tokio::test]
async fn a_chain_session_reconnects_closed_hops_once_for_concurrent_opens() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let b = TestServer::start(server_with_password("bravo")).await;
    let echo = EchoServer::start().await;
    let env = Arc::new(
        TestEnv::default()
            .with_server(&a, "alpha")
            .with_server(&b, "bravo"),
    );
    let connector = ChainConnector::new(env.clone());
    let probe = connector.probe();
    let session = connector.session(ssh_hops(&[a.addr.port(), b.addr.port()]));
    let port = echo.addr.port();
    let mut tunnel = bounded(session.open("127.0.0.1", port)).await.unwrap();
    assert_eq!(bounded(echo_roundtrip(&mut tunnel, b"one")).await, b"one");
    drop(tunnel);

    // The last hop's server ends the connection.
    b.last_handle()
        .disconnect(
            russh::Disconnect::ByApplication,
            "maintenance".into(),
            String::new(),
        )
        .await
        .unwrap();
    bounded(async {
        while session.is_connected() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    let (first, second) = bounded(async {
        tokio::join!(
            session.open("127.0.0.1", port),
            session.open("127.0.0.1", port),
        )
    })
    .await;
    let (mut first, mut second) = (first.unwrap(), second.unwrap());
    assert_eq!(bounded(echo_roundtrip(&mut first, b"two")).await, b"two");
    assert_eq!(
        bounded(echo_roundtrip(&mut second, b"three")).await,
        b"three"
    );
    let hops = [a.addr.port(), b.addr.port()];
    assert_eq!(env.calls(), [setups(&hops), setups(&hops)].concat());
    for server in [&a, &b] {
        assert_eq!(server.log_with("auth:password").len(), 2);
    }

    drop((first, second, session));
    wait_idle(&probe).await;
}

/// TCP relay to `target` whose current connections can be frozen: no byte moves either way
/// while the sockets stay open, like a connection that went silent. Later connections flow.
/// Dropping the relay closes every connection.
struct FreezableRelay {
    addr: SocketAddr,
    freezers: Arc<Mutex<Vec<tokio::sync::watch::Sender<bool>>>>,
    _cut: tokio::sync::watch::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl FreezableRelay {
    async fn start(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let freezers = Arc::new(Mutex::new(Vec::new()));
        let (cut, _) = tokio::sync::watch::channel(());
        let accept_freezers = freezers.clone();
        let accept_cut = cut.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (freeze, mut frozen) = tokio::sync::watch::channel(false);
                accept_freezers.lock().unwrap().push(freeze);
                let mut cut = accept_cut.subscribe();
                tokio::spawn(async move {
                    let Ok(mut upstream) = TcpStream::connect(target).await else {
                        return;
                    };
                    let hold = tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream) => false,
                        _ = frozen.wait_for(|frozen| *frozen) => true,
                    };
                    if hold {
                        // Resolves once the relay is dropped.
                        let _ = cut.changed().await;
                    }
                });
            }
        });
        Self {
            addr,
            freezers,
            _cut: cut,
            task,
        }
    }

    fn freeze(&self) {
        for freeze in self.freezers.lock().unwrap().iter() {
            freeze.send_replace(true);
        }
    }
}

impl Drop for FreezableRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn a_chain_session_replaces_a_hop_whose_channel_open_times_out() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let echo = EchoServer::start().await;
    let relay = FreezableRelay::start(a.addr).await;
    let env = TestEnv::default();
    env.ssh.lock().unwrap().insert(
        relay.addr.port(),
        HopAuth {
            password: "alpha",
            verifier: a.verifier(),
        },
    );
    let env = Arc::new(env);
    let connector = ChainConnector::new(env.clone())
        .with_connect_timeout(Duration::from_secs(2))
        .with_teardown_timeout(Duration::from_millis(200));
    let probe = connector.probe();
    let session = connector.session(ssh_hops(&[relay.addr.port()]));
    let port = echo.addr.port();
    let mut tunnel = bounded(session.open("127.0.0.1", port)).await.unwrap();
    assert_eq!(bounded(echo_roundtrip(&mut tunnel, b"one")).await, b"one");
    drop(tunnel);

    // The hop's connection goes silent without closing: the channel open times out and is
    // retried over a new connection.
    relay.freeze();
    let mut tunnel = bounded(session.open("127.0.0.1", port))
        .await
        .expect("retried over a new connection");
    assert_eq!(bounded(echo_roundtrip(&mut tunnel, b"two")).await, b"two");
    let hop = setups(&[relay.addr.port()]);
    assert_eq!(env.calls(), [hop.clone(), hop].concat());
    assert_eq!(a.log_with("auth:password").len(), 2);

    drop((tunnel, session));
    drop(relay);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn a_chain_session_dials_a_proxy_only_chain_anew_for_every_tunnel() {
    let echo = EchoServer::start().await;
    let proxy = FakeHttpProxy::start(None).await;
    let connector = ChainConnector::new(Arc::new(TestEnv::default()));
    let probe = connector.probe();
    let session = connector.session(vec![JumpHop::Proxy(ProxyHop::new(
        ProxyProtocol::HttpConnect,
        "127.0.0.1",
        proxy.addr.port(),
    ))]);
    for payload in [&b"one"[..], b"two"] {
        let mut tunnel = bounded(session.open("127.0.0.1", echo.addr.port()))
            .await
            .unwrap();
        assert_eq!(tunnel.hop_count(), 0);
        assert_eq!(bounded(echo_roundtrip(&mut tunnel, payload)).await, payload);
    }
    assert!(!session.is_connected());
    assert_eq!(proxy.log().len(), 2, "one CONNECT per tunnel");
    drop(session);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn a_chain_session_runs_the_proxy_after_its_ssh_hop_for_every_tunnel() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let echo = EchoServer::start().await;
    let proxy = FakeHttpProxy::start(None).await;
    let env = Arc::new(TestEnv::default().with_server(&a, "alpha"));
    let connector = ChainConnector::new(env.clone());
    let probe = connector.probe();
    let session = connector.session(vec![
        JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", a.addr.port())),
        JumpHop::Proxy(ProxyHop::new(
            ProxyProtocol::HttpConnect,
            "127.0.0.1",
            proxy.addr.port(),
        )),
    ]);
    for payload in [&b"one"[..], b"two"] {
        let mut tunnel = bounded(session.open("127.0.0.1", echo.addr.port()))
            .await
            .unwrap();
        assert_eq!(tunnel.hop_count(), 1);
        assert_eq!(bounded(echo_roundtrip(&mut tunnel, payload)).await, payload);
    }
    assert_eq!(a.log_with("auth:password").len(), 1);
    assert_eq!(
        a.log_with("direct-tcpip"),
        vec![format!("direct-tcpip:127.0.0.1:{}", proxy.addr.port()); 2]
    );
    assert_eq!(
        proxy.log(),
        vec![format!("CONNECT 127.0.0.1:{} auth=false", echo.addr.port()); 2]
    );
    let calls = env.calls();
    let ssh_calls: Vec<&String> = calls.iter().filter(|c| c.starts_with("ssh:")).collect();
    assert_eq!(
        ssh_calls,
        setups(&[a.addr.port()]).iter().collect::<Vec<_>>()
    );
    drop(session);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn a_chain_session_keepalive_keeps_answering_hops_and_discards_a_silent_one() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let echo = EchoServer::start().await;
    let relay = FreezableRelay::start(a.addr).await;
    let env = TestEnv::default();
    env.ssh.lock().unwrap().insert(
        relay.addr.port(),
        HopAuth {
            password: "alpha",
            verifier: a.verifier(),
        },
    );
    let env = Arc::new(env);
    let connector = ChainConnector::new(env.clone())
        .with_connect_timeout(Duration::from_secs(2))
        .with_teardown_timeout(Duration::from_millis(200));
    let probe = connector.probe();
    let session = connector.session(ssh_hops(&[relay.addr.port()]));
    let port = echo.addr.port();
    let quick = Duration::from_millis(300);

    bounded(session.keepalive(quick)).await;
    assert!(!session.is_connected(), "a keepalive never connects");
    assert!(env.calls().is_empty());

    drop(bounded(session.open("127.0.0.1", port)).await.unwrap());
    bounded(session.keepalive(quick)).await;
    assert!(session.is_connected(), "an answering hop stays");
    assert_eq!(a.log_with("auth:password").len(), 1);

    relay.freeze();
    bounded(session.keepalive(quick)).await;
    assert!(!session.is_connected(), "a silent hop is discarded");

    let mut tunnel = bounded(session.open("127.0.0.1", port)).await.unwrap();
    assert_eq!(bounded(echo_roundtrip(&mut tunnel, b"two")).await, b"two");
    assert_eq!(a.log_with("auth:password").len(), 2, "one new login");

    drop((tunnel, session));
    drop(relay);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn releasing_a_chain_session_disconnects_the_hops() {
    let a = TestServer::start(server_with_password("alpha")).await;
    let b = TestServer::start(server_with_password("bravo")).await;
    let echo = EchoServer::start().await;
    let env = Arc::new(
        TestEnv::default()
            .with_server(&a, "alpha")
            .with_server(&b, "bravo"),
    );
    let connector = ChainConnector::new(env.clone());
    let probe = connector.probe();
    let session = connector.session(ssh_hops(&[a.addr.port(), b.addr.port()]));
    drop(
        bounded(session.open("127.0.0.1", echo.addr.port()))
            .await
            .unwrap(),
    );
    assert!(session.is_connected());

    session.release();
    assert!(!session.is_connected());
    a.wait_for_log("close").await;
    b.wait_for_log("close").await;
    wait_idle(&probe).await;
}
