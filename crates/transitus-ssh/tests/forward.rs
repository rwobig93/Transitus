//! Port forwarding against the in-process russh server: local, remote and dynamic
//! forwards end to end, remote-forward channel matching, bind policy and warnings, and teardown
//! (removal, disconnect, server kill, manager drop) leaving no listener, task or channel behind.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use russh::ChannelMsg;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use transitus_core::logging::Secret;
use transitus_ssh::client::SshClient;
use transitus_ssh::error::SshError;
use transitus_ssh::events::{SshEvent, SshWarning};
use transitus_ssh::forward::socks::{SocksAuth, SocksCredentials};
use transitus_ssh::forward::{
    ForwardError, ForwardKind, ForwardManager, ForwardPolicy, PortForward,
};
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::resources::{Resource, ResourceProbe};

fn forwarding_behavior() -> Behavior {
    Behavior {
        forwarding: true,
        ..password_behavior()
    }
}

/// A TCP echo server; aborts on drop.
struct Echo {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Echo {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut rd, mut wr) = tcp.split();
                    let _ = tokio::io::copy(&mut rd, &mut wr).await;
                });
            }
        });
        Self { addr, task }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The local target of a remote forward: records what it received and answers `pong` to a
/// 4-byte message.
struct LocalService {
    port: u16,
    accepted: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<u8>>>,
    task: JoinHandle<()>,
}

impl LocalService {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(Mutex::new(Vec::new()));
        let (count, store) = (accepted.clone(), received.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let store = store.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 4];
                    if tcp.read_exact(&mut request).await.is_err() {
                        return;
                    }
                    store.lock().unwrap().extend_from_slice(&request);
                    let _ = tcp.write_all(b"pong").await;
                    let mut rest = Vec::new();
                    let _ = tcp.read_to_end(&mut rest).await;
                });
            }
        });
        Self {
            port,
            accepted,
            received,
            task,
        }
    }
}

impl Drop for LocalService {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Fixture {
    server: TestServer,
    client: SshClient,
    manager: ForwardManager,
    probe: ResourceProbe,
    events: broadcast::Receiver<SshEvent>,
}

async fn fixture(behavior: Behavior) -> Fixture {
    let server = TestServer::start(behavior).await;
    let config = server.config("alice");
    let probe = config.probe.clone();
    let events = config.events.subscribe();
    let client = connect_with_password(&server, config).await;
    let manager = ForwardManager::new(&client).expect("manager");
    Fixture {
        server,
        client,
        manager,
        probe,
        events,
    }
}

async fn read_exactly(tcp: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    bounded(tcp.read_exact(&mut buf)).await.expect("read");
    buf
}

/// Waits until nothing accepts connections on `addr` any more.
async fn wait_refused(addr: SocketAddr) {
    bounded(async {
        while TcpStream::connect(addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Waits until the peer of `tcp` closes it (EOF or reset).
async fn wait_closed(tcp: &mut TcpStream) {
    bounded(async {
        let mut buf = [0u8; 64];
        loop {
            match tcp.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
}

/// SOCKS5 no-auth handshake plus a `CONNECT` to `atyp_and_addr:port`; returns the reply code.
async fn socks_connect(tcp: &mut TcpStream, atyp_and_addr: &[u8], port: u16) -> u8 {
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(read_exactly(tcp, 2).await, [5, 0]);
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(atyp_and_addr);
    request.extend_from_slice(&port.to_be_bytes());
    tcp.write_all(&request).await.unwrap();
    let reply = read_exactly(tcp, 10).await;
    assert_eq!(reply[0], 5);
    reply[1]
}

fn localhost_bytes() -> Vec<u8> {
    let mut out = vec![1];
    out.extend_from_slice(&[127, 0, 0, 1]);
    out
}

#[tokio::test]
async fn local_forward_proxies_a_tcp_echo_through_the_server() {
    let f = fixture(forwarding_behavior()).await;
    let echo = Echo::start().await;
    let active = bounded(
        f.manager
            .add(ForwardKind::local(0, "127.0.0.1", echo.port())),
    )
    .await
    .unwrap();
    let addr = active.local_addr().unwrap();
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0, "the OS-chosen port is reported");

    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"hello").await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 5).await, b"hello");
    assert_eq!(
        f.server.log_with("direct-tcpip:"),
        [format!("direct-tcpip:127.0.0.1:{}", echo.port())]
    );
    assert_eq!(f.manager.list(), [active]);
}

/// More than the 2 MiB default channel window, so window adjustment is exercised.
const BULK: usize = 3 * 1024 * 1024;

fn bulk_payload() -> Vec<u8> {
    (0..BULK).map(|i| (i % 251) as u8).collect()
}

#[tokio::test]
async fn local_forward_uploads_more_than_one_channel_window_and_half_closes() {
    let f = fixture(forwarding_behavior()).await;
    // A sink: counts and checks everything until EOF, then answers with the count.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sink = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        tcp.read_to_end(&mut received).await.unwrap();
        let intact = received == bulk_payload();
        tcp.write_all(&[u8::from(intact)]).await.unwrap();
    });
    let active = bounded(f.manager.add(ForwardKind::local(0, "127.0.0.1", port)))
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(active.local_addr().unwrap())
        .await
        .unwrap();
    bounded(tcp.write_all(&bulk_payload())).await.unwrap();
    // Half-close: EOF must reach the sink while the return path stays open.
    tcp.shutdown().await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 1).await, [1]);
    sink.await.unwrap();
}

#[tokio::test]
async fn local_forward_downloads_more_than_one_channel_window() {
    let f = fixture(forwarding_behavior()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let source = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        tcp.write_all(&bulk_payload()).await.unwrap();
    });
    let active = bounded(f.manager.add(ForwardKind::local(0, "127.0.0.1", port)))
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(active.local_addr().unwrap())
        .await
        .unwrap();
    let mut received = Vec::new();
    bounded(tcp.read_to_end(&mut received)).await.unwrap();
    assert!(received == bulk_payload(), "downloaded bytes differ");
    source.await.unwrap();
}

#[tokio::test]
async fn local_forward_closes_the_connection_when_the_server_refuses_the_channel() {
    let f = fixture(password_behavior()).await;
    let active = bounded(f.manager.add(ForwardKind::local(0, "127.0.0.1", 9)))
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(active.local_addr().unwrap())
        .await
        .unwrap();
    wait_closed(&mut tcp).await;
}

#[tokio::test]
async fn remote_forward_delivers_a_server_channel_to_the_local_listener() {
    let f = fixture(forwarding_behavior()).await;
    let service = LocalService::start().await;
    let active = bounded(
        f.manager
            .add(ForwardKind::remote(0, "127.0.0.1", service.port)),
    )
    .await
    .unwrap();
    let port = active.remote_port().unwrap();
    assert_ne!(port, 0, "the server-chosen port is reported");
    assert_eq!(
        f.server.log_with("tcpip-forward:"),
        ["tcpip-forward:localhost:0"]
    );

    let mut channel = bounded(f.server.last_handle().channel_open_forwarded_tcpip(
        "localhost",
        u32::from(port),
        "203.0.113.5",
        4242,
    ))
    .await
    .expect("the requested forward's channel is accepted");
    channel.data(&b"ping"[..]).await.unwrap();
    let mut answer = Vec::new();
    bounded(async {
        while answer.len() < 4 {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => answer.extend_from_slice(&data),
                Some(_) => {}
                None => panic!("channel closed before the answer"),
            }
        }
    })
    .await;
    assert_eq!(answer, b"pong");
    assert_eq!(*service.received.lock().unwrap(), b"ping");

    // OpenSSH may report a `localhost` bind by its loopback address.
    let alias = bounded(f.server.last_handle().channel_open_forwarded_tcpip(
        "127.0.0.1",
        u32::from(port),
        "203.0.113.5",
        4243,
    ))
    .await;
    assert!(alias.is_ok());
}

#[tokio::test]
async fn remote_forward_rejects_channels_it_did_not_request() {
    let mut f = fixture(forwarding_behavior()).await;
    let service = LocalService::start().await;
    let active = bounded(f.manager.add(ForwardKind::Remote {
        remote_bind_addr: "127.0.0.1".into(),
        remote_bind_port: 2222,
        local_host: "127.0.0.1".into(),
        local_port: service.port,
    }))
    .await
    .unwrap();
    assert_eq!(active.remote_port(), Some(2222));
    let handle = f.server.last_handle();

    for (address, port) in [("127.0.0.1", 2223), ("10.9.8.7", 2222), ("localhost", 2222)] {
        let opened =
            bounded(handle.channel_open_forwarded_tcpip(address, port, "203.0.113.5", 1)).await;
        assert!(opened.is_err(), "{address}:{port} must be rejected");
    }
    assert!(drain(&mut f.events).contains(&SshEvent::Warning(
        SshWarning::UnexpectedChannelRejected("forwarded-tcpip".into())
    )));
    assert_eq!(service.accepted.load(Ordering::SeqCst), 0);

    // Once removed, even the exact channel is rejected and the server is told to stop.
    bounded(f.manager.remove(active.id)).await.unwrap();
    let opened =
        bounded(handle.channel_open_forwarded_tcpip("127.0.0.1", 2222, "203.0.113.5", 1)).await;
    assert!(opened.is_err());
    assert_eq!(
        f.server.log_with("cancel-tcpip-forward:"),
        ["cancel-tcpip-forward:127.0.0.1:2222"]
    );
    assert!(f.manager.list().is_empty());
    assert!(matches!(
        f.manager.remove(active.id).await,
        Err(ForwardError::NotFound(_))
    ));
}

#[tokio::test]
async fn remote_forward_refused_by_the_server_leaves_nothing_registered() {
    let f = fixture(password_behavior()).await;
    let service = LocalService::start().await;
    let result = bounded(
        f.manager
            .add(ForwardKind::remote(0, "127.0.0.1", service.port)),
    )
    .await;
    assert!(matches!(result, Err(ForwardError::Refused)), "{result:?}");
    assert!(f.manager.list().is_empty());
    assert_eq!(f.probe.count(Resource::Task), 0);
}

#[tokio::test]
async fn a_second_remote_forward_on_the_same_port_is_rejected() {
    let f = fixture(forwarding_behavior()).await;
    let remote = |port| ForwardKind::Remote {
        remote_bind_addr: "localhost".into(),
        remote_bind_port: port,
        local_host: "127.0.0.1".into(),
        local_port: 1,
    };
    bounded(f.manager.add(remote(2200))).await.unwrap();
    let again = bounded(f.manager.add(remote(2200))).await;
    assert!(
        matches!(again, Err(ForwardError::Duplicate(_))),
        "{again:?}"
    );
    bounded(f.manager.add(remote(2201))).await.unwrap();
}

#[tokio::test]
async fn dynamic_forward_connects_the_requested_destination_through_the_session() {
    let f = fixture(forwarding_behavior()).await;
    let echo = Echo::start().await;
    let active = bounded(f.manager.add(ForwardKind::dynamic(0)))
        .await
        .unwrap();
    let addr = active.local_addr().unwrap();
    assert!(addr.ip().is_loopback());

    // IPv4 destination.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        socks_connect(&mut tcp, &localhost_bytes(), echo.port()).await,
        0
    );
    tcp.write_all(b"via socks").await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 9).await, b"via socks");

    // Domain destination: the name is resolved by the server side, not locally.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let mut domain = vec![3, 9];
    domain.extend_from_slice(b"localhost");
    assert_eq!(socks_connect(&mut tcp, &domain, echo.port()).await, 0);
    tcp.write_all(b"named").await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 5).await, b"named");

    assert_eq!(
        f.server.log_with("direct-tcpip:"),
        [
            format!("direct-tcpip:127.0.0.1:{}", echo.port()),
            format!("direct-tcpip:localhost:{}", echo.port()),
        ]
    );
}

#[tokio::test]
async fn dynamic_forward_maps_failures_to_socks_replies() {
    let f = fixture(forwarding_behavior()).await;
    let active = bounded(f.manager.add(ForwardKind::dynamic(0)))
        .await
        .unwrap();
    let addr = active.local_addr().unwrap();

    // Nothing listens on the destination: connection refused. The socket stays bound so no
    // parallel test can be handed the port.
    let dead = ClosedPort::reserve();
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        socks_connect(&mut tcp, &localhost_bytes(), dead.port()).await,
        5
    );

    // BIND is not supported.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 2).await, [5, 0]);
    tcp.write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    assert_eq!(read_exactly(&mut tcp, 10).await[1], 7);
    wait_closed(&mut tcp).await;

    // Garbage is dropped without a channel ever being opened.
    let before = f.server.log_with("direct-tcpip:").len();
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    wait_closed(&mut tcp).await;
    assert_eq!(f.server.log_with("direct-tcpip:").len(), before);

    // A server that prohibits direct-tcpip yields "not allowed".
    let refused = fixture(Behavior {
        refuse_direct_tcpip: true,
        ..password_behavior()
    })
    .await;
    let active = bounded(refused.manager.add(ForwardKind::dynamic(0)))
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(active.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(socks_connect(&mut tcp, &localhost_bytes(), 80).await, 2);
}

#[tokio::test]
async fn dynamic_forward_can_require_username_and_password() {
    let f = fixture(forwarding_behavior()).await;
    let echo = Echo::start().await;
    let credentials = SocksCredentials::new("bob", Secret::new("hunter2".to_owned())).unwrap();
    let forward = PortForward::new(ForwardKind::dynamic(0))
        .with_socks_auth(SocksAuth::UsernamePassword(Arc::new(credentials)));
    let active = bounded(f.manager.add(forward)).await.unwrap();
    let addr = active.local_addr().unwrap();

    // No-auth is not acceptable.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(&[5, 1, 0]).await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 2).await, [5, 0xFF]);
    wait_closed(&mut tcp).await;

    // Wrong password.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(&[5, 1, 2]).await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 2).await, [5, 2]);
    tcp.write_all(&[1, 3, b'b', b'o', b'b', 2, b'n', b'o'])
        .await
        .unwrap();
    assert_eq!(read_exactly(&mut tcp, 2).await, [1, 1]);
    wait_closed(&mut tcp).await;
    assert!(f.server.log_with("direct-tcpip:").is_empty());

    // Correct credentials.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(&[5, 2, 0, 2]).await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 2).await, [5, 2]);
    let mut auth = vec![1, 3];
    auth.extend_from_slice(b"bob");
    auth.push(7);
    auth.extend_from_slice(b"hunter2");
    tcp.write_all(&auth).await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 2).await, [1, 0]);
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&localhost_bytes());
    request.extend_from_slice(&echo.port().to_be_bytes());
    tcp.write_all(&request).await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 10).await[1], 0);
    tcp.write_all(b"ok").await.unwrap();
    assert_eq!(read_exactly(&mut tcp, 2).await, b"ok");
}

fn wildcard(port: u16) -> ForwardKind {
    ForwardKind::Local {
        bind_addr: "0.0.0.0".parse().unwrap(),
        bind_port: port,
        remote_host: "127.0.0.1".into(),
        remote_port: 9,
    }
}

#[tokio::test]
async fn non_loopback_bind_needs_an_opt_in_and_warns() {
    let mut f = fixture(forwarding_behavior()).await;

    let result = f.manager.add(wildcard(0)).await;
    assert!(
        matches!(result, Err(ForwardError::NonLoopbackNotConfirmed(_))),
        "{result:?}"
    );
    assert!(
        drain(&mut f.events).iter().all(|event| !matches!(
            event,
            SshEvent::Warning(SshWarning::NonLoopbackForwardBind(_))
        )),
        "a rejected forward must not warn"
    );

    let active = bounded(
        f.manager
            .add(PortForward::new(wildcard(0)).allow_non_loopback_bind()),
    )
    .await
    .expect("explicit opt-in without policy denial succeeds");
    assert!(active.local_addr().unwrap().ip().is_unspecified());
    let warnings: Vec<_> = drain(&mut f.events)
        .into_iter()
        .filter_map(|event| match event {
            SshEvent::Warning(SshWarning::NonLoopbackForwardBind(address)) => Some(address),
            _ => None,
        })
        .collect();
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].starts_with("0.0.0.0:"), "{warnings:?}");
}

#[tokio::test]
async fn policy_denial_rejects_before_binding() {
    let f = fixture(forwarding_behavior()).await;
    let free_port = {
        let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        listener.local_addr().unwrap().port()
    };

    f.manager.set_policy(ForwardPolicy::LOOPBACK_ONLY);
    let denied = f
        .manager
        .add(PortForward::new(wildcard(free_port)).allow_non_loopback_bind())
        .await;
    assert!(
        matches!(denied, Err(ForwardError::NonLoopbackDenied(_))),
        "{denied:?}"
    );
    // Nothing was bound, so the port is still free.
    std::net::TcpListener::bind(("0.0.0.0", free_port)).expect("port still free");
    // Loopback forwards remain allowed under that policy.
    bounded(f.manager.add(ForwardKind::dynamic(0)))
        .await
        .unwrap();

    f.manager.set_policy(ForwardPolicy::DISABLED);
    let disabled = f.manager.add(ForwardKind::dynamic(0)).await;
    assert!(
        matches!(disabled, Err(ForwardError::Disabled)),
        "{disabled:?}"
    );
    assert_eq!(
        f.manager.list().len(),
        1,
        "policy changes leave active forwards alone"
    );
}

#[tokio::test]
async fn managers_need_an_authenticated_live_session() {
    let server = TestServer::start(forwarding_behavior()).await;
    let client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    assert!(matches!(
        ForwardManager::new(&client),
        Err(ForwardError::NotAuthenticated)
    ));

    let mut client = connect_with_password(&server, server.config("alice")).await;
    let manager = ForwardManager::new(&client).unwrap();
    let again = client
        .authenticate(&password_registry("hunter2"), Arc::new(NoPrompter))
        .await;
    assert!(matches!(again, Err(SshError::HandleShared)), "{again:?}");
    drop(manager);
    bounded(client.disconnect()).await.unwrap();
    bounded(client.closed()).await;
    assert!(matches!(
        ForwardManager::new(&client),
        Err(ForwardError::Closed)
    ));
}

#[tokio::test]
async fn removing_a_forward_closes_its_listener_and_in_flight_connections() {
    let f = fixture(forwarding_behavior()).await;
    let echo = Echo::start().await;
    let kept = bounded(f.manager.add(ForwardKind::dynamic(0)))
        .await
        .unwrap();
    let removed = bounded(
        f.manager
            .add(ForwardKind::local(0, "127.0.0.1", echo.port())),
    )
    .await
    .unwrap();
    let addr = removed.local_addr().unwrap();
    let mut in_flight = TcpStream::connect(addr).await.unwrap();
    in_flight.write_all(b"x").await.unwrap();
    assert_eq!(read_exactly(&mut in_flight, 1).await, b"x");

    bounded(f.manager.remove(removed.id)).await.unwrap();
    wait_refused(addr).await;
    wait_closed(&mut in_flight).await;
    assert_eq!(f.manager.list(), std::slice::from_ref(&kept));
    // The other forward keeps working.
    let mut tcp = TcpStream::connect(kept.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(
        socks_connect(&mut tcp, &localhost_bytes(), echo.port()).await,
        0
    );
}

#[tokio::test]
async fn disconnecting_the_session_closes_every_listener_and_leaves_nothing_behind() {
    let f = fixture(forwarding_behavior()).await;
    let echo = Echo::start().await;
    let service = LocalService::start().await;
    let local = bounded(
        f.manager
            .add(ForwardKind::local(0, "127.0.0.1", echo.port())),
    )
    .await
    .unwrap();
    let dynamic = bounded(f.manager.add(ForwardKind::dynamic(0)))
        .await
        .unwrap();
    bounded(
        f.manager
            .add(ForwardKind::remote(0, "127.0.0.1", service.port)),
    )
    .await
    .unwrap();
    let local_addr = local.local_addr().unwrap();
    let dynamic_addr = dynamic.local_addr().unwrap();

    let mut in_flight = TcpStream::connect(local_addr).await.unwrap();
    in_flight.write_all(b"x").await.unwrap();
    assert_eq!(read_exactly(&mut in_flight, 1).await, b"x");
    let mut socks = TcpStream::connect(dynamic_addr).await.unwrap();
    assert_eq!(
        socks_connect(&mut socks, &localhost_bytes(), echo.port()).await,
        0
    );
    assert!(f.probe.count(Resource::Channel) >= 2);

    bounded(f.client.disconnect()).await.unwrap();
    wait_refused(local_addr).await;
    wait_refused(dynamic_addr).await;
    wait_closed(&mut in_flight).await;
    wait_closed(&mut socks).await;
    assert!(f.manager.list().is_empty());
    assert!(matches!(
        f.manager.add(ForwardKind::dynamic(0)).await,
        Err(ForwardError::Closed)
    ));

    let Fixture {
        client,
        manager,
        probe,
        ..
    } = f;
    drop(manager);
    drop(client);
    wait_idle(&probe).await;
    assert!(probe.is_idle(), "{probe:?}");
}

#[tokio::test]
async fn a_dead_server_connection_also_closes_the_listeners() {
    let f = fixture(forwarding_behavior()).await;
    let active = bounded(f.manager.add(ForwardKind::dynamic(0)))
        .await
        .unwrap();
    let addr = active.local_addr().unwrap();

    f.server.kill();
    bounded(f.client.closed()).await;
    wait_refused(addr).await;

    let Fixture {
        client,
        manager,
        probe,
        ..
    } = f;
    drop(manager);
    drop(client);
    wait_idle(&probe).await;
    assert!(probe.is_idle(), "{probe:?}");
}

#[tokio::test]
async fn dropping_the_manager_stops_forwarding_but_not_the_session() {
    let f = fixture(forwarding_behavior()).await;
    let echo = Echo::start().await;
    let active = bounded(
        f.manager
            .add(ForwardKind::local(0, "127.0.0.1", echo.port())),
    )
    .await
    .unwrap();
    let addr = active.local_addr().unwrap();
    let mut in_flight = TcpStream::connect(addr).await.unwrap();
    in_flight.write_all(b"x").await.unwrap();
    assert_eq!(read_exactly(&mut in_flight, 1).await, b"x");

    let Fixture {
        client,
        manager,
        probe,
        ..
    } = f;
    drop(manager);
    wait_refused(addr).await;
    wait_closed(&mut in_flight).await;
    bounded(client.ping(Duration::from_secs(5))).await.unwrap();
    bounded(async {
        while probe.count(Resource::Task) > 0 || probe.count(Resource::Channel) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    bounded(client.disconnect()).await.unwrap();
    drop(client);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn closing_the_manager_cancels_remote_forwards_on_the_server() {
    let f = fixture(forwarding_behavior()).await;
    let service = LocalService::start().await;
    bounded(
        f.manager
            .add(ForwardKind::remote(2300, "127.0.0.1", service.port)),
    )
    .await
    .unwrap();
    bounded(f.manager.add(ForwardKind::dynamic(0)))
        .await
        .unwrap();
    bounded(f.manager.close()).await;
    assert!(f.manager.list().is_empty());
    assert_eq!(
        f.server.log_with("cancel-tcpip-forward:"),
        ["cancel-tcpip-forward:localhost:2300"]
    );
}

#[tokio::test]
async fn a_forward_request_with_no_reply_fails_and_unregisters() {
    let f = fixture(Behavior {
        silent_forward: true,
        ..forwarding_behavior()
    })
    .await;
    // From here on the clock moves only when everything waits.
    tokio::time::pause();

    let refused = f
        .manager
        .add(ForwardKind::remote(2300, "127.0.0.1", 1))
        .await;

    assert!(matches!(refused, Err(ForwardError::NoReply)), "{refused:?}");
    assert!(f.manager.list().is_empty());
}

#[tokio::test]
async fn closing_with_a_silent_server_returns() {
    let f = fixture(Behavior {
        silent_cancel_forward: true,
        ..forwarding_behavior()
    })
    .await;
    for port in [2300, 2301] {
        bounded(f.manager.add(ForwardKind::remote(port, "127.0.0.1", 1)))
            .await
            .unwrap();
    }
    tokio::time::pause();
    let started = tokio::time::Instant::now();

    f.manager.close().await;

    assert!(f.manager.list().is_empty());
    // One wait for the first cancellation, none for the second.
    assert!(started.elapsed() < Duration::from_secs(20));
}
