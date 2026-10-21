//! Port knocking before an SSH connection (37-06): the client sends the configured sequence and
//! then dials the address it knocked, only `SshClient::connect` knocks (never a connection over
//! an existing stream or a chain destination), and a bad sequence fails before any dial. The
//! gate fixture forwards to the in-process server only after the expected knocks arrived in
//! order. Every test sequence pauses after each step, so all knocks have landed before the dial.

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use transitus_core::model::{KnockProtocol, KnockSequence, KnockStep};
use transitus_proto::transport::{ErrorKind, TransportError};
use transitus_ssh::BoxFuture;
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::error::SshError;
use transitus_ssh::jump::{
    ChainConnector, ChainEnvironment, HopSetupError, JumpHop, ProxyChain, SshHop, SshHopSetup,
};
use transitus_ssh::prompt::NoPrompter;

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// The pause after every step; it lets the listeners record a knock before the next step or the
/// dial follows it.
const PAUSE_MS: u32 = 50;

/// A knock as a listener saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arrival {
    Tcp(u16),
    Udp(u16),
}

type Arrivals = Arc<Mutex<Vec<Arrival>>>;

/// Bound knock ports that record what reaches them, alive until dropped.
struct KnockListeners {
    ports: Vec<(KnockProtocol, u16)>,
    arrivals: Arrivals,
    tasks: Vec<JoinHandle<()>>,
}

impl KnockListeners {
    async fn bind(ip: IpAddr, protocols: &[KnockProtocol]) -> Self {
        let arrivals = Arrivals::default();
        let mut ports = Vec::new();
        let mut tasks = Vec::new();
        for protocol in protocols {
            let log = arrivals.clone();
            match protocol {
                KnockProtocol::Tcp => {
                    let listener = TcpListener::bind((ip, 0)).await.expect("bind tcp");
                    let port = listener.local_addr().unwrap().port();
                    ports.push((*protocol, port));
                    tasks.push(tokio::spawn(async move {
                        while listener.accept().await.is_ok() {
                            log.lock().unwrap().push(Arrival::Tcp(port));
                        }
                    }));
                }
                KnockProtocol::Udp => {
                    let socket = UdpSocket::bind((ip, 0)).await.expect("bind udp");
                    let port = socket.local_addr().unwrap().port();
                    ports.push((*protocol, port));
                    tasks.push(tokio::spawn(async move {
                        let mut buffer = [0u8; 16];
                        while socket.recv_from(&mut buffer).await.is_ok() {
                            log.lock().unwrap().push(Arrival::Udp(port));
                        }
                    }));
                }
            }
        }
        Self {
            ports,
            arrivals,
            tasks,
        }
    }

    /// The bound ports as one sequence, in the order they were bound.
    fn sequence(&self) -> KnockSequence {
        self.sequence_in(&(0..self.ports.len()).collect::<Vec<_>>())
    }

    /// The bound ports picked by index, in that order.
    fn sequence_in(&self, order: &[usize]) -> KnockSequence {
        KnockSequence(
            order
                .iter()
                .map(|&index| {
                    let (protocol, port) = self.ports[index];
                    KnockStep {
                        port,
                        protocol,
                        delay_ms: PAUSE_MS,
                    }
                })
                .collect(),
        )
    }

    /// What the sequence of all bound ports looks like when it arrives in order.
    fn expected(&self) -> Vec<Arrival> {
        self.ports
            .iter()
            .map(|&(protocol, port)| match protocol {
                KnockProtocol::Tcp => Arrival::Tcp(port),
                KnockProtocol::Udp => Arrival::Udp(port),
            })
            .collect()
    }

    fn arrivals(&self) -> Vec<Arrival> {
        self.arrivals.lock().unwrap().clone()
    }
}

impl Drop for KnockListeners {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// A public listener that relays to the server only when the knocks seen so far equal the
/// expected ones, and closes every other connection.
struct Gate {
    port: u16,
    forwarded: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Gate {
    async fn start(ip: IpAddr, server: SocketAddr, knocks: &KnockListeners) -> Self {
        let listener = TcpListener::bind((ip, 0)).await.expect("bind gate");
        let port = listener.local_addr().unwrap().port();
        let forwarded = Arc::new(AtomicUsize::new(0));
        let seen = knocks.arrivals.clone();
        let expected = knocks.expected();
        let count = forwarded.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                if *seen.lock().unwrap() != expected {
                    continue;
                }
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut upstream) = TcpStream::connect(server).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            }
        });
        Self {
            port,
            forwarded,
            task,
        }
    }

    fn forwarded(&self) -> usize {
        self.forwarded.load(Ordering::SeqCst)
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn config_for(host: &str, port: u16, knock: KnockSequence) -> SshConnectConfig {
    let mut config = SshConnectConfig::new(host, port, "alice").with_knock(knock);
    config.connect_timeout = Duration::from_secs(10);
    config.channel_request_timeout = Duration::from_secs(10);
    config
}

/// Both knock kinds, bound on `ip`, with a gate in front of a fresh server.
async fn gated(ip: IpAddr) -> (TestServer, KnockListeners, Gate) {
    let server = TestServer::start(password_behavior()).await;
    let knocks = KnockListeners::bind(ip, &[KnockProtocol::Tcp, KnockProtocol::Udp]).await;
    let gate = Gate::start(ip, server.addr, &knocks).await;
    (server, knocks, gate)
}

async fn connect(server: &TestServer, config: SshConnectConfig) -> Result<SshClient, SshError> {
    bounded(SshClient::connect(config, server.verifier())).await
}

#[tokio::test]
async fn the_gate_refuses_a_connection_without_the_sequence() {
    let (server, knocks, gate) = gated(LOCALHOST).await;
    let config = config_for("127.0.0.1", gate.port, KnockSequence::default());

    assert!(connect(&server, config).await.is_err());
    assert_eq!(gate.forwarded(), 0);
    assert!(knocks.arrivals().is_empty());
}

#[tokio::test]
async fn the_sequence_opens_the_gate() {
    let (server, knocks, gate) = gated(LOCALHOST).await;
    let config = config_for("127.0.0.1", gate.port, knocks.sequence());

    let client = connect(&server, config).await.expect("knocked connect");
    assert_eq!(knocks.arrivals(), knocks.expected());
    assert_eq!(gate.forwarded(), 1);
    client.disconnect().await.unwrap();
}

#[tokio::test]
async fn the_steps_in_the_wrong_order_keep_the_gate_shut() {
    let (server, knocks, gate) = gated(LOCALHOST).await;
    let config = config_for("127.0.0.1", gate.port, knocks.sequence_in(&[1, 0]));

    assert!(connect(&server, config).await.is_err());
    assert_eq!(knocks.arrivals().len(), 2, "both knocks were sent");
    assert_eq!(gate.forwarded(), 0);
}

#[tokio::test]
async fn knock_delays_do_not_use_the_connect_clock() {
    let (server, knocks, gate) = gated(LOCALHOST).await;
    let mut sequence = knocks.sequence();
    for step in &mut sequence.0 {
        step.delay_ms = 600;
    }
    let mut config = config_for("127.0.0.1", gate.port, sequence);
    config.connect_timeout = Duration::from_secs(1);

    let started = Instant::now();
    let client = connect(&server, config).await.expect("connect");
    assert!(
        started.elapsed() > Duration::from_millis(1_200),
        "the delays ran in full"
    );
    assert_eq!(gate.forwarded(), 1);
    client.disconnect().await.unwrap();
}

#[tokio::test]
async fn a_host_name_is_resolved_once_and_its_address_is_dialled() {
    let resolved = tokio::net::lookup_host(("localhost", 0))
        .await
        .expect("resolve localhost")
        .next()
        .expect("an address for localhost")
        .ip();
    let (server, knocks, gate) = gated(resolved).await;
    let config = config_for("localhost", gate.port, knocks.sequence());

    let client = connect(&server, config).await.expect("connect by name");
    assert_eq!(knocks.arrivals(), knocks.expected());
    assert_eq!(gate.forwarded(), 1);
    client.disconnect().await.unwrap();
}

#[tokio::test]
async fn connect_stream_sends_no_knock() {
    let server = TestServer::start(password_behavior()).await;
    let knocks = KnockListeners::bind(LOCALHOST, &[KnockProtocol::Tcp, KnockProtocol::Udp]).await;
    let config = config_for("127.0.0.1", server.addr.port(), knocks.sequence());
    let stream = TcpStream::connect(server.addr).await.expect("tcp");

    let client = bounded(SshClient::connect_stream(stream, config, server.verifier()))
        .await
        .expect("handshake over the stream");
    assert!(knocks.arrivals().is_empty());
    client.disconnect().await.unwrap();
}

/// Settings for every hop and the destination, each with its own knock.
struct KnockEnv {
    hops: Vec<(
        u16,
        Arc<dyn transitus_ssh::verifier::HostKeyVerifier>,
        KnockSequence,
    )>,
}

impl ChainEnvironment for KnockEnv {
    fn ssh_hop<'a>(&'a self, hop: &'a SshHop) -> BoxFuture<'a, Result<SshHopSetup, HopSetupError>> {
        let setup = self
            .hops
            .iter()
            .find(|(port, ..)| *port == hop.port)
            .map(|(port, verifier, knock)| {
                SshHopSetup::new(
                    config_for(&hop.host, *port, knock.clone()),
                    verifier.clone(),
                    password_registry("hunter2"),
                    Arc::new(NoPrompter),
                )
            })
            .ok_or_else(|| HopSetupError("no settings for the hop".into()));
        Box::pin(async move { setup })
    }
}

#[tokio::test]
async fn a_chain_knocks_its_first_ssh_hop_only() {
    let jump = TestServer::start(password_behavior()).await;
    let target = TestServer::start(password_behavior()).await;
    let protocols = [KnockProtocol::Tcp, KnockProtocol::Udp];
    let jump_knocks = KnockListeners::bind(LOCALHOST, &protocols).await;
    let target_knocks = KnockListeners::bind(LOCALHOST, &protocols).await;

    let env = Arc::new(KnockEnv {
        hops: vec![(jump.addr.port(), jump.verifier(), jump_knocks.sequence())],
    });
    let chain = ProxyChain::new(
        vec![JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", jump.addr.port()))],
        "127.0.0.1",
        target.addr.port(),
    )
    .unwrap();
    let setup = SshHopSetup::new(
        config_for("127.0.0.1", target.addr.port(), target_knocks.sequence()),
        target.verifier(),
        password_registry("hunter2"),
        Arc::new(NoPrompter),
    );
    let connector = ChainConnector::new(env);
    let probe = connector.probe();

    let client = bounded(connector.open_ssh(&chain, setup))
        .await
        .expect("chain connects");
    assert_eq!(jump_knocks.arrivals(), jump_knocks.expected());
    assert!(
        target_knocks.arrivals().is_empty(),
        "the destination is reached over the tunnel and is not knocked"
    );
    client.disconnect().await.unwrap();
    drop(client);
    wait_idle(&probe).await;
}

fn long_sequence() -> KnockSequence {
    KnockSequence(vec![
        KnockStep {
            port: 48_211,
            protocol: KnockProtocol::Tcp,
            delay_ms: 0,
        };
        17
    ])
}

#[tokio::test]
async fn an_invalid_sequence_fails_before_any_dial_without_naming_a_port() {
    let server = TestServer::start(password_behavior()).await;
    let config = config_for("127.0.0.1", server.addr.port(), long_sequence());

    let Err(error) = connect(&server, config).await else {
        panic!("the connection was refused");
    };
    assert!(matches!(error, SshError::Knock(_)), "{error:?}");
    assert!(!error.to_string().contains("48211"), "{error}");
    assert!(server.log().is_empty(), "nothing was dialled");
    assert_eq!(TransportError::from(error).kind(), ErrorKind::Connect);
}

#[tokio::test]
async fn an_unresolvable_host_is_a_knock_failure() {
    let server = TestServer::start(password_behavior()).await;
    let knocks = KnockListeners::bind(LOCALHOST, &[KnockProtocol::Tcp]).await;
    let mut config = config_for("no-such-host.invalid", 22, knocks.sequence());
    config.connect_timeout = Duration::from_secs(2);

    let Err(error) = connect(&server, config).await else {
        panic!("the connection was refused");
    };
    assert!(matches!(error, SshError::Knock(_)), "{error:?}");
    assert!(knocks.arrivals().is_empty());
}

#[tokio::test]
async fn an_empty_sequence_dials_as_before() {
    let server = TestServer::start(password_behavior()).await;
    let config = config_for("127.0.0.1", server.addr.port(), KnockSequence::default());

    let client = connect(&server, config).await.expect("plain connect");
    client.disconnect().await.unwrap();
}
