//! The port knock reaches the dial of an SSH, SFTP or SCP connection: the sequence a session
//! resolves (its own, else its profile's, else the default profile's) is sent to the host this
//! computer dials, on every connect and reconnect. A destination behind a jump host or proxy is
//! not knocked and the status bar says so; a jump host that is dialled directly is. A quick
//! connect never knocks. The gate in front of the in-process server opens only for the knocks
//! it expects, so a connection that gets through proves the sequence arrived in order.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use transitus_core::model::{
    KnockProtocol, KnockSequence, KnockStep, ProtocolConfig, ProxyChoice, ProxyRef, Session,
    SessionId, SftpProtocolProfile, SshAuthMethod, SshProtocolProfile, SshSessionConfig,
    SshSessionOptions,
};
use transitus_core::settings::{ProxyConfig, ProxyKind, ProxyMode};
use transitus_serial::fake::FakeBackend;
use transitus_ssh::client::{DEFAULT_CONNECT_TIMEOUT, SIGN_IN_TIMEOUT};
use transitus_ssh::jump::JumpHop;

use super::protocol_profiles::{bare_ssh, quick_in, spec_of, ssh_target, store_profile};
use super::{
    BarAction, ConnectSpec, ConnectionState, DisconnectReason, Harness, QuickProtocol, Recording,
    RecordingTransport, SSH_PASSWORD, SshServer, TabId, Target, Warning, bar, close_tab, connect,
    is_connected, saved, states_until, system_harness,
};
use crate::session::spec::profiles_in;
use crate::session::test_support::{bounded, wait_until};

/// The pause after every step, so each knock has landed before the next step or the dial.
const PAUSE_MS: u32 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arrival {
    Tcp(u16),
    Udp(u16),
}

/// A TCP and a UDP knock port that record what reaches them, and a public port that relays to
/// the server only after the expected knocks (each opening lasts for one connection).
struct Gate {
    port: u16,
    ports: Vec<(KnockProtocol, u16)>,
    arrivals: Arc<Mutex<Vec<Arrival>>>,
    expected: Arc<Mutex<Vec<Arrival>>>,
    forwarded: Arc<AtomicUsize>,
    tasks: Vec<JoinHandle<()>>,
}

impl Gate {
    async fn start(server: &SshServer) -> Self {
        let arrivals: Arc<Mutex<Vec<Arrival>>> = Arc::default();
        let mut tasks = Vec::new();
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
        let tcp_port = tcp.local_addr().expect("address").port();
        let log = arrivals.clone();
        tasks.push(tokio::spawn(async move {
            while tcp.accept().await.is_ok() {
                log.lock().unwrap().push(Arrival::Tcp(tcp_port));
            }
        }));
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
        let udp_port = udp.local_addr().expect("address").port();
        let log = arrivals.clone();
        tasks.push(tokio::spawn(async move {
            let mut buffer = [0u8; 16];
            while udp.recv_from(&mut buffer).await.is_ok() {
                log.lock().unwrap().push(Arrival::Udp(udp_port));
            }
        }));
        let expected = Arc::new(Mutex::new(vec![
            Arrival::Tcp(tcp_port),
            Arrival::Udp(udp_port),
        ]));
        let public = TcpListener::bind("127.0.0.1:0").await.expect("bind gate");
        let port = public.local_addr().expect("address").port();
        let forwarded = Arc::new(AtomicUsize::new(0));
        let (seen, wanted, count) = (arrivals.clone(), expected.clone(), forwarded.clone());
        let upstream = server.addr;
        let opened = Arc::new(AtomicUsize::new(0));
        tasks.push(tokio::spawn(async move {
            while let Ok((mut client, _)) = public.accept().await {
                let fresh = {
                    let seen = seen.lock().unwrap();
                    let from = opened.load(Ordering::SeqCst);
                    let opens = seen.get(from..) == Some(wanted.lock().unwrap().as_slice());
                    if opens {
                        opened.store(seen.len(), Ordering::SeqCst);
                    }
                    opens
                };
                if !fresh {
                    continue;
                }
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut server) = TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
            }
        }));
        Self {
            port,
            ports: vec![
                (KnockProtocol::Tcp, tcp_port),
                (KnockProtocol::Udp, udp_port),
            ],
            arrivals,
            expected,
            forwarded,
            tasks,
        }
    }

    /// The knocks in the order the gate expects.
    fn sequence(&self) -> KnockSequence {
        self.sequence_in(&[0, 1])
    }

    /// The bound knock ports picked by index, in that order.
    fn sequence_in(&self, order: &[usize]) -> KnockSequence {
        KnockSequence(
            order
                .iter()
                .map(|&index| KnockStep {
                    port: self.ports[index].1,
                    protocol: self.ports[index].0,
                    delay_ms: PAUSE_MS,
                })
                .collect(),
        )
    }

    fn arrival(&self, index: usize) -> Arrival {
        match self.ports[index] {
            (KnockProtocol::Tcp, port) => Arrival::Tcp(port),
            (KnockProtocol::Udp, port) => Arrival::Udp(port),
        }
    }

    /// The gate now expects the knock ports in `order`.
    fn expect(&self, order: &[usize]) {
        *self.expected.lock().unwrap() = order.iter().map(|&index| self.arrival(index)).collect();
    }

    fn arrivals(&self) -> Vec<Arrival> {
        self.arrivals.lock().unwrap().clone()
    }

    fn forwarded(&self) -> usize {
        self.forwarded.load(Ordering::SeqCst)
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn ssh_on(port: u16, knock: Option<KnockSequence>) -> SshSessionConfig {
    SshSessionConfig {
        host: "127.0.0.1".into(),
        port: Some(port),
        auth_method: Some(SshAuthMethod::Password),
        username: Some("alice".into()),
        options: SshSessionOptions {
            knock,
            ..SshSessionOptions::default()
        },
        ..bare_ssh("gated")
    }
}

/// An SSH session to the gate that sets `knock` itself.
fn session_on(gate: &Gate, knock: Option<KnockSequence>) -> Session {
    saved("gated", ProtocolConfig::Ssh(ssh_on(gate.port, knock)))
}

fn spec_for(session: &Session) -> ConnectSpec {
    ConnectSpec::from_session(
        session,
        &crate::session::spec::no_profiles(),
        &HashMap::<SessionId, Session>::new(),
        &ProxyMode::System,
        false,
    )
    .expect("spec")
}

fn warnings(h: &Harness, tab: TabId) -> Vec<Warning> {
    h.sessions
        .status(tab)
        .map(|status| status.warnings().to_vec())
        .unwrap_or_default()
}

/// Connects `spec` and waits until it is up.
async fn connected(h: &mut Harness, spec: ConnectSpec) -> TabId {
    let tab = connect(h, spec);
    states_until(h, tab, is_connected).await;
    tab
}

/// Connects `spec` and waits until the connect has failed.
async fn refused(h: &mut Harness, spec: ConnectSpec) -> ConnectionState {
    let tab = connect(h, spec);
    let seen = states_until(h, tab, ConnectionState::is_disconnected).await;
    close_tab(h, tab);
    seen.last().cloned().expect("a state")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_its_own_sequence_connects_to_a_gated_server() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());

    let tab = connected(&mut h, spec_for(&session_on(&gate, Some(gate.sequence())))).await;

    assert_eq!(gate.arrivals(), [gate.arrival(0), gate.arrival(1)]);
    assert_eq!(gate.forwarded(), 1);
    assert!(!warnings(&h, tab).contains(&Warning::KnockNotSent));
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_sequence_the_same_server_refuses() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());

    let state = refused(&mut h, spec_for(&session_on(&gate, None))).await;

    assert!(
        matches!(state, ConnectionState::Disconnected(_)),
        "{state:?}"
    );
    assert_eq!(gate.forwarded(), 0);
    assert!(gate.arrivals().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sequence_of_the_configured_profile_is_sent_when_the_session_has_none() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let dir = h.dir.path().to_owned();
    let mut profile = SshProtocolProfile::empty("Gated".into());
    profile.ssh.knock = Some(gate.sequence());
    store_profile(&dir, &profile, false);
    let mut session = session_on(&gate, None);
    session.protocol_profile = Some(profile.id);

    let tab = connected(
        &mut h,
        ConnectSpec::from_session(
            &session,
            &profiles_in(&dir),
            &HashMap::<SessionId, Session>::new(),
            &ProxyMode::System,
            false,
        )
        .expect("spec"),
    )
    .await;

    assert_eq!(gate.forwarded(), 1);
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sequence_of_the_default_profile_is_sent_when_the_session_names_no_profile() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let dir = h.dir.path().to_owned();
    let mut profile = SshProtocolProfile::empty("Default".into());
    profile.ssh.knock = Some(gate.sequence());
    store_profile(&dir, &profile, true);

    let tab = connected(&mut h, spec_of(&dir, &session_on(&gate, None))).await;

    assert_eq!(gate.forwarded(), 1);
    close_tab(&mut h, tab);
}

#[test]
fn a_named_profile_does_not_read_the_default_profiles_sequence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let step = |port| KnockStep {
        port,
        protocol: KnockProtocol::Tcp,
        delay_ms: 0,
    };
    let mut default = SshProtocolProfile::empty("Default".into());
    default.ssh.knock = Some(KnockSequence(vec![step(7001)]));
    store_profile(dir.path(), &default, true);
    let named = SshProtocolProfile::empty("Named".into());
    store_profile(dir.path(), &named, false);
    let mut own = saved("router", ProtocolConfig::Ssh(bare_ssh("router")));
    own.protocol_profile = Some(named.id);
    let unnamed = saved("other", ProtocolConfig::Ssh(bare_ssh("other")));

    assert!(
        ssh_target(&spec_of(dir.path(), &own))
            .options
            .knock
            .is_empty()
    );
    assert_eq!(
        ssh_target(&spec_of(dir.path(), &unnamed)).options.knock,
        KnockSequence(vec![step(7001)])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_with_an_empty_sequence_overrides_the_profiles_and_sends_nothing() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let dir = h.dir.path().to_owned();
    let mut profile = SshProtocolProfile::empty("Default".into());
    profile.ssh.knock = Some(gate.sequence());
    store_profile(&dir, &profile, true);
    let session = session_on(&gate, Some(KnockSequence::default()));
    let spec = spec_of(&dir, &session);
    assert!(ssh_target(&spec).options.knock.is_empty());

    let state = refused(&mut h, spec).await;

    assert!(
        matches!(state, ConnectionState::Disconnected(_)),
        "{state:?}"
    );
    assert!(gate.arrivals().is_empty(), "no knock was sent");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sftp_session_dials_with_the_sequence() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let dir = h.dir.path().to_owned();
    let mut profile = SftpProtocolProfile::empty("Files".into());
    profile.ssh.knock = Some(gate.sequence());
    store_profile(&dir, &profile, true);
    let session = saved("files", ProtocolConfig::Sftp(ssh_on(gate.port, None)));
    let spec = spec_of(&dir, &session);
    let dialer = h.sessions.file_dialer(&spec).expect("a dialer");

    let dial = tokio::spawn(dialer.dial());
    bounded(async {
        while !dial.is_finished() {
            h.pump();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    let client = dial.await.expect("joined").expect("connected");

    assert_eq!(gate.arrivals(), [gate.arrival(0), gate.arrival(1)]);
    assert_eq!(gate.forwarded(), 1);
    client.disconnect().await.expect("disconnect");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_stored_sequence_fails_the_launch_without_naming_a_port() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let long = KnockSequence(
        (0..17)
            .map(|_| KnockStep {
                port: 48_213,
                protocol: KnockProtocol::Tcp,
                delay_ms: 0,
            })
            .collect(),
    );

    let state = refused(&mut h, spec_for(&session_on(&gate, Some(long)))).await;

    let ConnectionState::Disconnected(DisconnectReason::NotStarted { detail }) = state else {
        panic!("{state:?}");
    };
    assert!(detail.contains("at most 16 steps"), "{detail}");
    assert!(!detail.contains("48213"), "{detail}");
    assert!(gate.arrivals().is_empty());
}

/// The bastion session on `gate` (it sets `knock` itself) and `inner` behind it, which sets
/// `inner_knock` and dials the test server directly through the bastion.
fn behind(
    gate: &Gate,
    knock: Option<KnockSequence>,
    server: &SshServer,
    inner_knock: Option<KnockSequence>,
) -> (Session, Session) {
    let bastion = saved("bastion", ProtocolConfig::Ssh(ssh_on(gate.port, knock)));
    let mut config = ssh_on(server.addr.port(), inner_knock);
    config.proxy = Some(ProxyRef::Session(bastion.id).into());
    (bastion, saved("inner", ProtocolConfig::Ssh(config)))
}

fn chain_spec(bastion: &Session, inner: &Session) -> ConnectSpec {
    let store: HashMap<SessionId, Session> = [bastion, inner]
        .into_iter()
        .map(|session| (session.id, session.clone()))
        .collect();
    ConnectSpec::from_session(
        inner,
        &crate::session::spec::no_profiles(),
        &store,
        &ProxyMode::System,
        false,
    )
    .expect("chain")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn behind_a_jump_host_only_the_jump_host_is_knocked_and_the_notice_shows() {
    let server = SshServer::start().await;
    let hop_gate = Gate::start(&server).await;
    let destination_gate = Gate::start(&server).await;
    let (bastion, inner) = behind(
        &hop_gate,
        Some(hop_gate.sequence()),
        &server,
        Some(destination_gate.sequence()),
    );
    let spec = chain_spec(&bastion, &inner);
    assert!(ssh_target(&spec).knock_unsent());
    let mut h = system_harness(Some(&server), FakeBackend::new());

    let tab = connected(&mut h, spec).await;

    assert_eq!(
        hop_gate.arrivals(),
        [hop_gate.arrival(0), hop_gate.arrival(1)]
    );
    assert_eq!(hop_gate.forwarded(), 1, "the jump host is knocked once");
    assert!(
        destination_gate.arrivals().is_empty(),
        "the destination is reached through the jump host"
    );
    assert!(warnings(&h, tab).contains(&Warning::KnockNotSent));
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destination_without_a_sequence_behind_a_jump_host_shows_no_notice() {
    let server = SshServer::start().await;
    let hop_gate = Gate::start(&server).await;
    let (bastion, inner) = behind(&hop_gate, Some(hop_gate.sequence()), &server, None);
    let mut h = system_harness(Some(&server), FakeBackend::new());

    let tab = connected(&mut h, chain_spec(&bastion, &inner)).await;

    assert!(!warnings(&h, tab).contains(&Warning::KnockNotSent));
    close_tab(&mut h, tab);
}

#[test]
fn a_jump_host_from_the_profile_or_a_proxy_leaves_the_destination_unknocked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sequence = KnockSequence(vec![KnockStep {
        port: 7001,
        protocol: KnockProtocol::Tcp,
        delay_ms: 0,
    }]);
    let mut bastion = saved("bastion", ProtocolConfig::Ssh(bare_ssh("bastion")));
    *bastion.protocol.proxy_mut().expect("network") = Some(ProxyChoice::Direct);
    let mut profile = SshProtocolProfile::empty("Default".into());
    profile.ssh.knock = Some(sequence.clone());
    profile.connect_through.connect_through = Some(ProxyChoice::Via(ProxyRef::Session(bastion.id)));
    store_profile(dir.path(), &profile, true);
    let target = saved("inner", ProtocolConfig::Ssh(bare_ssh("inner")));
    let lookup: HashMap<SessionId, Session> = [&bastion, &target]
        .into_iter()
        .map(|session| (session.id, session.clone()))
        .collect();
    let proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "socks.corp".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: transitus_core::model::SocksVersion::V5,
    });

    let through_profile = ConnectSpec::from_session(
        &target,
        &profiles_in(dir.path()),
        &lookup,
        &ProxyMode::System,
        false,
    )
    .expect("profile jump host");
    let through_proxy =
        ConnectSpec::from_session(&target, &profiles_in(dir.path()), &lookup, &proxy, true)
            .expect("app proxy");

    for spec in [&through_profile, &through_proxy] {
        let ssh = ssh_target(spec);
        assert!(ssh.chain.is_some());
        assert_eq!(
            ssh.options.knock, sequence,
            "the destination still resolves it"
        );
        assert!(ssh.dialled_knock().is_empty());
        assert!(ssh.knock_unsent());
    }
    let chain = ssh_target(&through_proxy).chain.as_ref().expect("a chain");
    assert!(matches!(chain.hops(), [JumpHop::Proxy(_)]), "{chain:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_connect_never_knocks_even_when_the_default_profile_has_a_sequence() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let dir = h.dir.path().to_owned();
    let mut profile = SshProtocolProfile::empty("Default".into());
    profile.ssh.knock = Some(gate.sequence());
    store_profile(&dir, &profile, true);
    let spec = quick_in(
        &dir,
        QuickProtocol::Ssh,
        &format!("alice@127.0.0.1:{}", gate.port),
    );
    let Target::Ssh(ssh) = &spec.target else {
        panic!("{spec:?}");
    };
    assert!(ssh.options.knock.is_empty());
    assert!(!ssh.knock_unsent());

    let state = refused(&mut h, spec).await;

    assert!(
        matches!(state, ConnectionState::Disconnected(_)),
        "{state:?}"
    );
    assert!(gate.arrivals().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_sends_the_sequence_the_profile_holds_now() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    let mut profile = SshProtocolProfile::empty("Default".into());
    profile.ssh.knock = Some(gate.sequence());
    store_profile(&dir, &profile, true);
    let session = session_on(&gate, None);
    transitus_core::storage::TypedStore::<Session>::open(&dir, 5)
        .expect("session store")
        .save(&session)
        .expect("save");
    let before: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    let tab = h
        .sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a tab");
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(gate.forwarded(), 1);

    profile.ssh.knock = Some(gate.sequence_in(&[1, 0]));
    store_profile(&dir, &profile, true);
    gate.expect(&[1, 0]);
    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;

    assert_eq!(gate.forwarded(), 2);
    wait_until(|| gate.arrivals().len() == 4).await;
    assert_eq!(
        gate.arrivals()[2..],
        [gate.arrival(1), gate.arrival(0)],
        "the edited order was sent"
    );
    close_tab(&mut h, tab);
}

#[test]
fn the_connect_clock_adds_the_budget_of_the_sequence_that_is_sent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sequence = KnockSequence(vec![
        KnockStep {
            port: 7001,
            protocol: KnockProtocol::Tcp,
            delay_ms: 400,
        },
        KnockStep {
            port: 7002,
            protocol: KnockProtocol::Udp,
            delay_ms: 100,
        },
    ]);
    let base = DEFAULT_CONNECT_TIMEOUT + SIGN_IN_TIMEOUT;
    let mut direct = bare_ssh("router");
    direct.options.knock = Some(sequence.clone());
    let spec = spec_of(dir.path(), &saved("router", ProtocolConfig::Ssh(direct)));
    assert_eq!(spec.connect_timeout(), Some(base + sequence.budget()));
    assert!(spec.connect_timeout() > Some(base));

    let plain = spec_of(
        dir.path(),
        &saved("plain", ProtocolConfig::Ssh(bare_ssh("plain"))),
    );
    assert_eq!(plain.connect_timeout(), Some(base));

    let bastion = saved("bastion", ProtocolConfig::Ssh(bare_ssh("bastion")));
    let mut inner = bare_ssh("inner");
    inner.options.knock = Some(sequence);
    inner.proxy = Some(ProxyRef::Session(bastion.id).into());
    let inner = saved("inner", ProtocolConfig::Ssh(inner));
    let store: HashMap<SessionId, Session> = [&bastion, &inner]
        .into_iter()
        .map(|session| (session.id, session.clone()))
        .collect();
    let chained = ConnectSpec::from_session(
        &inner,
        &profiles_in(dir.path()),
        &store,
        &ProxyMode::System,
        false,
    )
    .expect("chain");
    assert_eq!(
        chained.connect_timeout(),
        None,
        "a chain has the budgets of its hops, and its destination is not knocked"
    );
}

/// A harness whose registry connects through `open_system`, as the app does, so a policy saved
/// later reaches the connections that start afterwards.
fn live_harness() -> Harness {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    h.sessions.open_system(
        h.dir.path(),
        &h.effective,
        crate::session_lock::VaultSlot::default(),
        None,
    );
    let hub = h.sessions.hub_rx.take().expect("the prompt hub");
    h.answering(hub, Some(SSH_PASSWORD))
}

/// Saves the administrator's choice on knocking as the Settings window would apply it.
fn allow_knocking(h: &mut Harness, allowed: bool) -> bool {
    h.effective.ssh_port_knocking = allowed;
    h.sessions.refresh_policy(&h.effective)
}

/// A session that dials `server` directly and holds the sequence of `gate`, so a knock that is
/// sent shows on the gate's ports while the connection itself does not depend on it.
fn direct_with_sequence(server: &SshServer, gate: &Gate) -> Session {
    saved(
        "direct",
        ProtocolConfig::Ssh(ssh_on(server.addr.port(), Some(gate.sequence()))),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_forbidding_knocking_stops_the_knock_of_new_tabs_and_says_so_once() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = live_harness();
    let spec = spec_for(&direct_with_sequence(&server, &gate));

    let allowed = connected(&mut h, spec.clone()).await;
    assert_eq!(gate.arrivals(), [gate.arrival(0), gate.arrival(1)]);
    assert!(warnings(&h, allowed).is_empty(), "knocking is allowed");

    assert!(allow_knocking(&mut h, false));
    let denied = connected(&mut h, spec).await;

    assert_eq!(
        gate.arrivals().len(),
        2,
        "the second tab sent no knock: {:?}",
        gate.arrivals()
    );
    let held = warnings(&h, denied);
    assert_eq!(
        held.iter()
            .filter(|warning| **warning == Warning::KnockDenied)
            .count(),
        1,
        "{held:?}"
    );
    assert_eq!(
        Warning::KnockDenied.text(),
        "Port knocking is turned off by your administrator"
    );
    close_tab(&mut h, allowed);
    close_tab(&mut h, denied);

    assert!(allow_knocking(&mut h, true));
    let again = connected(&mut h, spec_for(&direct_with_sequence(&server, &gate))).await;
    assert_eq!(
        gate.arrivals().len(),
        4,
        "allowing it again sends the knock"
    );
    assert!(warnings(&h, again).is_empty());
    close_tab(&mut h, again);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forbidden_knock_leaves_a_session_without_a_sequence_without_a_notice() {
    let server = SshServer::start().await;
    let mut h = live_harness();
    assert!(allow_knocking(&mut h, false));
    let session = saved(
        "plain",
        ProtocolConfig::Ssh(ssh_on(server.addr.port(), None)),
    );

    let tab = connected(&mut h, spec_for(&session)).await;

    assert!(warnings(&h, tab).is_empty());
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forbidden_knock_also_stops_the_jump_hosts_and_the_denial_replaces_the_hop_notice() {
    let server = SshServer::start().await;
    let hop_gate = Gate::start(&server).await;
    let destination_gate = Gate::start(&server).await;
    let (bastion, inner) = behind(
        &hop_gate,
        Some(hop_gate.sequence()),
        &server,
        Some(destination_gate.sequence()),
    );
    let mut h = live_harness();
    assert!(allow_knocking(&mut h, false));

    let tab = connect(&mut h, chain_spec(&bastion, &inner));
    states_until(&mut h, tab, ConnectionState::is_disconnected).await;

    assert!(hop_gate.arrivals().is_empty(), "the jump host got no knock");
    assert!(destination_gate.arrivals().is_empty());
    assert_eq!(hop_gate.forwarded(), 0, "its firewall stayed closed");
    let held = warnings(&h, tab);
    assert!(held.contains(&Warning::KnockDenied), "{held:?}");
    assert!(!held.contains(&Warning::KnockNotSent), "{held:?}");
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forbidden_knock_is_not_sent_by_a_file_session_either() {
    let server = SshServer::start().await;
    let gate = Gate::start(&server).await;
    let mut h = live_harness();
    let session = saved(
        "files",
        ProtocolConfig::Sftp(ssh_on(server.addr.port(), Some(gate.sequence()))),
    );
    let dial = |h: &mut Harness| {
        let dialer = h
            .sessions
            .file_dialer(&spec_for(&session))
            .expect("a dialer");
        let notice = dialer.knock_notice.clone();
        (tokio::spawn(dialer.dial()), notice)
    };

    let (allowed, notice) = dial(&mut h);
    assert_eq!(notice, None);
    finish_dial(&mut h, allowed).await;
    assert_eq!(gate.arrivals().len(), 2);

    assert!(allow_knocking(&mut h, false));
    let (denied, notice) = dial(&mut h);
    assert_eq!(
        notice.as_deref(),
        Some(Warning::KnockDenied.text().as_str())
    );
    finish_dial(&mut h, denied).await;
    assert_eq!(gate.arrivals().len(), 2, "no second knock");
}

/// Pumps the prompts until the dial is done, then closes the client.
async fn finish_dial(
    h: &mut Harness,
    dial: JoinHandle<Result<transitus_ssh::client::SshClient, String>>,
) {
    bounded(async {
        while !dial.is_finished() {
            h.pump();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    let client = dial.await.expect("joined").expect("connected");
    client.disconnect().await.expect("disconnect");
}

#[test]
fn the_knock_notice_says_why_a_sequence_goes_unsent_and_the_policy_wins() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sequence = KnockSequence(vec![KnockStep {
        port: 7001,
        protocol: KnockProtocol::Tcp,
        delay_ms: 0,
    }]);
    let bastion = saved("bastion", ProtocolConfig::Ssh(bare_ssh("bastion")));
    let mut direct = bare_ssh("direct");
    direct.options.knock = Some(sequence.clone());
    let mut inner = bare_ssh("inner");
    inner.options.knock = Some(sequence);
    inner.proxy = Some(ProxyRef::Session(bastion.id).into());
    let inner = saved("inner", ProtocolConfig::Ssh(inner));
    let lookup: HashMap<SessionId, Session> = [&bastion, &inner]
        .into_iter()
        .map(|session| (session.id, session.clone()))
        .collect();
    let chained = ConnectSpec::from_session(
        &inner,
        &profiles_in(dir.path()),
        &lookup,
        &ProxyMode::System,
        false,
    )
    .expect("chain");
    let direct = spec_of(dir.path(), &saved("direct", ProtocolConfig::Ssh(direct)));
    let plain = spec_of(
        dir.path(),
        &saved("plain", ProtocolConfig::Ssh(bare_ssh("plain"))),
    );

    assert_eq!(ssh_target(&direct).knock_warning(false), None);
    assert_eq!(
        ssh_target(&direct).knock_warning(true),
        Some(Warning::KnockDenied)
    );
    assert_eq!(
        ssh_target(&chained).knock_warning(false),
        Some(Warning::KnockNotSent)
    );
    assert_eq!(
        ssh_target(&chained).knock_warning(true),
        Some(Warning::KnockDenied)
    );
    assert_eq!(ssh_target(&plain).knock_warning(true), None);
}
