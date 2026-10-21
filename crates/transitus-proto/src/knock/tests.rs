use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;
use transitus_core::model::KnockStep;

use super::*;

const DNS: Duration = Duration::from_secs(2);

fn step(port: u16, protocol: KnockProtocol, delay_ms: u32) -> KnockStep {
    KnockStep {
        port,
        protocol,
        delay_ms,
    }
}

fn tcp(port: u16, delay_ms: u32) -> KnockStep {
    step(port, KnockProtocol::Tcp, delay_ms)
}

fn udp(port: u16, delay_ms: u32) -> KnockStep {
    step(port, KnockProtocol::Udp, delay_ms)
}

fn seq(steps: Vec<KnockStep>) -> KnockSequence {
    KnockSequence(steps)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Sent {
    Tcp(SocketAddr),
    Udp(SocketAddr),
}

/// How the fake answers a TCP knock.
#[derive(Clone, Copy)]
enum TcpAnswer {
    Sent,
    Hang,
    Fail,
}

/// Records every call; sleeps on tokio's clock so paused time runs it instantly.
#[derive(Clone)]
struct Fake {
    log: Arc<Mutex<Vec<Sent>>>,
    resolved: Arc<AtomicUsize>,
    addresses: Result<Vec<IpAddr>, io::ErrorKind>,
    /// The answer for the send with this (1-based) number, `Sent` otherwise.
    tcp: Vec<(usize, TcpAnswer)>,
}

impl Fake {
    fn new() -> Self {
        Self {
            log: Arc::default(),
            resolved: Arc::default(),
            addresses: Ok(vec![at(10, 0).ip(), at(11, 0).ip()]),
            tcp: Vec::new(),
        }
    }

    fn sent(&self) -> Vec<Sent> {
        self.log.lock().unwrap().clone()
    }

    fn lookups(&self) -> usize {
        self.resolved.load(Ordering::SeqCst)
    }
}

impl KnockTransport for Fake {
    async fn resolve(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
        self.resolved.fetch_add(1, Ordering::SeqCst);
        self.addresses.clone().map_err(io::Error::from)
    }

    async fn send_tcp(&self, addr: SocketAddr) -> io::Result<()> {
        let number = {
            let mut log = self.log.lock().unwrap();
            log.push(Sent::Tcp(addr));
            log.len()
        };
        let answer = self
            .tcp
            .iter()
            .find(|(step, _)| *step == number)
            .map_or(TcpAnswer::Sent, |(_, answer)| *answer);
        match answer {
            TcpAnswer::Sent => Ok(()),
            TcpAnswer::Hang => std::future::pending().await,
            TcpAnswer::Fail => Err(io::Error::from(io::ErrorKind::NetworkUnreachable)),
        }
    }

    async fn send_udp(&self, addr: SocketAddr) -> io::Result<()> {
        self.log.lock().unwrap().push(Sent::Udp(addr));
        Ok(())
    }

    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

fn at(octet: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)), port)
}

#[tokio::test(start_paused = true)]
async fn every_step_goes_to_the_first_address_in_order_after_one_lookup() {
    let fake = Fake::new();
    let target = PortKnocker::new(fake.clone())
        .run(
            "host.example",
            &seq(vec![tcp(7001, 0), udp(7002, 0), tcp(7003, 0)]),
            DNS,
        )
        .await
        .unwrap();
    assert_eq!(target.address, at(10, 0).ip());
    assert_eq!(
        fake.sent(),
        vec![
            Sent::Tcp(at(10, 7001)),
            Sent::Udp(at(10, 7002)),
            Sent::Tcp(at(10, 7003)),
        ]
    );
    assert_eq!(fake.lookups(), 1);
}

#[tokio::test(start_paused = true)]
async fn the_delay_after_every_step_is_honoured_including_the_last() {
    let started = Instant::now();
    PortKnocker::new(Fake::new())
        .run(
            "host.example",
            &seq(vec![tcp(1, 100), udp(2, 400), tcp(3, 1_000)]),
            DNS,
        )
        .await
        .unwrap();
    assert_eq!(started.elapsed(), Duration::from_millis(1_500));
}

#[tokio::test(start_paused = true)]
async fn a_tcp_knock_that_never_completes_is_cut_at_the_wait_and_counts_as_sent() {
    let mut fake = Fake::new();
    fake.tcp = vec![(1, TcpAnswer::Hang), (2, TcpAnswer::Hang)];
    let sequence = seq(vec![tcp(1, 0), tcp(2, 0), tcp(3, 0)]);
    let started = Instant::now();
    PortKnocker::new(fake.clone())
        .run("host.example", &sequence, DNS)
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(elapsed, KNOCK_TCP_WAIT * 2);
    assert!(elapsed <= sequence.budget());
    assert_eq!(fake.sent().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_run_where_every_step_hangs_takes_exactly_the_budget() {
    let mut fake = Fake::new();
    fake.tcp = vec![(1, TcpAnswer::Hang), (2, TcpAnswer::Hang)];
    let sequence = seq(vec![tcp(1, 300), tcp(2, 300)]);
    let started = Instant::now();
    PortKnocker::new(fake)
        .run("host.example", &sequence, DNS)
        .await
        .unwrap();
    assert_eq!(started.elapsed(), sequence.budget());
}

#[tokio::test(start_paused = true)]
async fn a_failing_step_does_not_stop_the_next_one() {
    let mut fake = Fake::new();
    fake.tcp = vec![(2, TcpAnswer::Fail)];
    PortKnocker::new(fake.clone())
        .run(
            "host.example",
            &seq(vec![tcp(1, 0), tcp(2, 0), tcp(3, 0)]),
            DNS,
        )
        .await
        .unwrap();
    assert_eq!(fake.sent().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_failed_lookup_aborts_before_any_send() {
    let mut fake = Fake::new();
    fake.addresses = Err(io::ErrorKind::NotFound);
    let result = PortKnocker::new(fake.clone())
        .run("host.example", &seq(vec![tcp(1, 0)]), DNS)
        .await;
    assert!(
        matches!(result, Err(KnockRunError::Resolve { .. })),
        "{result:?}"
    );
    assert!(fake.sent().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_host_without_an_address_aborts_before_any_send() {
    let mut fake = Fake::new();
    fake.addresses = Ok(Vec::new());
    let result = PortKnocker::new(fake.clone())
        .run("host.example", &seq(vec![tcp(1, 0)]), DNS)
        .await;
    assert!(
        matches!(result, Err(KnockRunError::NoAddress { .. })),
        "{result:?}"
    );
    assert!(fake.sent().is_empty());
}

/// Never answers the lookup.
#[derive(Clone)]
struct SlowResolver(Fake);

impl KnockTransport for SlowResolver {
    async fn resolve(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
        std::future::pending().await
    }

    async fn send_tcp(&self, addr: SocketAddr) -> io::Result<()> {
        self.0.send_tcp(addr).await
    }

    async fn send_udp(&self, addr: SocketAddr) -> io::Result<()> {
        self.0.send_udp(addr).await
    }

    async fn sleep(&self, duration: Duration) {
        self.0.sleep(duration).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_lookup_past_the_dns_timeout_aborts_before_any_send() {
    let fake = Fake::new();
    let started = Instant::now();
    let result = PortKnocker::new(SlowResolver(fake.clone()))
        .run(
            "host.example",
            &seq(vec![tcp(1, 0)]),
            Duration::from_secs(3),
        )
        .await;
    assert!(
        matches!(result, Err(KnockRunError::ResolveTimeout { .. })),
        "{result:?}"
    );
    assert_eq!(started.elapsed(), Duration::from_secs(3));
    assert!(fake.sent().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_invalid_sequence_aborts_without_resolving() {
    let fake = Fake::new();
    let result = PortKnocker::new(fake.clone())
        .run("host.example", &seq(vec![tcp(0, 0)]), DNS)
        .await;
    assert!(
        matches!(
            result,
            Err(KnockRunError::Invalid(KnockError::ZeroPort { step: 1 }))
        ),
        "{result:?}"
    );
    assert_eq!(fake.lookups(), 0);
    assert!(fake.sent().is_empty());
}

#[tokio::test(start_paused = true)]
async fn ip_literals_skip_the_lookup() {
    for host in ["192.0.2.7", "2001:db8::7", "[2001:db8::7]"] {
        let fake = Fake::new();
        let target = PortKnocker::new(fake.clone())
            .run(host, &seq(vec![udp(9, 0)]), DNS)
            .await
            .unwrap();
        assert_eq!(fake.lookups(), 0, "{host}");
        assert_eq!(
            fake.sent(),
            vec![Sent::Udp(SocketAddr::new(target.address, 9))]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_the_run_mid_sequence_sends_nothing_later() {
    let fake = Fake::new();
    let knocker = PortKnocker::new(fake.clone());
    let sequence = seq(vec![tcp(1, 100), tcp(2, 100), tcp(3, 100)]);
    let cut = tokio::time::timeout(
        Duration::from_millis(150),
        knocker.run("host.example", &sequence, DNS),
    )
    .await;
    assert!(cut.is_err(), "the run should still be going");
    assert_eq!(fake.sent().len(), 2);
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(fake.sent().len(), 2);
}

/// A log writer that keeps everything the subscriber prints.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test(start_paused = true)]
async fn the_log_never_holds_a_port() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .without_time()
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let mut fake = Fake::new();
    // A failing step makes the warning path write too.
    fake.tcp = vec![(2, TcpAnswer::Fail)];
    PortKnocker::new(fake)
        .run(
            "host.example",
            &seq(vec![tcp(7001, 0), tcp(7002, 0), tcp(7003, 0)]),
            DNS,
        )
        .await
        .unwrap();
    let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("host.example"), "{text}");
    assert!(text.contains("steps=3"), "{text}");
    assert!(text.contains("WARN"), "{text}");
    for port in ["7001", "7002", "7003"] {
        assert!(!text.contains(port), "{text}");
    }
}

/// Accepts connections on `listener` for good and reports the listener's number for each.
fn watch(listener: TcpListener, number: usize, tx: &mpsc::UnboundedSender<usize>) {
    let tx = tx.clone();
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            let _ = tx.send(number);
        }
    });
}

/// Knocks three listeners bound on `ip` through `host`; skips when `ip` cannot be bound.
async fn real_tcp_knocks(host: &str, ip: IpAddr) {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut steps = Vec::new();
    for number in 0..3 {
        let Ok(listener) = TcpListener::bind((ip, 0)).await else {
            return;
        };
        steps.push(tcp(listener.local_addr().unwrap().port(), 20));
        watch(listener, number, &tx);
    }
    let target = PortKnocker::system()
        .run(host, &seq(steps), DNS)
        .await
        .unwrap();
    assert_eq!(target.address, ip);
    let mut order = Vec::new();
    for _ in 0..3 {
        let number = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a knock arrived")
            .unwrap();
        order.push(number);
    }
    assert_eq!(order, vec![0, 1, 2]);
    // Anything beyond one connection per step would show up while the listeners still run.
    let extra = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await;
    assert!(extra.is_err(), "more than one connection per step");
}

#[tokio::test]
async fn real_tcp_knocks_connect_once_per_step_in_order_over_ipv4() {
    real_tcp_knocks("127.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
}

#[tokio::test]
async fn real_tcp_knocks_connect_once_per_step_in_order_over_ipv6() {
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    real_tcp_knocks("::1", ip).await;
    real_tcp_knocks("[::1]", ip).await;
}

#[tokio::test]
async fn a_hostname_resolves_once_and_the_knock_reaches_that_address() {
    let first = tokio::net::lookup_host(("localhost", 0))
        .await
        .unwrap()
        .next()
        .unwrap()
        .ip();
    real_tcp_knocks("localhost", first).await;
}

async fn real_udp_knocks(host: &str, ip: IpAddr) {
    let Ok(socket) = UdpSocket::bind((ip, 0)).await else {
        return;
    };
    let port = socket.local_addr().unwrap().port();
    let target = PortKnocker::system()
        .run(host, &seq(vec![udp(port, 0)]), DNS)
        .await
        .unwrap();
    assert_eq!(target.address, ip);
    let mut buf = [0xffu8; 16];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("the datagram arrived")
        .unwrap();
    assert_eq!(&buf[..len], &[0u8]);
    let extra = tokio::time::timeout(Duration::from_millis(100), socket.recv_from(&mut buf)).await;
    assert!(extra.is_err(), "more than one datagram per step");
}

#[tokio::test]
async fn a_real_udp_knock_is_one_zero_byte_over_ipv4() {
    real_udp_knocks("127.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
}

#[tokio::test]
async fn a_real_udp_knock_is_one_zero_byte_over_ipv6() {
    real_udp_knocks("::1", IpAddr::V6(Ipv6Addr::LOCALHOST)).await;
}
