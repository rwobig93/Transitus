//! Where the RDP byte stream comes from: a [`Dialer`] opens one per connection attempt, a
//! direct TCP connection ([`Dialer::tcp`]) or anything else that carries bytes to the server,
//! such as a SSH tunnel (`transitus_ssh::tunnel::TunnelStream`, via [`Dialer::new`] and
//! [`sync_stream`]) or an RD Gateway tunnel ([`crate::gateway::GatewayDialer`]).

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use transitus_core::model::{GatewayRoute, RdpGatewayUsage};

use crate::BoxFuture;
use crate::gateway::GatewayLimits;

/// TCP keepalive idle time, so a silently dead link surfaces as a read error (and a
/// reconnect) instead of a frozen desktop. RDP itself has no keepalive PDU.
pub const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);

/// A byte stream IronRDP can frame (it wants `Sync`).
pub trait RdpStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static> RdpStream for T {}

/// An open stream plus the local address the server is told about (a placeholder for tunnels).
pub struct Connection {
    pub stream: Box<dyn RdpStream>,
    pub local_addr: SocketAddr,
    gateway_limits: Option<GatewayLimits>,
}

impl Connection {
    pub fn new(stream: Box<dyn RdpStream>, local_addr: SocketAddr) -> Self {
        Self {
            stream,
            local_addr,
            gateway_limits: None,
        }
    }

    /// A stream with no meaningful local address (a tunnel).
    pub fn tunnelled(stream: Box<dyn RdpStream>) -> Self {
        Self::new(stream, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
    }

    /// A stream through an RD Gateway, which set `limits` for this connection.
    pub(crate) fn through_gateway(
        stream: Box<dyn RdpStream>,
        local_addr: SocketAddr,
        limits: GatewayLimits,
    ) -> Self {
        Self {
            gateway_limits: Some(limits),
            ..Self::new(stream, local_addr)
        }
    }

    /// The device redirection limits of the RD Gateway the stream goes through; `None` without
    /// a gateway.
    pub fn gateway_limits(&self) -> Option<GatewayLimits> {
        self.gateway_limits
    }
}

type DialFn = dyn Fn() -> BoxFuture<'static, io::Result<Connection>> + Send + Sync;
type RouteFn = dyn Fn(&str, u16) -> BoxFuture<'static, io::Result<Connection>> + Send + Sync;

/// Opens a fresh stream for every connection attempt (reconnects included).
#[derive(Clone)]
pub struct Dialer(Destination);

/// What a [`Dialer`] opens: a fixed destination, or a route to any host and port that a
/// server redirection can point elsewhere.
#[derive(Clone)]
enum Destination {
    Fixed(Arc<DialFn>),
    To {
        dial: Arc<RouteFn>,
        host: String,
        port: u16,
    },
}

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dialer")
    }
}

impl Dialer {
    /// A dialer for one fixed destination; a server redirection cannot be followed through it.
    pub fn new<F>(dial: F) -> Self
    where
        F: Fn() -> BoxFuture<'static, io::Result<Connection>> + Send + Sync + 'static,
    {
        Self(Destination::Fixed(Arc::new(dial)))
    }

    /// A dialer for `host:port` through `dial`, which opens a stream to any host and port, so
    /// a server redirection ([`Self::redirected`]) can reach another destination the same way.
    pub fn routed<F>(host: impl Into<String>, port: u16, dial: F) -> Self
    where
        F: Fn(&str, u16) -> BoxFuture<'static, io::Result<Connection>> + Send + Sync + 'static,
    {
        Self(Destination::To {
            dial: Arc::new(dial),
            host: host.into(),
            port,
        })
    }

    /// A direct TCP connection with Nagle off and TCP keepalive on.
    pub fn tcp(host: impl Into<String>, port: u16) -> Self {
        Self::routed(host, port, |host, port| {
            let host = host.to_owned();
            Box::pin(async move {
                let stream = TcpStream::connect((host.as_str(), port)).await?;
                stream.set_nodelay(true)?;
                if let Err(err) =
                    transitus_proto::keepalive::apply_tcp_keepalive(&stream, TCP_KEEPALIVE_IDLE)
                {
                    tracing::debug!(error = %err, "TCP keepalive could not be enabled");
                }
                let local_addr = stream.local_addr()?;
                Ok(Connection::new(Box::new(stream), local_addr))
            })
        })
    }

    /// A dialer to `host:port` that reaches it through `direct`, through `gateway`, or through
    /// `direct` and then `gateway`, as `usage` says of each destination (a server redirection is
    /// routed again for its new host). A direct attempt that fails or takes longer than
    /// `direct_budget` falls back to the gateway, once; the caller's attempt timeout still
    /// bounds both together. Both dialers must be routed ([`Self::routed`]).
    pub fn by_usage(
        host: impl Into<String>,
        port: u16,
        usage: RdpGatewayUsage,
        direct_budget: Duration,
        direct: Self,
        gateway: Self,
    ) -> Self {
        Self::routed(host, port, move |host, port| {
            let (direct, gateway) = (
                direct.redirected(host, port),
                gateway.redirected(host, port),
            );
            let host = host.to_owned();
            Box::pin(async move {
                let (Some(direct), Some(gateway)) = (direct, gateway) else {
                    return Err(io::Error::other(
                        "a dialer of a fixed destination has no route",
                    ));
                };
                match usage.route(&host) {
                    GatewayRoute::Gateway => gateway.dial().await,
                    GatewayRoute::Direct => direct.dial().await,
                    GatewayRoute::DirectThenGateway => {
                        match tokio::time::timeout(direct_budget, direct.dial()).await {
                            Ok(Ok(connection)) => Ok(connection),
                            Ok(Err(error)) => {
                                tracing::info!(kind = ?error.kind(), "the direct connection failed, trying the RD Gateway");
                                gateway.dial().await
                            }
                            Err(_) => {
                                tracing::info!(
                                    "the direct connection timed out, trying the RD Gateway"
                                );
                                gateway.dial().await
                            }
                        }
                    }
                }
            })
        })
    }

    /// The same route to another destination; `None` for a dialer of a fixed destination.
    pub fn redirected(&self, host: &str, port: u16) -> Option<Self> {
        match &self.0 {
            Destination::Fixed(_) => None,
            Destination::To { dial, .. } => Some(Self(Destination::To {
                dial: dial.clone(),
                host: host.to_owned(),
                port,
            })),
        }
    }

    /// Opens one stream; the session calls this for the first connect and every reconnect.
    pub async fn dial(&self) -> io::Result<Connection> {
        match &self.0 {
            Destination::Fixed(dial) => dial().await,
            Destination::To { dial, host, port } => dial(host, *port).await,
        }
    }
}

/// Makes any `Send` stream usable as an [`RdpStream`].
pub fn sync_stream<S>(stream: S) -> Box<dyn RdpStream>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    Box::new(SyncStream(Mutex::new(stream)))
}

/// A `Mutex` makes the stream `Sync`; it is only ever reached through `&mut`
/// ([`Mutex::get_mut`]), so it never actually locks.
struct SyncStream<S>(Mutex<S>);

impl<S: Unpin> SyncStream<S> {
    fn inner(self: Pin<&mut Self>) -> Pin<&mut S> {
        Pin::new(
            self.get_mut()
                .0
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SyncStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.inner().poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SyncStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.inner().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    /// Not `Sync`, like a tunnel stream may be.
    struct NotSync(tokio::io::DuplexStream, std::cell::Cell<()>);

    impl AsyncRead for NotSync {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for NotSync {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn a_tunnel_like_stream_carries_bytes_through_a_dialer() {
        let (near, mut far) = tokio::io::duplex(1024);
        let slot = std::sync::Mutex::new(Some(near));
        let dialer = Dialer::new(move || {
            let near = slot.lock().expect("slot").take();
            Box::pin(async move {
                let near = near.ok_or_else(|| io::Error::other("dialled twice"))?;
                Ok(Connection::tunnelled(sync_stream(NotSync(
                    near,
                    std::cell::Cell::new(()),
                ))))
            })
        });

        let mut connection = dialer.dial().await.expect("dial");
        connection.stream.write_all(b"ping").await.expect("write");
        let mut buf = [0; 4];
        far.read_exact(&mut buf).await.expect("read");
        assert_eq!(&buf, b"ping");
        assert!(dialer.dial().await.is_err(), "every attempt dials anew");
    }

    #[tokio::test]
    async fn a_closed_port_fails_to_dial() {
        // Bound but never listening, so no parallel test can be handed the port.
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket
            .bind("127.0.0.1:0".parse().expect("address"))
            .expect("bind");
        let port = socket.local_addr().expect("addr").port();
        assert!(Dialer::tcp("127.0.0.1", port).dial().await.is_err());
        drop(socket);
    }

    #[tokio::test]
    async fn a_redirected_tcp_dialer_dials_the_new_endpoint() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let target = listener.local_addr().expect("addr").port();
        // The original destination is a bound, never listening port: dialling it would fail.
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket
            .bind("127.0.0.1:0".parse().expect("address"))
            .expect("bind");
        let unreachable = socket.local_addr().expect("addr").port();
        let dialer = Dialer::tcp("127.0.0.1", unreachable);
        assert!(dialer.dial().await.is_err());

        let redirected = dialer.redirected("127.0.0.1", target).expect("routed");

        let (accepted, dialled) = tokio::join!(listener.accept(), redirected.dial());
        accepted.expect("accept");
        dialled.expect("dial the target");
    }

    #[tokio::test]
    async fn a_routed_dialer_hands_the_destination_to_its_route() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let dialer = Dialer::routed("first", 1, move |host, port| {
            log.lock().expect("log").push(format!("{host}:{port}"));
            Box::pin(async { Err(io::Error::other("no route")) })
        });

        let _ = dialer.dial().await;
        let _ = dialer.redirected("second", 2).expect("routed").dial().await;

        assert_eq!(*seen.lock().expect("log"), ["first:1", "second:2"]);
    }

    #[test]
    fn a_dialer_of_a_fixed_destination_cannot_be_redirected() {
        let dialer = Dialer::new(|| Box::pin(async { Err(io::Error::other("closed")) }));

        assert!(dialer.redirected("h", 1).is_none());
    }

    type Calls = Arc<Mutex<Vec<String>>>;

    /// A routed dialer that records `label@host` per dial, then succeeds or fails.
    fn recording(label: &'static str, calls: &Calls, outcome: Result<(), ()>) -> Dialer {
        let calls = calls.clone();
        Dialer::routed("unused", 0, move |host, _port| {
            calls.lock().expect("calls").push(format!("{label}@{host}"));
            Box::pin(async move {
                match outcome {
                    Ok(()) => {
                        let (near, _far) = tokio::io::duplex(8);
                        Ok(Connection::tunnelled(sync_stream(near)))
                    }
                    Err(()) => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
                }
            })
        })
    }

    fn choosing(
        usage: RdpGatewayUsage,
        host: &str,
        direct: Result<(), ()>,
        gateway: Result<(), ()>,
    ) -> (Dialer, Calls) {
        let calls = Calls::default();
        let dialer = Dialer::by_usage(
            host,
            3389,
            usage,
            Duration::from_secs(5),
            recording("direct", &calls, direct),
            recording("gateway", &calls, gateway),
        );
        (dialer, calls)
    }

    fn dialed(calls: &Calls) -> Vec<String> {
        calls.lock().expect("calls").clone()
    }

    #[tokio::test]
    async fn a_failed_direct_attempt_falls_back_to_the_gateway_once() {
        let (dialer, calls) = choosing(
            RdpGatewayUsage::WhenDirectFails,
            "srv.example.com",
            Err(()),
            Ok(()),
        );
        dialer.dial().await.expect("the gateway connects");
        assert_eq!(
            dialed(&calls),
            ["direct@srv.example.com", "gateway@srv.example.com"]
        );
    }

    #[tokio::test]
    async fn a_direct_attempt_that_connects_never_touches_the_gateway() {
        let (dialer, calls) = choosing(
            RdpGatewayUsage::WhenDirectFails,
            "srv.example.com",
            Ok(()),
            Ok(()),
        );
        dialer.dial().await.expect("direct connects");
        assert_eq!(dialed(&calls), ["direct@srv.example.com"]);
    }

    #[tokio::test]
    async fn when_both_fail_each_is_tried_once_and_the_gateway_error_is_returned() {
        let (dialer, calls) = choosing(
            RdpGatewayUsage::WhenDirectFails,
            "srv.example.com",
            Err(()),
            Err(()),
        );
        assert!(dialer.dial().await.is_err());
        assert_eq!(dialed(&calls).len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_direct_attempt_that_hangs_gives_way_to_the_gateway_at_its_budget() {
        let calls = Calls::default();
        let hanging = Dialer::routed("unused", 0, |_, _| {
            Box::pin(std::future::pending::<io::Result<Connection>>())
        });
        let dialer = Dialer::by_usage(
            "srv.example.com",
            3389,
            RdpGatewayUsage::WhenDirectFails,
            Duration::from_secs(5),
            hanging,
            recording("gateway", &calls, Ok(())),
        );
        let started = tokio::time::Instant::now();
        dialer.dial().await.expect("the gateway connects");
        assert_eq!(started.elapsed(), Duration::from_secs(5));
        assert_eq!(dialed(&calls), ["gateway@srv.example.com"]);
    }

    #[tokio::test]
    async fn always_uses_only_the_gateway_and_bypass_local_splits_by_address() {
        let (dialer, calls) = choosing(RdpGatewayUsage::Always, "10.0.0.5", Ok(()), Ok(()));
        dialer.dial().await.expect("dial");
        assert_eq!(dialed(&calls), ["gateway@10.0.0.5"]);

        let (dialer, calls) = choosing(RdpGatewayUsage::BypassLocal, "10.0.0.5", Ok(()), Ok(()));
        dialer.dial().await.expect("dial");
        assert_eq!(dialed(&calls), ["direct@10.0.0.5"]);

        let moved = dialer.redirected("srv.example.com", 3389).expect("routed");
        moved.dial().await.expect("dial");
        assert_eq!(
            dialed(&calls),
            ["direct@10.0.0.5", "gateway@srv.example.com"],
            "a redirection is routed again by its new host"
        );

        let (dialer, calls) = choosing(RdpGatewayUsage::BypassLocal, "fileserver", Ok(()), Ok(()));
        dialer.dial().await.expect("dial");
        assert_eq!(dialed(&calls), ["direct@fileserver"], "dotless is local");
    }
}
