//! Where the RDP byte stream comes from: a [`Dialer`] opens one per connection attempt, a
//! direct TCP connection ([`Dialer::tcp`]) or anything else that carries bytes to the server,
//! such as a 5-4 SSH tunnel (`transitus_ssh::tunnel::TunnelStream`, via [`Dialer::new`] and
//! [`sync_stream`]).

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::BoxFuture;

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
}

impl Connection {
    /// A stream with no meaningful local address (a tunnel).
    pub fn tunnelled(stream: Box<dyn RdpStream>) -> Self {
        Self {
            stream,
            local_addr: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        }
    }
}

type DialFn = dyn Fn() -> BoxFuture<'static, io::Result<Connection>> + Send + Sync;

/// Opens a fresh stream for every connection attempt (reconnects included).
#[derive(Clone)]
pub struct Dialer(Arc<DialFn>);

impl fmt::Debug for Dialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dialer")
    }
}

impl Dialer {
    pub fn new<F>(dial: F) -> Self
    where
        F: Fn() -> BoxFuture<'static, io::Result<Connection>> + Send + Sync + 'static,
    {
        Self(Arc::new(dial))
    }

    /// A direct TCP connection with Nagle off and TCP keepalive on.
    pub fn tcp(host: impl Into<String>, port: u16) -> Self {
        let host: String = host.into();
        Self::new(move || {
            let host = host.clone();
            Box::pin(async move {
                let stream = TcpStream::connect((host.as_str(), port)).await?;
                stream.set_nodelay(true)?;
                if let Err(err) =
                    transitus_proto::keepalive::apply_tcp_keepalive(&stream, TCP_KEEPALIVE_IDLE)
                {
                    tracing::debug!(error = %err, "TCP keepalive could not be enabled");
                }
                let local_addr = stream.local_addr()?;
                Ok(Connection {
                    stream: Box::new(stream),
                    local_addr,
                })
            })
        })
    }

    /// Opens one stream; the session calls this for the first connect and every reconnect.
    pub async fn dial(&self) -> io::Result<Connection> {
        (self.0)().await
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
}
