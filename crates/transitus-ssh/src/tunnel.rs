//! [`TunnelStream`]: a plain `AsyncRead + AsyncWrite` byte stream to a target reached through
//! a proxy/jump chain - the API RDP (7-2), VNC (7-9) and telnet (`TelnetTransport::
//! attach_stream`) use to run their own protocol through SSH jump hosts without russh types
//! or chain logic of their own.
//!
//! A tunnel built by [`ChainConnector::open`](crate::jump::ChainConnector::open) owns every
//! SSH hop of its chain. Dropping it closes the stream first, then disconnects the hops in
//! reverse order (last hop first) on a background task; [`TunnelStream::close`] does the same
//! and waits for it. A tunnel from [`ChainSession::open`](crate::jump::ChainSession::open)
//! shares its hops with the session and the session's other tunnels: closing or dropping it
//! tears them down only when it is the last of them.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::client::SshClient;
use crate::error::SshError;
use crate::jump::ConnectedHops;
use crate::resources::{Resource, ResourceGuard};

/// Bound on the graceful shutdown of the tunnel's own stream in [`TunnelStream::close`].
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Object-safe byte stream; every hop transport and tunnel is one of these.
pub(crate) trait TunnelIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> TunnelIo for T {}

pub(crate) type BoxedIo = Box<dyn TunnelIo>;

/// A byte stream to `target_host:target_port`, optionally owning (or sharing) the SSH hops it
/// runs through. `Send + Unpin + 'static`, with no russh type in its API.
pub struct TunnelStream {
    // Field order matters: the stream is dropped before the hops it runs over.
    io: BoxedIo,
    hops: Option<Arc<ConnectedHops>>,
    host: String,
    port: u16,
    _guard: Option<ResourceGuard>,
}

impl TunnelStream {
    /// Wraps an already-connected stream (a plain TCP socket, a proxy tunnel, a test double).
    pub fn from_stream<S>(stream: S, target_host: impl Into<String>, target_port: u16) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self {
            io: Box::new(stream),
            hops: None,
            host: target_host.into(),
            port: target_port,
            _guard: None,
        }
    }

    pub(crate) fn chained(
        io: BoxedIo,
        hops: Arc<ConnectedHops>,
        target_host: String,
        target_port: u16,
        guard: ResourceGuard,
    ) -> Self {
        Self {
            io,
            hops: Some(hops),
            host: target_host,
            port: target_port,
            _guard: Some(guard),
        }
    }

    /// Opens one `direct-tcpip` channel from an existing connection to `host:port` (the
    /// building block for 5-5 local forwards and single-hop tunnels). The tunnel does not own
    /// `client`; the connection stays up while the channel is open. Bounded by the client's
    /// `channel_request_timeout`; counted as a [`Resource::Channel`] on the client's probe.
    pub async fn direct_tcpip(client: &SshClient, host: &str, port: u16) -> Result<Self, SshError> {
        let timeout = client.config().channel_request_timeout;
        let io = open_direct_tcpip(client, host, port, timeout).await?;
        Ok(Self {
            io,
            hops: None,
            host: host.to_owned(),
            port,
            _guard: Some(client.config().probe.track(Resource::Channel)),
        })
    }

    pub fn target_host(&self) -> &str {
        &self.host
    }

    pub fn target_port(&self) -> u16 {
        self.port
    }

    /// Number of SSH hops this tunnel runs over (proxy hops hold no state once connected).
    pub fn hop_count(&self) -> usize {
        self.hops.as_deref().map_or(0, ConnectedHops::len)
    }

    /// Shuts the stream down (bounded), drops it, then disconnects the SSH hops in reverse
    /// order, waiting for each to close (bounded by the connector's teardown timeout per hop),
    /// unless a [`ChainSession`](crate::jump::ChainSession) or another of its tunnels still
    /// uses them. Everything the tunnel alone held is released when this returns.
    pub async fn close(self) {
        let TunnelStream {
            mut io,
            hops,
            _guard,
            ..
        } = self;
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, io.shutdown()).await;
        drop(io);
        if let Some(hops) = hops.and_then(Arc::into_inner) {
            hops.close().await;
        }
    }
}

/// Opens a `direct-tcpip` channel on `client` to `host:port` as a boxed byte stream.
pub(crate) async fn open_direct_tcpip(
    client: &SshClient,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<BoxedIo, SshError> {
    // No local originator: the stream is not a forwarded local socket (like `ssh -W`).
    let open = client
        .handle()
        .channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0);
    match tokio::time::timeout(timeout, open).await {
        Ok(Ok(channel)) => Ok(Box::new(channel.into_stream())),
        Ok(Err(err)) => Err(SshError::Protocol(err)),
        Err(_) => Err(SshError::Timeout {
            target: format!("direct-tcpip {}", crate::jump::endpoint(host, port)),
            timeout,
            phase: None,
        }),
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

impl fmt::Debug for TunnelStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelStream")
            .field("target", &crate::jump::endpoint(&self.host, self.port))
            .field("hops", &self.hop_count())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, duplex};

    use super::*;

    fn assert_plain_stream<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>() {}

    #[tokio::test]
    async fn wraps_any_stream_as_a_plain_tunnel() {
        assert_plain_stream::<TunnelStream>();
        let (a, mut b) = duplex(64);
        let mut tunnel = TunnelStream::from_stream(a, "::1", 5900);
        assert_eq!((tunnel.target_host(), tunnel.target_port()), ("::1", 5900));
        assert_eq!(tunnel.hop_count(), 0);
        assert_eq!(
            format!("{tunnel:?}"),
            "TunnelStream { target: \"[::1]:5900\", hops: 0 }"
        );
        tunnel.write_all(b"hello").await.unwrap();
        let mut got = [0u8; 5];
        b.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        tunnel.close().await;
        let mut rest = Vec::new();
        b.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "close shuts the stream down");
    }
}
