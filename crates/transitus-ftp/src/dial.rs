//! Where the byte streams come from. FTP opens a control connection and then one data
//! connection per listing or transfer, so a session needs a [`Dialer`] that can reach any port
//! of the server again: direct TCP ([`TcpDialer`]) or the session's proxy or jump chain
//! ([`ChainDialer`], one tunnel per connection).

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use transitus_ssh::BoxFuture;
use transitus_ssh::jump::{ChainConnector, JumpHop, ProxyChain};

/// TCP keepalive idle time, so a silently dead control connection surfaces as an error.
pub const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);

/// Object-safe byte stream; every connection is one of these.
pub trait FtpIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> FtpIo for T {}

/// An open connection. The addresses are known for direct TCP only; active mode and the
/// passive data address need them.
pub struct Dialed {
    pub io: Box<dyn FtpIo>,
    pub local_addr: Option<SocketAddr>,
    pub peer_addr: Option<SocketAddr>,
}

impl Dialed {
    /// A connection with no socket addresses of its own (a tunnel).
    pub fn tunnelled(io: Box<dyn FtpIo>) -> Self {
        Self {
            io,
            local_addr: None,
            peer_addr: None,
        }
    }
}

impl fmt::Debug for Dialed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialed")
            .field("local_addr", &self.local_addr)
            .field("peer_addr", &self.peer_addr)
            .finish_non_exhaustive()
    }
}

/// Opens connections to the server, the control connection and every data connection.
pub trait Dialer: Send + Sync {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Dialed>>;
}

/// Direct TCP with Nagle off and TCP keepalive on.
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpDialer;

impl Dialer for TcpDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Dialed>> {
        Box::pin(async move {
            let stream = TcpStream::connect((host, port)).await?;
            stream.set_nodelay(true)?;
            if let Err(err) =
                transitus_proto::keepalive::apply_tcp_keepalive(&stream, TCP_KEEPALIVE_IDLE)
            {
                tracing::debug!(error = %err, "TCP keepalive could not be enabled");
            }
            Ok(Dialed {
                local_addr: stream.local_addr().ok(),
                peer_addr: stream.peer_addr().ok(),
                io: Box::new(stream),
            })
        })
    }
}

/// Every connection through the same proxy or jump hops (a fresh tunnel each time; SSH hops
/// connect anew for every data connection).
#[derive(Clone)]
pub struct ChainDialer {
    connector: ChainConnector,
    hops: Vec<JumpHop>,
}

impl fmt::Debug for ChainDialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainDialer")
            .field("hops", &self.hops.len())
            .finish_non_exhaustive()
    }
}

impl ChainDialer {
    pub fn new(connector: ChainConnector, hops: Vec<JumpHop>) -> Self {
        Self { connector, hops }
    }

    /// The hops of a chain resolved for the session (its destination is replaced per
    /// connection).
    pub fn for_chain(connector: ChainConnector, chain: &ProxyChain) -> Self {
        Self::new(connector, chain.hops().to_vec())
    }
}

impl Dialer for ChainDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, io::Result<Dialed>> {
        Box::pin(async move {
            let chain = ProxyChain::new(self.hops.clone(), host, port).map_err(io::Error::other)?;
            let tunnel = self
                .connector
                .open(&chain)
                .await
                .map_err(io::Error::other)?;
            Ok(Dialed::tunnelled(Box::new(tunnel)))
        })
    }
}
