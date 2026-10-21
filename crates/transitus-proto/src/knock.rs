//! Port knocking: sends a [`KnockSequence`] to a host before a connection is dialled.
//!
//! The engine is protocol-neutral. It resolves the host once, sends one SYN per TCP step and one
//! datagram per UDP step to that address, and waits the step's delay after every step. The whole
//! run is one future, so dropping it between steps cancels it and leaves nothing behind. Ports are
//! never logged.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};
use transitus_core::model::{KNOCK_TCP_WAIT, KnockError, KnockProtocol, KnockSequence};

/// The one byte a UDP knock carries.
const UDP_PAYLOAD: [u8; 1] = [0];

/// How a knock reaches the network; the seam that lets tests run without sockets or real time.
pub trait KnockTransport {
    /// Resolves `host` to its addresses, in the resolver's order.
    fn resolve(&self, host: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;

    /// Starts one TCP connection attempt to `addr` and abandons it. A connection that succeeds or
    /// is refused counts as sent; the engine cuts the call off after [`KNOCK_TCP_WAIT`].
    fn send_tcp(&self, addr: SocketAddr) -> impl Future<Output = io::Result<()>> + Send;

    /// Sends one datagram holding a single zero byte to `addr`.
    fn send_udp(&self, addr: SocketAddr) -> impl Future<Output = io::Result<()>> + Send;

    /// Waits `duration`.
    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send;
}

/// [`KnockTransport`] over the system resolver and tokio sockets.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemTransport;

impl KnockTransport for SystemTransport {
    async fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let addrs = tokio::net::lookup_host((host, 0)).await?;
        Ok(addrs.map(|addr| addr.ip()).collect())
    }

    async fn send_tcp(&self, addr: SocketAddr) -> io::Result<()> {
        match TcpStream::connect(addr).await {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn send_udp(&self, addr: SocketAddr) -> io::Result<()> {
        let local: IpAddr = if addr.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let socket = UdpSocket::bind((local, 0)).await?;
        socket.send_to(&UDP_PAYLOAD, addr).await?;
        Ok(())
    }

    async fn sleep(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
    }
}

/// Why a knock run did not start. A failure of a single step is logged and does not end the run.
#[derive(Debug, thiserror::Error)]
pub enum KnockRunError {
    #[error(transparent)]
    Invalid(#[from] KnockError),
    #[error("could not resolve {host}: {reason}")]
    Resolve { host: String, reason: String },
    #[error("resolving {host} took longer than {} s", .timeout.as_secs())]
    ResolveTimeout { host: String, timeout: Duration },
    #[error("{host} has no address")]
    NoAddress { host: String },
}

/// The address every step of a finished run went to; dial this one so the knock opens the
/// address the connection uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnockedTarget {
    pub address: IpAddr,
}

/// Sends knock sequences through a [`KnockTransport`].
#[derive(Clone, Debug, Default)]
pub struct PortKnocker<T> {
    transport: T,
}

impl PortKnocker<SystemTransport> {
    pub fn system() -> Self {
        Self::new(SystemTransport)
    }
}

impl<T: KnockTransport> PortKnocker<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Sends `sequence` to `host`. The sequence is validated first and the host resolved once
    /// (an IP literal skips the lookup); the first address serves every step.
    pub async fn run(
        &self,
        host: &str,
        sequence: &KnockSequence,
        dns_timeout: Duration,
    ) -> Result<KnockedTarget, KnockRunError> {
        sequence.validate()?;
        let address = self.address_of(host, dns_timeout).await?;
        tracing::debug!(host, steps = sequence.steps().len(), "sending port knock");
        for (index, step) in sequence.steps().iter().enumerate() {
            let target = SocketAddr::new(address, step.port);
            let sent = match step.protocol {
                KnockProtocol::Tcp => {
                    // A timeout is the expected outcome of a dropped SYN, so it counts as sent.
                    tokio::time::timeout(KNOCK_TCP_WAIT, self.transport.send_tcp(target))
                        .await
                        .unwrap_or(Ok(()))
                }
                KnockProtocol::Udp => self.transport.send_udp(target).await,
            };
            if let Err(error) = sent {
                tracing::warn!(step = index + 1, kind = ?error.kind(), "port knock step failed");
            }
            if step.delay_ms > 0 {
                self.transport
                    .sleep(Duration::from_millis(u64::from(step.delay_ms)))
                    .await;
            }
        }
        Ok(KnockedTarget { address })
    }

    async fn address_of(&self, host: &str, timeout: Duration) -> Result<IpAddr, KnockRunError> {
        let literal = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(address) = literal.parse::<IpAddr>() {
            return Ok(address);
        }
        let found = tokio::time::timeout(timeout, self.transport.resolve(host))
            .await
            .map_err(|_| KnockRunError::ResolveTimeout {
                host: host.to_owned(),
                timeout,
            })?
            .map_err(|error| KnockRunError::Resolve {
                host: host.to_owned(),
                reason: error.to_string(),
            })?;
        found
            .first()
            .copied()
            .ok_or_else(|| KnockRunError::NoAddress {
                host: host.to_owned(),
            })
    }
}

#[cfg(test)]
mod tests;
