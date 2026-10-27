//! SOCKS4 and SOCKS4a connections that carry the configured user id.
//!
//! The HTTP client's own SOCKS connector always sends an empty user id, so a proxy that checks
//! the id would refuse every update request. [`Socks4UserId`] is put in front of the stock
//! connector chain and takes over only a SOCKS4 or SOCKS4a proxy that has a user name; for any
//! other request it passes along what it was given and the stock connectors do the rest.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

use ureq::Proxy;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectProxyConnector, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout,
    RustlsConnector, SocksConnector, TcpConnector, Transport,
};
use ureq::{Agent, Error, Timeout};

const VERSION: u8 = 4;
const CONNECT: u8 = 1;
const GRANTED: u8 = 90;

/// Where the proxy is asked to connect.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    /// An IPv4 address, resolved here (SOCKS4).
    Addr(SocketAddrV4),
    /// A host name the proxy resolves (SOCKS4a).
    Host(String, u16),
}

impl Target {
    /// The target for `host` and `port`; an IPv4 literal is sent as an address, an IPv6 one
    /// cannot be sent at all.
    fn named(host: &str, port: u16) -> Result<Self, Socks4Error> {
        match host.trim_matches(['[', ']']).parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => Ok(Self::Addr(SocketAddrV4::new(ip, port))),
            Ok(IpAddr::V6(_)) => Err(Socks4Error::Ipv6),
            Err(_) => Ok(Self::Host(host.to_owned(), port)),
        }
    }

    fn resolved(addr: SocketAddr) -> Result<Self, Socks4Error> {
        match addr {
            SocketAddr::V4(addr) => Ok(Self::Addr(addr)),
            SocketAddr::V6(_) => Err(Socks4Error::Ipv6),
        }
    }
}

/// Why a SOCKS4 connection could not be made.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum Socks4Error {
    #[error("SOCKS4 cannot reach an IPv6 address")]
    Ipv6,
    #[error("the SOCKS4 user id is not usable")]
    UserId,
    #[error("the SOCKS4a host name is not usable")]
    Host,
    #[error("the SOCKS4 proxy refused the connection (code {0})")]
    Refused(u8),
    #[error("the SOCKS4 proxy sent an unexpected answer")]
    BadReply,
}

impl From<Socks4Error> for Error {
    fn from(err: Socks4Error) -> Self {
        let kind = match err {
            Socks4Error::Refused(_) => io::ErrorKind::ConnectionRefused,
            _ => io::ErrorKind::InvalidData,
        };
        Error::Io(io::Error::new(kind, err))
    }
}

/// The CONNECT request of one SOCKS4 or SOCKS4a handshake.
struct Handshake<'a> {
    target: &'a Target,
    user: &'a str,
}

impl Handshake<'_> {
    fn request(&self) -> Result<Vec<u8>, Socks4Error> {
        if self.user.contains('\0') {
            return Err(Socks4Error::UserId);
        }
        let (port, ip, host) = match self.target {
            Target::Addr(addr) => (addr.port(), addr.ip().octets(), None),
            // 0.0.0.x with x not 0 tells the proxy that a host name follows the user id.
            Target::Host(host, port) => (*port, [0, 0, 0, 1], Some(host)),
        };
        let mut out = vec![VERSION, CONNECT];
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&ip);
        out.extend_from_slice(self.user.as_bytes());
        out.push(0);
        if let Some(host) = host {
            if host.contains('\0') {
                return Err(Socks4Error::Host);
            }
            out.extend_from_slice(host.as_bytes());
            out.push(0);
        }
        Ok(out)
    }

    /// Checks the 8 byte answer of the proxy.
    fn check(reply: &[u8; 8]) -> Result<(), Socks4Error> {
        match (reply[0], reply[1]) {
            (0, GRANTED) => Ok(()),
            (0, code @ 91..=93) => Err(Socks4Error::Refused(code)),
            _ => Err(Socks4Error::BadReply),
        }
    }

    fn run(&self, stream: &mut TcpStream) -> Result<(), Error> {
        stream.write_all(&self.request()?)?;
        let mut reply = [0; 8];
        stream.read_exact(&mut reply)?;
        Ok(Self::check(&reply)?)
    }
}

/// Connects through a SOCKS4 or SOCKS4a proxy with a user name, sending that name as the user id.
#[derive(Debug, Default)]
pub(crate) struct Socks4UserId;

impl Socks4UserId {
    /// The user name of a SOCKS4 or SOCKS4a `proxy`, `None` for any other proxy or no name.
    fn user_name(proxy: &Proxy) -> Option<&str> {
        matches!(
            proxy.protocol(),
            ureq::ProxyProtocol::Socks4 | ureq::ProxyProtocol::Socks4A
        )
        .then(|| proxy.username())
        .flatten()
        .filter(|user| !user.is_empty())
    }

    /// Whether `proxy` needs this connector to send its user name.
    pub(crate) fn serves(proxy: &Proxy) -> bool {
        Self::user_name(proxy).is_some()
    }

    /// The user id to send for a request to `uri` through `proxy`; `None` when this connector
    /// leaves the request to the stock chain (no SOCKS4 proxy, no user name, or a host the proxy
    /// is not used for).
    fn user_id<'a>(proxy: Option<&'a Proxy>, uri: &Uri) -> Option<&'a str> {
        let proxy = proxy.filter(|proxy| !proxy.is_no_proxy(uri))?;
        Self::user_name(proxy)
    }

    /// An agent for `config` whose connector chain starts with this one; otherwise the chain is
    /// the stock one.
    pub(crate) fn agent(config: Config) -> Agent {
        let connector =
            ().chain(Self)
                .chain(SocksConnector::default())
                .chain(ConnectProxyConnector::default())
                .chain(TcpConnector::default())
                .chain(RustlsConnector::default());
        Agent::with_parts(config, connector, DefaultResolver::default())
    }

    fn target(details: &ConnectionDetails, proxy: &Proxy) -> Result<Target, Socks4Error> {
        if proxy.resolve_target() {
            return details
                .addrs
                .iter()
                .find(|addr| addr.is_ipv4())
                .copied()
                .map_or(Err(Socks4Error::Ipv6), Target::resolved);
        }
        let uri = details.uri;
        let port = uri
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            });
        Target::named(uri.host().unwrap_or_default(), port)
    }

    fn open(details: &ConnectionDetails, proxy: &Proxy) -> Result<TcpStream, Error> {
        let wait = details.timeout.not_zero().map(|after| *after);
        let proxy_addrs = details
            .resolver
            .resolve(proxy.uri(), details.config, details.timeout)?;
        let mut last = None;
        for addr in proxy_addrs.iter() {
            let connected = match wait {
                Some(wait) => TcpStream::connect_timeout(addr, wait),
                None => TcpStream::connect(addr),
            };
            match connected {
                Ok(stream) => return Ok(stream),
                Err(err) if err.kind() == io::ErrorKind::TimedOut => {
                    return Err(Error::Timeout(Timeout::Connect));
                }
                Err(err) => last = Some(err),
            }
        }
        Err(Error::Io(last.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionRefused, "no proxy address")
        })))
    }
}

impl<In: Transport> Connector<In> for Socks4UserId {
    type Out = Either<In, ProxiedTcp>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, Error> {
        let proxy = details.config.proxy();
        let Some(user) = Self::user_id(proxy, details.uri).filter(|_| chained.is_none()) else {
            return Ok(chained.map(Either::A));
        };
        let proxy = proxy.expect("a user id comes from a proxy");
        let target = Self::target(details, proxy)?;
        let mut stream = Self::open(details, proxy)?;
        let wait = details.timeout.not_zero().map(|after| *after);
        stream.set_read_timeout(wait)?;
        stream.set_write_timeout(wait)?;
        Handshake {
            target: &target,
            user,
        }
        .run(&mut stream)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        if details.config.no_delay() {
            stream.set_nodelay(true)?;
        }
        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Either::B(ProxiedTcp::new(stream, buffers))))
    }
}

/// The socket of a finished SOCKS4 handshake, read and written like the HTTP client's own.
#[derive(Debug)]
pub(crate) struct ProxiedTcp {
    stream: TcpStream,
    buffers: LazyBuffers,
    timeout_read: Option<Duration>,
    timeout_write: Option<Duration>,
}

impl ProxiedTcp {
    fn new(stream: TcpStream, buffers: LazyBuffers) -> Self {
        Self {
            stream,
            buffers,
            timeout_read: None,
            timeout_write: None,
        }
    }

    fn timed_out(err: &io::Error) -> bool {
        matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        )
    }
}

impl Transport for ProxiedTcp {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        let wait = timeout.not_zero().map(|after| *after);
        if wait != self.timeout_write {
            self.stream.set_write_timeout(wait)?;
            self.timeout_write = wait;
        }
        match self.stream.write_all(&self.buffers.output()[..amount]) {
            Ok(()) => Ok(()),
            Err(err) if Self::timed_out(&err) => Err(Error::Timeout(timeout.reason)),
            Err(err) => Err(err.into()),
        }
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let wait = timeout.not_zero().map(|after| *after);
        if wait != self.timeout_read {
            self.stream.set_read_timeout(wait)?;
            self.timeout_read = wait;
        }
        let read = match self.stream.read(self.buffers.input_append_buf()) {
            Ok(read) => read,
            Err(err) if Self::timed_out(&err) => return Err(Error::Timeout(timeout.reason)),
            Err(err) => return Err(err.into()),
        };
        self.buffers.input_appended(read);
        Ok(read > 0)
    }

    fn is_open(&mut self) -> bool {
        // A pooled connection that has bytes waiting, or is closed, must not be reused.
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        let mut byte = [0];
        let idle = matches!(
            self.stream.read(&mut byte),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock
        );
        idle && self.stream.set_nonblocking(false).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn target(ip: [u8; 4], port: u16) -> Target {
        Target::Addr(SocketAddrV4::new(Ipv4Addr::from(ip), port))
    }

    #[test]
    fn a_socks4_request_carries_the_address_and_the_user_id() {
        let target = target([10, 1, 2, 3], 443);
        let request = Handshake {
            target: &target,
            user: "bob",
        }
        .request()
        .expect("encodes");

        assert_eq!(
            request,
            [4, 1, 0x01, 0xbb, 10, 1, 2, 3, b'b', b'o', b'b', 0]
        );
    }

    #[test]
    fn a_socks4a_request_names_the_host_after_the_user_id() {
        let target = Target::Host("updates.example".into(), 80);
        let request = Handshake {
            target: &target,
            user: "bob",
        }
        .request()
        .expect("encodes");

        let mut expected = vec![4, 1, 0, 80, 0, 0, 0, 1];
        expected.extend_from_slice(b"bob\0updates.example\0");
        assert_eq!(request, expected);
    }

    #[test]
    fn a_nul_in_the_user_id_or_host_is_refused() {
        let plain = target([127, 0, 0, 1], 80);
        let named = Target::Host("a\0b".into(), 80);
        let bad_user = Handshake {
            target: &plain,
            user: "a\0b",
        };
        let bad_host = Handshake {
            target: &named,
            user: "bob",
        };
        assert_eq!(bad_user.request(), Err(Socks4Error::UserId));
        assert_eq!(bad_host.request(), Err(Socks4Error::Host));
    }

    #[test]
    fn the_reply_code_decides_the_outcome() {
        let reply = |version, code| [version, code, 0, 0, 0, 0, 0, 0];

        assert_eq!(Handshake::check(&reply(0, 90)), Ok(()));
        for code in [91, 92, 93] {
            assert_eq!(
                Handshake::check(&reply(0, code)),
                Err(Socks4Error::Refused(code))
            );
        }
        assert_eq!(Handshake::check(&reply(0, 94)), Err(Socks4Error::BadReply));
        assert_eq!(Handshake::check(&reply(4, 90)), Err(Socks4Error::BadReply));
    }

    #[test]
    fn a_target_is_an_address_a_host_name_or_an_ipv6_refusal() {
        assert_eq!(
            Target::named("10.0.0.9", 8080),
            Ok(target([10, 0, 0, 9], 8080))
        );
        assert_eq!(
            Target::named("updates.example", 80),
            Ok(Target::Host("updates.example".into(), 80))
        );
        assert_eq!(Target::named("[::1]", 80), Err(Socks4Error::Ipv6));
        assert_eq!(
            Target::resolved("[::1]:80".parse().unwrap()),
            Err(Socks4Error::Ipv6)
        );
    }

    fn proxy(protocol: ureq::ProxyProtocol, user: Option<&str>, no_proxy: Option<&str>) -> Proxy {
        let mut builder = Proxy::builder(protocol).host("127.0.0.1").port(1080);
        if let Some(user) = user {
            builder = builder.username(user);
        }
        if let Some(expression) = no_proxy {
            builder = builder.no_proxy(expression);
        }
        builder.build().expect("valid proxy")
    }

    #[test]
    fn only_a_socks4_proxy_with_a_user_name_takes_the_connection_over() {
        let uri: Uri = "http://updates.example/".parse().unwrap();
        let sends = |proxy: &Proxy| Socks4UserId::user_id(Some(proxy), &uri).map(str::to_owned);

        for protocol in [ureq::ProxyProtocol::Socks4, ureq::ProxyProtocol::Socks4A] {
            assert_eq!(
                sends(&proxy(protocol, Some("bob"), None)).as_deref(),
                Some("bob")
            );
            assert_eq!(sends(&proxy(protocol, None, None)), None);
        }
        for protocol in [
            ureq::ProxyProtocol::Socks5h,
            ureq::ProxyProtocol::Socks5,
            ureq::ProxyProtocol::Http,
        ] {
            assert_eq!(
                sends(&proxy(protocol, Some("bob"), None)),
                None,
                "{protocol}"
            );
        }
        assert_eq!(Socks4UserId::user_id(None, &uri), None);
    }

    #[test]
    fn a_host_the_proxy_is_not_used_for_is_left_to_the_stock_chain() {
        let proxied = proxy(
            ureq::ProxyProtocol::Socks4A,
            Some("bob"),
            Some("internal.example"),
        );
        let skipped: Uri = "http://internal.example/".parse().unwrap();
        let other: Uri = "http://updates.example/".parse().unwrap();

        assert_eq!(Socks4UserId::user_id(Some(&proxied), &skipped), None);
        assert_eq!(Socks4UserId::user_id(Some(&proxied), &other), Some("bob"));
    }

    #[test]
    fn a_proxy_with_a_user_name_is_served_and_one_without_is_not() {
        assert!(Socks4UserId::serves(&proxy(
            ureq::ProxyProtocol::Socks4,
            Some("bob"),
            None
        )));
        assert!(!Socks4UserId::serves(&proxy(
            ureq::ProxyProtocol::Socks4,
            None,
            None
        )));
    }
}
