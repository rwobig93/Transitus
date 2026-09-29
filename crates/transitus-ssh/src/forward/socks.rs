//! Server side of SOCKS5 (RFC 1928) with the username/password sub-negotiation (RFC 1929), used
//! by dynamic (`-D`) port forwards. Every byte here comes from an untrusted local client, so the
//! parser is pure, allocation-bounded and fails closed:
//!
//! - [`parse`] is the single entry point (also the intended fuzz target): given the stage and
//!   the bytes received so far it returns [`Parsed::Need`] with the exact total length required
//!   to make progress, [`Parsed::Done`], or an error - never a panic, never an unbounded buffer
//!   (no message exceeds [`MAX_MESSAGE_LEN`] bytes).
//! - The async driver [`negotiate`] reads exactly what the parser asks for, so it never consumes
//!   bytes of the tunnelled stream that follow the request.
//! - Only `CONNECT` is supported; `BIND`, `UDP ASSOCIATE`, unknown address types, a non-zero
//!   reserved byte, an empty or control-character domain and port 0 are all rejected.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use transitus_core::logging::Secret;

/// The largest message any stage can legitimately contain: an RFC 1929 request with a 255 byte
/// username and a 255 byte password (`1 + 1 + 255 + 1 + 255`).
pub const MAX_MESSAGE_LEN: usize = 513;

const VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USERNAME_PASSWORD: u8 = 0x02;
const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// SOCKS5 reply codes (RFC 1928 section 6).
pub mod reply {
    pub const SUCCEEDED: u8 = 0x00;
    pub const GENERAL_FAILURE: u8 = 0x01;
    pub const NOT_ALLOWED: u8 = 0x02;
    pub const HOST_UNREACHABLE: u8 = 0x04;
    pub const CONNECTION_REFUSED: u8 = 0x05;
    pub const COMMAND_NOT_SUPPORTED: u8 = 0x07;
    pub const ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;
}

/// Which client message [`parse`] should expect next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocksStage {
    /// Method selection: `VER NMETHODS METHODS...`.
    Greeting,
    /// RFC 1929 request: `VER ULEN UNAME PLEN PASSWD`.
    UsernamePassword,
    /// `VER CMD RSV ATYP DST.ADDR DST.PORT`.
    Request,
}

/// Authentication methods the client offered that this server understands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Greeting {
    pub no_auth: bool,
    pub username_password: bool,
}

/// RFC 1929 credentials as sent by the client. The password is redacted from `Debug`.
#[derive(Debug)]
pub struct UsernamePassword {
    pub username: Vec<u8>,
    pub password: Secret<Vec<u8>>,
}

/// Requested destination host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocksHost {
    Ip(IpAddr),
    /// A domain name, resolved by the SSH server (never locally), so DNS does not leak.
    Domain(String),
}

/// A validated `CONNECT` destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocksTarget {
    pub host: SocksHost,
    /// Never 0.
    pub port: u16,
}

impl SocksTarget {
    /// The host in the form `direct-tcpip` expects.
    pub fn host_string(&self) -> String {
        match &self.host {
            SocksHost::Ip(ip) => ip.to_string(),
            SocksHost::Domain(domain) => domain.clone(),
        }
    }
}

/// One parsed client message.
#[derive(Debug)]
pub enum SocksMessage {
    Greeting(Greeting),
    UsernamePassword(UsernamePassword),
    Request(SocksTarget),
}

/// Result of a parse attempt over the bytes received so far.
#[derive(Debug)]
pub enum Parsed<T> {
    /// More input needed: the message needs at least this many bytes in total (always greater
    /// than the input length and never above [`MAX_MESSAGE_LEN`]).
    Need(usize),
    /// A complete message; `consumed` bytes of the input belong to it.
    Done { message: T, consumed: usize },
}

/// Why SOCKS negotiation failed. Never carries credentials.
#[derive(Debug, thiserror::Error)]
pub enum SocksError {
    #[error("unsupported SOCKS version {0:#04x}")]
    BadVersion(u8),
    #[error("unsupported authentication sub-negotiation version {0:#04x}")]
    BadAuthVersion(u8),
    #[error("the client offered no authentication methods")]
    NoMethods,
    #[error("none of the offered authentication methods is acceptable")]
    NoAcceptableMethod,
    #[error("empty username or password")]
    EmptyCredential,
    #[error("authentication failed")]
    AuthFailed,
    #[error("unsupported SOCKS command {0:#04x}")]
    UnsupportedCommand(u8),
    #[error("unsupported SOCKS address type {0:#04x}")]
    UnsupportedAddressType(u8),
    #[error("non-zero reserved byte {0:#04x}")]
    ReservedNonZero(u8),
    #[error("invalid destination host name")]
    InvalidDomain,
    #[error("invalid destination port 0")]
    InvalidPort,
    #[error("SOCKS credentials must be 1 to 255 bytes each")]
    CredentialLength,
    #[error("SOCKS negotiation did not finish in time")]
    Timeout,
    #[error("SOCKS negotiation I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl SocksError {
    /// The reply code to send before closing the connection, when the protocol has one.
    pub fn reply_code(&self) -> Option<u8> {
        match self {
            SocksError::UnsupportedCommand(_) => Some(reply::COMMAND_NOT_SUPPORTED),
            SocksError::UnsupportedAddressType(_) => Some(reply::ADDRESS_TYPE_NOT_SUPPORTED),
            SocksError::InvalidDomain
            | SocksError::InvalidPort
            | SocksError::ReservedNonZero(_) => Some(reply::GENERAL_FAILURE),
            _ => None,
        }
    }
}

/// Parses the next client message of `stage` from `input`. Pure and bounded; see the module
/// docs.
pub fn parse(stage: SocksStage, input: &[u8]) -> Result<Parsed<SocksMessage>, SocksError> {
    Ok(match stage {
        SocksStage::Greeting => map(parse_greeting(input)?, SocksMessage::Greeting),
        SocksStage::UsernamePassword => map(
            parse_username_password(input)?,
            SocksMessage::UsernamePassword,
        ),
        SocksStage::Request => map(parse_request(input)?, SocksMessage::Request),
    })
}

fn map<T, U>(parsed: Parsed<T>, f: impl FnOnce(T) -> U) -> Parsed<U> {
    match parsed {
        Parsed::Need(total) => Parsed::Need(total),
        Parsed::Done { message, consumed } => Parsed::Done {
            message: f(message),
            consumed,
        },
    }
}

/// Parses a method selection message.
pub fn parse_greeting(input: &[u8]) -> Result<Parsed<Greeting>, SocksError> {
    if let Some(&version) = input.first()
        && version != VERSION
    {
        return Err(SocksError::BadVersion(version));
    }
    let Some(&count) = input.get(1) else {
        return Ok(Parsed::Need(2));
    };
    if count == 0 {
        return Err(SocksError::NoMethods);
    }
    let total = 2 + usize::from(count);
    let Some(methods) = input.get(2..total) else {
        return Ok(Parsed::Need(total));
    };
    Ok(Parsed::Done {
        message: Greeting {
            no_auth: methods.contains(&METHOD_NO_AUTH),
            username_password: methods.contains(&METHOD_USERNAME_PASSWORD),
        },
        consumed: total,
    })
}

/// Parses an RFC 1929 username/password request.
pub fn parse_username_password(input: &[u8]) -> Result<Parsed<UsernamePassword>, SocksError> {
    if let Some(&version) = input.first()
        && version != AUTH_VERSION
    {
        return Err(SocksError::BadAuthVersion(version));
    }
    let Some(&ulen) = input.get(1) else {
        return Ok(Parsed::Need(2));
    };
    if ulen == 0 {
        return Err(SocksError::EmptyCredential);
    }
    let plen_at = 2 + usize::from(ulen);
    let Some(&plen) = input.get(plen_at) else {
        return Ok(Parsed::Need(plen_at + 1));
    };
    if plen == 0 {
        return Err(SocksError::EmptyCredential);
    }
    let total = plen_at + 1 + usize::from(plen);
    let Some(password) = input.get(plen_at + 1..total) else {
        return Ok(Parsed::Need(total));
    };
    Ok(Parsed::Done {
        message: UsernamePassword {
            username: input[2..plen_at].to_vec(),
            password: Secret::new(password.to_vec()),
        },
        consumed: total,
    })
}

/// Parses a `CONNECT` request.
pub fn parse_request(input: &[u8]) -> Result<Parsed<SocksTarget>, SocksError> {
    if let Some(&version) = input.first()
        && version != VERSION
    {
        return Err(SocksError::BadVersion(version));
    }
    if let Some(&command) = input.get(1)
        && command != CMD_CONNECT
    {
        return Err(SocksError::UnsupportedCommand(command));
    }
    if let Some(&reserved) = input.get(2)
        && reserved != 0
    {
        return Err(SocksError::ReservedNonZero(reserved));
    }
    let Some(&atyp) = input.get(3) else {
        return Ok(Parsed::Need(4));
    };
    let (addr_len, addr_at) = match atyp {
        ATYP_IPV4 => (4, 4),
        ATYP_IPV6 => (16, 4),
        ATYP_DOMAIN => {
            let Some(&len) = input.get(4) else {
                return Ok(Parsed::Need(5));
            };
            if len == 0 {
                return Err(SocksError::InvalidDomain);
            }
            (usize::from(len), 5)
        }
        other => return Err(SocksError::UnsupportedAddressType(other)),
    };
    let total = addr_at + addr_len + 2;
    let Some(rest) = input.get(addr_at..total) else {
        return Ok(Parsed::Need(total));
    };
    let (addr, port) = rest.split_at(addr_len);
    let port = u16::from_be_bytes([port[0], port[1]]);
    if port == 0 {
        return Err(SocksError::InvalidPort);
    }
    let host = match atyp {
        ATYP_IPV4 => SocksHost::Ip(IpAddr::V4(Ipv4Addr::new(
            addr[0], addr[1], addr[2], addr[3],
        ))),
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(addr);
            SocksHost::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => SocksHost::Domain(validate_domain(addr)?),
    };
    Ok(Parsed::Done {
        message: SocksTarget { host, port },
        consumed: total,
    })
}

fn validate_domain(bytes: &[u8]) -> Result<String, SocksError> {
    let domain = std::str::from_utf8(bytes).map_err(|_| SocksError::InvalidDomain)?;
    if domain.is_empty() || domain.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(SocksError::InvalidDomain);
    }
    Ok(domain.to_owned())
}

/// Access control for a dynamic forward's SOCKS listener.
#[derive(Clone, Debug, Default)]
pub enum SocksAuth {
    /// Any local client may connect (the listener is loopback by default).
    #[default]
    None,
    /// The client must present these credentials (RFC 1929).
    UsernamePassword(Arc<SocksCredentials>),
}

/// Credentials a SOCKS client must present. The password is held as a [`Secret`].
pub struct SocksCredentials {
    username: String,
    password: Secret<String>,
}

impl SocksCredentials {
    /// Both parts must be 1 to 255 bytes (the RFC 1929 limits).
    pub fn new(username: impl Into<String>, password: Secret<String>) -> Result<Self, SocksError> {
        let username = username.into();
        let valid = |len: usize| (1..=255).contains(&len);
        if !valid(username.len()) || !valid(password.expose_secret().len()) {
            return Err(SocksError::CredentialLength);
        }
        Ok(Self { username, password })
    }

    fn verify(&self, username: &[u8], password: &[u8]) -> bool {
        // Both comparisons always run so timing does not reveal which part was wrong.
        let user_ok = constant_time_eq(self.username.as_bytes(), username);
        let password_ok = constant_time_eq(self.password.expose_secret().as_bytes(), password);
        user_ok & password_ok
    }
}

impl fmt::Debug for SocksCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocksCredentials")
            .field("username", &self.username)
            .field("password", &self.password)
            .finish()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        let left = a.get(i).copied().unwrap_or(0);
        let right = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(left ^ right);
    }
    diff == 0
}

/// Reads one message of `stage`, requesting exactly the bytes the parser needs (so nothing past
/// the message is consumed) into a buffer of at most [`MAX_MESSAGE_LEN`] bytes.
async fn read_message<S>(stream: &mut S, stage: SocksStage) -> Result<SocksMessage, SocksError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = [0u8; MAX_MESSAGE_LEN];
    let mut len = 0;
    loop {
        match parse(stage, &buf[..len])? {
            Parsed::Done { message, .. } => return Ok(message),
            Parsed::Need(total) => {
                // Fail closed on a parser bug rather than loop or overrun the buffer.
                if total <= len || total > MAX_MESSAGE_LEN {
                    return Err(SocksError::Io(std::io::Error::other(
                        "SOCKS parser asked for an impossible length",
                    )));
                }
                stream.read_exact(&mut buf[len..total]).await?;
                len = total;
            }
        }
    }
}

/// Runs the SOCKS5 handshake as the server: method selection, optional authentication and the
/// `CONNECT` request. On success the caller must answer with [`write_reply`] once the outbound
/// connection is (or is not) established. On failure the appropriate protocol error reply has
/// already been written and the caller just drops the connection.
pub async fn negotiate<S>(stream: &mut S, auth: &SocksAuth) -> Result<SocksTarget, SocksError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let SocksMessage::Greeting(greeting) = read_message(stream, SocksStage::Greeting).await? else {
        unreachable!("the greeting stage only yields greetings")
    };
    match auth {
        SocksAuth::None if greeting.no_auth => {
            stream.write_all(&[VERSION, METHOD_NO_AUTH]).await?;
        }
        SocksAuth::UsernamePassword(credentials) if greeting.username_password => {
            stream
                .write_all(&[VERSION, METHOD_USERNAME_PASSWORD])
                .await?;
            let SocksMessage::UsernamePassword(offered) =
                read_message(stream, SocksStage::UsernamePassword).await?
            else {
                unreachable!("the auth stage only yields credentials")
            };
            if !credentials.verify(&offered.username, offered.password.expose_secret()) {
                stream.write_all(&[AUTH_VERSION, 0x01]).await?;
                stream.flush().await?;
                return Err(SocksError::AuthFailed);
            }
            stream.write_all(&[AUTH_VERSION, 0x00]).await?;
        }
        _ => {
            stream.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE]).await?;
            stream.flush().await?;
            return Err(SocksError::NoAcceptableMethod);
        }
    }
    match read_message(stream, SocksStage::Request).await {
        Ok(SocksMessage::Request(target)) => Ok(target),
        Ok(_) => unreachable!("the request stage only yields requests"),
        Err(err) => {
            if let Some(code) = err.reply_code() {
                let _ = write_reply(stream, code).await;
            }
            Err(err)
        }
    }
}

/// Writes the final reply (`BND.ADDR`/`BND.PORT` are always `0.0.0.0:0`: the bound address of
/// the remote end is not observable through an SSH channel).
pub async fn write_reply<S>(stream: &mut S, code: u8) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream
        .write_all(&[VERSION, code, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    fn request(atyp_and_addr: &[u8], port: u16) -> Vec<u8> {
        let mut out = vec![5, 1, 0];
        out.extend_from_slice(atyp_and_addr);
        out.extend_from_slice(&port.to_be_bytes());
        out
    }

    fn done<T: fmt::Debug>(parsed: Parsed<T>) -> (T, usize) {
        match parsed {
            Parsed::Done { message, consumed } => (message, consumed),
            other => panic!("expected a complete message, got {other:?}"),
        }
    }

    #[test]
    fn greeting_reports_supported_methods() {
        let (greeting, consumed) = done(parse_greeting(&[5, 3, 0x80, 0x02, 0x00]).unwrap());
        assert_eq!(consumed, 5);
        assert_eq!(
            greeting,
            Greeting {
                no_auth: true,
                username_password: true
            }
        );
        let (greeting, _) = done(parse_greeting(&[5, 1, 0x01]).unwrap());
        assert!(!greeting.no_auth && !greeting.username_password);
    }

    #[test]
    fn greeting_is_rejected_when_malformed() {
        assert!(matches!(
            parse_greeting(&[4, 1, 0]),
            Err(SocksError::BadVersion(4))
        ));
        assert!(matches!(
            parse_greeting(&[5, 0]),
            Err(SocksError::NoMethods)
        ));
        // A wrong version is refused before the rest arrives.
        assert!(matches!(
            parse_greeting(&[0x16]),
            Err(SocksError::BadVersion(0x16))
        ));
    }

    #[test]
    fn requests_parse_every_address_type() {
        let (target, consumed) = done(parse_request(&request(&[1, 10, 0, 0, 7], 8080)).unwrap());
        assert_eq!(consumed, 10);
        assert_eq!(
            target.host,
            SocksHost::Ip(Ipv4Addr::new(10, 0, 0, 7).into())
        );
        assert_eq!(target.port, 8080);

        let mut domain = vec![3, 11];
        domain.extend_from_slice(b"example.com");
        let (target, consumed) = done(parse_request(&request(&domain, 443)).unwrap());
        assert_eq!(consumed, 5 + 11 + 2);
        assert_eq!(target.host_string(), "example.com");

        let mut v6 = vec![4];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let (target, _) = done(parse_request(&request(&v6, 22)).unwrap());
        assert_eq!(target.host, SocksHost::Ip(Ipv6Addr::LOCALHOST.into()));
    }

    #[test]
    fn requests_are_rejected_when_unsupported_or_malformed() {
        assert!(matches!(
            parse_request(&[5, 2, 0, 1]),
            Err(SocksError::UnsupportedCommand(2))
        ));
        assert!(matches!(
            parse_request(&[5, 3, 0, 1]),
            Err(SocksError::UnsupportedCommand(3))
        ));
        assert!(matches!(
            parse_request(&[5, 1, 1, 1]),
            Err(SocksError::ReservedNonZero(1))
        ));
        assert!(matches!(
            parse_request(&[5, 1, 0, 9]),
            Err(SocksError::UnsupportedAddressType(9))
        ));
        assert!(matches!(
            parse_request(&[5, 1, 0, 3, 0]),
            Err(SocksError::InvalidDomain)
        ));
        assert!(matches!(
            parse_request(&request(&[1, 1, 2, 3, 4], 0)),
            Err(SocksError::InvalidPort)
        ));
        assert!(matches!(
            parse_request(&request(&[3, 4, b'a', 0, b'b', b'c'], 80)),
            Err(SocksError::InvalidDomain)
        ));
        assert!(matches!(
            parse_request(&request(&[3, 3, b'a', b' ', b'b'], 80)),
            Err(SocksError::InvalidDomain)
        ));
        assert!(matches!(
            parse_request(&request(&[3, 2, 0xff, 0xfe], 80)),
            Err(SocksError::InvalidDomain)
        ));
    }

    #[test]
    fn username_password_parses_and_rejects_empty_parts() {
        let mut msg = vec![1, 3];
        msg.extend_from_slice(b"bob");
        msg.push(2);
        msg.extend_from_slice(b"pw");
        let (auth, consumed) = done(parse_username_password(&msg).unwrap());
        assert_eq!(consumed, msg.len());
        assert_eq!(auth.username, b"bob");
        assert_eq!(auth.password.expose_secret(), b"pw");
        assert!(matches!(
            parse_username_password(&[1, 0]),
            Err(SocksError::EmptyCredential)
        ));
        assert!(matches!(
            parse_username_password(&[1, 1, b'a', 0]),
            Err(SocksError::EmptyCredential)
        ));
        assert!(matches!(
            parse_username_password(&[5, 1]),
            Err(SocksError::BadAuthVersion(5))
        ));
    }

    /// Every prefix of every well-formed message asks for strictly more input, within the
    /// bound, and never panics.
    #[test]
    fn truncated_input_asks_for_bounded_progress() {
        let mut domain = vec![3, 200];
        domain.extend(std::iter::repeat_n(b'a', 200));
        let messages: Vec<(SocksStage, Vec<u8>)> = vec![
            (SocksStage::Greeting, vec![5, 2, 0, 2]),
            (SocksStage::Request, request(&[1, 1, 2, 3, 4], 80)),
            (SocksStage::Request, request(&domain, 80)),
            (
                SocksStage::UsernamePassword,
                vec![1, 2, b'a', b'b', 1, b'c'],
            ),
        ];
        for (stage, message) in messages {
            for cut in 0..message.len() {
                match parse(stage, &message[..cut]).unwrap() {
                    Parsed::Need(total) => {
                        assert!(total > cut && total <= MAX_MESSAGE_LEN, "{stage:?} @ {cut}");
                    }
                    Parsed::Done { .. } => panic!("{stage:?} completed early at {cut}"),
                }
            }
            assert!(matches!(
                parse(stage, &message).unwrap(),
                Parsed::Done { .. }
            ));
        }
    }

    /// Deterministic pseudo-random bytes: the parser never panics and its `Need` contract holds.
    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = (next() % 40) as usize;
            let mut input: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            // Bias the leading bytes toward valid prefixes so deeper branches run.
            if let Some(first) = input.first_mut() {
                *first = [5, 1, 5, next() as u8][(next() % 4) as usize];
            }
            for stage in [
                SocksStage::Greeting,
                SocksStage::UsernamePassword,
                SocksStage::Request,
            ] {
                match parse(stage, &input) {
                    Ok(Parsed::Need(total)) => {
                        assert!(total > input.len() && total <= MAX_MESSAGE_LEN);
                    }
                    Ok(Parsed::Done { consumed, .. }) => assert!(consumed <= input.len()),
                    Err(_) => {}
                }
            }
        }
    }

    #[tokio::test]
    async fn negotiate_without_auth_yields_the_target_and_reads_nothing_more() {
        let (mut client, mut server) = duplex(1024);
        let mut wire = vec![5, 1, 0];
        wire.extend(request(&[1, 127, 0, 0, 1], 4000));
        wire.extend_from_slice(b"early payload");
        client.write_all(&wire).await.unwrap();
        let target = negotiate(&mut server, &SocksAuth::None).await.unwrap();
        assert_eq!(target.host_string(), "127.0.0.1");
        assert_eq!(target.port, 4000);
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        // The bytes after the request were left unread for the tunnel.
        let mut rest = [0u8; 13];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"early payload");
    }

    #[tokio::test]
    async fn negotiate_enforces_credentials() {
        let credentials = Arc::new(SocksCredentials::new("bob", Secret::new("pw".into())).unwrap());
        let auth = SocksAuth::UsernamePassword(credentials);

        let (mut client, mut server) = duplex(1024);
        let mut wire = vec![5, 2, 0, 2, 1, 3];
        wire.extend_from_slice(b"bob");
        wire.push(2);
        wire.extend_from_slice(b"pw");
        wire.extend(request(&[1, 1, 1, 1, 1], 80));
        client.write_all(&wire).await.unwrap();
        assert_eq!(negotiate(&mut server, &auth).await.unwrap().port, 80);
        let mut replies = [0u8; 4];
        client.read_exact(&mut replies).await.unwrap();
        assert_eq!(replies, [5, 2, 1, 0]);

        let (mut client, mut server) = duplex(1024);
        let mut wire = vec![5, 1, 2, 1, 3];
        wire.extend_from_slice(b"bob");
        wire.push(2);
        wire.extend_from_slice(b"no");
        client.write_all(&wire).await.unwrap();
        assert!(matches!(
            negotiate(&mut server, &auth).await,
            Err(SocksError::AuthFailed)
        ));
        let mut replies = [0u8; 4];
        client.read_exact(&mut replies).await.unwrap();
        assert_eq!(replies, [5, 2, 1, 1]);
    }

    #[tokio::test]
    async fn negotiate_fails_closed_without_an_acceptable_method() {
        let credentials = Arc::new(SocksCredentials::new("bob", Secret::new("pw".into())).unwrap());
        // Credentials configured but the client only offers no-auth.
        let (mut client, mut server) = duplex(64);
        client.write_all(&[5, 1, 0]).await.unwrap();
        let auth = SocksAuth::UsernamePassword(credentials);
        assert!(matches!(
            negotiate(&mut server, &auth).await,
            Err(SocksError::NoAcceptableMethod)
        ));
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0xFF]);

        // No auth configured but the client only offers username/password.
        let (mut client, mut server) = duplex(64);
        client.write_all(&[5, 1, 2]).await.unwrap();
        assert!(matches!(
            negotiate(&mut server, &SocksAuth::None).await,
            Err(SocksError::NoAcceptableMethod)
        ));
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0xFF]);
    }

    #[tokio::test]
    async fn negotiate_answers_unsupported_commands_and_truncated_input() {
        let (mut client, mut server) = duplex(64);
        client.write_all(&[5, 1, 0, 5, 2, 0, 1]).await.unwrap();
        assert!(matches!(
            negotiate(&mut server, &SocksAuth::None).await,
            Err(SocksError::UnsupportedCommand(2))
        ));
        let mut replies = [0u8; 12];
        client.read_exact(&mut replies).await.unwrap();
        assert_eq!(replies[..2], [5, 0]);
        assert_eq!(replies[2..4], [5, reply::COMMAND_NOT_SUPPORTED]);

        let (mut client, mut server) = duplex(64);
        client.write_all(&[5, 1, 0, 5, 1]).await.unwrap();
        drop(client);
        assert!(matches!(
            negotiate(&mut server, &SocksAuth::None).await,
            Err(SocksError::Io(_))
        ));
    }

    #[test]
    fn credentials_enforce_rfc_1929_lengths_and_redact_debug() {
        assert!(SocksCredentials::new("", Secret::new("x".into())).is_err());
        assert!(SocksCredentials::new("x", Secret::new(String::new())).is_err());
        assert!(SocksCredentials::new("x".repeat(256), Secret::new("x".into())).is_err());
        let credentials = SocksCredentials::new("bob", Secret::new("hunter2".into())).unwrap();
        assert!(!format!("{credentials:?}").contains("hunter2"));
    }
}
