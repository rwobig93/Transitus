//! HTTP CONNECT (RFC 9110 section 9.3.6) and SOCKS4/SOCKS4a/SOCKS5 (RFC 1928, RFC 1929)
//! client handshakes, used for proxy hops of a [`ProxyChain`](crate::jump::ProxyChain) and
//! usable on their own through [`ProxyClient`].
//!
//! Hand-rolled rather than taken from a crate: `tokio-socks` (MIT) covers SOCKS only and keeps
//! its reply parsing private, `async-http-proxy` (BSD-3-Clause) is unmaintained since 2022.
//! Every proxy response is untrusted input, so each one is parsed by a bounded `pub fn` that
//! a fuzz target can call directly - [`parse_http_connect_response`],
//! [`parse_socks5_method_selection`], [`parse_socks5_auth_reply`], [`parse_socks5_reply`] and
//! [`parse_socks4_reply`]. Anything unexpected fails closed with a [`ProxyError`]; no parser
//! reads or allocates more than its documented bound.
//!
//! Credentials: [`ProxyCredentials`] are resolved from the vault per handshake
//! ([`ProxyCredentials::from_vault`]) and dropped (zeroized) when the handshake ends; request
//! buffers that carry them are zeroized too, and nothing here logs them. HTTP Basic sends the
//! password base64-encoded, not encrypted - inherent to Basic auth on a plain HTTP proxy
//! connection. Targets are validated before anything is sent, so a hostile host name cannot
//! inject request lines or headers.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64ct::{Base64, Encoding};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, SocksVersion};
use transitus_core::settings::{ProxyConfig, ProxyKind};
use transitus_proto::transport::TransportError;
use transitus_vault::EntryKind;
use zeroize::Zeroizing;

use crate::credentials::{CredentialError, CredentialProvider};
use crate::socks5_wire::{self as wire, Address, AddressError, Parsed};

/// Upper bound on an HTTP CONNECT response head (status line + headers + blank line).
pub const MAX_HTTP_RESPONSE_HEAD: usize = 8 * 1024;
/// Upper bound on the number of header fields in an HTTP CONNECT response.
pub const MAX_HTTP_HEADERS: usize = 64;
/// Longest target host name accepted (the SOCKS5/SOCKS4a length limit).
pub const MAX_HOST_LEN: usize = 255;
/// Reason phrases and other proxy-supplied text are cut to this many characters.
const MAX_REASON_CHARS: usize = 128;
/// At most this many `Proxy-Authenticate` schemes are reported.
const MAX_AUTH_SCHEMES: usize = 8;
const MAX_SCHEME_LEN: usize = 32;
const READ_CHUNK: usize = 1024;

const SOCKS4_CONNECT: u8 = 0x01;
const SOCKS4_VERSION: u8 = 0x04;
const SOCKS4_GRANTED: u8 = 90;

/// Which proxy protocol a proxy hop speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyProtocol {
    /// `CONNECT host:port` over HTTP/1.1, optional Basic `Proxy-Authorization`.
    HttpConnect,
    /// SOCKS4: IPv4 targets only, user id but no password.
    Socks4,
    /// SOCKS4a: SOCKS4 plus host names resolved by the proxy.
    Socks4a,
    /// SOCKS5 with optional username/password authentication; host names are resolved by
    /// the proxy.
    Socks5,
}

impl ProxyProtocol {
    pub fn name(self) -> &'static str {
        match self {
            ProxyProtocol::HttpConnect => "HTTP CONNECT",
            ProxyProtocol::Socks4 => "SOCKS4",
            ProxyProtocol::Socks4a => "SOCKS4a",
            ProxyProtocol::Socks5 => "SOCKS5",
        }
    }
}

impl fmt::Display for ProxyProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The protocol the app-wide proxy (2-3) speaks: HTTP CONNECT, or the SOCKS version it names.
impl From<&ProxyConfig> for ProxyProtocol {
    fn from(config: &ProxyConfig) -> Self {
        match config.kind {
            ProxyKind::Http => ProxyProtocol::HttpConnect,
            ProxyKind::Socks => config.socks_version.into(),
        }
    }
}

impl From<SocksVersion> for ProxyProtocol {
    fn from(version: SocksVersion) -> Self {
        match version {
            SocksVersion::V5 => ProxyProtocol::Socks5,
            SocksVersion::V4 => ProxyProtocol::Socks4,
            SocksVersion::V4a => ProxyProtocol::Socks4a,
        }
    }
}

/// Username and password for one proxy handshake. The password is a [`Secret`] and zeroizes
/// on drop; `Debug` prints neither field.
pub struct ProxyCredentials {
    username: String,
    password: Secret<String>,
}

impl ProxyCredentials {
    pub fn new(username: impl Into<String>, password: Secret<String>) -> Self {
        Self {
            username: username.into(),
            password,
        }
    }

    /// Resolves `credential` (a vault password entry) at the moment it is needed. The caller
    /// supplies the user name: the hop's own, or one from its environment.
    pub async fn from_vault(
        provider: &dyn CredentialProvider,
        credential: CredentialRef,
        username: impl Into<String>,
    ) -> Result<Self, CredentialError> {
        let username = username.into();
        match provider.resolve(credential).await? {
            EntryKind::Password(password) => Ok(Self::new(username, password)),
            _ => Err(CredentialError::WrongKind {
                expected: "a password",
            }),
        }
    }

    pub fn username(&self) -> &str {
        &self.username
    }
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProxyCredentials { .. }")
    }
}

/// Proxy handshake failure. Never carries credentials; proxy-supplied text is sanitized and
/// bounded.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("proxy connection error: {0}")]
    Io(#[from] io::Error),
    #[error("the proxy closed the connection during the handshake")]
    UnexpectedEof,
    #[error("invalid proxy target: {0}")]
    InvalidTarget(String),
    #[error("invalid proxy credentials: {0}")]
    InvalidCredentials(&'static str),
    #[error("malformed proxy response: {0}")]
    Malformed(&'static str),
    #[error("the proxy response head exceeds {limit} bytes")]
    ResponseTooLarge { limit: usize },
    #[error("the proxy requires authentication{}", schemes_suffix(.schemes))]
    AuthRequired { schemes: Vec<String> },
    #[error("the proxy rejected the supplied credentials{}", schemes_suffix(.schemes))]
    AuthRejected { schemes: Vec<String> },
    #[error("the proxy accepts none of the offered authentication methods")]
    NoAcceptableAuth,
    #[error("the proxy refused the connection: HTTP {status} {reason}")]
    HttpRefused { status: u16, reason: String },
    #[error("the {protocol} proxy refused the connection: {message} (code {code})")]
    SocksRefused {
        protocol: ProxyProtocol,
        code: u8,
        message: &'static str,
    },
    #[error("the proxy handshake timed out after {0:?}")]
    Timeout(Duration),
    #[error("proxy credential: {0}")]
    Credential(#[from] CredentialError),
}

impl ProxyError {
    /// Whether the handshake may pass when tried again: the proxy could not be reached or did
    /// not answer in time. A refusal, a rejected or missing credential and a malformed
    /// exchange will fail the same way.
    pub fn retryable(&self) -> bool {
        match self {
            Self::Io(err) => TransportError::io_retryable(err),
            Self::UnexpectedEof | Self::Timeout(_) => true,
            _ => false,
        }
    }
}

fn schemes_suffix(schemes: &[String]) -> String {
    if schemes.is_empty() {
        String::new()
    } else {
        format!(" (offered: {})", schemes.join(", "))
    }
}

// ---------------------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------------------

/// A validated proxy target host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TargetHost<'a> {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    /// A host name of `[A-Za-z0-9._-]`, 1..=255 bytes, resolved by the proxy.
    Name(&'a str),
}

fn target_host(host: &str, port: u16) -> Result<TargetHost<'_>, ProxyError> {
    if port == 0 {
        return Err(ProxyError::InvalidTarget("port 0".into()));
    }
    let invalid = || ProxyError::InvalidTarget(format!("host {}", sanitize(host, 64)));
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner
            .parse::<Ipv6Addr>()
            .map(TargetHost::V6)
            .map_err(|_| invalid());
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return Ok(TargetHost::V4(v4));
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return Ok(TargetHost::V6(v6));
    }
    let valid = !host.is_empty()
        && host.len() <= MAX_HOST_LEN
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    if valid {
        Ok(TargetHost::Name(host))
    } else {
        Err(invalid())
    }
}

/// Printable-ASCII rendering of untrusted text, cut to `max` characters.
fn sanitize(text: &str, max: usize) -> String {
    sanitize_bytes(text.as_bytes(), max)
}

fn sanitize_bytes(bytes: &[u8], max: usize) -> String {
    let mut out: String = bytes
        .iter()
        .take(max)
        .map(|&b| {
            if b == b' ' || b.is_ascii_graphic() {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect();
    if bytes.len() > max {
        out.push_str("...");
    }
    out
}

// ---------------------------------------------------------------------------------------
// HTTP CONNECT
// ---------------------------------------------------------------------------------------

/// Builds the `CONNECT` request. With `credentials`, adds a Basic `Proxy-Authorization`
/// header; the returned buffer then holds the encoded password and zeroizes on drop.
pub fn http_connect_request(
    host: &str,
    port: u16,
    credentials: Option<&ProxyCredentials>,
) -> Result<Zeroizing<Vec<u8>>, ProxyError> {
    let authority = match target_host(host, port)? {
        TargetHost::V4(addr) => format!("{addr}:{port}"),
        TargetHost::V6(addr) => format!("[{addr}]:{port}"),
        TargetHost::Name(name) => format!("{name}:{port}"),
    };
    let token = credentials.map(basic_token).transpose()?;
    let token_len = token.as_ref().map_or(0, |token| token.len());
    // Sized up front so the buffer never reallocates (a reallocation would leave an
    // un-zeroized copy of the token behind).
    let mut request = Zeroizing::new(Vec::with_capacity(96 + 2 * authority.len() + token_len));
    request.extend_from_slice(b"CONNECT ");
    request.extend_from_slice(authority.as_bytes());
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(authority.as_bytes());
    request.extend_from_slice(b"\r\n");
    if let Some(token) = &token {
        request.extend_from_slice(b"Proxy-Authorization: Basic ");
        request.extend_from_slice(token);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    Ok(request)
}

/// `base64(username ":" password)` per RFC 7617.
fn basic_token(credentials: &ProxyCredentials) -> Result<Zeroizing<Vec<u8>>, ProxyError> {
    let username = credentials.username.as_str();
    let password = credentials.password.expose_secret().as_str();
    if username.contains(':') {
        return Err(ProxyError::InvalidCredentials(
            "an HTTP Basic username cannot contain ':'",
        ));
    }
    if username
        .chars()
        .chain(password.chars())
        .any(char::is_control)
    {
        return Err(ProxyError::InvalidCredentials(
            "credentials cannot contain control characters",
        ));
    }
    let mut plain = Zeroizing::new(Vec::with_capacity(username.len() + 1 + password.len()));
    plain.extend_from_slice(username.as_bytes());
    plain.push(b':');
    plain.extend_from_slice(password.as_bytes());
    let mut encoded = Zeroizing::new(vec![0u8; Base64::encoded_len(&plain)]);
    let len = Base64::encode(&plain, &mut encoded)
        .map_err(|_| ProxyError::InvalidCredentials("credentials are too long"))?
        .len();
    encoded.truncate(len);
    Ok(encoded)
}

/// A parsed HTTP CONNECT response head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpConnectResponse {
    pub status: u16,
    /// Reason phrase, sanitized to printable ASCII and cut to 128 characters.
    pub reason: String,
    /// Length of the head including the terminating blank line; bytes after it belong to the
    /// tunnel.
    pub head_len: usize,
    /// Schemes named by `Proxy-Authenticate` headers (at most 8).
    pub auth_schemes: Vec<String>,
}

/// Result of [`parse_http_connect_response`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpParse {
    /// No blank line yet; read more (the head is still within [`MAX_HTTP_RESPONSE_HEAD`]).
    Incomplete,
    Complete(HttpConnectResponse),
}

/// Parses an HTTP/1.x response head from the start of `buf`. Lines end in CRLF or a bare LF
/// (RFC 9112 section 2.2); a bare CR, obsolete line folding, control characters, an invalid
/// status line or header name, more than [`MAX_HTTP_HEADERS`] headers or a head longer than
/// [`MAX_HTTP_RESPONSE_HEAD`] are errors. Only the head is examined; bytes after it are left
/// to the caller.
pub fn parse_http_connect_response(buf: &[u8]) -> Result<HttpParse, ProxyError> {
    let too_large = ProxyError::ResponseTooLarge {
        limit: MAX_HTTP_RESPONSE_HEAD,
    };
    let Some(head_len) = find_head_end(buf) else {
        if buf.len() >= MAX_HTTP_RESPONSE_HEAD {
            return Err(too_large);
        }
        let prefix = &buf[..buf.len().min(5)];
        if !b"HTTP/".starts_with(prefix) {
            return Err(ProxyError::Malformed("not an HTTP response"));
        }
        return Ok(HttpParse::Incomplete);
    };
    if head_len > MAX_HTTP_RESPONSE_HEAD {
        return Err(too_large);
    }
    let mut lines = buf[..head_len].split(|&b| b == b'\n').map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.contains(&b'\r') {
            Err(ProxyError::Malformed("bare CR in response head"))
        } else {
            Ok(line)
        }
    });
    let status_line = lines
        .next()
        .ok_or(ProxyError::Malformed("empty response"))??;
    let (status, reason) = parse_status_line(status_line)?;

    let mut auth_schemes = Vec::new();
    let mut headers = 0usize;
    for line in lines {
        let line = line?;
        if line.is_empty() {
            // The blank line ending the head (find_head_end guarantees one exists).
            break;
        }
        headers += 1;
        if headers > MAX_HTTP_HEADERS {
            return Err(ProxyError::Malformed("too many response headers"));
        }
        let (name, value) = parse_header(line)?;
        if name.eq_ignore_ascii_case(b"proxy-authenticate")
            && auth_schemes.len() < MAX_AUTH_SCHEMES
            && let Some(scheme) = auth_scheme(value)
        {
            auth_schemes.push(scheme);
        }
    }
    Ok(HttpParse::Complete(HttpConnectResponse {
        status,
        reason,
        head_len,
        auth_schemes,
    }))
}

/// Index just past the blank line ending the head (`\n\n` or `\n\r\n`), if present.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.iter().enumerate().find_map(|(i, &b)| {
        if b != b'\n' {
            return None;
        }
        match buf.get(i + 1..) {
            Some([b'\n', ..]) => Some(i + 2),
            Some([b'\r', b'\n', ..]) => Some(i + 3),
            _ => None,
        }
    })
}

/// `HTTP/1.<d> SP <3 digits> [SP reason]`.
fn parse_status_line(line: &[u8]) -> Result<(u16, String), ProxyError> {
    let malformed = || ProxyError::Malformed("invalid status line");
    let rest = line.strip_prefix(b"HTTP/1.").ok_or_else(malformed)?;
    let [minor, b' ', d1, d2, d3, tail @ ..] = rest else {
        return Err(malformed());
    };
    if !minor.is_ascii_digit() || ![d1, d2, d3].iter().all(|d| d.is_ascii_digit()) {
        return Err(malformed());
    }
    let status = u16::from(d1 - b'0') * 100 + u16::from(d2 - b'0') * 10 + u16::from(d3 - b'0');
    if !(100..=599).contains(&status) {
        return Err(malformed());
    }
    let reason = match tail {
        [] => &[][..],
        [b' ', reason @ ..] => reason,
        _ => return Err(malformed()),
    };
    if reason.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
        return Err(malformed());
    }
    Ok((status, sanitize_bytes(reason, MAX_REASON_CHARS)))
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// `name ":" OWS value OWS`.
fn parse_header(line: &[u8]) -> Result<(&[u8], &[u8]), ProxyError> {
    if matches!(line.first(), Some(b' ' | b'\t')) {
        return Err(ProxyError::Malformed("obsolete header line folding"));
    }
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(ProxyError::Malformed("header line without ':'"))?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
        return Err(ProxyError::Malformed("invalid header name"));
    }
    if value.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
        return Err(ProxyError::Malformed("control character in header value"));
    }
    Ok((name, value.trim_ascii()))
}

/// The scheme token at the start of a `Proxy-Authenticate` value (`Basic realm=..`).
fn auth_scheme(value: &[u8]) -> Option<String> {
    let end = value
        .iter()
        .position(|&b| !is_tchar(b))
        .unwrap_or(value.len());
    let scheme = &value[..end];
    (!scheme.is_empty() && scheme.len() <= MAX_SCHEME_LEN)
        .then(|| String::from_utf8_lossy(scheme).into_owned())
}

async fn http_handshake<S>(
    mut stream: S,
    host: &str,
    port: u16,
    credentials: Option<&ProxyCredentials>,
) -> Result<PrefixedStream<S>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = http_connect_request(host, port, credentials)?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    drop(request);

    let mut buf = Vec::with_capacity(READ_CHUNK);
    let mut chunk = [0u8; READ_CHUNK];
    loop {
        // `parse_http_connect_response` fails once the buffer reaches the limit, so there is
        // always room here.
        let room = MAX_HTTP_RESPONSE_HEAD
            .saturating_sub(buf.len())
            .min(READ_CHUNK);
        let read = stream.read(&mut chunk[..room]).await?;
        if read == 0 {
            return Err(ProxyError::UnexpectedEof);
        }
        buf.extend_from_slice(&chunk[..read]);
        let response = match parse_http_connect_response(&buf)? {
            HttpParse::Incomplete => continue,
            HttpParse::Complete(response) => response,
        };
        return match response.status {
            200..=299 => {
                // A proxy may send the first tunnelled bytes (an SSH banner) in the same
                // segment as its response; they are replayed before further reads.
                let leftover = buf.split_off(response.head_len);
                Ok(PrefixedStream::new(leftover, stream))
            }
            407 if credentials.is_some() => Err(ProxyError::AuthRejected {
                schemes: response.auth_schemes,
            }),
            407 => Err(ProxyError::AuthRequired {
                schemes: response.auth_schemes,
            }),
            status => Err(ProxyError::HttpRefused {
                status,
                reason: response.reason,
            }),
        };
    }
}

// ---------------------------------------------------------------------------------------
// SOCKS5
// ---------------------------------------------------------------------------------------

/// The authentication method a SOCKS5 proxy selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Socks5Method {
    NoAuth,
    UsernamePassword,
}

/// The client greeting: no-auth, plus username/password when credentials are available.
pub fn socks5_greeting(with_credentials: bool) -> Vec<u8> {
    if with_credentials {
        vec![
            wire::VERSION,
            2,
            wire::METHOD_NO_AUTH,
            wire::METHOD_USERNAME_PASSWORD,
        ]
    } else {
        vec![wire::VERSION, 1, wire::METHOD_NO_AUTH]
    }
}

/// Parses the 2-byte method selection. A method the client did not offer is a protocol
/// violation.
pub fn parse_socks5_method_selection(
    reply: &[u8],
    offered_credentials: bool,
) -> Result<Socks5Method, ProxyError> {
    let [version, method] = reply else {
        return Err(ProxyError::Malformed(
            "a SOCKS5 method selection is 2 bytes",
        ));
    };
    if *version != wire::VERSION {
        return Err(ProxyError::Malformed("not a SOCKS5 proxy"));
    }
    match *method {
        wire::METHOD_NO_AUTH => Ok(Socks5Method::NoAuth),
        wire::METHOD_USERNAME_PASSWORD if offered_credentials => Ok(Socks5Method::UsernamePassword),
        wire::METHOD_NONE_ACCEPTABLE if offered_credentials => Err(ProxyError::NoAcceptableAuth),
        wire::METHOD_NONE_ACCEPTABLE => Err(ProxyError::AuthRequired {
            schemes: Vec::new(),
        }),
        _ => Err(ProxyError::Malformed(
            "the SOCKS5 proxy selected a method that was not offered",
        )),
    }
}

/// RFC 1929 username/password request; zeroizes on drop.
fn socks5_auth_request(credentials: &ProxyCredentials) -> Result<Zeroizing<Vec<u8>>, ProxyError> {
    let username = credentials.username.as_bytes();
    let password = credentials.password.expose_secret().as_bytes();
    let (Ok(username_len), Ok(password_len)) =
        (u8::try_from(username.len()), u8::try_from(password.len()))
    else {
        return Err(ProxyError::InvalidCredentials(
            "SOCKS5 usernames and passwords are limited to 255 bytes",
        ));
    };
    if username_len == 0 || password_len == 0 {
        return Err(ProxyError::InvalidCredentials(
            "SOCKS5 usernames and passwords cannot be empty",
        ));
    }
    let mut request = Zeroizing::new(Vec::with_capacity(3 + username.len() + password.len()));
    request.push(wire::AUTH_VERSION);
    request.push(username_len);
    request.extend_from_slice(username);
    request.push(password_len);
    request.extend_from_slice(password);
    Ok(request)
}

/// Parses the 2-byte RFC 1929 status reply; any non-zero status is a rejection.
pub fn parse_socks5_auth_reply(reply: &[u8]) -> Result<(), ProxyError> {
    let [version, status] = reply else {
        return Err(ProxyError::Malformed(
            "a SOCKS5 authentication reply is 2 bytes",
        ));
    };
    if *version != wire::AUTH_VERSION {
        return Err(ProxyError::Malformed(
            "invalid SOCKS5 authentication reply version",
        ));
    }
    if *status != 0 {
        return Err(ProxyError::AuthRejected {
            schemes: Vec::new(),
        });
    }
    Ok(())
}

/// The CONNECT request. Host names are sent as-is (`ATYP` 3) so the proxy resolves them and
/// no local DNS lookup leaks the target.
pub fn socks5_connect_request(host: &str, port: u16) -> Result<Vec<u8>, ProxyError> {
    let address = match target_host(host, port)? {
        TargetHost::V4(addr) => Address::V4(addr),
        TargetHost::V6(addr) => Address::V6(addr),
        TargetHost::Name(name) => Address::Domain(name.as_bytes().to_vec()),
    };
    let mut request = vec![wire::VERSION, wire::CMD_CONNECT, 0x00];
    address
        .encode(port, &mut request)
        .map_err(|err| ProxyError::InvalidTarget(err.to_string()))?;
    Ok(request)
}

/// The address a SOCKS5 proxy reports it bound for the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocksBound {
    V4(Ipv4Addr, u16),
    V6(Ipv6Addr, u16),
    /// Host name, sanitized to printable ASCII.
    Name(String, u16),
}

/// Result of [`parse_socks5_reply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Socks5Parse {
    /// `total` bytes are needed in all (at most 262).
    Incomplete { total: usize },
    /// A successful reply of `len` bytes.
    Complete { bound: SocksBound, len: usize },
}

/// Parses a SOCKS5 CONNECT reply from the start of `buf`. A failure code is reported as
/// soon as the second byte is available, without waiting for the rest.
pub fn parse_socks5_reply(buf: &[u8]) -> Result<Socks5Parse, ProxyError> {
    if let Some(&version) = buf.first()
        && version != wire::VERSION
    {
        return Err(ProxyError::Malformed("invalid SOCKS5 reply version"));
    }
    if let Some(&code) = buf.get(1)
        && code != 0
    {
        return Err(ProxyError::SocksRefused {
            protocol: ProxyProtocol::Socks5,
            code,
            message: socks5_reply_message(code),
        });
    }
    // `VER REP RSV` precede the address; one more byte is needed to see the type and, for a
    // domain, its length.
    if buf.len() < 5 {
        return Ok(Socks5Parse::Incomplete { total: 5 });
    }
    let decoded = Address::decode(&buf[3..]).map_err(|err| match err {
        AddressError::UnsupportedType(_) => {
            ProxyError::Malformed("unsupported SOCKS5 address type")
        }
        AddressError::EmptyDomain => ProxyError::Malformed("empty SOCKS5 bound host name"),
        AddressError::DomainTooLong => ProxyError::Malformed("SOCKS5 bound host name too long"),
        AddressError::InvalidDomain => ProxyError::Malformed("invalid SOCKS5 bound host name"),
    })?;
    let (address, port, consumed) = match decoded {
        Parsed::Need(total) => return Ok(Socks5Parse::Incomplete { total: 3 + total }),
        Parsed::Done {
            message: (address, port),
            consumed,
        } => (address, port, consumed),
    };
    let bound = match address {
        Address::V4(ip) => SocksBound::V4(ip, port),
        Address::V6(ip) => SocksBound::V6(ip, port),
        Address::Domain(name) => SocksBound::Name(sanitize_bytes(&name, MAX_HOST_LEN), port),
    };
    Ok(Socks5Parse::Complete {
        bound,
        len: 3 + consumed,
    })
}

fn socks5_reply_message(code: u8) -> &'static str {
    match code {
        wire::reply::GENERAL_FAILURE => "general SOCKS server failure",
        wire::reply::NOT_ALLOWED => "connection not allowed by ruleset",
        wire::reply::NETWORK_UNREACHABLE => "network unreachable",
        wire::reply::HOST_UNREACHABLE => "host unreachable",
        wire::reply::CONNECTION_REFUSED => "connection refused",
        wire::reply::TTL_EXPIRED => "TTL expired",
        wire::reply::COMMAND_NOT_SUPPORTED => "command not supported",
        wire::reply::ADDRESS_TYPE_NOT_SUPPORTED => "address type not supported",
        _ => "unassigned reply code",
    }
}

async fn socks5_handshake<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    credentials: Option<&ProxyCredentials>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Validate everything before the first byte goes out.
    let connect = socks5_connect_request(host, port)?;
    let auth = credentials.map(socks5_auth_request).transpose()?;

    stream.write_all(&socks5_greeting(auth.is_some())).await?;
    stream.flush().await?;
    let mut selection = [0u8; 2];
    read_exact(stream, &mut selection).await?;
    match parse_socks5_method_selection(&selection, auth.is_some())? {
        Socks5Method::NoAuth => {}
        Socks5Method::UsernamePassword => {
            let request = auth.as_ref().ok_or(ProxyError::Malformed(
                "the SOCKS5 proxy selected a method that was not offered",
            ))?;
            stream.write_all(request).await?;
            stream.flush().await?;
            let mut reply = [0u8; 2];
            read_exact(stream, &mut reply).await?;
            parse_socks5_auth_reply(&reply)?;
        }
    }
    drop(auth);

    stream.write_all(&connect).await?;
    stream.flush().await?;
    let mut reply = vec![0u8; 5];
    read_exact(stream, &mut reply).await?;
    loop {
        match parse_socks5_reply(&reply)? {
            Socks5Parse::Complete { .. } => return Ok(()),
            Socks5Parse::Incomplete { total } if total > reply.len() => {
                let start = reply.len();
                reply.resize(total, 0);
                read_exact(stream, &mut reply[start..]).await?;
            }
            Socks5Parse::Incomplete { .. } => {
                return Err(ProxyError::Malformed("inconsistent SOCKS5 reply length"));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// SOCKS4 / SOCKS4a
// ---------------------------------------------------------------------------------------

/// The SOCKS4 (or, with `socks4a`, SOCKS4a) CONNECT request. SOCKS4 needs an IPv4 literal;
/// SOCKS4a sends host names for the proxy to resolve. Neither supports IPv6.
pub fn socks4_connect_request(
    socks4a: bool,
    host: &str,
    port: u16,
    user_id: &str,
) -> Result<Vec<u8>, ProxyError> {
    if user_id.len() > MAX_HOST_LEN || user_id.contains('\0') {
        return Err(ProxyError::InvalidCredentials(
            "a SOCKS4 user id is at most 255 bytes without NUL",
        ));
    }
    let mut request = vec![SOCKS4_VERSION, SOCKS4_CONNECT];
    request.extend_from_slice(&port.to_be_bytes());
    let name = match target_host(host, port)? {
        TargetHost::V4(addr) => {
            let octets = addr.octets();
            // A SOCKS4a proxy reads 0.0.0.x (x != 0) as "a host name follows".
            if octets[..3] == [0, 0, 0] && octets[3] != 0 {
                return Err(ProxyError::InvalidTarget(
                    "SOCKS4 cannot address 0.0.0.x targets".into(),
                ));
            }
            request.extend_from_slice(&octets);
            None
        }
        TargetHost::V6(_) => {
            return Err(ProxyError::InvalidTarget(
                "SOCKS4 does not support IPv6 targets".into(),
            ));
        }
        TargetHost::Name(_) if !socks4a => {
            return Err(ProxyError::InvalidTarget(
                "SOCKS4 needs an IPv4 address; use SOCKS4a for host names".into(),
            ));
        }
        TargetHost::Name(name) => {
            // 0.0.0.x with x != 0 tells a SOCKS4a proxy that a host name follows.
            request.extend_from_slice(&[0, 0, 0, 1]);
            Some(name)
        }
    };
    request.extend_from_slice(user_id.as_bytes());
    request.push(0);
    if let Some(name) = name {
        request.extend_from_slice(name.as_bytes());
        request.push(0);
    }
    Ok(request)
}

/// Parses the 8-byte SOCKS4 reply (version byte 0, code 90 = granted).
pub fn parse_socks4_reply(reply: &[u8]) -> Result<(), ProxyError> {
    let [version, code, ..] = reply else {
        return Err(ProxyError::Malformed("a SOCKS4 reply is 8 bytes"));
    };
    if reply.len() != 8 {
        return Err(ProxyError::Malformed("a SOCKS4 reply is 8 bytes"));
    }
    if *version != 0 {
        return Err(ProxyError::Malformed("invalid SOCKS4 reply version"));
    }
    let message = match *code {
        SOCKS4_GRANTED => return Ok(()),
        91 => "request rejected or failed",
        92 => "rejected: the proxy cannot reach the client's identd",
        93 => "rejected: identd reported a different user id",
        _ => return Err(ProxyError::Malformed("unknown SOCKS4 reply code")),
    };
    Err(ProxyError::SocksRefused {
        protocol: ProxyProtocol::Socks4,
        code: *code,
        message,
    })
}

async fn socks4_handshake<S>(
    stream: &mut S,
    socks4a: bool,
    host: &str,
    port: u16,
    credentials: Option<&ProxyCredentials>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // SOCKS4 has no passwords: only the username is sent, as the user id.
    let user_id = credentials.map_or("", |credentials| credentials.username());
    let request = socks4_connect_request(socks4a, host, port, user_id)?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut reply = [0u8; 8];
    read_exact(stream, &mut reply).await?;
    parse_socks4_reply(&reply)
}

async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
) -> Result<(), ProxyError> {
    match stream.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Err(ProxyError::UnexpectedEof),
        Err(err) => Err(ProxyError::Io(err)),
    }
}

// ---------------------------------------------------------------------------------------
// Client and stream
// ---------------------------------------------------------------------------------------

/// One proxy handshake: protocol plus optional credentials, consumed by
/// [`ProxyClient::handshake`] so the credentials live exactly as long as the handshake.
pub struct ProxyClient {
    protocol: ProxyProtocol,
    credentials: Option<ProxyCredentials>,
}

impl ProxyClient {
    pub fn new(protocol: ProxyProtocol) -> Self {
        Self {
            protocol,
            credentials: None,
        }
    }

    pub fn with_credentials(mut self, credentials: ProxyCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    pub fn protocol(&self) -> ProxyProtocol {
        self.protocol
    }

    /// Asks the proxy at the other end of `stream` to connect to `host:port`. On success the
    /// returned stream is the tunnel to the target. Unbounded in time: callers wrap it in a
    /// timeout (the chain connector does).
    pub async fn handshake<S>(
        self,
        mut stream: S,
        host: &str,
        port: u16,
    ) -> Result<PrefixedStream<S>, ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let credentials = self.credentials.as_ref();
        match self.protocol {
            ProxyProtocol::HttpConnect => http_handshake(stream, host, port, credentials).await,
            ProxyProtocol::Socks5 => {
                socks5_handshake(&mut stream, host, port, credentials).await?;
                Ok(PrefixedStream::new(Vec::new(), stream))
            }
            ProxyProtocol::Socks4 | ProxyProtocol::Socks4a => {
                let socks4a = self.protocol == ProxyProtocol::Socks4a;
                socks4_handshake(&mut stream, socks4a, host, port, credentials).await?;
                Ok(PrefixedStream::new(Vec::new(), stream))
            }
        }
    }
}

impl fmt::Debug for ProxyClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyClient")
            .field("protocol", &self.protocol)
            .field("credentials", &self.credentials.is_some())
            .finish()
    }
}

/// A stream that first replays bytes already read past a proxy's response head, then reads
/// from the inner stream. Writes go straight to the inner stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    /// Bytes still to be replayed before the inner stream is read.
    pub fn buffered(&self) -> &[u8] {
        &self.prefix[self.offset..]
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// The unreplayed bytes and the inner stream.
    pub fn into_parts(mut self) -> (Vec<u8>, S) {
        let rest = self.prefix.split_off(self.offset);
        (rest, self.inner)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset < this.prefix.len() {
            let len = (this.prefix.len() - this.offset).min(buf.remaining());
            buf.put_slice(&this.prefix[this.offset..this.offset + len]);
            this.offset += len;
            if this.offset == this.prefix.len() {
                this.prefix = Vec::new();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S> fmt::Debug for PrefixedStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixedStream")
            .field("buffered", &self.buffered().len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    fn credentials(username: &str, password: &str) -> ProxyCredentials {
        ProxyCredentials::new(username, Secret::new(password.to_owned()))
    }

    fn complete(buf: &[u8]) -> HttpConnectResponse {
        match parse_http_connect_response(buf).expect("parses") {
            HttpParse::Complete(response) => response,
            HttpParse::Incomplete => panic!("incomplete: {buf:?}"),
        }
    }

    /// Deterministic byte noise (xorshift) so the no-panic sweeps need no RNG dependency.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed.max(1);
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn connect_request_formats_authority_and_basic_auth() {
        let request = http_connect_request("bastion.example", 22, None).unwrap();
        assert_eq!(
            &request[..],
            b"CONNECT bastion.example:22 HTTP/1.1\r\nHost: bastion.example:22\r\n\r\n"
        );
        let request = http_connect_request("::1", 2222, None).unwrap();
        assert!(request.starts_with(b"CONNECT [::1]:2222 HTTP/1.1\r\n"));
        let request = http_connect_request("[fe80::1]", 22, None).unwrap();
        assert!(request.starts_with(b"CONNECT [fe80::1]:22 HTTP/1.1\r\n"));

        // RFC 7617 section 2 example: Aladdin / open sesame.
        let request =
            http_connect_request("10.0.0.5", 22, Some(&credentials("Aladdin", "open sesame")))
                .unwrap();
        let text = String::from_utf8(request.to_vec()).unwrap();
        assert!(
            text.contains("\r\nProxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n"),
            "{text}"
        );
    }

    #[test]
    fn connect_request_rejects_injection_and_bad_credentials() {
        for host in [
            "",
            "evil\r\nX-Injected: 1",
            "host name",
            "host/path",
            "user@host",
            "[not-v6]",
            "h\0st",
            &"a".repeat(MAX_HOST_LEN + 1),
        ] {
            assert!(
                matches!(
                    http_connect_request(host, 22, None),
                    Err(ProxyError::InvalidTarget(_))
                ),
                "{host:?} should be rejected"
            );
        }
        assert!(matches!(
            http_connect_request("host", 0, None),
            Err(ProxyError::InvalidTarget(_))
        ));
        assert!(matches!(
            http_connect_request("host", 22, Some(&credentials("a:b", "pw"))),
            Err(ProxyError::InvalidCredentials(_))
        ));
        assert!(matches!(
            http_connect_request("host", 22, Some(&credentials("a", "p\r\nw"))),
            Err(ProxyError::InvalidCredentials(_))
        ));
    }

    #[test]
    fn parses_success_and_auth_challenges() {
        let response = complete(b"HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-x\r\n");
        assert_eq!(response.status, 200);
        assert_eq!(response.reason, "Connection established");
        assert_eq!(response.head_len, 39);

        let response = complete(
            b"HTTP/1.0 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"corp\"\r\n\
              proxy-authenticate: NTLM\r\n\
              Content-Length: 0\r\n\r\n",
        );
        assert_eq!(response.status, 407);
        assert_eq!(response.auth_schemes, ["Basic", "NTLM"]);

        // Bare LF line endings and an empty reason are accepted (RFC 9112 section 2.2).
        let response = complete(b"HTTP/1.1 200\nVia: proxy\n\n");
        assert_eq!((response.status, response.reason.as_str()), (200, ""));
        assert_eq!(response.head_len, 25);
    }

    #[test]
    fn reports_incomplete_until_the_blank_line() {
        let full = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n";
        for len in 0..full.len() {
            assert_eq!(
                parse_http_connect_response(&full[..len]).unwrap(),
                HttpParse::Incomplete,
                "prefix of {len} bytes"
            );
        }
        assert!(matches!(
            parse_http_connect_response(full).unwrap(),
            HttpParse::Complete(_)
        ));
    }

    #[test]
    fn malformed_responses_fail_closed() {
        let cases: &[&[u8]] = &[
            b"SSH-2.0-OpenSSH\r\n\r\n",
            b"HTTP/2 200 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 099 Low\r\n\r\n",
            b"HTTP/1.1 600 High\r\n\r\n",
            b"HTTP/1.1 200OK\r\n\r\n",
            b"HTTP/1.1 200 O\rK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n folded: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nX: a\x01b\r\n\r\n",
            b"HTTP/1.1 200 \x1b[31mOK\r\n\r\n",
        ];
        for case in cases {
            assert!(
                parse_http_connect_response(case).is_err(),
                "{:?} should be rejected",
                String::from_utf8_lossy(case)
            );
        }
    }

    #[test]
    fn oversized_heads_and_header_floods_are_bounded() {
        let mut endless = b"HTTP/1.1 200 OK\r\n".to_vec();
        while endless.len() < MAX_HTTP_RESPONSE_HEAD {
            endless.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaa\r\n");
        }
        assert!(matches!(
            parse_http_connect_response(&endless),
            Err(ProxyError::ResponseTooLarge { .. })
        ));

        let mut flood = b"HTTP/1.1 200 OK\r\n".to_vec();
        for _ in 0..=MAX_HTTP_HEADERS {
            flood.extend_from_slice(b"X: y\r\n");
        }
        flood.extend_from_slice(b"\r\n");
        assert!(matches!(
            parse_http_connect_response(&flood),
            Err(ProxyError::Malformed("too many response headers"))
        ));
    }

    #[test]
    fn reason_phrases_are_sanitized_and_bounded() {
        let mut response = b"HTTP/1.1 502 ".to_vec();
        response.extend_from_slice(&[0xC3, 0xA9]);
        response.extend(std::iter::repeat_n(b'x', 400));
        response.extend_from_slice(b"\r\n\r\n");
        let parsed = complete(&response);
        assert!(parsed.reason.starts_with("??x"));
        assert!(parsed.reason.len() <= MAX_REASON_CHARS + 3);
    }

    #[test]
    fn parsers_never_panic_on_noise_or_truncation() {
        let seeds: Vec<Vec<u8>> = vec![
            b"HTTP/1.1 407 Nope\r\nProxy-Authenticate: Basic\r\n\r\n".to_vec(),
            vec![
                5, 0, 0, 3, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 22,
            ],
            vec![
                5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 22,
            ],
            vec![0, 90, 0, 22, 127, 0, 0, 1],
        ];
        let mut inputs = Vec::new();
        for seed in &seeds {
            for len in 0..=seed.len() {
                inputs.push(seed[..len].to_vec());
            }
        }
        for seed in 1..400u64 {
            let len = usize::try_from(seed % 300).unwrap();
            let mut input = noise(seed, len);
            // Bias some inputs towards valid prefixes so the deeper branches run too.
            match seed % 4 {
                0 => input
                    .splice(0..0, b"HTTP/1.1 200 ".iter().copied())
                    .for_each(drop),
                1 => input.splice(0..0, [5u8, 0]).for_each(drop),
                _ => {}
            }
            inputs.push(input);
        }
        for input in &inputs {
            let _ = parse_http_connect_response(input);
            let _ = parse_socks5_reply(input);
            let _ = parse_socks5_method_selection(input, true);
            let _ = parse_socks5_auth_reply(input);
            let _ = parse_socks4_reply(input);
            if let Ok(Socks5Parse::Incomplete { total }) = parse_socks5_reply(input) {
                assert!(total > input.len() && total <= 4 + 1 + 255 + 2);
            }
        }
    }

    #[test]
    fn socks5_requests_encode_every_address_type() {
        assert_eq!(socks5_greeting(false), [5, 1, 0]);
        assert_eq!(socks5_greeting(true), [5, 2, 0, 2]);
        assert_eq!(
            socks5_connect_request("192.0.2.1", 22).unwrap(),
            [5, 1, 0, 1, 192, 0, 2, 1, 0, 22]
        );
        let v6 = socks5_connect_request("::1", 443).unwrap();
        assert_eq!(&v6[..4], [5, 1, 0, 4]);
        assert_eq!(v6.len(), 4 + 16 + 2);
        assert_eq!(&v6[20..], 443u16.to_be_bytes());
        assert_eq!(
            socks5_connect_request("db.internal", 5432).unwrap(),
            [
                &[5, 1, 0, 3, 11][..],
                b"db.internal",
                &5432u16.to_be_bytes()
            ]
            .concat()
        );
        let auth = socks5_auth_request(&credentials("user", "pw")).unwrap();
        assert_eq!(&auth[..], [&[1, 4][..], b"user", &[2], b"pw"].concat());
        assert!(socks5_auth_request(&credentials("", "pw")).is_err());
        assert!(socks5_auth_request(&credentials(&"u".repeat(256), "pw")).is_err());
    }

    #[test]
    fn socks5_replies_parse_and_fail_closed() {
        assert_eq!(
            parse_socks5_method_selection(&[5, 0], false).unwrap(),
            Socks5Method::NoAuth
        );
        assert_eq!(
            parse_socks5_method_selection(&[5, 2], true).unwrap(),
            Socks5Method::UsernamePassword
        );
        assert!(matches!(
            parse_socks5_method_selection(&[5, 2], false),
            Err(ProxyError::Malformed(_))
        ));
        assert!(matches!(
            parse_socks5_method_selection(&[5, 0xFF], false),
            Err(ProxyError::AuthRequired { .. })
        ));
        assert!(matches!(
            parse_socks5_method_selection(&[5, 0xFF], true),
            Err(ProxyError::NoAcceptableAuth)
        ));
        assert!(parse_socks5_method_selection(&[4, 0], false).is_err());
        assert!(parse_socks5_auth_reply(&[1, 0]).is_ok());
        assert!(matches!(
            parse_socks5_auth_reply(&[1, 1]),
            Err(ProxyError::AuthRejected { .. })
        ));

        assert_eq!(
            parse_socks5_reply(&[5, 0, 0, 1]).unwrap(),
            Socks5Parse::Incomplete { total: 5 }
        );
        assert_eq!(
            parse_socks5_reply(&[5, 0, 0, 3, 4]).unwrap(),
            Socks5Parse::Incomplete { total: 11 }
        );
        assert_eq!(
            parse_socks5_reply(&[5, 0, 0, 3, 4, b'h', b'o', b's', b't', 0, 80]).unwrap(),
            Socks5Parse::Complete {
                bound: SocksBound::Name("host".into(), 80),
                len: 11
            }
        );
        assert_eq!(
            parse_socks5_reply(&[5, 0, 0, 1, 10, 0, 0, 1, 0, 22, 0xAA]).unwrap(),
            Socks5Parse::Complete {
                bound: SocksBound::V4(Ipv4Addr::new(10, 0, 0, 1), 22),
                len: 10
            }
        );
        assert!(matches!(
            parse_socks5_reply(&[5, 5]),
            Err(ProxyError::SocksRefused { code: 5, .. })
        ));
        assert!(parse_socks5_reply(&[5, 0, 0, 9, 0]).is_err());
        assert!(parse_socks5_reply(&[5, 0, 0, 3, 0, 0, 0]).is_err());
        assert!(parse_socks5_reply(&[4]).is_err());
    }

    #[test]
    fn socks5_reply_unsupported_address_type_is_named() {
        assert!(matches!(
            parse_socks5_reply(&[5, 0, 0, 9, 0, 0, 0, 0, 0]),
            Err(ProxyError::Malformed("unsupported SOCKS5 address type"))
        ));
    }

    #[test]
    fn socks5_reply_empty_domain_is_named() {
        assert!(matches!(
            parse_socks5_reply(&[5, 0, 0, 3, 0, 0, 0]),
            Err(ProxyError::Malformed("empty SOCKS5 bound host name"))
        ));
    }

    #[test]
    fn socks4_requests_and_replies() {
        assert_eq!(
            socks4_connect_request(false, "10.1.2.3", 22, "alice").unwrap(),
            [&[4, 1, 0, 22, 10, 1, 2, 3][..], b"alice", &[0]].concat()
        );
        assert_eq!(
            socks4_connect_request(true, "host.lan", 22, "").unwrap(),
            [&[4, 1, 0, 22, 0, 0, 0, 1, 0][..], b"host.lan", &[0]].concat()
        );
        assert!(socks4_connect_request(false, "host.lan", 22, "").is_err());
        assert!(socks4_connect_request(true, "::1", 22, "").is_err());
        for socks4a in [false, true] {
            for host in ["0.0.0.1", "0.0.0.5", "0.0.0.255"] {
                assert!(
                    matches!(
                        socks4_connect_request(socks4a, host, 22, ""),
                        Err(ProxyError::InvalidTarget(_))
                    ),
                    "{host} socks4a={socks4a}"
                );
            }
            for (host, octets) in [
                ("0.0.0.0", [0, 0, 0, 0]),
                ("0.0.1.5", [0, 0, 1, 5]),
                ("10.0.0.5", [10, 0, 0, 5]),
            ] {
                assert_eq!(
                    socks4_connect_request(socks4a, host, 22, "").unwrap(),
                    [&[4, 1, 0, 22][..], &octets, &[0]].concat(),
                    "{host} socks4a={socks4a}"
                );
            }
        }
        assert!(socks4_connect_request(true, "host", 22, "a\0b").is_err());

        assert!(parse_socks4_reply(&[0, 90, 0, 0, 0, 0, 0, 0]).is_ok());
        assert!(matches!(
            parse_socks4_reply(&[0, 91, 0, 0, 0, 0, 0, 0]),
            Err(ProxyError::SocksRefused { code: 91, .. })
        ));
        assert!(parse_socks4_reply(&[4, 90, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(parse_socks4_reply(&[0, 7, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(parse_socks4_reply(&[0, 90]).is_err());
    }

    #[test]
    fn credentials_debug_reveals_nothing() {
        let rendered = format!("{:?}", credentials("alice", "hunter2"));
        assert!(!rendered.contains("alice") && !rendered.contains("hunter2"));
        let client = ProxyClient::new(ProxyProtocol::Socks5)
            .with_credentials(credentials("alice", "hunter2"));
        let rendered = format!("{client:?}");
        assert!(!rendered.contains("alice") && !rendered.contains("hunter2"));
    }

    #[tokio::test]
    async fn http_handshake_replays_tunnel_bytes_sent_with_the_response() {
        let (client_end, mut proxy_end) = duplex(4096);
        let proxy = tokio::spawn(async move {
            let mut request = vec![0u8; 256];
            let read = proxy_end.read(&mut request).await.unwrap();
            request.truncate(read);
            proxy_end
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-banner\r\n")
                .await
                .unwrap();
            let mut echo = [0u8; 4];
            proxy_end.read_exact(&mut echo).await.unwrap();
            (request, echo)
        });
        let mut tunnel = ProxyClient::new(ProxyProtocol::HttpConnect)
            .with_credentials(credentials("u", "p"))
            .handshake(client_end, "target", 22)
            .await
            .unwrap();
        let mut banner = [0u8; 16];
        tunnel.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-banner\r\n");
        tunnel.write_all(b"ping").await.unwrap();
        let (request, echo) = proxy.await.unwrap();
        assert!(request.starts_with(b"CONNECT target:22 HTTP/1.1\r\n"));
        assert_eq!(&echo, b"ping");
    }

    #[tokio::test]
    async fn http_handshake_reports_rejections_without_waiting_for_close() {
        for (credentials, expect_rejected) in [(None, false), (Some(credentials("u", "p")), true)] {
            let (client_end, mut proxy_end) = duplex(4096);
            tokio::spawn(async move {
                let mut request = [0u8; 256];
                let _ = proxy_end.read(&mut request).await;
                let _ = proxy_end
                    .write_all(b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic realm=x\r\n\r\n")
                    .await;
                // Keep the connection open: the client must not wait for EOF.
                std::future::pending::<()>().await;
            });
            let mut client = ProxyClient::new(ProxyProtocol::HttpConnect);
            if let Some(credentials) = credentials {
                client = client.with_credentials(credentials);
            }
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                client.handshake(client_end, "target", 22),
            )
            .await
            .expect("no hang");
            match result {
                Err(ProxyError::AuthRejected { schemes }) if expect_rejected => {
                    assert_eq!(schemes, ["Basic"]);
                }
                Err(ProxyError::AuthRequired { schemes }) if !expect_rejected => {
                    assert_eq!(schemes, ["Basic"]);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn socks5_handshake_authenticates_and_reads_exact_reply() {
        let (client_end, mut proxy_end) = duplex(4096);
        let proxy = tokio::spawn(async move {
            let mut greeting = [0u8; 4];
            proxy_end.read_exact(&mut greeting).await.unwrap();
            proxy_end.write_all(&[5, 2]).await.unwrap();
            let mut auth = [0u8; 3 + 4 + 2];
            proxy_end.read_exact(&mut auth).await.unwrap();
            proxy_end.write_all(&[1, 0]).await.unwrap();
            let mut connect = [0u8; 5 + 4 + 2];
            proxy_end.read_exact(&mut connect).await.unwrap();
            // Bound address as a host name, followed immediately by tunnel data.
            proxy_end
                .write_all(&[5, 0, 0, 3, 2, b'o', b'k', 0, 1, b'!'])
                .await
                .unwrap();
            (greeting, auth, connect)
        });
        let mut tunnel = ProxyClient::new(ProxyProtocol::Socks5)
            .with_credentials(credentials("user", "pw"))
            .handshake(client_end, "host", 22)
            .await
            .unwrap();
        let mut first = [0u8; 1];
        tunnel.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"!");
        let (greeting, auth, connect) = proxy.await.unwrap();
        assert_eq!(greeting, [5, 2, 0, 2]);
        assert_eq!(&auth[..], [&[1, 4][..], b"user", &[2], b"pw"].concat());
        assert_eq!(&connect[..5], [5, 1, 0, 3, 4]);
    }

    #[tokio::test]
    async fn prefixed_stream_replays_then_reads_inner() {
        let (a, mut b) = duplex(64);
        b.write_all(b"-inner").await.unwrap();
        drop(b);
        let mut stream = PrefixedStream::new(b"prefix".to_vec(), a);
        assert_eq!(stream.buffered(), b"prefix");
        let mut small = [0u8; 3];
        stream.read_exact(&mut small).await.unwrap();
        assert_eq!(&small, b"pre");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"fix-inner");
    }
}
