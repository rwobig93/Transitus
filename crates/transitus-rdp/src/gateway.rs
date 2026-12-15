//! The RDP byte stream through a Microsoft RD Gateway (MS-TSGU over HTTPS) on
//! `ironrdp-mstsgu`: [`GatewayDialer`] builds a session's [`Dialer`].
//!
//! # Route
//!
//! The gateway is reached directly. `ironrdp-mstsgu` opens its own TCP connections (a second one
//! for the dual HTTP fallback or the RPC over HTTP OUT channel, more for channel recycling and
//! reauthentication) and only honours `HTTPS_PROXY` and `NO_PROXY` from the environment, so a
//! gateway cannot be combined with a jump host, a proxy or the app-wide custom proxy; the app
//! refuses such a session instead of going direct. A consent message is accepted without asking
//! (the library cannot ask on its validating connect path).
//!
//! # Transport
//!
//! The session picks one ([`RdpGatewayTransport`]); nothing falls back to the other.
//!
//! - HTTP ([`GwClient`]): a WebSocket tunnel first, the dual HTTP channel second. The gateway
//!   account signs in with Negotiate (Kerberos when sspi finds a KDC, else NTLM), NTLM or Basic,
//!   whichever the gateway offers.
//! - RPC over HTTP ([`RpchStream`], experimental, for gateways without the HTTP transport): the
//!   IN and OUT channels sign in over HTTP the same way, and the RPC calls inside them are
//!   signed with NTLM for the same account.
//!
//! Smart card and pluggable (PAA) sign-in to the gateway are not supported on either.
//!
//! The RDP leg inside the tunnel is unchanged: TLS, pins and CredSSP still name the RDP server,
//! and a server redirection keeps the gateway and tunnels to the new server
//! ([`Dialer::redirected`]).
//!
//! # Trust
//!
//! The gateway certificate is checked by `ironrdp-tls` (webpki over the OS's native roots, no
//! revocation checks), not by [`crate::tls`], because `ironrdp-mstsgu` secures its connections
//! itself. When those roots do not vouch for it, the callback accepts the gateway's pin or a
//! certificate accepted once this session, both kept in the gateway's own
//! [`CertificateTrust`] (`<data>/rdp/gateway-certificates`), and refuses anything else as an
//! [`UntrustedCertificate`] of [`CertificateRole::Gateway`], which goes to the certificate
//! question like a server's. `ironrdp-tls` writes this leg's TLS secrets to the file
//! `SSLKEYLOGFILE` names, when that variable is set.
//!
//! Because the callback never sees a certificate the OS roots accept, a gateway with a pin is
//! first probed ([`PinProbe`]): one direct TLS handshake (no jump host or proxy, like the leg
//! itself, within [`PROBE_TIMEOUT`]) with the pin-first verifier of [`crate::tls`], so a
//! certificate that differs from the pin is the changed-certificate question even when the OS
//! roots vouch for it, and a probe that fails fails the connect. Limits: the probe is a
//! connection of its own, before the one `ironrdp-mstsgu` opens (time of check to time of use),
//! so it catches an honest certificate rotation, not an active attacker who presents the pinned
//! certificate to the probe and another one to the tunnel; and it costs one extra TLS handshake
//! per connect of a pinned gateway.
//!
//! # Limits
//!
//! The gateway's device redirection flags turn the clipboard and the shared folder off for that
//! connection ([`GatewayLimits`]); "disable all" also turns WebAuthn redirection off. Smart cards
//! stay, as RD Gateway never includes them. The
//! gateway's idle timeout is not enforced. `ironrdp-mstsgu` still asserts on some HTTP gateway
//! packets: the connect runs on a task of its own and the established tunnel on the library's
//! tasks, so a malformed packet fails the connect or ends the stream, never the session thread.

use std::fmt;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use ironrdp_mstsgu::{
    GwClient, GwConnectTarget, GwErrorKind, GwRpchRedirectionFlags, RpchStream, gateway_code_label,
};
use ironrdp_tls::{CertificateValidation, CertificateValidationCallback};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use transitus_core::logging::Secret;
use transitus_core::model::RdpGatewayTransport;
use transitus_proto::certificate_trust::ring_provider;
use zeroize::Zeroize as _;

use crate::BoxFuture;
use crate::config::endpoint_of;
use crate::error::{RdpError, describe};
use crate::pins::Fingerprint;
use crate::stream::{Connection, Dialer, RdpStream, sync_stream};
use crate::tls::{CertificateRole, CertificateTrust, KnownCertificates, UntrustedCertificate};

/// Longest DNS host name.
const MAX_HOST_LEN: usize = 253;
/// `HTTP_TUNNEL_REDIR_*` flags of the tunnel authorization response (`redirFlags`, MS-TSGU).
const REDIR_ENABLE_ALL: u32 = 0x8000_0000;
const REDIR_DISABLE_ALL: u32 = 0x4000_0000;
const REDIR_DISABLE_DRIVE: u32 = 0x1;
const REDIR_DISABLE_CLIPBOARD: u32 = 0x8;
/// The buffer `ironrdp-mstsgu` encodes each outgoing packet into.
const PACKET_BUFFER: usize = 8192;
/// Bytes an `HTTP_DATA_PACKET` adds to its payload: the 8-byte packet header and the 2-byte
/// payload length (MS-TSGU 2.2.10.6).
const DATA_PACKET_OVERHEAD: usize = 8 + 2;
/// The most payload one tunnel write may carry: `ironrdp-mstsgu` packs each write into a single
/// data packet and fails the tunnel on a packet that does not fit its buffer.
const MAX_TUNNEL_WRITE: usize = PACKET_BUFFER - DATA_PACKET_OVERHEAD;
/// The facility of an HRESULT that wraps a Win32 error code.
const WIN32_HRESULT: u32 = 0x8007_0000;
/// How long the pre-flight probe of a pinned gateway certificate may take to connect and finish
/// its TLS handshake.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Installs `ring` as the process's default rustls provider unless one is installed already.
/// `ironrdp-tls` builds its configuration from the process default, which rustls cannot choose
/// on its own while both `ring` (this crate) and `aws-lc-rs` (sspi's HTTP client) are compiled in.
pub fn ensure_process_provider() {
    // Fails only when a provider is installed already, which serves as well.
    let _ = ring_provider().install_default();
}

/// Where the gateway listens. The host is a name or an IP address (an IPv6 address with or
/// without brackets); the port defaults to 443.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayEndpoint {
    host: String,
    port: u16,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum GatewayEndpointError {
    #[error("the RD Gateway host is empty")]
    Empty,
    #[error("the RD Gateway host is longer than {MAX_HOST_LEN} bytes")]
    TooLong,
    #[error(
        "the RD Gateway host must be a host name or address, without a scheme, path, user name or spaces"
    )]
    Invalid,
    #[error("the RD Gateway port cannot be 0")]
    PortZero,
}

impl GatewayEndpoint {
    pub const DEFAULT_PORT: u16 = 443;

    pub fn new(host: &str, port: Option<u16>) -> Result<Self, GatewayEndpointError> {
        let host = host.trim();
        let bare = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(inner) if inner.parse::<Ipv6Addr>().is_ok() => inner,
            Some(_) => return Err(GatewayEndpointError::Invalid),
            None => host,
        };
        if bare.is_empty() {
            return Err(GatewayEndpointError::Empty);
        }
        if bare.len() > MAX_HOST_LEN {
            return Err(GatewayEndpointError::TooLong);
        }
        let refused = |c: char| c.is_whitespace() || c.is_control() || "/\\@:?#[]".contains(c);
        if bare.parse::<Ipv6Addr>().is_err() && bare.chars().any(refused) {
            return Err(GatewayEndpointError::Invalid);
        }
        if port == Some(0) {
            return Err(GatewayEndpointError::PortZero);
        }
        Ok(Self {
            host: bare.to_owned(),
            port: port.unwrap_or(Self::DEFAULT_PORT),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// `host:port` with an IPv6 host in brackets: what the gateway is dialled and pinned as.
    pub fn authority(&self) -> String {
        endpoint_of(&self.host, self.port)
    }
}

impl fmt::Display for GatewayEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.authority())
    }
}

/// The account that signs in to the gateway: `DOMAIN\user`, a UPN or a bare user name. The
/// password never appears in `Debug` output.
#[derive(Debug)]
pub struct GatewayCredentials {
    account: String,
    password: Secret<String>,
}

impl GatewayCredentials {
    pub fn new(account: &str, password: Secret<String>) -> Self {
        Self {
            account: account.trim().to_owned(),
            password,
        }
    }

    pub fn account(&self) -> &str {
        &self.account
    }
}

/// Device redirection the gateway turned off for a connection. This client redirects no
/// printers, ports or Plug and Play devices, and smart cards are never turned off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GatewayLimits {
    pub clipboard_off: bool,
    pub drive_off: bool,
    /// WebAuthn redirection: only "disable all device redirection" turns it off.
    pub webauthn_off: bool,
}

impl GatewayLimits {
    /// The limits of a tunnel's redirection flags (none without flags). "Disable all" wins over
    /// a contradictory "enable all".
    pub fn from_redirection_flags(flags: Option<u32>) -> Self {
        let Some(flags) = flags else {
            return Self::default();
        };
        if flags & REDIR_DISABLE_ALL != 0 {
            return Self {
                clipboard_off: true,
                drive_off: true,
                webauthn_off: true,
            };
        }
        if flags & REDIR_ENABLE_ALL != 0 {
            return Self::default();
        }
        Self {
            clipboard_off: flags & REDIR_DISABLE_CLIPBOARD != 0,
            drive_off: flags & REDIR_DISABLE_DRIVE != 0,
            webauthn_off: false,
        }
    }

    /// The limits of an RPC over HTTP tunnel, whose authorization answers single flags instead
    /// of a bit field; read the same way as [`Self::from_redirection_flags`].
    pub fn from_rpch_flags(flags: GwRpchRedirectionFlags) -> Self {
        let bit = |on: bool, bit: u32| if on { bit } else { 0 };
        Self::from_redirection_flags(Some(
            bit(flags.enable_all, REDIR_ENABLE_ALL)
                | bit(flags.disable_all, REDIR_DISABLE_ALL)
                | bit(flags.drive_disabled, REDIR_DISABLE_DRIVE)
                | bit(flags.clipboard_disabled, REDIR_DISABLE_CLIPBOARD),
        ))
    }

    /// Whether anything is turned off.
    pub fn any(self) -> bool {
        self.clipboard_off || self.drive_off || self.webauthn_off
    }
}

/// A gateway connect failure, already classified for the session, carried inside the
/// `io::Error` of a [`Dialer`] ([`RdpError::from_dial`] takes it out again).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct GatewayFailure(RdpError);

impl GatewayFailure {
    pub(crate) fn into_error(self) -> RdpError {
        self.0
    }

    fn into_io(self) -> io::Error {
        io::Error::other(self)
    }
}

/// Builds the [`Dialer`] of a session behind an RD Gateway (see the module docs).
pub struct GatewayDialer {
    gateway: GatewayEndpoint,
    transport: RdpGatewayTransport,
    credentials: Arc<GatewayCredentials>,
    trust: Arc<CertificateTrust>,
    client_name: String,
    probe: Box<ProbeFn>,
    open: Box<OpenFn>,
}

type ProbeFn = dyn Fn(KnownCertificates) -> BoxFuture<'static, Probed> + Send + Sync;
type OpenFn = dyn Fn(Tunnel) -> BoxFuture<'static, io::Result<Connection>> + Send + Sync;

impl GatewayDialer {
    /// A dialer to `server_host:server_port` through `gateway` over `transport`, signing in
    /// with `credentials` and checking the gateway certificate against `trust` (the gateway's
    /// own, not the servers'). `client_name` is what the gateway logs for this client.
    pub fn dialer(
        gateway: GatewayEndpoint,
        transport: RdpGatewayTransport,
        credentials: GatewayCredentials,
        trust: Arc<CertificateTrust>,
        client_name: impl Into<String>,
        server_host: impl Into<String>,
        server_port: u16,
    ) -> Dialer {
        Self {
            probe: PinProbe::new(gateway.clone(), trust.clone()).boxed(),
            gateway,
            transport,
            credentials: Arc::new(credentials),
            trust,
            client_name: client_name.into(),
            open: Box::new(|tunnel| Box::pin(tunnel.open())),
        }
        .route(server_host, server_port)
    }

    fn route(self, server_host: impl Into<String>, server_port: u16) -> Dialer {
        let this = Arc::new(self);
        Dialer::routed(server_host, server_port, move |host, port| {
            let this = this.clone();
            let host = host.to_owned();
            Box::pin(async move { this.dial(host, port).await })
        })
    }

    async fn dial(&self, server_host: String, server_port: u16) -> io::Result<Connection> {
        ensure_process_provider();
        let endpoint = self.gateway.authority();
        // The callback runs inside the handshake and cannot read the pins, so they are read now.
        let known = self
            .trust
            .known(&endpoint)
            .map_err(|error| GatewayFailure(error).into_io())?;
        let probed = if known.is_pinned() {
            (self.probe)(known.clone()).await
        } else {
            Probed::NotPinned
        };
        probed
            .admit()
            .map_err(|error| GatewayFailure(error).into_io())?;
        (self.open)(Tunnel {
            gateway: self.gateway.clone(),
            transport: self.transport,
            credentials: self.credentials.clone(),
            client_name: self.client_name.clone(),
            server_host,
            server_port,
            check: GatewayCertificateCheck::new(endpoint, known),
        })
        .await
    }
}

/// One tunnel to open: through `gateway` over `transport` to `server_host:server_port`.
struct Tunnel {
    gateway: GatewayEndpoint,
    transport: RdpGatewayTransport,
    credentials: Arc<GatewayCredentials>,
    client_name: String,
    server_host: String,
    server_port: u16,
    check: GatewayCertificateCheck,
}

impl Tunnel {
    async fn open(self) -> io::Result<Connection> {
        let gateway = self.gateway.clone();
        let transport = self.transport;
        let server = endpoint_of(&self.server_host, self.server_port);
        let unreadable = || {
            RdpError::Protocol(format!(
                "the RD Gateway {gateway} sent a message this client cannot read"
            ))
        };
        // A panic in the library's connect (a malformed gateway packet) ends only the task or
        // thread the connect runs on.
        let connected = match transport {
            RdpGatewayTransport::Http => {
                let mut task = AbortOnDrop(tokio::spawn(self.connect_http()));
                (&mut task.0).await.unwrap_or_else(|_| Err(unreadable()))
            }
            RdpGatewayTransport::RpcOverHttp => self
                .connect_rpch_on_thread()
                .await
                .unwrap_or_else(|| Err(unreadable())),
        };
        let (opened, local_addr) = connected.map_err(|error| GatewayFailure(error).into_io())?;
        let limits = opened.limits();
        tracing::info!(%gateway, %server, ?transport, ?limits, "RD Gateway tunnel open");
        Ok(Connection::through_gateway(
            opened.into_stream(),
            local_addr,
            limits,
        ))
    }

    /// What the library connects to. `GwConnectTarget`'s `Debug` prints the password: it is
    /// built here only, never formatted or logged, and its password is wiped after the connect.
    fn target(&self) -> GwConnectTarget {
        GwConnectTarget {
            gw_endpoint: self.gateway.authority(),
            gw_user: self.credentials.account.clone(),
            gw_pass: self.credentials.password.expose_secret().clone(),
            smart_card: None,
            server: self.server_host.clone(),
        }
    }

    /// A failed connect: the certificate question when the callback refused the gateway's
    /// certificate, else the library's error (`kind`, described by `detail`) sorted.
    fn failure(&self, kind: &GwErrorKind, detail: String) -> RdpError {
        match self.check.refused() {
            Some(untrusted) => RdpError::Untrusted(Box::new(untrusted)),
            None => classify(
                kind,
                detail,
                &self.gateway,
                &endpoint_of(&self.server_host, self.server_port),
            ),
        }
    }

    async fn connect_http(self) -> Result<(Opened, SocketAddr), RdpError> {
        let mut target = self.target();
        let connected = GwClient::connect_with_port_and_certificate_validation(
            &target,
            &self.client_name,
            self.server_port,
            CertificateValidation::Strict,
            Some(self.check.callback()),
        )
        .await;
        target.gw_pass.zeroize();
        connected
            .map(|(client, local)| (Opened::Http(client), local))
            .map_err(|error| self.failure(error.kind(), describe(&error)))
    }

    async fn connect_rpch(self) -> Result<(Opened, SocketAddr), RdpError> {
        let mut target = self.target();
        let connected = RpchStream::connect_with_port_and_certificate_validation(
            &target,
            &self.client_name,
            self.server_port,
            CertificateValidation::Strict,
            Some(self.check.callback()),
        )
        .await;
        target.gw_pass.zeroize();
        connected
            .map(|(stream, local)| (Opened::Rpch(stream), local))
            .map_err(|error| self.failure(error.kind(), describe(&error)))
    }

    /// [`Self::connect_rpch`] on a thread of its own ([`on_own_thread`]); `None` when that
    /// thread panicked.
    ///
    /// rustc cannot prove the library's RPC over HTTP connect future `Send` (its channel
    /// provider is implemented for `'static` trait objects only, and the auto trait check asks
    /// for every lifetime), so it can be neither spawned nor boxed into a dial.
    async fn connect_rpch_on_thread(self) -> Option<Result<(Opened, SocketAddr), RdpError>> {
        let endpoint = format!(
            "{} through the RD Gateway {}",
            endpoint_of(&self.server_host, self.server_port),
            self.gateway
        );
        match on_own_thread("rd-gateway-rpch", move || self.connect_rpch()).await {
            Ok(connected) => connected,
            Err(source) => Some(Err(RdpError::Connect { endpoint, source })),
        }
    }
}

/// Runs the future `make` builds on a new thread named `name`, for a future that is not `Send`;
/// `Ok(None)` when it panicked, `Err` when the thread could not start. The thread drives it
/// through the current runtime's handle, so the tasks it spawns run on that runtime, which must
/// keep running meanwhile (awaiting this does). Dropping the returned future ends it.
async fn on_own_thread<T, F, Fut>(name: &str, make: F) -> io::Result<Option<T>>
where
    T: Send + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = T>,
{
    let runtime = tokio::runtime::Handle::current();
    let (done, outcome) = oneshot::channel();
    let (cancel, cancelled) = oneshot::channel::<()>();
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            runtime.block_on(async move {
                tokio::select! {
                    value = make() => {
                        let _ = done.send(value);
                    }
                    _ = cancelled => {}
                }
            });
        })?;
    let value = outcome.await.ok();
    drop(cancel);
    Ok(value)
}

/// A tunnel the gateway opened, before it becomes the session's stream.
enum Opened {
    Http(GwClient),
    Rpch(RpchStream),
}

impl Opened {
    fn limits(&self) -> GatewayLimits {
        match self {
            Self::Http(client) => {
                GatewayLimits::from_redirection_flags(client.tunnel_policy().redirection_flags)
            }
            Self::Rpch(stream) => GatewayLimits::from_rpch_flags(stream.redirection_flags()),
        }
    }

    fn into_stream(self) -> Box<dyn RdpStream> {
        match self {
            Self::Http(client) => sync_stream(PacketSizedWrites::new(client)),
            // `RpchStream` takes at most 16 KiB of each write and splits every RPC call into
            // fragments of the size the gateway negotiated, so no write is too large for it.
            Self::Rpch(stream) => sync_stream(stream),
        }
    }
}

/// Passes each write on in pieces of at most [`MAX_TUNNEL_WRITE`] bytes; reads, flush and
/// shutdown go through unchanged. A short write is a valid `AsyncWrite` result, so callers
/// continue with the rest.
struct PacketSizedWrites<S> {
    inner: S,
}

impl<S> PacketSizedWrites<S> {
    fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PacketSizedWrites<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PacketSizedWrites<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let piece = &buf[..buf.len().min(MAX_TUNNEL_WRITE)];
        Pin::new(&mut self.inner).poll_write(cx, piece)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Aborts the connect task when the dial is dropped (the connect timed out or the session ended).
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The gateway certificate check behind `ironrdp-tls`'s callback, which runs only once the OS
/// roots refused the certificate.
#[derive(Clone)]
struct GatewayCertificateCheck {
    endpoint: String,
    known: KnownCertificates,
    refused: Arc<Mutex<Option<UntrustedCertificate>>>,
}

impl GatewayCertificateCheck {
    fn new(endpoint: String, known: KnownCertificates) -> Self {
        Self {
            endpoint,
            known,
            refused: Arc::default(),
        }
    }

    /// Accepts a pinned or accepted-once certificate; records any other for the question.
    fn check(&self, der: &[u8], reason: &str) -> bool {
        if self.known.vouch_for(Fingerprint::of(der)) {
            return true;
        }
        let untrusted = UntrustedCertificate::new(
            &self.endpoint,
            der,
            self.known.problem(reason.to_owned()),
            CertificateRole::Gateway,
        );
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some(untrusted);
        false
    }

    fn refused(&self) -> Option<UntrustedCertificate> {
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn callback(&self) -> CertificateValidationCallback {
        let check = self.clone();
        Arc::new(move |der, _endpoint, reason| check.check(der, reason))
    }
}

/// The pre-flight check of a pinned gateway certificate (see the module docs): one direct TLS
/// handshake with the gateway through [`CertificateTrust::upgrade_as`], whose verifier trusts
/// only the pin (or a certificate accepted for this session), whatever the OS store says.
#[derive(Clone)]
struct PinProbe {
    gateway: GatewayEndpoint,
    trust: Arc<CertificateTrust>,
    timeout: Duration,
}

impl PinProbe {
    fn new(gateway: GatewayEndpoint, trust: Arc<CertificateTrust>) -> Self {
        Self {
            gateway,
            trust,
            timeout: PROBE_TIMEOUT,
        }
    }

    fn boxed(self) -> Box<ProbeFn> {
        Box::new(move |known| {
            let probe = self.clone();
            Box::pin(async move { probe.run(known).await })
        })
    }

    /// Connects directly to the gateway, as the gateway leg does, and runs the handshake
    /// against `known`.
    async fn run(&self, known: KnownCertificates) -> Probed {
        let gateway = &self.gateway;
        let handshake = async {
            let tcp = TcpStream::connect((gateway.host(), gateway.port()))
                .await
                .map_err(|source| self.unreachable(source))?;
            let (mut tls, _) = self
                .trust
                .upgrade_as(
                    tcp,
                    gateway.host(),
                    &gateway.authority(),
                    known,
                    CertificateRole::Gateway,
                )
                .await?;
            let _ = tls.shutdown().await;
            Ok(())
        };
        let result = tokio::time::timeout(self.timeout, handshake)
            .await
            .unwrap_or_else(|_| {
                Err(self.unreachable(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("no TLS handshake within {} s", self.timeout.as_secs_f32()),
                )))
            });
        Probed::from_handshake(result.map_err(|error| match error {
            RdpError::Tls(text) => RdpError::Tls(format!(
                "checking the RD Gateway {gateway} certificate: {text}"
            )),
            other => other,
        }))
    }

    fn unreachable(&self, source: io::Error) -> RdpError {
        RdpError::Connect {
            endpoint: format!("the RD Gateway {} to check its certificate", self.gateway),
            source,
        }
    }
}

/// What the pre-flight probe of the gateway certificate found.
#[derive(Debug)]
enum Probed {
    /// No pin: nothing to probe; the OS roots and the callback decide alone.
    NotPinned,
    /// The gateway presented the pinned certificate (or one accepted for this session) and
    /// proved it holds its key.
    Vouched,
    /// The gateway presented another certificate: the changed-certificate question.
    Refused(Box<UntrustedCertificate>),
    /// No handshake completed.
    Failed(RdpError),
}

impl Probed {
    fn from_handshake(result: Result<(), RdpError>) -> Self {
        match result {
            Ok(()) => Self::Vouched,
            Err(RdpError::Untrusted(untrusted)) => Self::Refused(untrusted),
            Err(error) => Self::Failed(error),
        }
    }

    /// Whether the tunnel may open. A failed probe fails the connect: the tunnel of a pinned
    /// gateway never opens unprobed.
    fn admit(self) -> Result<(), RdpError> {
        match self {
            Self::NotPinned | Self::Vouched => Ok(()),
            Self::Refused(untrusted) => Err(RdpError::Untrusted(untrusted)),
            Self::Failed(error) => Err(error),
        }
    }
}

/// Sorts a gateway connect error (`detail` describes it) for the session. Texts name the
/// gateway and the server, never the account.
fn classify(
    kind: &GwErrorKind,
    detail: String,
    gateway: &GatewayEndpoint,
    server: &str,
) -> RdpError {
    match kind {
        GwErrorKind::HttpStatus(status @ (401 | 403)) => RdpError::GatewayAuthentication(format!(
            "{gateway} answered HTTP {status}, check the gateway account"
        )),
        GwErrorKind::GatewayCode(code) if is_refusal(*code) => {
            let label = gateway_code_label(*code).unwrap_or("access denied");
            RdpError::GatewayAuthentication(format!("{gateway} answered {label} (0x{code:08x})"))
        }
        GwErrorKind::UnsupportedExtendedAuthentication(_) | GwErrorKind::UnsupportedFeature => {
            RdpError::Negotiation(format!(
                "the RD Gateway {gateway} asks for a sign-in this client does not support (smart card or PAA)"
            ))
        }
        GwErrorKind::GatewayCode(code) if unsupported_sign_in(*code) => RdpError::Negotiation(
            format!("the RD Gateway {gateway} asks for a sign-in this client does not support"),
        ),
        GwErrorKind::InvalidGwTarget
        | GwErrorKind::InvalidCertificateValidation
        | GwErrorKind::ConsentDeclined
        | GwErrorKind::Encode
        | GwErrorKind::Decode => RdpError::Protocol(format!("RD Gateway {gateway}: {detail}")),
        _ => RdpError::Connect {
            endpoint: format!("{server} through the RD Gateway {gateway}"),
            source: io::Error::other(detail),
        },
    }
}

/// A Win32 code, whether bare or wrapped in an HRESULT.
fn win32_code(code: u32) -> u32 {
    if code & 0xFFFF_0000 == WIN32_HRESULT {
        code & 0xFFFF
    } else {
        code
    }
}

/// The gateway's authorization and policy refusals (MS-TSGU 2.2.6): the gateway account, its
/// connection (CAP) or resource (RAP) authorization policy, or a failed reauthentication.
fn is_refusal(code: u32) -> bool {
    matches!(
        win32_code(code),
        0x0000_0005 // ERROR_ACCESS_DENIED
            | 0x0000_59DA // E_PROXY_RAP_ACCESSDENIED
            | 0x0000_59DB // E_PROXY_NAP_ACCESSDENIED (CAP)
            | 0x0000_59ED // E_PROXY_QUARANTINE_ACCESSDENIED
            | 0x0000_59F8 // E_PROXY_COOKIE_AUTHENTICATION_ACCESS_DENIED
            | 0x0000_59FA
            ..=0x0000_59FC // E_PROXY_REAUTH_{AUTHN,CAP,RAP}_FAILED
            | 0x0000_5A00 // E_PROXY_REAUTH_NAP_FAILED
            | 0x8009_030C // SEC_E_LOGON_DENIED
    )
}

/// E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD.
fn unsupported_sign_in(code: u32) -> bool {
    win32_code(code) == 0x0000_59F9
}

#[cfg(test)]
#[path = "gateway/tests.rs"]
mod tests;
