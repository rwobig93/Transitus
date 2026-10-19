//! Port forwarding over an established SSH session: local (`-L`), remote (`-R`) and dynamic
//! SOCKS5 (`-D`) forwards, addable and removable at runtime through a [`ForwardManager`].
//!
//! Lifecycle: a [`ForwardManager`] is created from an authenticated
//! [`SshClient`](crate::client::SshClient) and owns every listener and every in-flight tunnelled
//! connection of that session as tasks. Removing a forward, calling [`ForwardManager::shutdown`],
//! dropping the manager, or the SSH session ending (disconnect, server kill, network loss) aborts
//! those tasks, which closes the listening sockets and the connections and channels they hold.
//! Every task holds a [`Resource::Task`] guard and every tunnelled connection a
//! [`Resource::Channel`] guard, so tests assert on the client's
//! [`ResourceProbe`](crate::resources::ResourceProbe) that nothing is left behind.
//!
//! Security posture:
//! - Local and dynamic forwards bind loopback by default ([`ForwardKind::local`],
//!   [`ForwardKind::dynamic`]). A non-loopback bind needs the explicit per-forward opt-in
//!   [`ForwardOptions::allow_non_loopback_bind`] *and* must not be denied by the
//!   [`ForwardPolicy`] (admin policy, 2-3); it succeeds with an
//!   [`SshWarning::NonLoopbackForwardBind`] event. A denied forward is rejected before anything
//!   is bound or requested.
//! - Remote forwards only accept `forwarded-tcpip` channels that match a forward this manager
//!   requested (address and port); every other server-initiated channel is rejected by the
//!   session handler (see [`crate::client`]).
//! - Dynamic forwards parse untrusted local client input with the bounded, fail-closed parser in
//!   [`socks`], and can require username/password ([`socks::SocksAuth`]).
//! - Each forward caps its concurrent connections ([`MAX_CONNECTIONS_PER_FORWARD`]) and bounds
//!   the SOCKS handshake, channel open and local connect with timeouts.

pub mod socks;

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use russh::ChannelStream;
use russh::client::{Handle, Msg};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use transitus_core::model::PortForwardSpec;

use crate::client::{ClientHandler, InboundChannelKind, InboundChannels, SshClient};
use crate::events::{SshEvent, SshWarning};
use crate::resources::{Resource, ResourceGuard, ResourceProbe};

use self::socks::{SocksAuth, SocksCredentials, SocksError, reply};

/// Most simultaneously tunnelled connections per forward; further ones are dropped at accept.
pub const MAX_CONNECTIONS_PER_FORWARD: usize = 256;
/// Bound on the SOCKS5 handshake with a local client.
pub const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on connecting to the local target of a remote forward.
pub const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Server-initiated channels queued per remote forward before the local connect catches up.
const REMOTE_QUEUE: usize = 32;
/// Pause after a failed `accept` (for example file descriptor exhaustion) to avoid spinning.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_HOST_LEN: usize = 255;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Which kind of forward, with its endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardKind {
    /// `-L`: listen on `bind_addr:bind_port` locally, tunnel each connection to
    /// `remote_host:remote_port` as seen from the SSH server. `bind_port` 0 picks a free port.
    Local {
        bind_addr: IpAddr,
        bind_port: u16,
        remote_host: String,
        remote_port: u16,
    },
    /// `-R`: ask the server to listen on `remote_bind_addr:remote_bind_port` and connect each
    /// incoming connection to `local_host:local_port` from this machine. `remote_bind_port` 0
    /// lets the server choose. The address follows RFC 4254: `""` means all interfaces,
    /// `"localhost"` loopback only.
    Remote {
        remote_bind_addr: String,
        remote_bind_port: u16,
        local_host: String,
        local_port: u16,
    },
    /// `-D`: listen on `bind_addr:bind_port` locally as a SOCKS5 proxy whose `CONNECT`
    /// destinations are tunnelled through the server. `bind_port` 0 picks a free port.
    Dynamic { bind_addr: IpAddr, bind_port: u16 },
}

impl ForwardKind {
    /// The default (loopback-only) bind address.
    pub const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// A local forward bound to `127.0.0.1`.
    pub fn local(bind_port: u16, remote_host: impl Into<String>, remote_port: u16) -> Self {
        Self::Local {
            bind_addr: Self::LOOPBACK,
            bind_port,
            remote_host: remote_host.into(),
            remote_port,
        }
    }

    /// A remote forward listening on the server's loopback (`localhost`).
    pub fn remote(remote_bind_port: u16, local_host: impl Into<String>, local_port: u16) -> Self {
        Self::Remote {
            remote_bind_addr: "localhost".into(),
            remote_bind_port,
            local_host: local_host.into(),
            local_port,
        }
    }

    /// A SOCKS5 forward bound to `127.0.0.1`.
    pub fn dynamic(bind_port: u16) -> Self {
        Self::Dynamic {
            bind_addr: Self::LOOPBACK,
            bind_port,
        }
    }

    /// The address a non-loopback bind would expose, `None` for a loopback-only bind.
    fn exposure(&self) -> Option<String> {
        match self {
            Self::Local {
                bind_addr,
                bind_port,
                ..
            }
            | Self::Dynamic {
                bind_addr,
                bind_port,
            } => (!bind_addr.is_loopback())
                .then(|| SocketAddr::new(*bind_addr, *bind_port).to_string()),
            Self::Remote {
                remote_bind_addr,
                remote_bind_port,
                ..
            } => (!is_loopback_name(remote_bind_addr)).then(|| {
                let shown = if remote_bind_addr.is_empty() {
                    "*"
                } else {
                    remote_bind_addr
                };
                format!("{shown}:{remote_bind_port} (on the server)")
            }),
        }
    }

    fn validate(&self) -> Result<(), ForwardError> {
        match self {
            Self::Local {
                remote_host,
                remote_port,
                ..
            } => {
                validate_host("remote host", remote_host)?;
                validate_port("remote port", *remote_port)
            }
            Self::Remote {
                remote_bind_addr,
                local_host,
                local_port,
                ..
            } => {
                // The bind address may be empty ("all interfaces") but never malformed.
                if remote_bind_addr.len() > MAX_HOST_LEN
                    || remote_bind_addr.chars().any(char::is_control)
                {
                    return Err(ForwardError::Invalid(
                        "remote bind address is malformed".into(),
                    ));
                }
                validate_host("local host", local_host)?;
                validate_port("local port", *local_port)
            }
            Self::Dynamic { .. } => Ok(()),
        }
    }
}

impl fmt::Display for ForwardKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
            } => write!(
                f,
                "-L {}:{remote_host}:{remote_port}",
                SocketAddr::new(*bind_addr, *bind_port)
            ),
            Self::Remote {
                remote_bind_addr,
                remote_bind_port,
                local_host,
                local_port,
            } => write!(
                f,
                "-R {remote_bind_addr}:{remote_bind_port}:{local_host}:{local_port}"
            ),
            Self::Dynamic {
                bind_addr,
                bind_port,
            } => write!(f, "-D {}", SocketAddr::new(*bind_addr, *bind_port)),
        }
    }
}

fn validate_host(what: &str, host: &str) -> Result<(), ForwardError> {
    if host.is_empty()
        || host.len() > MAX_HOST_LEN
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ForwardError::Invalid(format!(
            "{what} is empty or malformed"
        )));
    }
    Ok(())
}

fn validate_port(what: &str, port: u16) -> Result<(), ForwardError> {
    if port == 0 {
        return Err(ForwardError::Invalid(format!("{what} must not be 0")));
    }
    Ok(())
}

/// Whether a server-side bind address (RFC 4254 `address to bind`) is loopback-only.
fn is_loopback_name(address: &str) -> bool {
    address.eq_ignore_ascii_case("localhost")
        || address.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Per-forward options beyond the endpoints.
#[derive(Clone, Debug, Default)]
pub struct ForwardOptions {
    /// Explicit opt-in to a non-loopback bind (exposes the forward to the network). Without it
    /// such a forward is rejected; with it the forward is created and a warning is emitted,
    /// unless the [`ForwardPolicy`] forbids it.
    pub allow_non_loopback_bind: bool,
    /// Access control of a [`ForwardKind::Dynamic`] listener (ignored for other kinds).
    pub socks_auth: SocksAuth,
}

/// One forward to create: its kind plus [`ForwardOptions`].
#[derive(Clone, Debug)]
pub struct PortForward {
    pub kind: ForwardKind,
    pub options: ForwardOptions,
}

impl PortForward {
    pub fn new(kind: ForwardKind) -> Self {
        Self {
            kind,
            options: ForwardOptions::default(),
        }
    }

    /// Opts in to a non-loopback bind.
    pub fn allow_non_loopback_bind(mut self) -> Self {
        self.options.allow_non_loopback_bind = true;
        self
    }

    /// Requires SOCKS clients of a dynamic forward to authenticate.
    pub fn with_socks_auth(mut self, auth: SocksAuth) -> Self {
        self.options.socks_auth = auth;
        self
    }

    /// Everything that can be decided before binding or contacting the server. Returns the
    /// exposed address when the forward is reachable beyond this machine.
    fn check(&self, policy: &ForwardPolicy) -> Result<Option<String>, ForwardError> {
        if !policy.enabled {
            return Err(ForwardError::Disabled);
        }
        self.kind.validate()?;
        let exposure = self.kind.exposure();
        if let Some(address) = &exposure {
            if !policy.allow_non_loopback_bind {
                return Err(ForwardError::NonLoopbackDenied(address.clone()));
            }
            if !self.options.allow_non_loopback_bind {
                return Err(ForwardError::NonLoopbackNotConfirmed(address.clone()));
            }
        }
        Ok(exposure)
    }
}

impl From<ForwardKind> for PortForward {
    fn from(kind: ForwardKind) -> Self {
        Self::new(kind)
    }
}

impl PortForward {
    /// A stored forward as an engine forward. `credentials` are the SOCKS credentials fetched
    /// at connect time; a dynamic forward that requires them is refused without them, so a
    /// forward stored as authenticated never starts open.
    pub fn from_spec(
        spec: &PortForwardSpec,
        credentials: Option<Arc<SocksCredentials>>,
    ) -> Result<Self, ForwardError> {
        spec.validate()
            .map_err(|err| ForwardError::Invalid(err.to_string()))?;
        let (kind, allow_non_loopback_bind) = match spec {
            PortForwardSpec::Local {
                bind_port,
                remote_host,
                remote_port,
                allow_non_loopback_bind,
                ..
            } => (
                ForwardKind::Local {
                    bind_addr: spec.local_bind().ok_or_else(unparsed_bind)?,
                    bind_port: *bind_port,
                    remote_host: remote_host.clone(),
                    remote_port: *remote_port,
                },
                *allow_non_loopback_bind,
            ),
            PortForwardSpec::Remote {
                remote_bind_addr,
                remote_bind_port,
                local_host,
                local_port,
                allow_non_loopback_bind,
            } => (
                ForwardKind::Remote {
                    remote_bind_addr: remote_bind_addr.clone(),
                    remote_bind_port: *remote_bind_port,
                    local_host: local_host.clone(),
                    local_port: *local_port,
                },
                *allow_non_loopback_bind,
            ),
            PortForwardSpec::Dynamic {
                bind_port,
                allow_non_loopback_bind,
                ..
            } => (
                ForwardKind::Dynamic {
                    bind_addr: spec.local_bind().ok_or_else(unparsed_bind)?,
                    bind_port: *bind_port,
                },
                *allow_non_loopback_bind,
            ),
        };
        let mut forward = Self::new(kind);
        forward.options.allow_non_loopback_bind = allow_non_loopback_bind;
        if matches!(
            spec,
            PortForwardSpec::Dynamic {
                socks_auth_required: true,
                ..
            }
        ) {
            let credentials = credentials.ok_or_else(|| {
                ForwardError::Invalid("the SOCKS forward requires credentials".into())
            })?;
            forward.options.socks_auth = SocksAuth::UsernamePassword(credentials);
        }
        Ok(forward)
    }
}

fn unparsed_bind() -> ForwardError {
    ForwardError::Invalid("bind address is not an IP address".into())
}

impl TryFrom<&PortForwardSpec> for PortForward {
    type Error = ForwardError;

    /// For specs that need no SOCKS credentials; see [`PortForward::from_spec`].
    fn try_from(spec: &PortForwardSpec) -> Result<Self, ForwardError> {
        Self::from_spec(spec, None)
    }
}

/// What admin policy (2-3) allows. `SshSessionConfig`/`AdminPolicy` carry no forwarding fields
/// yet, so the app maps whatever it resolves into this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardPolicy {
    /// Port forwarding at all; `false` rejects every [`ForwardManager::add`].
    pub enabled: bool,
    /// Binds beyond loopback; `false` rejects them even with the per-forward opt-in.
    pub allow_non_loopback_bind: bool,
}

impl ForwardPolicy {
    /// No forwarding at all.
    pub const DISABLED: Self = Self {
        enabled: false,
        allow_non_loopback_bind: false,
    };
    /// Forwarding allowed, loopback binds only.
    pub const LOOPBACK_ONLY: Self = Self {
        enabled: true,
        allow_non_loopback_bind: false,
    };
}

impl Default for ForwardPolicy {
    /// Everything allowed; non-loopback binds still need the per-forward opt-in.
    fn default() -> Self {
        Self {
            enabled: true,
            allow_non_loopback_bind: true,
        }
    }
}

/// Why a forward could not be created or removed.
#[derive(Debug, thiserror::Error)]
pub enum ForwardError {
    #[error("port forwarding is disabled by policy")]
    Disabled,
    #[error("binding {0} is beyond loopback, which policy forbids")]
    NonLoopbackDenied(String),
    #[error("binding {0} exposes the forward beyond loopback; explicit opt-in is required")]
    NonLoopbackNotConfirmed(String),
    #[error("invalid forward: {0}")]
    Invalid(String),
    #[error("could not bind {addr}: {source}")]
    Bind {
        addr: String,
        source: std::io::Error,
    },
    #[error("the server refused the port forward request")]
    Refused,
    #[error("a remote forward for {0} is already active")]
    Duplicate(String),
    #[error("ssh protocol error: {0}")]
    Protocol(#[from] russh::Error),
    #[error("the connection is not authenticated")]
    NotAuthenticated,
    #[error("the session is closed")]
    Closed,
    #[error("no active forward {0}")]
    NotFound(ForwardId),
}

/// Identifies one forward of a [`ForwardManager`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForwardId(u64);

impl fmt::Display for ForwardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fwd-{}", self.0)
    }
}

/// An active forward with its resolved endpoints (ports chosen by the OS or the server are
/// filled in).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveForward {
    pub id: ForwardId,
    pub kind: ForwardKind,
}

impl ActiveForward {
    /// The local listening address of a local or dynamic forward.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        match &self.kind {
            ForwardKind::Local {
                bind_addr,
                bind_port,
                ..
            }
            | ForwardKind::Dynamic {
                bind_addr,
                bind_port,
            } => Some(SocketAddr::new(*bind_addr, *bind_port)),
            ForwardKind::Remote { .. } => None,
        }
    }

    /// The port the server listens on for a remote forward.
    pub fn remote_port(&self) -> Option<u16> {
        match &self.kind {
            ForwardKind::Remote {
                remote_bind_port, ..
            } => Some(*remote_bind_port),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Inbound routing (remote forwards)
// ---------------------------------------------------------------------------------------

/// A tunnelled channel plus its [`Resource::Channel`] guard. Dropping it closes the channel.
struct TunnelStream {
    stream: ChannelStream<Msg>,
    _guard: ResourceGuard,
}

struct Route {
    id: ForwardId,
    address: String,
    /// `None` while the server has not yet reported the port it chose for a port-0 request.
    port: Option<u32>,
    sink: mpsc::Sender<TunnelStream>,
}

impl Route {
    fn matches(&self, connected_address: &str, connected_port: u32) -> bool {
        self.port.is_none_or(|port| port == connected_port)
            && address_matches(&self.address, connected_address)
    }
}

/// Whether the address a server reports for a `forwarded-tcpip` channel belongs to a forward
/// requested for `requested`. Servers echo the requested address, but OpenSSH also reports
/// `localhost` binds by their resolved loopback address, and an "all interfaces" request may
/// be reported by any local address.
fn address_matches(requested: &str, connected: &str) -> bool {
    if requested.is_empty() || requested == "*" || requested == "0.0.0.0" || requested == "::" {
        return true;
    }
    if requested.eq_ignore_ascii_case(connected) {
        return true;
    }
    requested.eq_ignore_ascii_case("localhost") && is_loopback_name(connected)
}

/// The session's [`InboundChannels`]: accepts `forwarded-tcpip` channels only for active remote
/// forwards and hands the rest of the (opt-in) inbound kinds to the caller's handler.
pub(crate) struct ForwardRouter {
    routes: Mutex<Vec<Route>>,
    fallback: Option<Arc<dyn InboundChannels>>,
    probe: ResourceProbe,
}

impl ForwardRouter {
    pub(crate) fn new(fallback: Option<Arc<dyn InboundChannels>>, probe: ResourceProbe) -> Self {
        Self {
            routes: Mutex::new(Vec::new()),
            fallback,
            probe,
        }
    }

    fn register(&self, route: Route) {
        lock(&self.routes).push(route);
    }

    fn set_port(&self, id: ForwardId, port: u32) {
        if let Some(route) = lock(&self.routes).iter_mut().find(|r| r.id == id) {
            route.port = Some(port);
        }
    }

    fn unregister(&self, id: ForwardId) {
        lock(&self.routes).retain(|route| route.id != id);
    }
}

impl InboundChannels for ForwardRouter {
    fn should_accept(&self, kind: &InboundChannelKind) -> bool {
        match kind {
            InboundChannelKind::ForwardedTcpip {
                connected_address,
                connected_port,
                ..
            } => lock(&self.routes)
                .iter()
                .any(|route| route.matches(connected_address, *connected_port)),
            other => self
                .fallback
                .as_ref()
                .is_some_and(|fallback| fallback.should_accept(other)),
        }
    }

    fn accepted(&self, kind: InboundChannelKind, channel: russh::Channel<Msg>) {
        let InboundChannelKind::ForwardedTcpip {
            connected_address,
            connected_port,
            ..
        } = &kind
        else {
            if let Some(fallback) = &self.fallback {
                fallback.accepted(kind, channel);
            }
            return;
        };
        // Converting first means every early return below drops (and so closes) the channel.
        let tunnel = TunnelStream {
            stream: channel.into_stream(),
            _guard: self.probe.track(Resource::Channel),
        };
        let sink = lock(&self.routes)
            .iter()
            .find(|route| route.matches(connected_address, *connected_port))
            .map(|route| route.sink.clone());
        match sink {
            Some(sink) => {
                if sink.try_send(tunnel).is_err() {
                    tracing::warn!("remote forward queue full or closed; dropping channel");
                }
            }
            None => tracing::debug!("forward removed before its channel arrived; dropping it"),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------------------

/// Aborts its task when dropped, which drops everything the task owns (listener, connections).
struct TaskHandle(JoinHandle<()>);

impl Drop for TaskHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What the per-connection tasks of a session need.
#[derive(Clone)]
struct Tunnels {
    handle: Arc<Handle<ClientHandler>>,
    probe: ResourceProbe,
    open_timeout: Duration,
}

enum OpenError {
    Timeout,
    Ssh(russh::Error),
}

impl OpenError {
    fn socks_reply(&self) -> u8 {
        use russh::ChannelOpenFailure as F;
        match self {
            OpenError::Timeout => reply::HOST_UNREACHABLE,
            OpenError::Ssh(russh::Error::ChannelOpenFailure(F::AdministrativelyProhibited)) => {
                reply::NOT_ALLOWED
            }
            OpenError::Ssh(russh::Error::ChannelOpenFailure(F::ConnectFailed)) => {
                reply::CONNECTION_REFUSED
            }
            OpenError::Ssh(_) => reply::GENERAL_FAILURE,
        }
    }
}

impl Tunnels {
    async fn open_direct(
        &self,
        host: String,
        port: u16,
        peer: SocketAddr,
    ) -> Result<TunnelStream, OpenError> {
        let opened = tokio::time::timeout(
            self.open_timeout,
            self.handle.channel_open_direct_tcpip(
                host,
                u32::from(port),
                peer.ip().to_string(),
                u32::from(peer.port()),
            ),
        )
        .await
        .map_err(|_| OpenError::Timeout)?
        .map_err(OpenError::Ssh)?;
        Ok(TunnelStream {
            stream: opened.into_stream(),
            _guard: self.probe.track(Resource::Channel),
        })
    }
}

/// Copies bytes both ways until either side ends (or the task is aborted).
async fn pump(mut tcp: TcpStream, mut tunnel: TunnelStream) {
    if let Err(err) = copy_bidirectional(&mut tcp, &mut tunnel.stream).await {
        tracing::debug!(error = %err, "forwarded connection ended with an error");
    }
}

/// Owns `conns`: spawns a tracked task per connection while under the cap.
struct ConnectionSet {
    conns: JoinSet<()>,
    probe: ResourceProbe,
}

impl ConnectionSet {
    fn new(probe: ResourceProbe) -> Self {
        Self {
            conns: JoinSet::new(),
            probe,
        }
    }

    /// Returns `false` (dropping `future` unpolled) when the forward is at its connection cap.
    fn spawn(&mut self, future: impl Future<Output = ()> + Send + 'static) -> bool {
        if self.conns.len() >= MAX_CONNECTIONS_PER_FORWARD {
            tracing::warn!("forward at its connection cap; refusing a connection");
            return false;
        }
        let guard = self.probe.track(Resource::Task);
        self.conns.spawn(async move {
            let _task = guard;
            future.await;
        });
        true
    }

    /// Resolves when a connection task finishes; pending while there are none.
    async fn reap(&mut self) {
        if self.conns.is_empty() {
            std::future::pending::<()>().await;
        }
        let _ = self.conns.join_next().await;
    }
}

/// Accepts connections until aborted, handing each to `serve`.
async fn accept_loop<F, Fut>(listener: TcpListener, probe: ResourceProbe, serve: F)
where
    F: Fn(TcpStream, SocketAddr) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut conns = ConnectionSet::new(probe);
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((tcp, peer)) => {
                    conns.spawn(serve(tcp, peer));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "forward accept failed");
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                }
            },
            () = conns.reap() => {}
        }
    }
}

async fn serve_local(tunnels: Tunnels, tcp: TcpStream, peer: SocketAddr, host: String, port: u16) {
    match tunnels.open_direct(host.clone(), port, peer).await {
        Ok(tunnel) => pump(tcp, tunnel).await,
        Err(_) => tracing::debug!(%host, port, "direct-tcpip open failed; closing connection"),
    }
}

async fn serve_dynamic(tunnels: Tunnels, mut tcp: TcpStream, peer: SocketAddr, auth: SocksAuth) {
    let target = match tokio::time::timeout(
        SOCKS_HANDSHAKE_TIMEOUT,
        socks::negotiate(&mut tcp, &auth),
    )
    .await
    {
        Ok(Ok(target)) => target,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "rejected a SOCKS client");
            close_gracefully(tcp).await;
            return;
        }
        Err(_) => {
            tracing::debug!(error = %SocksError::Timeout, "rejected a SOCKS client");
            return;
        }
    };
    match tunnels
        .open_direct(target.host_string(), target.port, peer)
        .await
    {
        Ok(tunnel) => {
            if socks::write_reply(&mut tcp, reply::SUCCEEDED).await.is_ok() {
                pump(tcp, tunnel).await;
            }
        }
        Err(err) => {
            let _ = socks::write_reply(&mut tcp, err.socks_reply()).await;
            close_gracefully(tcp).await;
        }
    }
}

/// Closes a connection after an error reply. Dropping a socket that still has unread input makes
/// the OS send a reset, which can discard the reply before the client reads it, so the write
/// side is shut down first and pending input is drained briefly (bounded in time and size).
async fn close_gracefully(mut tcp: TcpStream) {
    const DRAIN_LIMIT: u64 = 4096;
    const DRAIN_TIME: Duration = Duration::from_millis(500);
    let _ = tcp.shutdown().await;
    let _ = tokio::time::timeout(
        DRAIN_TIME,
        tokio::io::copy(&mut (&mut tcp).take(DRAIN_LIMIT), &mut tokio::io::sink()),
    )
    .await;
}

async fn serve_remote(tunnel: TunnelStream, local_host: String, local_port: u16) {
    let connected = tokio::time::timeout(
        LOCAL_CONNECT_TIMEOUT,
        TcpStream::connect((local_host.as_str(), local_port)),
    )
    .await;
    match connected {
        Ok(Ok(tcp)) => pump(tcp, tunnel).await,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "remote forward local connect failed; closing channel");
        }
        Err(_) => tracing::debug!("remote forward local connect timed out; closing channel"),
    }
}

/// Supervisor of a remote forward: serves each channel the router queues.
async fn remote_loop(
    mut incoming: mpsc::Receiver<TunnelStream>,
    probe: ResourceProbe,
    local_host: String,
    local_port: u16,
) {
    let mut conns = ConnectionSet::new(probe);
    loop {
        tokio::select! {
            next = incoming.recv() => match next {
                Some(tunnel) => {
                    conns.spawn(serve_remote(tunnel, local_host.clone(), local_port));
                }
                None => return,
            },
            () = conns.reap() => {}
        }
    }
}

// ---------------------------------------------------------------------------------------
// Manager
// ---------------------------------------------------------------------------------------

struct Entry {
    forward: ActiveForward,
    _task: TaskHandle,
}

/// The teardown side of a manager: shared with the session-end listener (which must not keep the
/// SSH handle alive, so it lives apart from [`ForwardManager`]).
struct Registry {
    router: Arc<ForwardRouter>,
    /// `None` once shut down.
    entries: Mutex<Option<HashMap<ForwardId, Entry>>>,
}

impl Registry {
    fn insert(&self, entry: Entry) -> Result<(), Entry> {
        match lock(&self.entries).as_mut() {
            Some(entries) => {
                entries.insert(entry.forward.id, entry);
                Ok(())
            }
            None => Err(entry),
        }
    }

    fn take(&self, id: ForwardId) -> Option<Entry> {
        lock(&self.entries).as_mut().and_then(|e| e.remove(&id))
    }

    fn list(&self) -> Vec<ActiveForward> {
        let mut list: Vec<_> = lock(&self.entries)
            .as_ref()
            .map(|entries| entries.values().map(|e| e.forward.clone()).collect())
            .unwrap_or_default();
        list.sort_by_key(|forward| forward.id);
        list
    }

    fn is_closed(&self) -> bool {
        lock(&self.entries).is_none()
    }

    /// Aborts every forward. Idempotent.
    fn shutdown(&self) {
        let entries = lock(&self.entries).take();
        if let Some(entries) = entries {
            for id in entries.keys() {
                self.router.unregister(*id);
            }
            // Dropping the entries aborts their tasks, closing listeners and connections.
            drop(entries);
        }
    }
}

/// Creates, tracks and tears down the port forwards of one authenticated SSH session.
///
/// Keep it next to the [`SshClient`]; it is a runtime-mutable list, so the per-session forward
/// list from the saved session is applied with [`ForwardManager::add_all`] and ad hoc forwards
/// with [`ForwardManager::add`]. It holds a share of the connection, so call
/// [`ForwardManager::close`] (or drop it) when done - the SSH session ending shuts it down too.
/// An [`SshClient::authenticate`] call after creating a manager fails while the manager is alive.
pub struct ForwardManager {
    tunnels: Tunnels,
    registry: Arc<Registry>,
    events: broadcast::Sender<SshEvent>,
    policy: Mutex<ForwardPolicy>,
    next_id: AtomicU64,
}

impl ForwardManager {
    /// A manager for `client` with the default (permissive) policy.
    pub fn new(client: &SshClient) -> Result<Self, ForwardError> {
        Self::with_policy(client, ForwardPolicy::default())
    }

    /// A manager for `client` governed by `policy`.
    pub fn with_policy(client: &SshClient, policy: ForwardPolicy) -> Result<Self, ForwardError> {
        if client.authenticated().is_none() {
            return Err(ForwardError::NotAuthenticated);
        }
        if client.is_closed() {
            return Err(ForwardError::Closed);
        }
        let registry = Arc::new(Registry {
            router: client.forward_router(),
            entries: Mutex::new(Some(HashMap::new())),
        });
        let on_end = registry.clone();
        client.on_session_end(Box::new(move |_| on_end.shutdown()));
        Ok(Self {
            tunnels: Tunnels {
                handle: client.shared_handle(),
                probe: client.config().probe.clone(),
                open_timeout: client.config().channel_request_timeout,
            },
            registry,
            events: client.config().events.clone(),
            policy: Mutex::new(policy),
            next_id: AtomicU64::new(1),
        })
    }

    /// Replaces the policy for forwards added from now on; active forwards are untouched.
    pub fn set_policy(&self, policy: ForwardPolicy) {
        *lock(&self.policy) = policy;
    }

    /// The active forwards, oldest first.
    pub fn list(&self) -> Vec<ActiveForward> {
        self.registry.list()
    }

    /// Creates `forward`: binds/requests it and starts serving. A forward rejected by policy or
    /// validation is rejected before anything is bound or requested.
    pub async fn add(
        &self,
        forward: impl Into<PortForward>,
    ) -> Result<ActiveForward, ForwardError> {
        let forward = forward.into();
        let policy = *lock(&self.policy);
        let exposure = forward.check(&policy)?;
        if self.registry.is_closed() || self.tunnels.handle.is_closed() {
            return Err(ForwardError::Closed);
        }
        let id = ForwardId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let (kind, task) = match forward.kind {
            ForwardKind::Local {
                bind_addr,
                bind_port,
                remote_host,
                remote_port,
            } => {
                let listener = bind(SocketAddr::new(bind_addr, bind_port)).await?;
                let bound = listener_addr(&listener)?;
                let tunnels = self.tunnels.clone();
                let host = remote_host.clone();
                let task = self.spawn_task(accept_loop(listener, self.tunnels.probe.clone(), {
                    move |tcp, peer| {
                        serve_local(tunnels.clone(), tcp, peer, host.clone(), remote_port)
                    }
                }));
                (
                    ForwardKind::Local {
                        bind_addr,
                        bind_port: bound.port(),
                        remote_host,
                        remote_port,
                    },
                    task,
                )
            }
            ForwardKind::Dynamic {
                bind_addr,
                bind_port,
            } => {
                let listener = bind(SocketAddr::new(bind_addr, bind_port)).await?;
                let bound = listener_addr(&listener)?;
                let tunnels = self.tunnels.clone();
                let auth = forward.options.socks_auth;
                let task = self.spawn_task(accept_loop(listener, self.tunnels.probe.clone(), {
                    move |tcp, peer| serve_dynamic(tunnels.clone(), tcp, peer, auth.clone())
                }));
                (
                    ForwardKind::Dynamic {
                        bind_addr,
                        bind_port: bound.port(),
                    },
                    task,
                )
            }
            ForwardKind::Remote {
                remote_bind_addr,
                remote_bind_port,
                local_host,
                local_port,
            } => {
                self.add_remote(
                    id,
                    remote_bind_addr,
                    remote_bind_port,
                    local_host,
                    local_port,
                )
                .await?
            }
        };
        if let Some(address) = exposure {
            tracing::warn!(%address, forward = %kind, "port forward is reachable beyond loopback");
            let _ = self
                .events
                .send(SshEvent::Warning(SshWarning::NonLoopbackForwardBind(
                    address,
                )));
        }
        let active = ActiveForward { id, kind };
        let entry = Entry {
            forward: active.clone(),
            _task: task,
        };
        if let Err(entry) = self.registry.insert(entry) {
            // The session ended while the forward was being created.
            self.registry.router.unregister(id);
            self.cancel_remote(&entry.forward).await;
            return Err(ForwardError::Closed);
        }
        Ok(active)
    }

    /// Creates every forward of a session's list, in order; one failure does not stop the rest.
    pub async fn add_all(
        &self,
        forwards: impl IntoIterator<Item = PortForward>,
    ) -> Vec<Result<ActiveForward, ForwardError>> {
        let mut results = Vec::new();
        for forward in forwards {
            results.push(self.add(forward).await);
        }
        results
    }

    /// Stops forward `id`: closes its listener and in-flight connections and, for a remote
    /// forward, cancels the server-side listener.
    pub async fn remove(&self, id: ForwardId) -> Result<(), ForwardError> {
        let entry = self.registry.take(id).ok_or(ForwardError::NotFound(id))?;
        self.registry.router.unregister(id);
        let forward = entry.forward.clone();
        // Abort first so nothing is still being served while the server is told to stop.
        drop(entry);
        self.cancel_remote(&forward).await;
        Ok(())
    }

    /// Stops every forward, cancelling remote forwards on the server while the session lives.
    pub async fn close(&self) {
        let forwards = self.registry.list();
        self.registry.shutdown();
        for forward in &forwards {
            self.cancel_remote(forward).await;
        }
    }

    /// Stops every forward locally and immediately (no server-side cancel). Idempotent; also what
    /// happens on drop and when the session ends.
    pub fn shutdown(&self) {
        self.registry.shutdown();
    }

    async fn add_remote(
        &self,
        id: ForwardId,
        remote_bind_addr: String,
        remote_bind_port: u16,
        local_host: String,
        local_port: u16,
    ) -> Result<(ForwardKind, TaskHandle), ForwardError> {
        let duplicate = self.registry.list().into_iter().any(|active| {
            matches!(&active.kind, ForwardKind::Remote { remote_bind_addr: a, remote_bind_port: p, .. }
                if *p != 0 && *p == remote_bind_port && a == &remote_bind_addr)
        });
        if duplicate {
            return Err(ForwardError::Duplicate(format!(
                "{remote_bind_addr}:{remote_bind_port}"
            )));
        }
        // Register before asking so a channel the server opens right after its reply finds the
        // route; a port-0 request matches by address until the reply names the port.
        let (sink, incoming) = mpsc::channel(REMOTE_QUEUE);
        self.registry.router.register(Route {
            id,
            address: remote_bind_addr.clone(),
            port: (remote_bind_port != 0).then_some(u32::from(remote_bind_port)),
            sink,
        });
        let assigned = match self
            .tunnels
            .handle
            .tcpip_forward(remote_bind_addr.clone(), u32::from(remote_bind_port))
            .await
        {
            Ok(port) => port,
            Err(err) => {
                self.registry.router.unregister(id);
                return Err(match err {
                    russh::Error::RequestDenied => ForwardError::Refused,
                    other => ForwardError::Protocol(other),
                });
            }
        };
        let bound = if remote_bind_port == 0 {
            match u16::try_from(assigned) {
                Ok(port) if port != 0 => port,
                _ => {
                    self.registry.router.unregister(id);
                    let _ = self
                        .tunnels
                        .handle
                        .cancel_tcpip_forward(remote_bind_addr, assigned)
                        .await;
                    return Err(ForwardError::Invalid(format!(
                        "the server assigned an unusable port {assigned}"
                    )));
                }
            }
        } else {
            remote_bind_port
        };
        self.registry.router.set_port(id, u32::from(bound));
        let task = self.spawn_task(remote_loop(
            incoming,
            self.tunnels.probe.clone(),
            local_host.clone(),
            local_port,
        ));
        Ok((
            ForwardKind::Remote {
                remote_bind_addr,
                remote_bind_port: bound,
                local_host,
                local_port,
            },
            task,
        ))
    }

    async fn cancel_remote(&self, forward: &ActiveForward) {
        let ForwardKind::Remote {
            remote_bind_addr,
            remote_bind_port,
            ..
        } = &forward.kind
        else {
            return;
        };
        if self.tunnels.handle.is_closed() {
            return;
        }
        if let Err(err) = self
            .tunnels
            .handle
            .cancel_tcpip_forward(remote_bind_addr.clone(), u32::from(*remote_bind_port))
            .await
        {
            tracing::debug!(error = %err, forward = %forward.kind, "could not cancel remote forward");
        }
    }

    /// Spawns a supervisor task carrying a [`Resource::Task`] guard.
    fn spawn_task(&self, future: impl Future<Output = ()> + Send + 'static) -> TaskHandle {
        let guard = self.tunnels.probe.track(Resource::Task);
        TaskHandle(tokio::spawn(async move {
            let _task = guard;
            future.await;
        }))
    }
}

impl Drop for ForwardManager {
    fn drop(&mut self) {
        self.registry.shutdown();
    }
}

impl fmt::Debug for ForwardManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardManager")
            .field("forwards", &self.list())
            .finish_non_exhaustive()
    }
}

async fn bind(addr: SocketAddr) -> Result<TcpListener, ForwardError> {
    TcpListener::bind(addr)
        .await
        .map_err(|source| ForwardError::Bind {
            addr: addr.to_string(),
            source,
        })
}

fn listener_addr(listener: &TcpListener) -> Result<SocketAddr, ForwardError> {
    listener.local_addr().map_err(|source| ForwardError::Bind {
        addr: "listener".into(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use transitus_core::logging::Secret;

    use super::*;

    fn dynamic_spec(bind_addr: &str, auth: bool, open: bool) -> PortForwardSpec {
        PortForwardSpec::Dynamic {
            bind_addr: bind_addr.into(),
            bind_port: 1080,
            allow_non_loopback_bind: open,
            socks_auth_required: auth,
            credential: None,
        }
    }

    #[test]
    fn a_local_spec_converts_with_its_endpoints_and_opt_in() {
        let spec = PortForwardSpec::Local {
            bind_addr: "0.0.0.0".into(),
            bind_port: 8080,
            remote_host: "db".into(),
            remote_port: 5432,
            allow_non_loopback_bind: true,
        };
        let forward = PortForward::try_from(&spec).unwrap();
        assert_eq!(
            forward.kind,
            ForwardKind::Local {
                bind_addr: Ipv4Addr::UNSPECIFIED.into(),
                bind_port: 8080,
                remote_host: "db".into(),
                remote_port: 5432,
            }
        );
        assert!(forward.options.allow_non_loopback_bind);
        // The opt-in does not bypass policy: a loopback-only policy still refuses it.
        assert!(matches!(
            forward.check(&ForwardPolicy::LOOPBACK_ONLY),
            Err(ForwardError::NonLoopbackDenied(_))
        ));

        let closed = PortForwardSpec::Local {
            bind_addr: "0.0.0.0".into(),
            bind_port: 8080,
            remote_host: "db".into(),
            remote_port: 5432,
            allow_non_loopback_bind: false,
        };
        let forward = PortForward::try_from(&closed).unwrap();
        assert!(!forward.options.allow_non_loopback_bind);
        assert!(matches!(
            forward.check(&ForwardPolicy::default()),
            Err(ForwardError::NonLoopbackNotConfirmed(_))
        ));
    }

    #[test]
    fn a_remote_spec_converts_with_its_endpoints() {
        let spec = PortForwardSpec::Remote {
            remote_bind_addr: String::new(),
            remote_bind_port: 9000,
            local_host: "web".into(),
            local_port: 80,
            allow_non_loopback_bind: true,
        };
        let forward = PortForward::try_from(&spec).unwrap();
        assert_eq!(
            forward.kind,
            ForwardKind::Remote {
                remote_bind_addr: String::new(),
                remote_bind_port: 9000,
                local_host: "web".into(),
                local_port: 80,
            }
        );
        assert!(forward.options.allow_non_loopback_bind);
    }

    #[test]
    fn a_dynamic_spec_converts_and_never_starts_unauthenticated_when_auth_is_required() {
        let open = PortForward::try_from(&dynamic_spec("::1", false, false)).unwrap();
        assert_eq!(
            open.kind,
            ForwardKind::Dynamic {
                bind_addr: "::1".parse().unwrap(),
                bind_port: 1080,
            }
        );
        assert!(matches!(open.options.socks_auth, SocksAuth::None));

        let required = dynamic_spec("127.0.0.1", true, false);
        assert!(matches!(
            PortForward::try_from(&required),
            Err(ForwardError::Invalid(_))
        ));
        let credentials = Arc::new(SocksCredentials::new("bob", Secret::new("pw".into())).unwrap());
        let forward = PortForward::from_spec(&required, Some(credentials)).unwrap();
        assert!(matches!(
            forward.options.socks_auth,
            SocksAuth::UsernamePassword(_)
        ));
    }

    #[test]
    fn an_invalid_spec_does_not_convert() {
        for spec in [
            dynamic_spec("not-an-ip", false, false),
            PortForwardSpec::Local {
                bind_addr: "127.0.0.1".into(),
                bind_port: 0,
                remote_host: "db".into(),
                remote_port: 0,
                allow_non_loopback_bind: false,
            },
        ] {
            assert!(matches!(
                PortForward::try_from(&spec),
                Err(ForwardError::Invalid(_))
            ));
        }
    }

    #[test]
    fn loopback_binds_need_no_opt_in() {
        let policy = ForwardPolicy::default();
        for kind in [
            ForwardKind::local(0, "db", 5432),
            ForwardKind::dynamic(0),
            ForwardKind::remote(0, "127.0.0.1", 80),
        ] {
            assert_eq!(PortForward::new(kind).check(&policy).unwrap(), None);
        }
        let v6 = ForwardKind::Dynamic {
            bind_addr: "::1".parse().unwrap(),
            bind_port: 0,
        };
        assert_eq!(PortForward::new(v6).check(&policy).unwrap(), None);
    }

    #[test]
    fn non_loopback_binds_need_opt_in_and_policy() {
        let wildcard = ForwardKind::Local {
            bind_addr: Ipv4Addr::UNSPECIFIED.into(),
            bind_port: 8080,
            remote_host: "db".into(),
            remote_port: 5432,
        };
        let plain = PortForward::new(wildcard.clone());
        assert!(matches!(
            plain.check(&ForwardPolicy::default()),
            Err(ForwardError::NonLoopbackNotConfirmed(_))
        ));
        let opted_in = PortForward::new(wildcard).allow_non_loopback_bind();
        assert_eq!(
            opted_in
                .check(&ForwardPolicy::default())
                .unwrap()
                .as_deref(),
            Some("0.0.0.0:8080")
        );
        assert!(matches!(
            opted_in.check(&ForwardPolicy::LOOPBACK_ONLY),
            Err(ForwardError::NonLoopbackDenied(_))
        ));
        assert!(matches!(
            opted_in.check(&ForwardPolicy::DISABLED),
            Err(ForwardError::Disabled)
        ));
    }

    #[test]
    fn remote_bind_addresses_are_classified() {
        for (addr, loopback) in [
            ("localhost", true),
            ("LOCALHOST", true),
            ("127.0.0.1", true),
            ("::1", true),
            ("", false),
            ("0.0.0.0", false),
            ("192.168.1.5", false),
            ("example.com", false),
        ] {
            let kind = ForwardKind::Remote {
                remote_bind_addr: addr.into(),
                remote_bind_port: 2222,
                local_host: "h".into(),
                local_port: 1,
            };
            assert_eq!(kind.exposure().is_none(), loopback, "{addr:?}");
        }
    }

    #[test]
    fn invalid_specs_are_rejected() {
        let policy = ForwardPolicy::default();
        for kind in [
            ForwardKind::local(0, "", 80),
            ForwardKind::local(0, "a b", 80),
            ForwardKind::local(0, "host", 0),
            ForwardKind::remote(0, "localhost", 0),
            ForwardKind::remote(0, "bad\nhost", 80),
            ForwardKind::Remote {
                remote_bind_addr: "x\0".into(),
                remote_bind_port: 1,
                local_host: "h".into(),
                local_port: 1,
            },
        ] {
            assert!(
                matches!(
                    PortForward::new(kind.clone()).check(&policy),
                    Err(ForwardError::Invalid(_))
                ),
                "{kind}"
            );
        }
    }

    #[test]
    fn forwarded_channels_match_only_requested_forwards() {
        assert!(address_matches("localhost", "localhost"));
        assert!(address_matches("localhost", "127.0.0.1"));
        assert!(address_matches("localhost", "::1"));
        assert!(!address_matches("localhost", "10.0.0.1"));
        assert!(address_matches("10.0.0.1", "10.0.0.1"));
        assert!(!address_matches("10.0.0.1", "10.0.0.2"));
        assert!(!address_matches("127.0.0.1", "localhost"));
        assert!(address_matches("", "203.0.113.9"));
        assert!(address_matches("0.0.0.0", "203.0.113.9"));

        let (sink, _incoming) = mpsc::channel(1);
        let mut route = Route {
            id: ForwardId(1),
            address: "localhost".into(),
            port: Some(2222),
            sink,
        };
        assert!(route.matches("localhost", 2222));
        assert!(!route.matches("localhost", 2223));
        route.port = None;
        assert!(route.matches("127.0.0.1", 40000));
    }

    #[test]
    fn router_rejects_everything_without_a_forward_or_handler() {
        let router = ForwardRouter::new(None, ResourceProbe::new());
        for kind in [
            InboundChannelKind::ForwardedTcpip {
                connected_address: "localhost".into(),
                connected_port: 22,
                originator_address: "1.2.3.4".into(),
                originator_port: 5,
            },
            InboundChannelKind::ForwardedStreamlocal {
                socket_path: "/tmp/s".into(),
            },
            InboundChannelKind::X11 {
                originator_address: "1.2.3.4".into(),
                originator_port: 5,
            },
        ] {
            assert!(!router.should_accept(&kind), "{kind:?}");
        }
    }

    #[test]
    fn display_uses_ssh_option_notation() {
        assert_eq!(
            ForwardKind::local(8080, "db", 5432).to_string(),
            "-L 127.0.0.1:8080:db:5432"
        );
        assert_eq!(ForwardKind::dynamic(1080).to_string(), "-D 127.0.0.1:1080");
        assert_eq!(
            ForwardKind::remote(2222, "127.0.0.1", 22).to_string(),
            "-R localhost:2222:127.0.0.1:22"
        );
    }
}
