//! Proxy and jump-host chaining: [`ProxyChain`] (what to go through), [`ChainConnector`]
//! (connecting it) and the [`ChainEnvironment`] hook that supplies each hop's credentials,
//! host key verifier and algorithms.
//!
//! Resolution ([`ProxyChain::resolve`]) walks a saved session's `proxy` references
//! (`ProxyRef::Session` = SSH jump host, `ProxyRef::Http`/`Socks` = proxy) with a visited set
//! and a hop limit, entirely before any connection: a cycle fails with
//! `cycle detected: A -> B -> A`, never a hang or stack overflow.
//!
//! Connection ([`ChainConnector::open`]) dials the first hop over TCP, then reaches every
//! later endpoint through the previous hop: an SSH hop opens a `direct-tcpip` channel whose
//! byte stream carries the next hop's own SSH handshake ([`SshClient::connect_stream`]); a
//! proxy hop runs its HTTP CONNECT/SOCKS handshake ([`crate::proxy`]) on the stream that
//! reached it. Hop types mix freely in configuration order. The result is a [`TunnelStream`]
//! to the destination that owns the SSH hops.
//!
//! Reuse ([`ChainSession`], from [`ChainConnector::session`]) keeps the hops up to the last
//! SSH hop connected and opens one `direct-tcpip` channel per tunnel on it, so a protocol with
//! many connections (FTP data connections) logs in to each hop once. Proxy hops after the
//! last SSH hop still run their handshake for every tunnel.
//!
//! Isolation: the environment is asked for each hop separately, immediately before that hop
//! connects; a hop's auth registry and proxy credentials are used for that hop only and
//! dropped once it has authenticated, and every SSH hop verifies its own host key against its
//! own `host:port` through its own [`HostKeyVerifier`]. Intermediate hops never request agent
//! forwarding or accept server-initiated channels, whatever the environment configured.
//! Nothing here logs credentials.
//!
//! Teardown: closing or dropping the tunnel disconnects the hops last-to-first, so each
//! hop's `SSH_MSG_DISCONNECT` still travels over the hops below it. Hops shared by a
//! [`ChainSession`] go once the session and every tunnel it opened are gone.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::net::TcpStream;
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, ProtocolConfig, ProxyRef, Session, SessionId, SshSessionConfig,
};
use transitus_core::settings::{ProxyConfig, ProxyMode};
use transitus_core::storage::{LoadError, TypedStore};
use transitus_proto::transport::TransportError;

use crate::BoxFuture;
use crate::auth::AuthRegistry;
use crate::client::{DEFAULT_CONNECT_TIMEOUT, SshClient, SshConnectConfig};
use crate::credentials::CredentialError;
use crate::error::SshError;
use crate::prompt::AuthPrompter;
use crate::proxy::{ProxyClient, ProxyCredentials, ProxyError, ProxyProtocol};
use crate::resources::{Resource, ResourceProbe};
use crate::tunnel::{BoxedIo, TunnelStream, open_direct_tcpip};
use crate::verifier::HostKeyVerifier;

/// Upper bound on hops in one chain (jump hosts plus proxies). Bounds resource use of a
/// malformed or hostile configuration even without a cycle.
pub const MAX_CHAIN_HOPS: usize = 16;
/// Default per-hop bound on waiting for a disconnected hop to close during teardown.
pub const DEFAULT_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// `host:port`, bracketing IPv6 literals.
pub(crate) fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// ---------------------------------------------------------------------------------------
// Chain model
// ---------------------------------------------------------------------------------------

/// An SSH server used as a jump host: a saved session or an ad hoc host/port/credential.
#[derive(Clone, Debug, PartialEq)]
pub struct SshHop {
    pub host: String,
    pub port: u16,
    /// Credential for this hop only (the saved session's, or the ad hoc one).
    pub credential: Option<CredentialRef>,
    /// The saved session this hop came from, if any; boxed so a hop stays small next to a
    /// proxy hop however large session settings grow (clippy::large_enum_variant on JumpHop).
    pub session: Option<Box<Session>>,
}

impl SshHop {
    pub fn ad_hoc(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            credential: None,
            session: None,
        }
    }

    pub fn with_credential(mut self, credential: CredentialRef) -> Self {
        self.credential = Some(credential);
        self
    }

    /// A saved SSH, SFTP or SCP session as a jump hop; any other protocol is
    /// [`ChainError::NotAJumpHost`].
    pub fn from_session(session: &Session) -> Result<Self, ChainError> {
        let Some(ssh) = session.protocol.ssh() else {
            return Err(ChainError::NotAJumpHost {
                name: session.name.clone(),
                protocol: protocol_name(&session.protocol),
            });
        };
        Ok(Self {
            host: ssh.host.clone(),
            port: ssh.dial_port(),
            credential: session.protocol.credential(),
            session: Some(Box::new(session.clone())),
        })
    }

    /// The saved session's SSH settings, if this hop came from one.
    pub fn ssh_config(&self) -> Option<&SshSessionConfig> {
        self.session.as_ref()?.protocol.ssh()
    }

    pub fn label(&self) -> String {
        match &self.session {
            Some(session) => session.name.clone(),
            None => endpoint(&self.host, self.port),
        }
    }
}

/// Whose proxy a [`ProxyHop`] is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HopOrigin {
    /// The saved session's own proxy.
    #[default]
    Session,
    /// The app-wide proxy the user configured.
    AppCustom,
    /// The app-wide proxy found in the operating system's settings.
    AppSystem,
}

impl HopOrigin {
    /// The origin of the app-wide hop that `mode` supplies.
    pub fn of_mode(mode: &ProxyMode) -> Self {
        match mode {
            ProxyMode::System => Self::AppSystem,
            ProxyMode::Custom(_) => Self::AppCustom,
        }
    }

    /// What the status display puts before the endpoint of a hop of this origin.
    fn label_prefix(self) -> &'static str {
        match self {
            Self::Session => "",
            Self::AppCustom => "proxy ",
            Self::AppSystem => "system proxy ",
        }
    }
}

/// An HTTP CONNECT or SOCKS proxy hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyHop {
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    /// Vault password entry for proxy authentication.
    pub credential: Option<CredentialRef>,
    /// Proxy user name (SOCKS5, HTTP) or user id (SOCKS4/4a) from the `ProxyRef` or the app-wide
    /// `ProxyConfig`; `None` when neither names one.
    pub username: Option<String>,
    /// Whose proxy this is; the status display names an app-wide one.
    pub origin: HopOrigin,
}

impl ProxyHop {
    pub fn new(protocol: ProxyProtocol, host: impl Into<String>, port: u16) -> Self {
        Self {
            protocol,
            host: host.into(),
            port,
            credential: None,
            username: None,
            origin: HopOrigin::Session,
        }
    }

    /// The same hop, marked as the app-wide proxy of `origin`.
    pub fn with_origin(mut self, origin: HopOrigin) -> Self {
        self.origin = origin;
        self
    }

    pub fn with_credential(
        mut self,
        username: impl Into<String>,
        credential: CredentialRef,
    ) -> Self {
        self.username = Some(username.into());
        self.credential = Some(credential);
        self
    }

    /// `ProxyRef::Http`/`Socks` as a hop, speaking the SOCKS version the reference names;
    /// `None` for `ProxyRef::Session`, which is a jump host.
    pub fn from_proxy_ref(proxy: &ProxyRef) -> Option<Self> {
        let (protocol, host, port, credential, username) = match proxy {
            ProxyRef::Session(_) => return None,
            ProxyRef::Http {
                host,
                port,
                credential,
                username,
            } => (ProxyProtocol::HttpConnect, host, port, credential, username),
            ProxyRef::Socks {
                host,
                port,
                credential,
                username,
                version,
            } => (
                ProxyProtocol::from(*version),
                host,
                port,
                credential,
                username,
            ),
        };
        Some(Self {
            credential: *credential,
            username: username.clone(),
            ..Self::new(protocol, host.clone(), *port)
        })
    }

    /// SOCKS4/4a send the user name as the user id and have no password, so there is no
    /// vault entry to resolve: the hop's own name stands in as the credentials.
    fn user_id(&self) -> Option<ProxyCredentials> {
        let name = self.username.as_ref()?;
        matches!(
            self.protocol,
            ProxyProtocol::Socks4 | ProxyProtocol::Socks4a
        )
        .then(|| ProxyCredentials::new(name.clone(), Secret::new(String::new())))
    }

    /// The app-wide custom proxy (the settings layer settings) as a hop, speaking the SOCKS version it names.
    pub fn from_config(config: &ProxyConfig) -> Self {
        Self {
            credential: config.credential,
            username: config.username.clone(),
            ..Self::new(config.into(), config.host.clone(), config.port)
        }
    }

    pub fn label(&self) -> String {
        format!(
            "{}{} ({})",
            self.origin.label_prefix(),
            endpoint(&self.host, self.port),
            self.protocol
        )
    }
}

/// One hop of a chain, in dial order.
#[derive(Clone, Debug, PartialEq)]
pub enum JumpHop {
    Ssh(SshHop),
    Proxy(ProxyHop),
}

impl JumpHop {
    pub fn host(&self) -> &str {
        match self {
            JumpHop::Ssh(hop) => &hop.host,
            JumpHop::Proxy(hop) => &hop.host,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            JumpHop::Ssh(hop) => hop.port,
            JumpHop::Proxy(hop) => hop.port,
        }
    }

    pub fn label(&self) -> String {
        match self {
            JumpHop::Ssh(hop) => hop.label(),
            JumpHop::Proxy(hop) => hop.label(),
        }
    }
}

/// Where the chain finally leads.
#[derive(Clone, Debug, PartialEq)]
pub struct Destination {
    pub host: String,
    pub port: u16,
    /// The saved session the chain was resolved for, if any.
    pub session: Option<Session>,
}

impl Destination {
    pub fn label(&self) -> String {
        match &self.session {
            Some(session) => session.name.clone(),
            None => endpoint(&self.host, self.port),
        }
    }
}

/// Resolution settings beyond the sessions themselves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolveOptions {
    /// App-wide proxy (the settings layer `ProxyMode::Custom`): dialled first unless the chain already
    /// starts with a proxy.
    pub default_proxy: Option<ProxyConfig>,
    /// Whose proxy `default_proxy` is, for the status display.
    pub default_origin: HopOrigin,
}

impl ResolveOptions {
    /// `ProxyMode::Custom` becomes the default proxy. `ProxyMode::System` resolves to none:
    /// the app resolves the system proxy itself (`app_wide_hop`).
    pub fn from_proxy_mode(mode: &ProxyMode) -> Self {
        match mode {
            ProxyMode::System => Self::default(),
            ProxyMode::Custom(config) => Self {
                default_proxy: Some(config.clone()),
                default_origin: HopOrigin::AppCustom,
            },
        }
    }
}

/// Read access to saved sessions for chain resolution.
pub trait SessionLookup {
    /// The session with `id`, or `Ok(None)` if none is saved.
    fn session(&self, id: SessionId) -> Result<Option<Session>, ChainError>;
}

impl SessionLookup for TypedStore<Session> {
    fn session(&self, id: SessionId) -> Result<Option<Session>, ChainError> {
        match self.load(id) {
            Ok(loaded) => Ok(Some(loaded.into_value())),
            Err(LoadError::NotFound(_)) => Ok(None),
            Err(err) => Err(ChainError::Store(err.to_string())),
        }
    }
}

impl SessionLookup for HashMap<SessionId, Session> {
    fn session(&self, id: SessionId) -> Result<Option<Session>, ChainError> {
        Ok(self.get(&id).cloned())
    }
}

/// An ordered chain of hops (first dialled first) and its destination.
#[derive(Clone, Debug, PartialEq)]
pub struct ProxyChain {
    hops: Vec<JumpHop>,
    destination: Destination,
}

impl ProxyChain {
    /// A chain through `hops` (dial order) to `host:port`. Fails on more than
    /// [`MAX_CHAIN_HOPS`] hops or an empty host / port 0 anywhere.
    pub fn new(hops: Vec<JumpHop>, host: impl Into<String>, port: u16) -> Result<Self, ChainError> {
        let chain = Self {
            hops,
            destination: Destination {
                host: host.into(),
                port,
                session: None,
            },
        };
        chain.validate()?;
        Ok(chain)
    }

    /// No hops: a plain TCP connection to `host:port`.
    pub fn direct(host: impl Into<String>, port: u16) -> Result<Self, ChainError> {
        Self::new(Vec::new(), host, port)
    }

    /// Resolves the chain for saved session `target` (see [`ProxyChain::resolve_with`]).
    pub fn resolve<L: SessionLookup + ?Sized>(
        target: SessionId,
        store: &L,
    ) -> Result<Self, ChainError> {
        Self::resolve_with(target, store, &ResolveOptions::default())
    }

    /// Walks `target`'s proxy references outwards: `ProxyRef::Session` adds that (SSH)
    /// session as a jump hop and continues with its own proxy; `Http`/`Socks` adds a proxy
    /// hop and ends the walk (the model gives proxies no onward proxy). The default proxy,
    /// if any, is dialled first unless the chain already starts with a proxy. Purely local:
    /// no connection is attempted, and a cycle or overlong chain fails here.
    pub fn resolve_with<L: SessionLookup + ?Sized>(
        target: SessionId,
        store: &L,
        options: &ResolveOptions,
    ) -> Result<Self, ChainError> {
        let session = store.session(target)?.ok_or(ChainError::MissingSession {
            id: target,
            referenced_by: None,
        })?;
        let (host, port, mut next) = network_endpoint(&session)?;
        let mut visited = vec![(session.id, session.name.clone())];
        let mut outward = Vec::new();
        while let Some(proxy) = next.take() {
            let id = match proxy {
                ProxyRef::Session(id) => id,
                ref other => {
                    outward.extend(ProxyHop::from_proxy_ref(other).map(JumpHop::Proxy));
                    break;
                }
            };
            if let Some((_, name)) = visited.iter().find(|(seen, _)| *seen == id) {
                let mut path: Vec<String> = visited.iter().map(|(_, name)| name.clone()).collect();
                path.push(name.clone());
                return Err(ChainError::Cycle { path });
            }
            if outward.len() >= MAX_CHAIN_HOPS {
                return Err(ChainError::TooManyHops {
                    limit: MAX_CHAIN_HOPS,
                });
            }
            let referrer = visited.last().map(|(_, name)| name.clone());
            let jump = store.session(id)?.ok_or(ChainError::MissingSession {
                id,
                referenced_by: referrer,
            })?;
            let hop = SshHop::from_session(&jump)?;
            next = jump.protocol.proxy().cloned();
            visited.push((jump.id, jump.name.clone()));
            outward.push(JumpHop::Ssh(hop));
        }
        if let Some(default) = &options.default_proxy
            && !matches!(outward.last(), Some(JumpHop::Proxy(_)))
        {
            outward.push(JumpHop::Proxy(
                ProxyHop::from_config(default).with_origin(options.default_origin),
            ));
        }
        outward.reverse();
        let chain = Self {
            hops: outward,
            destination: Destination {
                host,
                port,
                session: Some(session),
            },
        };
        chain.validate()?;
        Ok(chain)
    }

    fn validate(&self) -> Result<(), ChainError> {
        if self.hops.len() > MAX_CHAIN_HOPS {
            return Err(ChainError::TooManyHops {
                limit: MAX_CHAIN_HOPS,
            });
        }
        let endpoints = self
            .hops
            .iter()
            .map(|hop| (hop.host(), hop.port()))
            .chain([(self.destination.host.as_str(), self.destination.port)]);
        for (host, port) in endpoints {
            if host.trim().is_empty() || port == 0 {
                return Err(ChainError::InvalidEndpoint(endpoint(host, port)));
            }
        }
        Ok(())
    }

    /// Hops in dial order.
    pub fn hops(&self) -> &[JumpHop] {
        &self.hops
    }

    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// `hop -> hop -> destination`, for status display.
    pub fn describe(&self) -> String {
        self.hops
            .iter()
            .map(JumpHop::label)
            .chain([self.destination.label()])
            .collect::<Vec<_>>()
            .join(" -> ")
    }

    /// Host and port of endpoint `index`: a hop, or the destination at `hops().len()`.
    fn endpoint_at(&self, index: usize) -> (&str, u16) {
        match self.hops.get(index) {
            Some(hop) => (hop.host(), hop.port()),
            None => (&self.destination.host, self.destination.port),
        }
    }
}

fn network_endpoint(session: &Session) -> Result<(String, u16, Option<ProxyRef>), ChainError> {
    let Some((host, port)) = session.protocol.endpoint() else {
        return Err(ChainError::NotNetworkTarget {
            name: session.name.clone(),
            protocol: protocol_name(&session.protocol),
        });
    };
    Ok((host.to_owned(), port, session.protocol.proxy().cloned()))
}

fn protocol_name(protocol: &ProtocolConfig) -> &'static str {
    match protocol {
        ProtocolConfig::Telnet(_) => "telnet",
        ProtocolConfig::Serial(_) => "serial",
        ProtocolConfig::LocalShell(_) => "local shell",
        other => other.kind_label(),
    }
}

// ---------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------

/// Chain resolution or connection failure. Never carries credentials.
#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("cycle detected: {}", .path.join(" -> "))]
    Cycle { path: Vec<String> },
    #[error("the proxy chain has more than {limit} hops")]
    TooManyHops { limit: usize },
    #[error("{} references session {} which is not saved", referenced_by.as_deref().unwrap_or("the chain"), id.0)]
    MissingSession {
        id: SessionId,
        referenced_by: Option<String>,
    },
    #[error("session `{name}` is a {protocol} session and cannot be a jump host")]
    NotAJumpHost {
        name: String,
        protocol: &'static str,
    },
    #[error("session `{name}` is a {protocol} session and has no network endpoint")]
    NotNetworkTarget {
        name: String,
        protocol: &'static str,
    },
    #[error("invalid chain endpoint `{0}`")]
    InvalidEndpoint(String),
    #[error("session store: {0}")]
    Store(String),
    /// Endpoint `index` (0-based; `hops().len()` is the destination) could not be reached or
    /// set up. Proxy handshake failures are reported at the proxy's own index. Boxed because
    /// russh's error type is large; see [`ChainError::hop_failure`].
    #[error("hop {} ({endpoint}): {source}", .index + 1)]
    Hop {
        index: usize,
        endpoint: String,
        source: Box<HopFailure>,
    },
}

impl ChainError {
    pub(crate) fn hop(index: usize, endpoint: String, failure: HopFailure) -> Self {
        ChainError::Hop {
            index,
            endpoint,
            source: Box::new(failure),
        }
    }

    /// The failing endpoint's index, for [`ChainError::Hop`].
    pub fn hop_index(&self) -> Option<usize> {
        match self {
            ChainError::Hop { index, .. } => Some(*index),
            _ => None,
        }
    }

    /// What failed at the hop, for [`ChainError::Hop`].
    pub fn hop_failure(&self) -> Option<&HopFailure> {
        match self {
            ChainError::Hop { source, .. } => Some(source),
            _ => None,
        }
    }

    /// Whether opening the chain again may succeed: a hop that could not be reached or timed
    /// out, never a refused sign-in or host key, nor a chain that cannot resolve.
    pub fn retryable(&self) -> bool {
        match self.hop_failure() {
            Some(HopFailure::Ssh(ssh)) => ssh.retryable(),
            Some(HopFailure::Io(io)) => TransportError::io_retryable(io),
            Some(HopFailure::Timeout(_)) => true,
            Some(HopFailure::Proxy(proxy)) => proxy.retryable(),
            Some(HopFailure::Setup(_)) | None => false,
        }
    }
}

/// What went wrong at one hop.
#[derive(Debug, thiserror::Error)]
pub enum HopFailure {
    /// Connect, host key, auth or channel failure (`SshError::HostKeyRejected` for a
    /// changed/unknown host key).
    #[error(transparent)]
    Ssh(#[from] SshError),
    #[error(transparent)]
    Proxy(#[from] ProxyError),
    /// The environment could not supply this hop's settings.
    #[error("hop setup: {0}")]
    Setup(#[from] HopSetupError),
    #[error("network error: {0}")]
    Io(std::io::Error),
    #[error("timed out after {0:?}")]
    Timeout(Duration),
}

/// Failure reported by a [`ChainEnvironment`] while preparing a hop.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct HopSetupError(pub String);

impl From<CredentialError> for HopSetupError {
    fn from(err: CredentialError) -> Self {
        Self(err.to_string())
    }
}

impl From<ChainError> for TransportError {
    fn from(err: ChainError) -> Self {
        err.transport_error()
    }
}

impl ChainError {
    /// The kind of I/O error behind a hop that could not be reached.
    pub fn io_kind(&self) -> Option<std::io::ErrorKind> {
        self.transport_error().io_kind()
    }

    /// The `host:port` of the hop that could not be reached.
    pub fn failed_at(&self) -> Option<&str> {
        match self {
            ChainError::Hop { endpoint, .. } if self.transport_error().failed_at().is_some() => {
                Some(endpoint)
            }
            _ => None,
        }
    }

    /// The transport error this failure stands for: a hop that could not be reached carries the
    /// I/O kind and the hop's `host:port`.
    pub fn transport_error(&self) -> TransportError {
        let text = self.to_string();
        let at = match self {
            ChainError::Hop { endpoint, .. } => Some(endpoint.clone()),
            _ => None,
        };
        let network = |kind| TransportError::Network {
            text: text.clone(),
            kind,
            at: at.clone(),
        };
        match self.hop_failure() {
            Some(HopFailure::Ssh(ssh)) => ssh.connect_failure(text.clone(), at.clone()),
            Some(HopFailure::Io(io) | HopFailure::Proxy(ProxyError::Io(io))) => network(io.kind()),
            Some(HopFailure::Timeout(_) | HopFailure::Proxy(ProxyError::Timeout(_))) => {
                network(std::io::ErrorKind::TimedOut)
            }
            _ if self.retryable() => TransportError::Transient(text),
            _ => TransportError::Connect(text),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Environment and connector
// ---------------------------------------------------------------------------------------

/// Everything one SSH hop needs, owned by that hop alone.
pub struct SshHopSetup {
    /// Username, timeouts, algorithms, keepalive. `host`/`port` are replaced by the
    /// hop's, and `probe` by the connector's.
    pub config: SshConnectConfig,
    /// Host key verifier for this hop (the known_hosts verifier in the app).
    pub verifier: Arc<dyn HostKeyVerifier>,
    /// This hop's auth methods and credentials.
    pub registry: AuthRegistry,
    pub prompter: Arc<dyn AuthPrompter>,
}

impl SshHopSetup {
    pub fn new(
        config: SshConnectConfig,
        verifier: Arc<dyn HostKeyVerifier>,
        registry: AuthRegistry,
        prompter: Arc<dyn AuthPrompter>,
    ) -> Self {
        Self {
            config,
            verifier,
            registry,
            prompter,
        }
    }
}

impl fmt::Debug for SshHopSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshHopSetup")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Supplies per-hop connection material. Called once per hop, in dial order, immediately
/// before that hop connects; implementations must build each hop's material from that hop's
/// own configuration (its session, credential and host) and never reuse another hop's.
pub trait ChainEnvironment: Send + Sync {
    /// Settings, verifier and auth registry for SSH hop `hop` (also used for the
    /// destination by [`ChainConnector::open_ssh`] callers that build their own setup).
    fn ssh_hop<'a>(&'a self, hop: &'a SshHop) -> BoxFuture<'a, Result<SshHopSetup, HopSetupError>>;

    /// Credentials for proxy hop `hop`, or `None` to connect unauthenticated. The default
    /// needs none: it fails when the hop references a credential.
    fn proxy_credentials<'a>(
        &'a self,
        hop: &'a ProxyHop,
    ) -> BoxFuture<'a, Result<Option<ProxyCredentials>, CredentialError>> {
        let result = match hop.credential {
            None => Ok(None),
            Some(_) => Err(CredentialError::Vault(
                "no proxy credential resolver is configured".into(),
            )),
        };
        Box::pin(async move { result })
    }
}

/// Connects [`ProxyChain`]s. Cheap to clone.
#[derive(Clone)]
pub struct ChainConnector {
    env: Arc<dyn ChainEnvironment>,
    connect_timeout: Duration,
    /// Replaces the `connect_timeout` of every SSH hop's config when set.
    hop_timeout: Option<Duration>,
    teardown_timeout: Duration,
    probe: ResourceProbe,
}

impl ChainConnector {
    pub fn new(env: Arc<dyn ChainEnvironment>) -> Self {
        Self {
            env,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            hop_timeout: None,
            teardown_timeout: DEFAULT_TEARDOWN_TIMEOUT,
            probe: ResourceProbe::new(),
        }
    }

    /// Bound on each non-SSH step: TCP connect, `direct-tcpip` channel open, proxy handshake.
    /// SSH handshakes and authentication use each hop's own `connect_timeout` (see
    /// [`SshClient::authenticate`]), not this one.
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Bound on every step of every hop, the connect and handshake of the SSH hops included
    /// (whatever their own config says); signing in keeps its own limit.
    pub fn with_attempt_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self.hop_timeout = Some(timeout);
        self
    }

    /// Per-hop bound on waiting for a hop to close during teardown.
    pub fn with_teardown_timeout(mut self, timeout: Duration) -> Self {
        self.teardown_timeout = timeout;
        self
    }

    /// Probe counting every hop, tunnel and teardown task of chains this connector opens
    /// (it replaces each hop config's own probe).
    pub fn with_probe(mut self, probe: ResourceProbe) -> Self {
        self.probe = probe;
        self
    }

    pub fn probe(&self) -> ResourceProbe {
        self.probe.clone()
    }

    /// Resolves saved session `target` and opens its chain. Resolution (including cycle
    /// detection) completes before the returned future first polls, so a bad chain never
    /// reaches the network.
    pub fn open_session<'a, L: SessionLookup + ?Sized>(
        &'a self,
        target: SessionId,
        store: &L,
        options: &ResolveOptions,
    ) -> impl Future<Output = Result<TunnelStream, ChainError>> + Send + use<'a, L> {
        let chain = ProxyChain::resolve_with(target, store, options);
        async move { self.open(&chain?).await }
    }

    /// Connects every hop and returns a tunnel to the destination that owns them. On failure
    /// the hops connected so far are disconnected (last first) before the error returns.
    pub async fn open(&self, chain: &ProxyChain) -> Result<TunnelStream, ChainError> {
        let mut hops = ConnectedHops::new(self.probe.clone(), self.teardown_timeout);
        match self.connect_hops(chain, &mut hops).await {
            Ok(io) => {
                tracing::debug!(hops = chain.hops().len(), "proxy chain connected");
                Ok(self.tunnel(io, Arc::new(hops), chain))
            }
            Err(err) => {
                hops.close().await;
                Err(err)
            }
        }
    }

    /// A [`ChainSession`] through `hops` (dial order) that connects its SSH hops on the first
    /// [`ChainSession::open`] and keeps them for later ones.
    pub fn session(&self, hops: Vec<JumpHop>) -> ChainSession {
        ChainSession::new(self.clone(), hops)
    }

    fn tunnel(&self, io: BoxedIo, hops: Arc<ConnectedHops>, chain: &ProxyChain) -> TunnelStream {
        let destination = chain.destination();
        TunnelStream::chained(
            io,
            hops,
            destination.host.clone(),
            destination.port,
            self.probe.track(Resource::Channel),
        )
    }

    /// Connects the first `count` hops of `chain`, the last of which is an SSH hop. On failure
    /// the hops connected so far are disconnected before the error returns.
    async fn connect_prefix(
        &self,
        chain: &ProxyChain,
        count: usize,
    ) -> Result<ConnectedHops, ChainError> {
        let mut hops = ConnectedHops::new(self.probe.clone(), self.teardown_timeout);
        match self.walk(chain, 0, count - 1, None, &mut hops).await {
            Ok(_) => Ok(hops),
            Err(err) => {
                hops.close().await;
                Err(err)
            }
        }
    }

    /// The rest of `chain` from endpoint `from`, reached through `base`, the last SSH hop of
    /// connected hops shared with other tunnels (no SSH hop follows it).
    async fn open_over(
        &self,
        chain: &ProxyChain,
        from: usize,
        base: Option<&SshClient>,
    ) -> Result<BoxedIo, ChainError> {
        let mut none = ConnectedHops::new(self.probe.clone(), self.teardown_timeout);
        let io = self
            .walk(chain, from, chain.hops().len(), base, &mut none)
            .await?;
        Ok(io.unwrap_or_else(|| unreachable!("the walk to the destination ends there")))
    }

    /// Opens the chain and runs an SSH handshake and authentication with `target` (the
    /// destination's own settings) over it. The returned client owns the tunnel and with it
    /// every hop: disconnecting it tears the whole chain down, last hop first. If the
    /// destination handshake itself fails, the hops are torn down on a background task
    /// (the tunnel was already handed to the failed handshake).
    pub async fn open_ssh(
        &self,
        chain: &ProxyChain,
        target: SshHopSetup,
    ) -> Result<SshClient, ChainError> {
        let index = chain.hops().len();
        let (host, port) = chain.endpoint_at(index);
        let fail = |failure| ChainError::hop(index, endpoint(host, port), failure);
        let tunnel = self.open(chain).await?;
        let SshHopSetup {
            mut config,
            verifier,
            registry,
            prompter,
        } = target;
        config.host = host.to_owned();
        config.port = port;
        config.probe = self.probe.clone();
        authenticate(
            SshClient::connect_stream(tunnel, config, verifier).await,
            &registry,
            prompter,
            self.teardown_timeout,
        )
        .await
        .map_err(fail)
    }

    async fn connect_hops(
        &self,
        chain: &ProxyChain,
        hops: &mut ConnectedHops,
    ) -> Result<BoxedIo, ChainError> {
        let io = self.walk(chain, 0, chain.hops().len(), None, hops).await?;
        Ok(io.unwrap_or_else(|| unreachable!("the walk to the destination ends there")))
    }

    /// Reaches endpoints `from..=to` of `chain` in turn, the first through `base` when given,
    /// pushing every SSH hop it connects to `hops`. Returns the stream to the destination
    /// when `to` is the destination, `None` when the walk ends at an SSH hop.
    async fn walk(
        &self,
        chain: &ProxyChain,
        from: usize,
        to: usize,
        base: Option<&SshClient>,
        hops: &mut ConnectedHops,
    ) -> Result<Option<BoxedIo>, ChainError> {
        let at = |index: usize, failure: HopFailure| {
            let (host, port) = chain.endpoint_at(index);
            ChainError::hop(index, endpoint(host, port), failure)
        };
        // How the next endpoint is reached: through the stream to a proxy hop (with that
        // hop's index), else through the last SSH hop, else directly.
        let mut via: Option<(BoxedIo, usize, &ProxyHop)> = None;
        for index in from..=to {
            let (host, port) = chain.endpoint_at(index);
            let hop = chain.hops().get(index);
            let stream = if let Some((stream, proxy_index, proxy)) = via.take() {
                self.proxy_handshake(proxy, stream, host, port)
                    .await
                    .map_err(|source| at(proxy_index, source))?
            } else if let Some(previous) = hops.last().or(base) {
                open_direct_tcpip(previous, host, port, self.connect_timeout)
                    .await
                    .map_err(|source| at(index, source.into()))?
            } else if let Some(JumpHop::Ssh(ssh)) = hop {
                // First hop is SSH: SshClient::connect dials TCP itself (keepalive, nodelay).
                let client = self
                    .connect_ssh_hop(ssh, None)
                    .await
                    .map_err(|source| at(index, source))?;
                hops.push(client);
                continue;
            } else {
                self.tcp_connect(host, port)
                    .await
                    .map_err(|source| at(index, source))?
            };
            match hop {
                None => return Ok(Some(stream)),
                Some(JumpHop::Ssh(ssh)) => {
                    let client = self
                        .connect_ssh_hop(ssh, Some(stream))
                        .await
                        .map_err(|source| at(index, source))?;
                    hops.push(client);
                }
                Some(JumpHop::Proxy(proxy)) => via = Some((stream, index, proxy)),
            }
            tracing::debug!(hop = index + 1, "proxy chain hop reached");
        }
        Ok(None)
    }

    async fn tcp_connect(&self, host: &str, port: u16) -> Result<BoxedIo, HopFailure> {
        let connect = TcpStream::connect((host, port));
        let stream = match tokio::time::timeout(self.connect_timeout, connect).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => return Err(HopFailure::Io(err)),
            Err(_) => return Err(HopFailure::Timeout(self.connect_timeout)),
        };
        if let Err(err) = stream.set_nodelay(true) {
            tracing::debug!(error = %err, "could not disable Nagle on chain socket");
        }
        Ok(Box::new(stream))
    }

    async fn proxy_handshake(
        &self,
        hop: &ProxyHop,
        stream: BoxedIo,
        host: &str,
        port: u16,
    ) -> Result<BoxedIo, HopFailure> {
        let credentials = self
            .env
            .proxy_credentials(hop)
            .await
            .map_err(ProxyError::from)?
            .or_else(|| hop.user_id());
        let mut client = ProxyClient::new(hop.protocol);
        if let Some(credentials) = credentials {
            client = client.with_credentials(credentials);
        }
        // The client (and its credentials) is consumed by the handshake and dropped with it,
        // on success, failure and timeout alike.
        let handshake = client.handshake(stream, host, port);
        match tokio::time::timeout(self.connect_timeout, handshake).await {
            Ok(Ok(tunnel)) => Ok(Box::new(tunnel)),
            Ok(Err(err)) => Err(err.into()),
            Err(_) => Err(ProxyError::Timeout(self.connect_timeout).into()),
        }
    }

    /// Handshake and authentication for one intermediate SSH hop, over `stream` or (for the
    /// first hop) a fresh TCP connection.
    async fn connect_ssh_hop(
        &self,
        hop: &SshHop,
        stream: Option<BoxedIo>,
    ) -> Result<SshClient, HopFailure> {
        let SshHopSetup {
            mut config,
            verifier,
            registry,
            prompter,
        } = self.env.ssh_hop(hop).await?;
        config.host = hop.host.clone();
        config.port = hop.port;
        config.probe = self.probe.clone();
        if let Some(timeout) = self.hop_timeout {
            config.connect_timeout = timeout;
        }
        // A jump hop only carries direct-tcpip channels.
        config.agent_forwarding = false;
        config.forwarding_agent = None;
        config.inbound_channels = None;
        let connected = match stream {
            None => SshClient::connect(config, verifier).await,
            Some(stream) => SshClient::connect_stream(stream, config, verifier).await,
        };
        authenticate(connected, &registry, prompter, self.teardown_timeout).await
    }
}

impl fmt::Debug for ChainConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainConnector")
            .field("connect_timeout", &self.connect_timeout)
            .field("teardown_timeout", &self.teardown_timeout)
            .finish_non_exhaustive()
    }
}

/// A chain whose SSH hops are shared by the tunnels it opens: each hop is connected and
/// authenticated once, then every [`ChainSession::open`] is one `direct-tcpip` channel on the
/// last SSH hop (plus the handshakes of proxy hops after it). Hops that closed are connected
/// again on the next open. Cheap to clone; clones share the hops. The hops are disconnected,
/// last first, once the session and every tunnel it opened are gone.
#[derive(Clone)]
pub struct ChainSession(Arc<SessionState>);

struct SessionState {
    connector: ChainConnector,
    hops: Vec<JumpHop>,
    /// Hops up to and including the last SSH hop, the part that stays connected; 0 when the
    /// chain has no SSH hop.
    shared: usize,
    live: Mutex<Option<Arc<ConnectedHops>>>,
    /// Held while the shared hops connect, so concurrent opens wait for one login per hop.
    connecting: tokio::sync::Mutex<()>,
}

impl ChainSession {
    fn new(connector: ChainConnector, hops: Vec<JumpHop>) -> Self {
        let shared = hops
            .iter()
            .rposition(|hop| matches!(hop, JumpHop::Ssh(_)))
            .map_or(0, |last| last + 1);
        Self(Arc::new(SessionState {
            connector,
            hops,
            shared,
            live: Mutex::default(),
            connecting: tokio::sync::Mutex::const_new(()),
        }))
    }

    /// A tunnel to `host:port` through the session's hops, connecting the shared SSH hops
    /// first when they are not up. A chain without SSH hops connects in full for every tunnel.
    /// When the channel cannot be opened because the shared hops closed, or the channel open
    /// timed out (a connection that went silent), the hops are connected anew and the open is
    /// retried once.
    pub async fn open(&self, host: &str, port: u16) -> Result<TunnelStream, ChainError> {
        let state = &*self.0;
        let chain = ProxyChain::new(state.hops.clone(), host, port)?;
        if state.shared == 0 {
            return state.connector.open(&chain).await;
        }
        let mut retry = true;
        loop {
            let hops = self.connected(&chain).await?;
            match state
                .connector
                .open_over(&chain, state.shared, hops.last())
                .await
            {
                Ok(io) => return Ok(state.connector.tunnel(io, hops, &chain)),
                Err(err) if retry && self.lost(&hops, &err) => {
                    tracing::debug!(error = %err, "shared chain hops lost, connecting again");
                    self.discard(&hops);
                    retry = false;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Whether the shared SSH hops are connected and none of them has closed.
    pub fn is_connected(&self) -> bool {
        self.live().is_some()
    }

    /// Pings the connected shared SSH hops in dial order (never connects); the first hop that
    /// does not answer within `timeout` is discarded together with the ones after it, so the
    /// next open connects anew. Tunnels already open keep their hops.
    pub async fn keepalive(&self, timeout: Duration) {
        let Some(hops) = self.live() else { return };
        for client in &hops.clients {
            if let Err(err) = client.ping(timeout).await {
                tracing::debug!(error = %err, "shared chain hop does not answer, discarding");
                self.discard(&hops);
                return;
            }
        }
    }

    /// Stops handing out the shared hops, which disconnect (last first) once no tunnel uses
    /// them; the next open connects anew.
    pub fn release(&self) {
        let stale = self.slot().take();
        drop(stale);
    }

    async fn connected(&self, chain: &ProxyChain) -> Result<Arc<ConnectedHops>, ChainError> {
        if let Some(hops) = self.live() {
            return Ok(hops);
        }
        let _connecting = self.0.connecting.lock().await;
        // Another open may have connected them while this one waited.
        if let Some(hops) = self.live() {
            return Ok(hops);
        }
        let stale = self.slot().take();
        drop(stale);
        let hops = Arc::new(
            self.0
                .connector
                .connect_prefix(chain, self.0.shared)
                .await?,
        );
        *self.slot() = Some(hops.clone());
        Ok(hops)
    }

    fn lost(&self, hops: &ConnectedHops, err: &ChainError) -> bool {
        let timed_out = err.hop_index() == Some(self.0.shared)
            && matches!(
                err.hop_failure(),
                Some(HopFailure::Ssh(SshError::Timeout { .. }))
            );
        timed_out || !hops.is_alive()
    }

    /// Stops handing out `hops`; tunnels already open on them keep them.
    fn discard(&self, hops: &Arc<ConnectedHops>) {
        let stale = {
            let mut live = self.slot();
            match live.as_ref() {
                Some(current) if Arc::ptr_eq(current, hops) => live.take(),
                _ => None,
            }
        };
        drop(stale);
    }

    fn live(&self) -> Option<Arc<ConnectedHops>> {
        self.slot().as_ref().filter(|hops| hops.is_alive()).cloned()
    }

    fn slot(&self) -> MutexGuard<'_, Option<Arc<ConnectedHops>>> {
        self.0.live.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for ChainSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainSession")
            .field("hops", &self.0.hops.len())
            .field("connected", &self.is_connected())
            .finish_non_exhaustive()
    }
}

/// Authenticates a freshly connected client; on failure disconnects it (bounded) so no
/// half-open hop outlives the error.
async fn authenticate(
    connected: Result<SshClient, SshError>,
    registry: &AuthRegistry,
    prompter: Arc<dyn AuthPrompter>,
    teardown_timeout: Duration,
) -> Result<SshClient, HopFailure> {
    let mut client = connected?;
    match client.authenticate(registry, prompter).await {
        Ok(_) => Ok(client),
        Err(err) => {
            close_in_reverse(vec![client], teardown_timeout).await;
            Err(err.into())
        }
    }
}

// ---------------------------------------------------------------------------------------
// Teardown
// ---------------------------------------------------------------------------------------

/// A hop that can be torn down; implemented by [`SshClient`] (and by test doubles).
pub(crate) trait HopTeardown: Send + 'static {
    /// Sends the disconnect.
    fn disconnect_hop(&self) -> BoxFuture<'_, ()>;
    /// Resolves once the hop's connection has fully ended.
    fn hop_closed(&self) -> BoxFuture<'_, ()>;
}

impl HopTeardown for SshClient {
    fn disconnect_hop(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.disconnect().await;
        })
    }

    fn hop_closed(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.closed().await;
        })
    }
}

/// Disconnects `hops` (given in dial order) last-first, waiting up to `timeout` per hop for
/// it to close before moving to the hop beneath it.
pub(crate) async fn close_in_reverse<H: HopTeardown>(mut hops: Vec<H>, timeout: Duration) {
    while let Some(hop) = hops.pop() {
        let closed = async {
            hop.disconnect_hop().await;
            hop.hop_closed().await;
        };
        if tokio::time::timeout(timeout, closed).await.is_err() {
            tracing::debug!(remaining = hops.len(), "chain hop did not close in time");
        }
        drop(hop);
    }
}

/// The connected SSH hops of one chain, in dial order. Dropping it tears them down in
/// reverse order on a background task (tracked as [`Resource::Task`]); without a runtime
/// they are simply dropped last-first.
pub(crate) struct ConnectedHops {
    clients: Vec<SshClient>,
    probe: ResourceProbe,
    teardown_timeout: Duration,
}

impl ConnectedHops {
    fn new(probe: ResourceProbe, teardown_timeout: Duration) -> Self {
        Self {
            clients: Vec::new(),
            probe,
            teardown_timeout,
        }
    }

    fn push(&mut self, client: SshClient) {
        self.clients.push(client);
    }

    fn last(&self) -> Option<&SshClient> {
        self.clients.last()
    }

    pub(crate) fn len(&self) -> usize {
        self.clients.len()
    }

    /// No hop's connection has ended.
    fn is_alive(&self) -> bool {
        !self.clients.iter().any(SshClient::is_closed)
    }

    pub(crate) async fn close(mut self) {
        let clients = std::mem::take(&mut self.clients);
        close_in_reverse(clients, self.teardown_timeout).await;
    }
}

impl Drop for ConnectedHops {
    fn drop(&mut self) {
        let mut clients = std::mem::take(&mut self.clients);
        if clients.is_empty() {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let guard = self.probe.track(Resource::Task);
                let timeout = self.teardown_timeout;
                runtime.spawn(async move {
                    let _guard = guard;
                    close_in_reverse(clients, timeout).await;
                });
            }
            Err(_) => {
                while let Some(client) = clients.pop() {
                    drop(client);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
