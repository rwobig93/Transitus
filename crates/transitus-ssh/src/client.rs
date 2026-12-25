//! Connection setup and session lifecycle: [`SshConnectConfig`] and [`SshClient`].

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use russh::Disconnect;
use russh::client::Handle;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use transitus_core::model::{KeepaliveProfile, KnockSequence, SshSessionConfig};
use transitus_proto::knock::PortKnocker;
use transitus_proto::restriction::Restriction;
use transitus_proto::timeout::pausable_timeout;

pub use crate::handler::{
    ClientHandler, EndCause, InboundChannelKind, InboundChannels, SessionEnd,
};

use crate::agent::{SshAgentClient, SystemAgent};
use crate::auth::{AuthError, AuthNegotiator, AuthRegistry, AuthSession, AuthSuccess};
use crate::error::{ConnectPhase, Refusal, SshError};
use crate::events::{self, NegotiatedAlgorithms, SshEvent};
use crate::forward::ForwardRouter;
use crate::handler::SessionShared;
use crate::profile::WithheldAlgorithms;
use crate::prompt::AuthPrompter;
use crate::pty::{SessionRequest, SshSession};
use crate::resources::{Resource, ResourceGuard, ResourceProbe};
use crate::verifier::{HostKeyContext, HostKeyVerifier};

/// Default bound for TCP connect plus SSH version exchange and key exchange.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Bound for signing in, whatever the connect timeout is. Waits on the user (prompts, signer
/// calls, vault unlock) do not count.
pub const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(20);
/// Default wait for a `keepalive@openssh.com` reply.
pub const DEFAULT_KEEPALIVE_REPLY_TIMEOUT: Duration = Duration::from_secs(15);
/// Default wait for the server to answer a pty/shell/exec channel request.
pub const DEFAULT_CHANNEL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Everything needed to open one SSH connection.
#[derive(Clone)]
pub struct SshConnectConfig {
    pub host: String,
    pub port: u16,
    /// Login name. `SshSessionConfig` has no user field yet, so callers supply it.
    pub username: String,
    /// Bound on TCP connect + SSH handshake (version exchange and key exchange), set per
    /// attempt by the caller. The clock is paused while the [`HostKeyVerifier`] runs, so a TOFU
    /// prompt waiting on the user does not time out the connection; the verifier bounds its own
    /// prompt. Signing in has its own budget ([`SIGN_IN_TIMEOUT`]).
    pub connect_timeout: Duration,
    /// Port knock sent before [`SshClient::connect`] dials; empty sends none. Connections over
    /// an existing stream ([`SshClient::connect_stream`]) never knock.
    pub knock: KnockSequence,
    /// Keepalive profile: `tcp_keepalive` is applied to the socket at connect time;
    /// `protocol_keepalive`/`custom` are driven by the scheduler through
    /// [`SshTransport::keepalive`](crate::transport::SshTransport::keepalive).
    pub keepalive: Option<KeepaliveProfile>,
    pub keepalive_reply_timeout: Duration,
    pub channel_request_timeout: Duration,
    /// Agent forwarding. Off by default; enabling it emits
    /// [`SshWarning::AgentForwardingEnabled`](crate::events::SshWarning::AgentForwardingEnabled)
    /// when the forwarding request is sent.
    pub agent_forwarding: bool,
    /// Why agent forwarding is off, when a setting turned it off; the warning about an agent
    /// channel the server opens anyway names it.
    pub agent_forwarding_off_by: Option<Restriction>,
    /// Agent used to serve forwarded agent channels (defaults to [`SystemAgent::detect`]).
    pub forwarding_agent: Option<Arc<dyn SshAgentClient>>,
    /// Opt-in acceptance of server-initiated channels other than remote port forwards (X11 forwarding X11,
    /// streamlocal). `forwarded-tcpip` channels are accepted only for the forwards of a
    /// [`ForwardManager`](crate::forward::ForwardManager) and never reach this handler.
    pub inbound_channels: Option<Arc<dyn InboundChannels>>,
    /// Algorithm preferences (the algorithm profile fills these from the session's `SshConfigProfile`).
    pub algorithms: russh::Preferred,
    /// What the profile lists that `algorithms` leaves out, so a failed negotiation can name
    /// the setting that kept it out.
    pub withheld: Vec<WithheldAlgorithms>,
    /// Event stream shared by every connection made with this config (clones share it).
    pub events: broadcast::Sender<SshEvent>,
    /// Live-resource counters for teardown tests.
    pub probe: ResourceProbe,
}

impl SshConnectConfig {
    pub fn new(host: impl Into<String>, port: u16, username: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            knock: KnockSequence::default(),
            keepalive: None,
            keepalive_reply_timeout: DEFAULT_KEEPALIVE_REPLY_TIMEOUT,
            channel_request_timeout: DEFAULT_CHANNEL_REQUEST_TIMEOUT,
            agent_forwarding: false,
            agent_forwarding_off_by: None,
            forwarding_agent: None,
            inbound_channels: None,
            algorithms: russh::Preferred::default(),
            withheld: Vec::new(),
            events: events::channel(),
            probe: ResourceProbe::new(),
        }
    }

    pub fn with_knock(mut self, knock: KnockSequence) -> Self {
        self.knock = knock;
        self
    }

    /// Host and port from a saved session; the username is supplied separately (see
    /// [`SshConnectConfig::username`]).
    pub fn from_session(session: &SshSessionConfig, username: impl Into<String>) -> Self {
        Self::new(session.host.clone(), session.dial_port(), username)
    }
}

impl fmt::Debug for SshConnectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConnectConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("connect_timeout", &self.connect_timeout)
            .field("agent_forwarding", &self.agent_forwarding)
            .finish_non_exhaustive()
    }
}

/// One SSH connection: handshake done, optionally authenticated.
///
/// Teardown: [`SshClient::disconnect`] sends `SSH_MSG_DISCONNECT`, which ends russh's session
/// task; that closes every channel reader/writer derived from this client even if callers
/// still hold them, so no russh handle outlives the connection. Dropping the client without
/// disconnecting ends the session once its channels are dropped too.
pub struct SshClient {
    /// Shared with the port forwarding tasks; see [`SshClient::authenticate`].
    handle: Arc<Handle<ClientHandler>>,
    shared: Arc<SessionShared>,
    router: Arc<ForwardRouter>,
    config: SshConnectConfig,
    authenticated: Option<AuthSuccess>,
    _guard: ResourceGuard,
}

impl SshClient {
    /// Opens a TCP connection to `config.host:config.port` and performs the SSH handshake,
    /// all within `config.connect_timeout` (time spent inside the host key verifier - a TOFU
    /// prompt waiting on the user - does not count; see [`SshConnectConfig::connect_timeout`]).
    /// A configured port knock is sent first and does not count either; the connection then
    /// goes to the address that was knocked.
    pub async fn connect(
        config: SshConnectConfig,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> Result<Self, SshError> {
        let knocked = Self::knock(&config).await?;
        let timeout = config.connect_timeout;
        let started = tokio::time::Instant::now();
        let dial = async {
            match knocked {
                Some(address) => TcpStream::connect(SocketAddr::new(address, config.port)).await,
                None => TcpStream::connect((config.host.as_str(), config.port)).await,
            }
        };
        let stream = match tokio::time::timeout(timeout, dial).await {
            Ok(stream) => stream?,
            Err(_) => return Err(timeout_error(&config, ConnectPhase::Tcp, timeout)),
        };
        if let Err(err) = stream.set_nodelay(true) {
            tracing::debug!(error = %err, "could not disable Nagle on ssh socket");
        }
        if let Some(idle) = config.keepalive.as_ref().and_then(|k| k.tcp_keepalive)
            && let Err(err) = transitus_proto::keepalive::apply_tcp_keepalive(&stream, idle)
        {
            tracing::warn!(error = %err, "could not enable TCP keepalive on ssh socket");
        }
        let budget = timeout.saturating_sub(started.elapsed());
        Self::handshake(stream, config, verifier, budget).await
    }

    /// Sends the configured knock; the address every step went to, or `None` without a knock.
    async fn knock(config: &SshConnectConfig) -> Result<Option<IpAddr>, SshError> {
        if config.knock.is_empty() {
            return Ok(None);
        }
        let target = PortKnocker::system()
            .run(&config.host, &config.knock, config.connect_timeout)
            .await
            .map_err(|error| SshError::Knock(error.to_string()))?;
        Ok(Some(target.address))
    }

    /// Performs the SSH handshake over an existing byte stream - the building block for proxy chaining
    /// jump chaining, where hop N+1 runs over hop N's `direct-tcpip` channel. Bounded by
    /// `config.connect_timeout` like [`SshClient::connect`].
    pub async fn connect_stream<S>(
        stream: S,
        config: SshConnectConfig,
        verifier: Arc<dyn HostKeyVerifier>,
    ) -> Result<Self, SshError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let budget = config.connect_timeout;
        Self::handshake(stream, config, verifier, budget).await
    }

    async fn handshake<S>(
        stream: S,
        config: SshConnectConfig,
        verifier: Arc<dyn HostKeyVerifier>,
        budget: Duration,
    ) -> Result<Self, SshError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let forwarding_agent = config.agent_forwarding.then(|| {
            config
                .forwarding_agent
                .clone()
                .unwrap_or_else(|| Arc::new(SystemAgent::detect()))
        });
        // Every inbound channel goes through the forward router: it accepts `forwarded-tcpip`
        // only for active remote forwards and passes the other opt-in kinds on.
        let router = Arc::new(ForwardRouter::new(
            config.inbound_channels.clone(),
            config.probe.clone(),
        ));
        let mut shared = SessionShared::new(
            config.events.clone(),
            config.probe.clone(),
            forwarding_agent,
            Some(router.clone()),
        );
        shared.agent_forwarding_off_by = config.agent_forwarding_off_by;
        let shared = Arc::new(shared);
        let context = HostKeyContext {
            host: config.host.clone(),
            port: config.port,
        };
        // Strict KEX (Terrapin mitigation) is always advertised, whatever the profile says.
        let preferred = verifier
            .prepare_algorithms(
                &context,
                crate::hostkey::ensure_strict_kex(config.algorithms.clone()),
            )
            .await;
        let handler = ClientHandler::new(context, verifier, shared.clone());
        let mut russh_config = russh::client::Config::default();
        russh_config.preferred = preferred;
        // Keepalive is driven by the scheduler through `SshClient::ping`, and idle
        // sessions must not be dropped by russh on its own.
        russh_config.keepalive_interval = None;
        russh_config.inactivity_timeout = None;
        russh_config.nodelay = true;
        let russh_config = Arc::new(russh_config);
        let handshake = russh::client::connect_stream(russh_config, stream, handler);
        let Some(result) = pausable_timeout(budget, shared.subscribe_verifying(), handshake).await
        else {
            return Err(timeout_error(
                &config,
                ConnectPhase::Handshake,
                config.connect_timeout,
            ));
        };
        match result {
            Ok(handle) => {
                let guard = config.probe.track(Resource::Client);
                Ok(Self {
                    handle: Arc::new(handle),
                    shared,
                    router,
                    config,
                    authenticated: None,
                    _guard: guard,
                })
            }
            Err(err) => {
                let take = |slot: &std::sync::Mutex<Option<Refusal>>| {
                    slot.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                };
                let refusals = (take(&shared.kex_refusal), take(&shared.host_key_rejection));
                Err(match refusals {
                    (Some(refusal), _) => SshError::KexRefused(refusal),
                    (None, Some(refusal)) => SshError::HostKeyRejected(refusal),
                    (None, None) if matches!(err, russh::Error::NoCommonAlgo { .. }) => {
                        no_common_algorithm(err, &config.withheld)
                    }
                    (None, None) if EndCause::of(&err).hung_up() => {
                        match shared.server_disconnect().await {
                            Some((code, description)) => SshError::ServerDisconnected {
                                code,
                                description,
                                phase: ConnectPhase::Handshake,
                                banner: shared.last_banner(),
                            },
                            None => SshError::HandshakeClosed(err),
                        }
                    }
                    (None, None) => SshError::Protocol(err),
                })
            }
        }
    }

    /// Runs the registry's auth plan (see [`AuthNegotiator`]) and records the winner.
    ///
    /// Bounded by [`SIGN_IN_TIMEOUT`] ([`SshError::Timeout`]) whatever `config.connect_timeout`
    /// is; the bound does not count the waits on the user: prompts, signer calls and whatever
    /// holds the registry's [`pause`](AuthRegistry::pause).
    ///
    /// Fails with [`SshError::HandleShared`] while a
    /// [`ForwardManager`](crate::forward::ForwardManager) (which shares the connection) is
    /// alive; authenticate before creating one.
    pub async fn authenticate(
        &mut self,
        registry: &AuthRegistry,
        prompter: Arc<dyn AuthPrompter>,
    ) -> Result<AuthSuccess, SshError> {
        let handle = Arc::get_mut(&mut self.handle).ok_or(SshError::HandleShared)?;
        let _ = self.shared.events.send(SshEvent::SigningIn {
            host: self.config.host.clone(),
            port: self.config.port,
            limit: SIGN_IN_TIMEOUT,
        });
        let mut session = AuthSession::new(
            handle,
            self.config.username.clone(),
            self.config.host.clone(),
            self.config.port,
            prompter,
            registry.pause().clone(),
            self.shared.events.clone(),
        );
        let Some(result) = AuthNegotiator::run(registry, &mut session, SIGN_IN_TIMEOUT).await
        else {
            return Err(timeout_error(
                &self.config,
                ConnectPhase::SignIn,
                SIGN_IN_TIMEOUT,
            ));
        };
        let success = match result {
            Ok(success) => success,
            // A server that ends the connection mid sign-in (too many failures, a ban) makes
            // the next call fail with a bare channel error; its disconnect message says why.
            Err(err @ (AuthError::Ssh(_) | AuthError::Disconnected)) => {
                return Err(match self.shared.server_disconnect().await {
                    Some((code, description)) => SshError::ServerDisconnected {
                        code,
                        description,
                        phase: ConnectPhase::SignIn,
                        banner: self.shared.last_banner(),
                    },
                    None => err.into(),
                });
            }
            Err(err) => return Err(err.into()),
        };
        self.authenticated = Some(success.clone());
        Ok(success)
    }

    /// The successful authentication, if any.
    pub fn authenticated(&self) -> Option<&AuthSuccess> {
        self.authenticated.as_ref()
    }

    /// Opens a session channel (PTY + shell/exec per `request`).
    pub async fn open_session(&self, request: &SessionRequest) -> Result<SshSession, SshError> {
        if self.authenticated.is_none() {
            return Err(SshError::NotAuthenticated);
        }
        crate::pty::open_session(
            &self.handle,
            &self.shared,
            request,
            self.config.channel_request_timeout,
        )
        .await
    }

    /// The underlying russh handle, for channel types owned by later items (direct-tcpip for
    /// proxy chaining/port forwarding, SFTP subsystem for the SFTP panel, ...).
    pub fn handle(&self) -> &Handle<ClientHandler> {
        &self.handle
    }

    pub fn config(&self) -> &SshConnectConfig {
        &self.config
    }

    /// A share of the russh handle for tasks that outlive a borrow of the client (port forwarding forwards).
    pub(crate) fn shared_handle(&self) -> Arc<Handle<ClientHandler>> {
        self.handle.clone()
    }

    pub(crate) fn forward_router(&self) -> Arc<ForwardRouter> {
        self.router.clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SshEvent> {
        self.shared.events.subscribe()
    }

    /// Algorithms negotiated by the last key exchange.
    pub fn negotiated(&self) -> Option<NegotiatedAlgorithms> {
        self.shared
            .negotiated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether the russh session task has ended.
    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Waits until the russh session task has ended and returns why.
    pub async fn closed(&self) -> SessionEnd {
        let mut ended = self.shared.subscribe_end();
        loop {
            if let Some(end) = ended.borrow_and_update().clone() {
                return end;
            }
            if ended.changed().await.is_err() {
                return SessionEnd::Failed {
                    cause: EndCause::Other,
                    error: "session state dropped".into(),
                };
            }
        }
    }

    /// Sends `keepalive@openssh.com` (want-reply) and waits up to `timeout` for the answer.
    pub async fn ping(&self, timeout: Duration) -> Result<(), SshError> {
        match tokio::time::timeout(timeout, self.handle.send_ping()).await {
            Err(_) => Err(SshError::Timeout {
                target: format!("{}:{} keepalive", self.config.host, self.config.port),
                timeout,
                phase: None,
            }),
            Ok(Err(err)) => Err(SshError::Protocol(err)),
            // russh resolves the ping as soon as its reply slot is dropped, which also
            // happens when the session dies; only a still-open session counts as a reply.
            Ok(Ok(())) if self.handle.is_closed() => Err(SshError::Closed),
            Ok(Ok(())) => Ok(()),
        }
    }

    /// Sends `SSH_MSG_DISCONNECT` (by application). Idempotent: a closed session is `Ok`.
    pub async fn disconnect(&self) -> Result<(), SshError> {
        match self
            .handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await
        {
            Ok(()) | Err(russh::Error::SendError) => Ok(()),
            Err(err) => Err(SshError::Protocol(err)),
        }
    }

    pub(crate) fn on_session_end(&self, listener: Box<dyn Fn(&SessionEnd) + Send + Sync>) {
        self.shared.on_end(listener);
    }
}

/// A failed negotiation, naming what the server offers that `withheld` kept out of the offer.
fn no_common_algorithm(err: russh::Error, withheld: &[WithheldAlgorithms]) -> SshError {
    let russh::Error::NoCommonAlgo { kind, ours, theirs } = err else {
        return SshError::Protocol(err);
    };
    let kind = kind.into();
    let blocked = withheld
        .iter()
        .filter(|withheld| withheld.kind == kind)
        .find_map(|withheld| withheld.offered_in(&theirs))
        .map(Box::new);
    SshError::NoCommonAlgo {
        kind,
        ours,
        theirs,
        blocked,
    }
}

fn timeout_error(config: &SshConnectConfig, phase: ConnectPhase, after: Duration) -> SshError {
    SshError::Timeout {
        target: format!("{}:{}", config.host, config.port),
        timeout: after,
        phase: Some(phase),
    }
}

impl fmt::Debug for SshClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshClient")
            .field("config", &self.config)
            .field(
                "authenticated",
                &self.authenticated.as_ref().map(|a| a.method),
            )
            .field("closed", &self.is_closed())
            .finish()
    }
}
