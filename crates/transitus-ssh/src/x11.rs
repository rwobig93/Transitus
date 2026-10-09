//! X11 forwarding: `x11-req` on a session, and relaying the `x11` channels the server opens to
//! the local X server.
//!
//! # Trust model
//!
//! Forwarding is **off unless a session asks for it**
//! ([`SessionRequest::with_x11`](crate::pty::SessionRequest::with_x11)) and **untrusted by
//! default** ([`X11ForwardConfig::trusted`] is `false`):
//!
//! - The remote host is only ever given a random fake `MIT-MAGIC-COOKIE-1`. Each forwarded
//!   channel's setup request must carry that fake cookie (compared in full, fail closed); it is
//!   then replaced with the cookie the local server really expects before anything reaches the
//!   server, so the real cookie never leaves this machine. This holds in both trust modes.
//! - Untrusted mode additionally asks the local server for a fresh **untrusted** cookie through
//!   the X SECURITY extension (what `xauth generate ... untrusted` does) and relays with that,
//!   so the remote clients are restricted by the server (no keystroke injection into other
//!   windows, no reading other windows). If the server has no SECURITY extension, untrusted
//!   forwarding is unavailable: the session runs without X11 and an
//!   [`SshWarning::X11ForwardingUnavailable`] explains why. It never silently downgrades.
//! - Trusted mode ([`X11ForwardConfig::confirm_trusted`]) relays with the user's own cookie and
//!   gives the remote host full access to the local X server for as long as the connection
//!   lives. It needs an explicit confirmation flag and emits
//!   [`SshWarning::X11TrustedForwardingEnabled`] whenever it is requested; the UI must show
//!   [`X11ForwardConfig::TRUSTED_WARNING`] before setting the flag. A caller that cannot
//!   decide up front gives the forwarder a [`TrustedPrompt`]
//!   ([`X11Forwarder::with_trusted_prompt`]): it is asked before every `x11-req`, so each
//!   connection and reconnect needs its own allow, and a refusal or timeout means no X11 at all
//!   ([`SshWarning::X11TrustedNotAllowed`]), never untrusted forwarding.
//!
//! # Wiring
//!
//! ```text
//! let forwarder = X11Forwarder::for_process(X11ForwardConfig::default(), &mut config).await;
//! let client = SshClient::connect(config, verifier).await?;
//! ...
//! let session = client.open_session(&SessionRequest::shell(pty).with_x11(&forwarder)).await?;
//! ```
//!
//! Anything that stops forwarding from working (no local server, unreachable server, untrusted
//! mode unsupported, refusal by the remote sshd) is reported as an [`SshWarning`] on the event
//! stream and never fails the session. The forwarder implements [`InboundChannels`], so a
//! caller that also wants remote port forwards (5-5) routes `InboundChannelKind::X11` to it
//! from its own composite handler.
//!
//! # Lifetime and reconnects
//!
//! A forwarder serves one SSH connection at a time. Its state - the local server, the
//! untrusted cookie and the fake cookie - lives in an *arm* that ends when the SSH session ends
//! or [`X11Forwarder::close`] is called: no new channels are accepted, every relayed channel is
//! closed and the SECURITY authorization is revoked. The next `x11-req` (for example after
//! `SshTransport` reconnects with the same config and request) starts a fresh arm: the local
//! server is discovered again and new cookies are minted. Relays hold [`Resource::Task`] and
//! [`Resource::Channel`] guards, so the leak probe returns to zero.
//!
//! No cookie and no X11 traffic is ever logged or placed in an error message.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use russh::client::Msg;
use russh::{Channel, ChannelMsg};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, broadcast, watch};
use transitus_core::model::{X11Mode, X11Settings};
use zeroize::Zeroizing;

pub mod display;
mod error;
pub mod proto;

pub use display::{LocalX11Server, X11Endpoint, X11Environment};
pub use error::X11Error;
pub use proto::{SetupParse, SetupRequest, parse_setup_request};

use crate::client::SshConnectConfig;
use crate::error::SshError;
use crate::events::{SshEvent, SshWarning};
use crate::handler::{InboundChannelKind, InboundChannels, SessionShared};
use crate::prompt::{AuthPrompter, TrustedX11Request};
use crate::pty::wait_reply;
use crate::resources::{Resource, ResourceGuard, ResourceProbe};

use self::display::BoxedXStream;
use self::proto::{COOKIE_LEN, MIT_MAGIC_COOKIE};

/// Most X11 channels relayed at once; further channels are rejected.
pub const MAX_RELAYED_CHANNELS: usize = 64;
/// How long a forwarded X client has to send its connection setup.
pub const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on the local X server handshake and SECURITY exchange.
const LOCAL_SETUP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the user has to answer the trusted forwarding question; no answer refuses.
pub const TRUSTED_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);
/// Bound on the revoke write at teardown.
const REVOKE_TIMEOUT: Duration = Duration::from_secs(2);
/// How long [`X11Forwarder::close`] waits for relays to end.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How to forward X11 for one connection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct X11ForwardConfig {
    /// Trusted forwarding (`ssh -Y`). Ignored unless [`X11ForwardConfig::trusted_confirmed`]
    /// is also set; see [`X11ForwardConfig::confirm_trusted`].
    pub trusted: bool,
    /// The user confirmed the trusted-mode warning. Trusted forwarding without this is
    /// unavailable.
    pub trusted_confirmed: bool,
    /// Screen number sent in `x11-req` (the remote `DISPLAY`'s `.N`).
    pub screen: u32,
    /// Local X server address from settings, in `DISPLAY` syntax (`localhost:0`) or
    /// `tcp:HOST:PORT`. Required on Windows (VcXsrv, X410); on Linux it overrides `DISPLAY`.
    pub display_override: Option<String>,
}

impl X11ForwardConfig {
    /// What the UI must show before the user confirms trusted forwarding.
    pub const TRUSTED_WARNING: &'static str = "Trusted X11 forwarding gives the remote host full access to your local X server for as long as the connection is open: it can read your screen, capture keystrokes and control other windows.";

    /// Selects trusted forwarding after the user confirmed [`Self::TRUSTED_WARNING`].
    pub fn confirm_trusted(mut self) -> Self {
        self.trusted = true;
        self.trusted_confirmed = true;
        self
    }

    /// The engine config for a session's stored choice, `None` when X11 is off. A trusted
    /// choice is returned unconfirmed and stays unavailable until
    /// [`confirm_trusted`](Self::confirm_trusted) is called for this connection.
    pub fn from_settings(settings: &X11Settings) -> Option<Self> {
        (settings.mode != X11Mode::Off).then(|| Self {
            trusted: settings.mode == X11Mode::Trusted,
            trusted_confirmed: false,
            screen: settings.screen,
            display_override: settings.display_override.clone(),
        })
    }

    fn trusted_mode(&self) -> bool {
        self.trusted && self.trusted_confirmed
    }
}

/// Where the local server comes from.
enum Source {
    /// Discovered (again on every arm) from `config.display_override` and this environment.
    Environment(X11Environment),
    /// A caller-supplied server.
    Fixed(LocalX11Server),
}

struct Ready {
    endpoint: X11Endpoint,
    /// The cookie relayed connections authenticate with: the SECURITY-generated untrusted
    /// cookie, or (trusted mode) the user's own, if the server needs one.
    relay_cookie: Option<Zeroizing<Vec<u8>>>,
    authorization: Mutex<Option<Authorization>>,
}

/// The SECURITY authorization and the connection that created it (used to revoke it).
struct Authorization {
    stream: BoxedXStream,
    major_opcode: u8,
    id: u32,
}

/// The state of forwarding for one SSH connection; replaced when that connection ends.
struct Arm {
    state: Result<Ready, X11Error>,
    /// The cookie the remote host is given; never the server's.
    fake_cookie: Zeroizing<[u8; COOKIE_LEN]>,
    /// Relays use the user's own cookie (confirmed trusted mode).
    trusted: bool,
    /// A session asked the server for X11 on this arm.
    requested: AtomicBool,
    closed: watch::Sender<bool>,
    active: AtomicUsize,
    probe: ResourceProbe,
    events: broadcast::Sender<SshEvent>,
}

impl Arm {
    fn ready(&self) -> Option<&Ready> {
        self.state.as_ref().ok()
    }

    fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    fn warn(&self, warning: SshWarning) {
        let _ = self.events.send(SshEvent::Warning(warning));
    }

    fn stop(&self) {
        self.requested.store(false, Ordering::SeqCst);
        self.closed.send_replace(true);
    }

    async fn revoke(&self) {
        let Some(ready) = self.ready() else { return };
        let Some(mut authorization) = ready.authorization.lock().await.take() else {
            return;
        };
        let revoke = proto::revoke_authorization(
            &mut authorization.stream,
            authorization.major_opcode,
            authorization.id,
        );
        let _ = tokio::time::timeout(REVOKE_TIMEOUT, revoke).await;
        let _ = authorization.stream.shutdown().await;
    }

    fn stop_in_background(self: &Arc<Self>) {
        self.stop();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let arm = self.clone();
            let guard = arm.probe.track(Resource::Task);
            runtime.spawn(async move {
                let _guard = guard;
                arm.revoke().await;
            });
        }
    }

    /// Checks the setup request of a forwarded channel against the fake cookie.
    fn authenticate(&self, setup: &SetupRequest) -> Result<(), X11Error> {
        if setup.auth_name == MIT_MAGIC_COOKIE
            && proto::cookies_match(&self.fake_cookie[..], &setup.auth_data)
        {
            Ok(())
        } else {
            Err(X11Error::BadCookie)
        }
    }

    fn accepts_channels(&self) -> bool {
        self.ready().is_some()
            && self.requested.load(Ordering::SeqCst)
            && !self.is_closed()
            && self.active.load(Ordering::SeqCst) < MAX_RELAYED_CHANNELS
    }
}

/// Asks the user before every trusted `x11-req` of a forwarder whose config is trusted but
/// unconfirmed; see [`X11Forwarder::with_trusted_prompt`].
#[derive(Clone)]
pub struct TrustedPrompt {
    prompter: Arc<dyn AuthPrompter>,
    request: TrustedX11Request,
    timeout: Duration,
}

impl TrustedPrompt {
    /// Asks `prompter` about the destination `host:port`, giving up (and refusing) after
    /// [`TRUSTED_PROMPT_TIMEOUT`].
    pub fn new(prompter: Arc<dyn AuthPrompter>, host: impl Into<String>, port: u16) -> Self {
        Self {
            prompter,
            request: TrustedX11Request {
                host: host.into(),
                port,
                warning: X11ForwardConfig::TRUSTED_WARNING,
            },
            timeout: TRUSTED_PROMPT_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// `true` only when the user allowed trusted forwarding in time.
    async fn allowed(&self) -> bool {
        tokio::time::timeout(
            self.timeout,
            self.prompter.confirm_trusted_x11(&self.request),
        )
        .await
        .unwrap_or(false)
    }
}

/// Everything needed to build an [`Arm`], kept so a reconnect can build the next one.
struct Plan {
    config: X11ForwardConfig,
    source: Source,
    probe: ResourceProbe,
    events: broadcast::Sender<SshEvent>,
}

impl Plan {
    fn new(config: X11ForwardConfig, source: Source, connect: &SshConnectConfig) -> Self {
        Self {
            config,
            source,
            probe: connect.probe.clone(),
            events: connect.events.clone(),
        }
    }

    /// The config an arm is built from: `confirmed` is the user's allow for this connection.
    fn config_for(&self, confirmed: bool) -> X11ForwardConfig {
        if confirmed {
            self.config.clone().confirm_trusted()
        } else {
            self.config.clone()
        }
    }

    /// An arm that never accepts a channel, so the first `x11-req` builds a real one.
    fn idle_arm(&self) -> Arm {
        Arm {
            state: Err(X11Error::Closed),
            fake_cookie: Zeroizing::new([0u8; COOKIE_LEN]),
            trusted: self.config.trusted_mode(),
            requested: AtomicBool::new(false),
            closed: watch::channel(true).0,
            active: AtomicUsize::new(0),
            probe: self.probe.clone(),
            events: self.events.clone(),
        }
    }

    /// Builds a fresh arm: resolves and checks the local server and, for untrusted mode,
    /// obtains the untrusted cookie. A problem is kept as the arm's state.
    async fn build_arm(&self, confirmed: bool) -> Arm {
        let config = self.config_for(confirmed);
        let mut fake_cookie = Zeroizing::new([0u8; COOKIE_LEN]);
        let state = match getrandom::fill(&mut fake_cookie[..]) {
            Err(_) => Err(X11Error::Random),
            Ok(()) => self.prepare(&config).await,
        };
        Arm {
            state,
            fake_cookie,
            trusted: config.trusted_mode(),
            requested: AtomicBool::new(false),
            closed: watch::channel(false).0,
            active: AtomicUsize::new(0),
            probe: self.probe.clone(),
            events: self.events.clone(),
        }
    }

    async fn prepare(&self, config: &X11ForwardConfig) -> Result<Ready, X11Error> {
        if config.trusted && !config.trusted_confirmed {
            return Err(X11Error::TrustedNotConfirmed);
        }
        let server = match &self.source {
            Source::Fixed(server) => server.clone(),
            Source::Environment(environment) => {
                LocalX11Server::discover(config.display_override.as_deref(), environment).await?
            }
        };
        let mut stream = server.endpoint.connect_bounded().await?;
        let cookie = server.cookie.as_deref().map(Vec::as_slice);
        let setup = async {
            proto::connect_setup(&mut stream, cookie).await?;
            if config.trusted_mode() {
                Ok::<_, X11Error>(None)
            } else {
                proto::generate_untrusted_authorization(&mut stream)
                    .await
                    .map(Some)
            }
        };
        let generated = tokio::time::timeout(LOCAL_SETUP_TIMEOUT, setup)
            .await
            .map_err(|_| X11Error::LocalProtocol("timed out".into()))??;
        Ok(match generated {
            // Trusted: the probe connection is done; relays use the user's own cookie.
            None => Ready {
                endpoint: server.endpoint,
                relay_cookie: server.cookie,
                authorization: Mutex::new(None),
            },
            Some(generated) => Ready {
                endpoint: server.endpoint,
                relay_cookie: Some(generated.cookie),
                authorization: Mutex::new(Some(Authorization {
                    stream,
                    major_opcode: generated.major_opcode,
                    id: generated.id,
                })),
            },
        })
    }
}

struct Inner {
    plan: Plan,
    arm: StdMutex<Arc<Arm>>,
    /// Serializes replacing the arm.
    rearm: Mutex<()>,
    /// Asked before every `x11-req` of a trusted, unconfirmed config.
    prompt: OnceLock<TrustedPrompt>,
}

impl Inner {
    fn current(&self) -> Arc<Arm> {
        self.arm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The arm a new `x11-req` belongs to: the current one while it is live, otherwise a
    /// fresh one (the previous connection ended, or setup failed and may work now). `confirmed`
    /// is the user's allow for trusted forwarding on this connection.
    async fn arm_for_request(&self, confirmed: bool) -> Arc<Arm> {
        let _serial = self.rearm.lock().await;
        let current = self.current();
        if current.ready().is_some() && !current.is_closed() {
            return current;
        }
        let fresh = Arc::new(self.plan.build_arm(confirmed).await);
        *self
            .arm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fresh.clone();
        fresh
    }
}

/// X11 forwarding for an SSH connection (and, through reconnects, its successors). Cheap to
/// clone; clones share state.
#[derive(Clone)]
pub struct X11Forwarder {
    inner: Arc<Inner>,
}

impl X11Forwarder {
    /// Discovers the local server from the process environment, prepares forwarding and
    /// installs the forwarder as `connect`'s inbound channel handler.
    pub async fn for_process(config: X11ForwardConfig, connect: &mut SshConnectConfig) -> Self {
        let forwarder = Self::new(config, X11Environment::from_process(), connect).await;
        forwarder.attach(connect);
        forwarder
    }

    /// Prepares forwarding to the server found through `environment` (and
    /// `config.display_override`): resolves it, connects once to prove it is reachable and,
    /// for untrusted mode, obtains the untrusted cookie. Never fails - a problem is kept as
    /// [`X11Forwarder::availability`] and surfaced as a warning when a session requests X11.
    pub async fn new(
        config: X11ForwardConfig,
        environment: X11Environment,
        connect: &SshConnectConfig,
    ) -> Self {
        Self::build(config, Source::Environment(environment), connect).await
    }

    /// Like [`X11Forwarder::new`] for an already known local server (tests, callers with their
    /// own settings).
    pub async fn with_server(
        config: X11ForwardConfig,
        server: LocalX11Server,
        connect: &SshConnectConfig,
    ) -> Self {
        Self::build(config, Source::Fixed(server), connect).await
    }

    /// Like [`X11Forwarder::new`] without the up-front check, for callers that cannot wait: the
    /// local server is resolved and contacted when a session first requests X11, and a problem
    /// is reported then as a warning. Until that request [`availability`](Self::availability)
    /// reports [`X11Error::Closed`].
    pub fn deferred(
        config: X11ForwardConfig,
        environment: X11Environment,
        connect: &SshConnectConfig,
    ) -> Self {
        let plan = Plan::new(config, Source::Environment(environment), connect);
        let idle = Arc::new(plan.idle_arm());
        Self::with_arm(plan, idle)
    }

    async fn build(config: X11ForwardConfig, source: Source, connect: &SshConnectConfig) -> Self {
        let plan = Plan::new(config, source, connect);
        let first = Arc::new(plan.build_arm(false).await);
        Self::with_arm(plan, first)
    }

    fn with_arm(plan: Plan, first: Arc<Arm>) -> Self {
        Self {
            inner: Arc::new(Inner {
                plan,
                arm: StdMutex::new(first),
                rearm: Mutex::new(()),
                prompt: OnceLock::new(),
            }),
        }
    }

    /// Makes `connect` route server-opened X11 channels to this forwarder (and reject every
    /// other server-initiated channel, as before).
    pub fn attach(&self, connect: &mut SshConnectConfig) {
        connect.inbound_channels = Some(Arc::new(self.clone()));
    }

    /// `Ok` when forwarding can work right now, else the reason it cannot.
    pub fn availability(&self) -> Result<(), X11Error> {
        self.inner
            .current()
            .state
            .as_ref()
            .map(|_| ())
            .map_err(Clone::clone)
    }

    /// Whether this forwarder relays with the user's own cookie (confirmed trusted mode).
    pub fn is_trusted(&self) -> bool {
        self.inner.current().trusted
    }

    /// Makes a trusted, unconfirmed config ask `prompt` before every `x11-req` instead of being
    /// unavailable: only an explicit allow enables trusted forwarding for that connection
    /// (nothing is remembered, a reconnect asks again); a refusal or timeout runs the session
    /// without X11 and emits [`SshWarning::X11TrustedNotAllowed`]. Has no effect once set, or on
    /// a config that is not trusted.
    pub fn with_trusted_prompt(self, prompt: TrustedPrompt) -> Self {
        let _ = self.inner.prompt.set(prompt);
        self
    }

    /// The prompt to run for the next request, when the config is trusted but unconfirmed.
    fn pending_prompt(&self) -> Option<&TrustedPrompt> {
        let config = &self.inner.plan.config;
        let prompt = self.inner.prompt.get()?;
        (config.trusted && !config.trusted_confirmed).then_some(prompt)
    }

    /// The local server channels are relayed to, if one was found.
    pub fn endpoint(&self) -> Option<X11Endpoint> {
        self.inner
            .current()
            .ready()
            .map(|ready| ready.endpoint.clone())
    }

    /// X11 channels currently being relayed.
    pub fn active_channels(&self) -> usize {
        self.inner.current().active.load(Ordering::SeqCst)
    }

    /// Stops accepting channels, closes every relayed channel, revokes the untrusted cookie
    /// and waits (bounded) for the relays to end. Idempotent. A later `x11-req` starts afresh.
    pub async fn close(&self) {
        let arm = self.inner.current();
        arm.stop();
        arm.revoke().await;
        let drained = async {
            while arm.active.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let _ = tokio::time::timeout(DRAIN_TIMEOUT, drained).await;
    }

    /// Sends `x11-req` on a session channel, before its shell/exec. Called by
    /// [`crate::pty::open_session`] for requests built with
    /// [`SessionRequest::with_x11`](crate::pty::SessionRequest::with_x11). Problems become
    /// warnings; only a broken channel is an error.
    pub(crate) async fn request_forwarding(
        &self,
        channel: &mut Channel<Msg>,
        session: &SessionShared,
        timeout: Duration,
        pending: &mut VecDeque<ChannelMsg>,
    ) -> Result<(), SshError> {
        // Before the local server is contacted or anything is sent: no answer means no X11.
        let confirmed = match self.pending_prompt() {
            None => false,
            Some(prompt) if prompt.allowed().await => true,
            Some(_) => {
                tracing::warn!("trusted X11 forwarding was not allowed for this session");
                let _ = self
                    .inner
                    .plan
                    .events
                    .send(SshEvent::Warning(SshWarning::X11TrustedNotAllowed));
                return Ok(());
            }
        };
        let arm = self.inner.arm_for_request(confirmed).await;
        if let Err(err) = &arm.state {
            tracing::warn!(reason = %err, "X11 forwarding unavailable");
            arm.warn(SshWarning::X11ForwardingUnavailable(err.to_string()));
            return Ok(());
        }
        if arm.trusted {
            tracing::warn!("trusted X11 forwarding requested for this session");
            arm.warn(SshWarning::X11TrustedForwardingEnabled);
        }
        // Set before asking: a server may open its first channel right behind the reply.
        arm.requested.store(true, Ordering::SeqCst);
        let sent = channel
            .request_x11(
                true,
                false,
                String::from_utf8_lossy(MIT_MAGIC_COOKIE),
                hex(&arm.fake_cookie[..]),
                self.inner.plan.config.screen,
            )
            .await;
        let reply = match sent {
            Ok(()) => wait_reply(channel, "x11-req", timeout, pending).await,
            Err(err) => Err(SshError::Protocol(err)),
        };
        match reply {
            Ok(()) => {
                let ending = arm.clone();
                session.on_end(Box::new(move |_| ending.stop_in_background()));
                Ok(())
            }
            Err(SshError::ChannelRequestRefused(_)) => {
                arm.requested.store(false, Ordering::SeqCst);
                arm.warn(SshWarning::X11ForwardingRefused);
                Ok(())
            }
            Err(err) => {
                arm.requested.store(false, Ordering::SeqCst);
                Err(err)
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

impl InboundChannels for X11Forwarder {
    fn should_accept(&self, kind: &InboundChannelKind) -> bool {
        matches!(kind, InboundChannelKind::X11 { .. }) && self.inner.current().accepts_channels()
    }

    fn accepted(&self, kind: InboundChannelKind, channel: Channel<Msg>) {
        if !matches!(kind, InboundChannelKind::X11 { .. }) {
            return;
        }
        let arm = self.inner.current();
        let guard = RelayGuard::new(&arm);
        tokio::spawn(async move {
            let _guard = guard;
            relay(&arm, channel).await;
        });
    }
}

/// Counts one relayed channel in [`Arm::active`] and in the leak probe until dropped.
struct RelayGuard {
    arm: Arc<Arm>,
    _task: ResourceGuard,
    _channel: ResourceGuard,
}

impl RelayGuard {
    fn new(arm: &Arc<Arm>) -> Self {
        arm.active.fetch_add(1, Ordering::SeqCst);
        Self {
            _task: arm.probe.track(Resource::Task),
            _channel: arm.probe.track(Resource::Channel),
            arm: arm.clone(),
        }
    }
}

impl Drop for RelayGuard {
    fn drop(&mut self) {
        self.arm.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Relays one forwarded channel until either side ends or the arm closes. Dropping the
/// channel stream closes the channel.
async fn relay(arm: &Arm, channel: Channel<Msg>) {
    let mut stream = channel.into_stream();
    let mut closed = arm.closed.subscribe();
    tokio::select! {
        result = serve(arm, &mut stream) => match result {
            Ok(()) => {}
            Err(RelayError::Rejected(err)) => {
                tracing::warn!(reason = %err, "rejected a forwarded X11 connection");
                arm.warn(SshWarning::X11ChannelRejected(err.to_string()));
            }
            Err(RelayError::Io(err)) => {
                tracing::debug!(error = %err, "X11 relay ended with an I/O error");
            }
        },
        _ = closed.wait_for(|closed| *closed) => {}
    }
}

enum RelayError {
    Rejected(X11Error),
    Io(std::io::Error),
}

impl From<X11Error> for RelayError {
    fn from(err: X11Error) -> Self {
        Self::Rejected(err)
    }
}

impl From<std::io::Error> for RelayError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Authenticates the remote client's setup, connects to the local server and relays.
async fn serve<R>(arm: &Arm, remote: &mut R) -> Result<(), RelayError>
where
    R: AsyncRead + AsyncWrite + Unpin,
{
    let ready = arm.ready().ok_or(X11Error::Closed)?;
    let setup = tokio::time::timeout(SETUP_TIMEOUT, proto::read_setup_request(remote))
        .await
        .map_err(|_| X11Error::MalformedSetup("timed out waiting for the connection setup"))??;
    arm.authenticate(&setup)?;
    let mut local = ready.endpoint.connect_bounded().await?;
    let cookie = ready.relay_cookie.as_deref().map(Vec::as_slice);
    local.write_all(&setup.rewrite(cookie)).await?;
    tokio::io::copy_bidirectional(remote, &mut local).await?;
    Ok(())
}

impl PartialEq for X11Forwarder {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Eq for X11Forwarder {}

impl fmt::Debug for X11Forwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X11Forwarder")
            .field("trusted", &self.is_trusted())
            .field("screen", &self.inner.plan.config.screen)
            .field("available", &self.availability().is_ok())
            .field("active_channels", &self.active_channels())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_settings_convert_without_confirming_trusted_mode() {
        let mut settings = X11Settings::default();
        assert_eq!(X11ForwardConfig::from_settings(&settings), None);

        settings.mode = X11Mode::Untrusted;
        settings.screen = 2;
        settings.display_override = Some("localhost:0".into());
        let untrusted = X11ForwardConfig::from_settings(&settings).expect("on");
        assert!(!untrusted.trusted && !untrusted.trusted_mode());
        assert_eq!(untrusted.screen, 2);
        assert_eq!(untrusted.display_override.as_deref(), Some("localhost:0"));

        settings.mode = X11Mode::Trusted;
        let trusted = X11ForwardConfig::from_settings(&settings).expect("on");
        assert!(trusted.trusted && !trusted.trusted_confirmed);
        assert!(
            !trusted.trusted_mode(),
            "storing the choice confirms nothing"
        );
        assert!(trusted.confirm_trusted().trusted_mode());
    }

    #[test]
    fn config_defaults_to_untrusted_and_unconfirmed() {
        let config = X11ForwardConfig::default();
        assert!(!config.trusted && !config.trusted_confirmed);
        assert_eq!(config.screen, 0);
        assert!(config.display_override.is_none());
        assert!(!config.trusted_mode());
    }

    #[test]
    fn trusted_needs_both_the_flag_and_the_confirmation() {
        let config = X11ForwardConfig::default().confirm_trusted();
        assert!(config.trusted && config.trusted_confirmed && config.trusted_mode());
        assert!(X11ForwardConfig::TRUSTED_WARNING.contains("full access"));
        let unconfirmed = X11ForwardConfig {
            trusted: true,
            ..X11ForwardConfig::default()
        };
        assert!(!unconfirmed.trusted_mode());
    }

    #[test]
    fn hex_is_lowercase_and_fixed_width() {
        assert_eq!(hex(&[0, 1, 0xab, 0xff]), "0001abff");
    }

    #[test]
    fn errors_never_mention_cookie_bytes() {
        for err in [
            X11Error::BadCookie,
            X11Error::UntrustedUnsupported,
            X11Error::TrustedNotConfirmed,
        ] {
            assert!(!err.to_string().contains("MIT-MAGIC"));
        }
    }
}
