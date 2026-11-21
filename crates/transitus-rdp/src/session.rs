//! [`RdpSession`]: one RDP session on its own task, driving IronRDP's connector and active
//! stage and writing the desktop into the display's [`SharedFramebuffer`].
//!
//! # Lifecycle
//!
//! The same states as every other transport (`transitus_proto::transport::TransportState`,
//! reported as [`RdpEvent::State`]): `Connecting`, `Connected`, then either `Closed` (the user
//! disconnected or the server ended the session) or, after a lost link, `Reconnecting` with
//! backoff ([`Reconnector`]) until connected again or `Failed`. Only a connection that drew the
//! desktop counts as established, so a link lost before that (a server dropping a refused
//! sign-in) is `Failed` at once; a server refusing the account (`ServerSetErrorInfo`, see
//! [`RdpError::denial_from_reason`]) ends as `Failed(Auth)`, never retried, and so does an RD
//! Gateway refusing the gateway account. An untrusted server (or RD Gateway) certificate stops
//! the attempt and goes to the [`TrustPrompter`]; only an explicit acceptance retries, decided
//! on the trust of that certificate's role. A session spawned with a [`RetryRefresh`]
//! ([`RdpSession::spawn_refreshing`]) asks it after each backoff where the reconnect goes; a
//! stop ends the session as `Failed(Connect)` with the hook's reason, without another attempt.
//! Dropping the [`RdpSession`] cancels everything.
//!
//! # Connection sequence
//!
//! Dial ([`Dialer`], possibly through an RD Gateway, see [`crate::gateway`]) -> X.224
//! negotiation (NLA offers CredSSP only) -> TLS with our verification (`tls`) -> CredSSP (NTLM,
//! or Kerberos when a KDC is found) -> capabilities and channel join (minus the channels an RD
//! Gateway turned off) -> active stage. The desktop arrives as bitmap updates (RemoteFX, planar,
//! interleaved RLE, uncompressed; decoded by `ironrdp-session`), pointer shapes and
//! Deactivate-Reactivate sequences (resolution changes).
//!
//! # Server redirection
//!
//! A load-balanced deployment (an RD Connection Broker) redirects the client with a Server
//! Redirection PDU, during the connect or in the middle of a session. The client connects again
//! to the target through the same route ([`Dialer::redirected`]), with the routing token,
//! session and redirected account the PDU names (`redirect`), and checks the target's
//! certificate like any server's before the account reaches it ([`RdpEvent::Redirecting`]
//! announces each hop). At most 3 redirects are followed in a row; a mid-session redirect
//! reconnects at once and costs no reconnect attempt, and a lost link later reconnects to the
//! saved server.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::credssp::KerberosConfig;
use ironrdp_connector::{
    ClientConnector, ConnectionOutcome, ConnectionResult, ConnectorResult, Sequence, ServerName,
    Written,
};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::pointer::DecodedPointer;
use ironrdp_pdu::Action;
use ironrdp_pdu::geometry::{InclusiveRectangle, Rectangle as _};
use ironrdp_pdu::nego::ResponseFlags;
use ironrdp_pdu::rdp::headers::{
    ShareControlHeader, ShareControlPdu, ShareDataHeader, ShareDataPdu,
};
use ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite as _, TokioFramed, split_tokio_framed};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transitus_core::model::RdpSecurity;
use transitus_display::{
    CursorImage, DesktopSurfaces, DisplayRequest, Rect, RemoteInputEvent, TARGET_FRAME_RATE,
};
use transitus_proto::attempts::ConnectAttempts;
use transitus_proto::transport::{ErrorKind, TransportState};

use crate::channels::webauthn::{self, OperationKind, WebAuthnHub, WebAuthnOutput};
use crate::channels::{Channels, ClipboardCommand, ClipboardFailure};
use crate::config::{RdpConfig, Target};
use crate::credssp::run_credssp;
use crate::display::{DesktopLayout, ResizeNegotiator};
use crate::error::{RdpError, RdpFailure};
use crate::gateway::GatewayLimits;
use crate::graphics::{GraphicsOffer, H264Unavailable};
use crate::input::InputEncoder;
use crate::kdc::KdcClient;
use crate::multimonitor::{self, MultiMonitor};
use crate::negotiation;
use crate::pins::Fingerprint;
use crate::reconnect::{Next, Reconnector, Refreshed, RetryRefresh, RetryTarget};
use crate::redirect::{RedirectChain, RedirectHop};
use crate::stream::{Dialer, RdpStream};
use crate::tls::{
    CertificateRole, CertificateTrust, RDP_PROMPT_TIMEOUT, TrustPrompter, public_key,
};

/// Queued input and display requests; input beyond this is dropped (never blocks the UI).
const COMMAND_CAPACITY: usize = 512;
/// Events waiting for the UI.
const EVENT_CAPACITY: usize = 256;
/// How long a user disconnect waits for the server to acknowledge the shutdown request.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
/// Bound on one connect: dial, TLS, CredSSP and capabilities up to the active stage. Time the
/// certificate question waits on the user does not count.
pub const RDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// What the session reports to its owner.
#[derive(Clone, Debug)]
pub enum RdpEvent {
    State(TransportState),
    /// The reason for the state change that follows or preceded it (a failed attempt, a lost
    /// connection, the server's disconnect reason).
    Error(RdpFailure),
    /// The I/O error of kind `io` behind the [`RdpEvent::Error`] that follows, and the `host:port`
    /// it failed at when that is known.
    ErrorSource {
        io: std::io::ErrorKind,
        at: Option<String>,
    },
    Connected(ConnectionInfo),
    /// The desktop size, and the desktop scale in effect (for the display's cursor and
    /// scaling; see `display`). The framebuffer has this size already.
    Desktop {
        width: u32,
        height: u32,
        scale: f32,
    },
    /// A new pointer shape; `None` is the default pointer.
    Cursor(Option<CursorImage>),
    /// The framebuffer changed (at most [`TARGET_FRAME_RATE`] per second).
    Frame,
    /// A first-connect attempt starts: number `attempt` of `of`, each bounded by the
    /// per-attempt timeout. The failure that ended the attempt before arrives as
    /// [`RdpEvent::Error`] ahead of the pause.
    ConnectAttempt {
        attempt: u32,
        of: u32,
    },
    /// Connect attempt `failed` of `of` ended in `reason`; the next starts after `delay`.
    ConnectRetrying {
        failed: u32,
        of: u32,
        delay: Duration,
        reason: RdpFailure,
    },
    Reconnecting {
        attempt: u32,
        max_attempts: u32,
        delay: Duration,
    },
    /// The server redirected the connection to `endpoint` (`host:port`); the connection that
    /// follows is to that server.
    Redirecting {
        endpoint: String,
    },
    /// The server's clipboard holds text the session may bring home
    /// ([`RdpSession::request_clipboard`]); only sent when that direction is on.
    ClipboardOffered,
    /// The RD Gateway refused the gateway account or its policies refused the connection: the
    /// failure that follows (an authentication failure) needs the gateway account, not the
    /// server's.
    GatewaySignInRefused,
    /// A WebAuthn ceremony of the server for the website `rp_id` started (it waits for the
    /// Allow question or the authenticator) until [`RdpEvent::WebAuthnFinished`].
    WebAuthnRequested {
        rp_id: String,
        kind: OperationKind,
    },
    /// The WebAuthn ceremony ended (answered, refused, cancelled or lost with the connection).
    WebAuthnFinished,
    /// The server sends WebAuthn requests this client cannot answer (on Windows: hash-only
    /// requests while webauthn.dll's channel plugin cannot load). Sent once per session.
    WebAuthnUnsupported,
}

/// What a connection negotiated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub security: RdpSecurity,
    pub certificate: Fingerprint,
    /// The server actually connected to (`host:port`): the saved one, or a redirect target.
    pub endpoint: String,
    /// What the RD Gateway the connection goes through turned off; `None` without a gateway.
    pub gateway_limits: Option<GatewayLimits>,
    /// Why the session asked for H.264 but this connection draws without the graphics
    /// pipeline; `None` when it uses it or did not ask.
    pub h264_unavailable: Option<H264Unavailable>,
}

/// Everything a session needs besides its [`RdpConfig`].
#[derive(Clone)]
pub struct SessionEnv {
    pub dialer: Dialer,
    pub trust: Arc<CertificateTrust>,
    /// The RD Gateway certificates, when the dialer goes through a gateway ([`crate::gateway`]).
    pub gateway_trust: Option<Arc<CertificateTrust>>,
    pub prompter: Arc<dyn TrustPrompter>,
    /// The bound on one connect, the attempts of a first connect and the reconnect tries.
    pub connect: ConnectAttempts,
    /// Desktop scale override in percent (see `display`).
    pub scale_override: Option<u32>,
}

enum Command {
    Input(Vec<RemoteInputEvent>),
    Display(DisplayRequest),
    Clipboard(ClipboardCommand),
}

/// Sends input to a session without owning it. Clones reach the same session.
#[derive(Clone, Debug)]
pub struct RdpInput {
    commands: mpsc::Sender<Command>,
}

impl RdpInput {
    /// A handle to nothing, and what it was sent: for tests of code that types into a session.
    pub fn detached() -> (Self, InputProbe) {
        let (commands, received) = mpsc::channel(COMMAND_CAPACITY);
        (Self { commands }, InputProbe(received))
    }

    /// Queues `events`; false when the queue is full or the session ended.
    pub fn send(&self, events: Vec<RemoteInputEvent>) -> bool {
        self.commands.try_send(Command::Input(events)).is_ok()
    }
}

impl PartialEq for RdpInput {
    fn eq(&self, other: &Self) -> bool {
        self.commands.same_channel(&other.commands)
    }
}

impl Eq for RdpInput {}

/// What a [`RdpInput::detached`] handle was sent.
pub struct InputProbe(mpsc::Receiver<Command>);

impl InputProbe {
    /// The events of every send so far, in order.
    pub fn sent(&mut self) -> Vec<Vec<RemoteInputEvent>> {
        let mut sent = Vec::new();
        while let Ok(command) = self.0.try_recv() {
            if let Command::Input(events) = command {
                sent.push(events);
            }
        }
        sent
    }
}

/// A running RDP session. See the module docs.
///
/// Each session runs on its own thread with a single-threaded tokio runtime: IronRDP's
/// connector and active stage futures are not `Send` (the static channel processors are not
/// `Sync`), so they cannot move between the GUI runtime's worker threads. Everything else
/// talks to it through channels.
pub struct RdpSession {
    commands: mpsc::Sender<Command>,
    close: CancellationToken,
    cancel: CancellationToken,
    thread: std::thread::JoinHandle<()>,
}

impl RdpSession {
    /// Starts connecting on a new session thread. The desktop is written into `surfaces` (a
    /// `SharedFramebuffer`, or one per monitor for a multi-monitor `config`); events arrive
    /// on the returned receiver until the session ends.
    pub fn spawn(
        config: RdpConfig,
        env: SessionEnv,
        surfaces: impl Into<DesktopSurfaces>,
    ) -> std::io::Result<(Self, mpsc::Receiver<RdpEvent>)> {
        Self::spawn_with(config, env, surfaces.into(), None)
    }

    /// [`spawn`](Self::spawn), with `refresh` asked before every automatic reconnect where it
    /// goes (see [`RetryRefresh`]).
    pub fn spawn_refreshing(
        config: RdpConfig,
        env: SessionEnv,
        surfaces: impl Into<DesktopSurfaces>,
        refresh: Box<dyn RetryRefresh>,
    ) -> std::io::Result<(Self, mpsc::Receiver<RdpEvent>)> {
        Self::spawn_with(config, env, surfaces.into(), Some(refresh))
    }

    fn spawn_with(
        config: RdpConfig,
        env: SessionEnv,
        surfaces: DesktopSurfaces,
        refresh: Option<Box<dyn RetryRefresh>>,
    ) -> std::io::Result<(Self, mpsc::Receiver<RdpEvent>)> {
        let (commands, command_rx) = mpsc::channel(COMMAND_CAPACITY);
        let (events, event_rx) = mpsc::channel(EVENT_CAPACITY);
        let close = CancellationToken::new();
        let cancel = CancellationToken::new();
        // A multi-monitor session keeps its layout whatever the widgets ask for.
        let negotiator = match &config.monitors {
            Some(monitors) => ResizeNegotiator::new(
                monitors.connect_desktop(env.scale_override),
                env.scale_override,
            )
            .fixed(),
            None => ResizeNegotiator::new(config.desktop, env.scale_override),
        };
        let mut cx = Context {
            commands: command_rx,
            events,
            negotiator,
            close: close.clone(),
            shown: false,
        };
        let name = format!("rdp {}", config.endpoint());
        let driver = RdpDriver::new(config, env.dialer, env.trust.clone(), surfaces);
        let supervisor = Supervisor {
            trust: env.trust,
            gateway_trust: env.gateway_trust,
            prompter: env.prompter,
            prompt_timeout: RDP_PROMPT_TIMEOUT,
            reconnector: Reconnector::new(env.connect),
            refresh,
        };
        let stop = cancel.clone();
        let thread = std::thread::Builder::new().name(name).spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(err) => {
                    // Dropping `cx` closes the event channel: the owner sees the end.
                    tracing::error!(error = %err, "the RDP session runtime could not start");
                    return;
                }
            };
            runtime.block_on(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = supervisor.run(driver, &mut cx) => {}
                }
            });
        })?;
        Ok((
            Self {
                commands,
                close,
                cancel,
                thread,
            },
            event_rx,
        ))
    }

    /// A handle that sends input to this session from elsewhere, for as long as it runs.
    pub fn input(&self) -> RdpInput {
        RdpInput {
            commands: self.commands.clone(),
        }
    }

    /// Sends input to the server; false when the queue is full or the session ended.
    pub fn send_input(&self, events: Vec<RemoteInputEvent>) -> bool {
        self.commands.try_send(Command::Input(events)).is_ok()
    }

    /// Asks for a new desktop size and scale (debounced; see `display`).
    pub fn request_display(&self, request: DisplayRequest) -> bool {
        self.commands.try_send(Command::Display(request)).is_ok()
    }

    /// The server's clipboard text, after [`RdpEvent::ClipboardOffered`]. The server may never
    /// answer: run it through a `transitus_display::ClipboardBridge` for the timeout.
    pub fn request_clipboard(
        &self,
    ) -> impl Future<Output = Result<String, ClipboardFailure>> + Send + 'static {
        let (reply, answer) = oneshot::channel();
        // A full queue drops the command and with it the reply: the answer is `Abandoned`.
        let _ = self
            .commands
            .try_send(Command::Clipboard(ClipboardCommand::Paste(reply)));
        async move { answer.await.unwrap_or(Err(ClipboardFailure::Abandoned)) }
    }

    /// Offers local clipboard text to the server; resolves once the server took the offer.
    /// The text is handed over only when the server asks for it.
    pub fn send_clipboard(
        &self,
        text: String,
    ) -> impl Future<Output = Result<(), ClipboardFailure>> + Send + 'static {
        let (reply, answer) = oneshot::channel();
        let _ = self
            .commands
            .try_send(Command::Clipboard(ClipboardCommand::Offer(text, reply)));
        async move { answer.await.unwrap_or(Err(ClipboardFailure::Abandoned)) }
    }

    /// Ends the session on the user's behalf (never reconnected).
    pub fn disconnect(&self) {
        self.close.cancel();
    }

    /// Whether the session thread has ended.
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }
}

impl Drop for RdpSession {
    fn drop(&mut self) {
        self.close.cancel();
        self.cancel.cancel();
    }
}

/// What the supervisor and the driver share.
pub(crate) struct Context {
    commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<RdpEvent>,
    negotiator: ResizeNegotiator,
    /// The user disconnected.
    close: CancellationToken,
    /// The current connection drew the desktop at least once.
    shown: bool,
}

impl Context {
    async fn emit(&self, event: RdpEvent) {
        let _ = self.events.send(event).await;
    }

    /// Reports `failure` as the error of the connection, ahead of it the I/O error behind it
    /// when there is one.
    async fn emit_failure(&self, failure: &RdpError) {
        if let Some(io) = failure.io_kind() {
            self.emit(RdpEvent::ErrorSource {
                io,
                at: failure.failed_at().map(str::to_owned),
            })
            .await;
        }
        self.emit(RdpEvent::Error(failure.into())).await;
    }

    /// Drops input queued while there was no connection; keeps the newest display request.
    fn drain_stale(&mut self) {
        while let Ok(command) = self.commands.try_recv() {
            if let Command::Display(request) = command {
                self.negotiator.request(request, Instant::now());
            }
        }
    }
}

/// How a connected session ended.
#[derive(Debug)]
pub(crate) enum Ended {
    /// The user disconnected (or nobody holds the session any more).
    Closed,
    /// The server ended it on purpose (logoff, another client took over, admin disconnect).
    Terminated(String),
    Lost(RdpError),
    /// The server redirected the session to another server.
    Redirected(RedirectHop),
}

/// One connection's protocol work, behind a seam so the supervisor is testable without a
/// server.
pub(crate) trait Driver {
    /// One connection attempt, up to the active stage.
    async fn connect(&mut self, cx: &mut Context) -> Result<(), RdpError>;
    /// Runs the connected session until it ends.
    async fn run(&mut self, cx: &mut Context) -> Ended;
    /// Points the next attempts at `target`'s endpoint, security and dialer.
    fn retarget(&mut self, target: RetryTarget);
    /// Points the next attempt at the target of a mid-session redirect.
    fn redirect(&mut self, hop: RedirectHop);
}

/// Connect, prompt, reconnect: the session's state machine (see the module docs).
struct Supervisor {
    trust: Arc<CertificateTrust>,
    gateway_trust: Option<Arc<CertificateTrust>>,
    prompter: Arc<dyn TrustPrompter>,
    /// How long a certificate question may stay unanswered before it counts as rejected.
    prompt_timeout: Duration,
    /// Owns the bound on one connect (certificate questions excluded) and the attempt counts.
    reconnector: Reconnector,
    /// Asked before every automatic reconnect.
    refresh: Option<Box<dyn RetryRefresh>>,
}

impl Supervisor {
    async fn run<D: Driver>(mut self, mut driver: D, cx: &mut Context) {
        cx.emit(RdpEvent::State(TransportState::Connecting)).await;
        cx.emit(RdpEvent::ConnectAttempt {
            attempt: 1,
            of: self.reconnector.connect_attempts(),
        })
        .await;
        let close = cx.close.clone();
        // Connect time of the current connect so far; an accepted certificate carries it over.
        let mut spent = Duration::ZERO;
        loop {
            cx.shown = false;
            let timeout = self.reconnector.timeout();
            let budget = timeout.saturating_sub(spent);
            let started = Instant::now();
            let attempt = tokio::select! {
                () = close.cancelled() => Err(None),
                result = tokio::time::timeout(budget, driver.connect(cx)) => match result {
                    Ok(result) => result.map_err(Some),
                    Err(_) => Err(Some(RdpError::ConnectTimedOut(timeout))),
                },
            };
            spent += started.elapsed();
            if !matches!(attempt, Err(Some(RdpError::Untrusted(_)))) {
                spent = Duration::ZERO;
            }
            // Whether the connect came up: a loss after that is not a failed connect attempt.
            let mut ran = false;
            let failure = match attempt {
                Err(None) => return cx.emit(RdpEvent::State(TransportState::Closed)).await,
                Ok(()) => {
                    ran = true;
                    cx.emit(RdpEvent::State(TransportState::Connected)).await;
                    let ended = driver.run(cx).await;
                    // Established only once drawn: a dropped bad sign-in is never retried.
                    if cx.shown {
                        self.reconnector.connected();
                    }
                    match ended {
                        Ended::Closed => {
                            return cx.emit(RdpEvent::State(TransportState::Closed)).await;
                        }
                        Ended::Terminated(reason) => {
                            let denial = RdpError::denial_from_reason(&reason);
                            let kind = denial.as_ref().map_or(ErrorKind::Io, RdpError::kind);
                            cx.emit(RdpEvent::Error(RdpFailure::message(kind, reason)))
                                .await;
                            let state = match denial {
                                Some(denial) => TransportState::Failed(denial.kind()),
                                None => TransportState::Closed,
                            };
                            return cx.emit(RdpEvent::State(state)).await;
                        }
                        Ended::Lost(error) => error,
                        Ended::Redirected(hop) => {
                            // Not a failure: straight to the target, no backoff.
                            tracing::info!(endpoint = %hop.endpoint(), "RDP server redirected the session");
                            cx.emit(RdpEvent::Redirecting {
                                endpoint: hop.endpoint(),
                            })
                            .await;
                            driver.redirect(hop);
                            cx.emit(RdpEvent::State(TransportState::Connecting)).await;
                            continue;
                        }
                    }
                }
                Err(Some(RdpError::Untrusted(certificate))) => {
                    match self.trust_for(certificate.role) {
                        // Nowhere to keep a decision: never ask, never accept.
                        None => RdpError::CertificateRejected(certificate.role),
                        Some(trust) => {
                            let decision = tokio::select! {
                                () = cx.close.cancelled() => {
                                    return cx.emit(RdpEvent::State(TransportState::Closed)).await;
                                }
                                decision = tokio::time::timeout(
                                    self.prompt_timeout,
                                    self.prompter.ask((*certificate).clone()),
                                ) => decision,
                            };
                            match decision {
                                Ok(decision) => match trust.decide(&certificate, decision).await {
                                    // Accepted: try again right away.
                                    Ok(()) => continue,
                                    Err(error) => error,
                                },
                                // The dropped question withdraws its dialog.
                                Err(_) => RdpError::CertificatePromptTimedOut,
                            }
                        }
                    }
                }
                Err(Some(error)) => error,
            };
            let next = if ran {
                self.reconnector.on_failure(&failure)
            } else {
                self.reconnector.on_connect_failure(&failure)
            };
            match next {
                Next::Retry { attempt, delay } => {
                    tracing::info!(attempt, ?delay, error = %failure, "RDP connection lost, reconnecting");
                    cx.emit_failure(&failure).await;
                    cx.emit(RdpEvent::State(TransportState::Reconnecting)).await;
                    cx.emit(RdpEvent::Reconnecting {
                        attempt,
                        max_attempts: self.reconnector.max_attempts(),
                        delay,
                    })
                    .await;
                    tokio::select! {
                        () = cx.close.cancelled() => {
                            return cx.emit(RdpEvent::State(TransportState::Closed)).await;
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                    if let Some(reason) = self.refresh(&mut driver) {
                        tracing::info!(%reason, "RDP reconnect stopped");
                        cx.emit(RdpEvent::Error(RdpFailure::message(
                            ErrorKind::Connect,
                            reason,
                        )))
                        .await;
                        return cx
                            .emit(RdpEvent::State(TransportState::Failed(ErrorKind::Connect)))
                            .await;
                    }
                    cx.emit(RdpEvent::State(TransportState::Connecting)).await;
                }
                Next::Again { attempt, of, delay } => {
                    tracing::info!(attempt, of, ?delay, error = %failure, "RDP connect failed, trying again");
                    cx.emit_failure(&failure).await;
                    cx.emit(RdpEvent::ConnectRetrying {
                        failed: attempt - 1,
                        of,
                        delay,
                        reason: (&failure).into(),
                    })
                    .await;
                    tokio::select! {
                        () = cx.close.cancelled() => {
                            return cx.emit(RdpEvent::State(TransportState::Closed)).await;
                        }
                        () = tokio::time::sleep(delay) => {}
                    }
                    cx.emit(RdpEvent::ConnectAttempt { attempt, of }).await;
                }
                Next::GiveUp => {
                    tracing::info!(error = %failure, "RDP session failed");
                    if matches!(failure, RdpError::GatewayAuthentication(_)) {
                        cx.emit(RdpEvent::GatewaySignInRefused).await;
                    }
                    cx.emit_failure(&failure).await;
                    return cx
                        .emit(RdpEvent::State(TransportState::Failed(failure.kind())))
                        .await;
                }
            }
        }
    }

    /// The trust that decides on a certificate of `role`.
    fn trust_for(&self, role: CertificateRole) -> Option<Arc<CertificateTrust>> {
        match role {
            CertificateRole::Server => Some(self.trust.clone()),
            CertificateRole::Gateway => self.gateway_trust.clone(),
        }
    }

    /// Asks the refresh hook where the coming reconnect goes and applies its answer; the
    /// reason when it stops the session instead. The hook runs on this session's own thread,
    /// so a short blocking read there holds up no other session.
    fn refresh<D: Driver>(&mut self, driver: &mut D) -> Option<String> {
        match self.refresh.as_mut()?.refresh() {
            Refreshed::Keep => None,
            Refreshed::Update(target) => {
                self.reconnector.set_connect(target.connect);
                driver.retarget(target);
                None
            }
            Refreshed::Stop(reason) => Some(reason),
        }
    }
}

type Reader = TokioFramed<ReadHalf<Box<dyn RdpStream>>>;
type Writer = TokioFramed<WriteHalf<Box<dyn RdpStream>>>;

/// How a Deactivation-Reactivation sequence ended.
enum Reactivated {
    /// The new desktop size, and the slow-path updates that arrived before it finished.
    Desktop(u16, u16, Vec<Vec<u8>>),
    Redirected(Box<ServerRedirectionPdu>),
}

/// The IronRDP state of one live connection.
struct Active {
    reader: Reader,
    writer: Writer,
    stage: ActiveStage,
    image: DecodedImage,
    /// The size the framebuffers have: the graphics pipeline resizes `image` itself on a
    /// `ResetGraphics`, which the framebuffers then follow.
    size: (u16, u16),
    activation: ironrdp_connector::connection_activation::ConnectionActivationFactory,
    /// Set by the display control channel when the server's capabilities arrive.
    display_control: Arc<AtomicBool>,
    /// The connection sent the monitor layout to the server (the server took extended client
    /// data), so the display control layout would repeat it.
    monitors_announced: bool,
}

/// Where the next connect goes: the saved server, or the target of a redirect that is not
/// connected yet. It also counts the redirects of the current chain.
#[derive(Default)]
struct Route {
    chain: RedirectChain,
    /// A redirect target not reached yet: a mid-session redirect, or a target whose
    /// certificate is being asked about.
    pending: Option<RedirectHop>,
}

/// How one connection attempt ended when it did not fail.
enum Attempted<T> {
    Connected(T),
    Redirected(Box<ServerRedirectionPdu>),
}

/// One connection attempt to a target, behind a seam so the redirect hops are testable
/// without a server.
trait Attempt {
    type Connected;

    async fn attempt(
        &mut self,
        target: &Target,
        dialer: &Dialer,
        cx: &mut Context,
    ) -> Result<Attempted<Self::Connected>, RdpError>;
}

impl Route {
    /// Connects to `saved`, or to the pending redirect target, following the redirects the
    /// servers answer with. An untrusted certificate at a target keeps that target pending,
    /// so the retry after an accepted certificate goes straight to it; any other failure
    /// starts the next attempt at `saved`.
    async fn connect<A: Attempt>(
        &mut self,
        attempts: &mut A,
        saved: Target,
        dialer: Dialer,
        cx: &mut Context,
    ) -> Result<(A::Connected, Target), RdpError> {
        let (mut target, mut dialer) = match self.pending.take() {
            Some(hop) => match dialer.redirected(&hop.host, hop.port) {
                Some(routed) => (saved.redirected(hop), routed),
                None => {
                    self.clear();
                    return Err(RdpError::redirect_not_routable());
                }
            },
            None => (saved, dialer),
        };
        loop {
            let pdu = match attempts.attempt(&target, &dialer, cx).await {
                Ok(Attempted::Connected(connected)) => return Ok((connected, target)),
                Ok(Attempted::Redirected(pdu)) => pdu,
                Err(error) => return Err(self.failed(&target, error)),
            };
            match self.follow(&pdu, &target, &dialer) {
                Ok((hop, routed)) => {
                    tracing::info!(endpoint = %hop.endpoint(), "RDP server redirected the connection");
                    cx.emit(RdpEvent::Redirecting {
                        endpoint: hop.endpoint(),
                    })
                    .await;
                    target = target.redirected(hop);
                    dialer = routed;
                }
                Err(error) => return Err(self.failed(&target, error)),
            }
        }
    }

    /// The hop a Server Redirection PDU from the connection to `current` asks for, counted,
    /// and `dialer` toward it.
    fn follow(
        &mut self,
        pdu: &ServerRedirectionPdu,
        current: &Target,
        dialer: &Dialer,
    ) -> Result<(RedirectHop, Dialer), RdpError> {
        let hop = self.chain.follow(pdu, &current.host, current.port)?;
        let routed = dialer
            .redirected(&hop.host, hop.port)
            .ok_or_else(RdpError::redirect_not_routable)?;
        Ok((hop, routed))
    }

    fn failed(&mut self, target: &Target, error: RdpError) -> RdpError {
        if matches!(error, RdpError::Untrusted(_)) {
            self.pending.clone_from(&target.hop);
        } else {
            self.clear();
        }
        error
    }

    /// A connection drew the desktop: the redirects it took are behind it.
    fn drew(&mut self) {
        self.chain.reset();
    }

    /// The next attempt starts at the saved server, with a new chain.
    fn clear(&mut self) {
        self.pending = None;
        self.chain.reset();
    }
}

/// What a successful attempt leaves for the active stage.
struct Established {
    result: ConnectionResult,
    framed: TokioFramed<Box<dyn RdpStream>>,
    certificate: Fingerprint,
    display_control: Arc<AtomicBool>,
    monitors_announced: bool,
    layout: DesktopLayout,
    endpoint: String,
    gateway_limits: Option<GatewayLimits>,
    h264_unavailable: Option<H264Unavailable>,
}

/// The real [`Driver`]: IronRDP over the dialled stream.
struct RdpDriver {
    config: RdpConfig,
    dialer: Dialer,
    trust: Arc<CertificateTrust>,
    surfaces: DesktopSurfaces,
    /// Where the server desktop's top-left lies in the monitor layout (see
    /// `multimonitor`); (0, 0) otherwise.
    origin: (u32, u32),
    active: Option<Active>,
    /// Clipboard and drive, smart card.
    channels: Channels,
    /// WebAuthn redirection, across the session's connections; `None` when it is off.
    webauthn: Option<WebAuthnHub>,
    /// The server the live connection goes to.
    target: Target,
    route: Route,
}

impl Attempt for RdpDriver {
    type Connected = Established;

    /// Connects to `target` through `dialer`: up to the active stage, or to the Server
    /// Redirection PDU that sends the client elsewhere.
    async fn attempt(
        &mut self,
        target: &Target,
        dialer: &Dialer,
        cx: &mut Context,
    ) -> Result<Attempted<Established>, RdpError> {
        let endpoint = target.endpoint();
        let layout = cx.negotiator.connect_layout();
        let connection = dialer
            .dial()
            .await
            .map_err(|source| RdpError::from_dial(endpoint.clone(), source))?;
        let gateway_limits = connection.gateway_limits();
        let display_control = Arc::new(AtomicBool::new(false));
        let ready = display_control.clone();
        let drdynvc = webauthn::dynamic_channels(
            DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(move |_caps| {
                ready.store(true, Ordering::Release);
                Ok(Vec::new())
            })),
            self.webauthn
                .as_ref()
                .filter(|_| !gateway_limits.is_some_and(|limits| limits.webauthn_off)),
        );
        let mut connector = target.connector(
            self.config.resume.apply(
                ClientConnector::new(
                    self.config.connector_config_for(
                        target,
                        layout,
                        cx.negotiator.scale_override(),
                    )?,
                    connection.local_addr,
                )
                .with_static_channel(drdynvc),
            ),
        );
        self.channels.attach(
            &mut connector,
            &self.config.client_name,
            gateway_limits.unwrap_or_default(),
        );
        let h264_unavailable =
            GraphicsOffer::open(self.config.channels.h264.as_ref()).attach(&mut connector);
        let connector_error = |e: ironrdp_connector::ConnectorError| RdpError::from_connector(&e);

        let mut framed = TokioFramed::new(connection.stream);
        let (should_upgrade, response_flags) =
            negotiation::connect_begin(&mut framed, &mut connector)
                .await
                .map_err(connector_error)?;
        let extended_client_data =
            response_flags.contains(ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED);
        let monitors_announced = self.config.settle_monitors(
            &mut connector.config,
            extended_client_data,
            cx.negotiator.scale_override(),
        );
        let (stream, leftover) = framed.into_inner();
        // The target is checked like any server before the account reaches it; the
        // certificate inside a redirect PDU is never taken as trust.
        let (tls, certificate) = self.trust.upgrade(stream, &target.host, &endpoint).await?;
        let nla = self.config.security_in_use() == RdpSecurity::Nla;
        let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
        let server_key = public_key(&certificate)?;
        let stream: Box<dyn RdpStream> = Box::new(tls);
        let mut framed = TokioFramed::new_with_leftover(stream, leftover);
        let server_name = ServerName::new(target.host.clone());
        if connector.should_perform_credssp() {
            run_credssp(
                &mut connector,
                &mut framed,
                &mut KdcClient,
                server_name.clone(),
                server_key.clone(),
                self.kerberos(target),
            )
            .await
            .map_err(|e| RdpError::from_credssp(&e, nla))?;
        }
        let outcome = ironrdp_tokio::connect_finalize(
            upgraded,
            connector,
            &mut framed,
            &mut KdcClient,
            server_name,
            server_key,
            self.kerberos(target),
        )
        .await
        .map_err(|e| RdpError::from_finalize(&e, self.config.sends_password_on_connect()))?;
        let result = match outcome {
            ConnectionOutcome::Connected(result) => result,
            ConnectionOutcome::Redirected(pdu) => return Ok(Attempted::Redirected(pdu)),
        };
        Ok(Attempted::Connected(Established {
            result,
            framed,
            certificate: Fingerprint::of(&certificate),
            display_control,
            monitors_announced,
            layout,
            endpoint,
            gateway_limits,
            h264_unavailable,
        }))
    }
}

impl RdpDriver {
    fn new(
        config: RdpConfig,
        dialer: Dialer,
        trust: Arc<CertificateTrust>,
        surfaces: DesktopSurfaces,
    ) -> Self {
        Self {
            channels: Channels::new(&config.channels),
            webauthn: WebAuthnHub::for_channels(&config.channels),
            target: Target::saved(&config),
            config,
            dialer,
            trust,
            surfaces,
            origin: (0, 0),
            active: None,
            route: Route::default(),
        }
    }

    async fn establish(&mut self, cx: &mut Context) -> Result<(), RdpError> {
        self.active = None;
        let saved = Target::saved(&self.config);
        let dialer = self.dialer.clone();
        // A connect that is dropped (timed out) leaves the route empty: the next one starts over.
        let mut route = std::mem::take(&mut self.route);
        let connected = route.connect(self, saved, dialer, cx).await;
        self.route = route;
        let (established, target) = connected?;
        self.target = target;
        self.activate(established, cx).await
    }

    /// Starts the active stage of a connected attempt.
    async fn activate(
        &mut self,
        established: Established,
        cx: &mut Context,
    ) -> Result<(), RdpError> {
        let Established {
            result,
            framed,
            certificate,
            display_control,
            monitors_announced,
            layout,
            endpoint,
            gateway_limits,
            h264_unavailable,
        } = established;
        self.channels.connected(&result);

        let size = result.desktop_size;
        let image = DecodedImage::new(PixelFormat::RgbA32, size.width, size.height);
        self.resize_framebuffer(size.width, size.height)?;
        cx.negotiator.reset(layout);
        let stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }
        .build();
        let (reader, writer) = split_tokio_framed(framed);
        self.active = Some(Active {
            reader,
            writer,
            stage,
            image,
            size: (size.width, size.height),
            activation: result.activation_factory,
            display_control,
            monitors_announced,
        });
        cx.emit(RdpEvent::Connected(ConnectionInfo {
            security: self.config.security_in_use(),
            certificate,
            endpoint,
            gateway_limits,
            h264_unavailable,
        }))
        .await;
        cx.emit(desktop_event(size.width, size.height, &cx.negotiator))
            .await;
        Ok(())
    }

    /// Kerberos (SPNEGO) when a KDC is known for the realm of the account signing in to
    /// `target`, plain NTLM otherwise: SPNEGO-wrapped NTLM is refused by some servers
    /// (FreeRDP 2), raw NTLM by none.
    fn kerberos(&self, target: &Target) -> Option<KerberosConfig> {
        let (username, domain) = self.config.account(target);
        let realm = crate::kdc::realm(username, domain)?;
        ironrdp_connector::sspi::detect_kdc_url(&realm)?;
        Some(KerberosConfig {
            kdc_proxy_url: None,
            hostname: self.config.client_name.clone(),
        })
    }

    /// Ends the active loop with the hop a mid-session Server Redirection PDU asks for.
    fn redirected(&mut self, pdu: &ServerRedirectionPdu) -> Ended {
        match self.route.follow(pdu, &self.target, &self.dialer) {
            Ok((hop, _)) => Ended::Redirected(hop),
            Err(error) => Ended::Lost(error),
        }
    }

    fn resize_framebuffer(&mut self, width: u16, height: u16) -> Result<(), RdpError> {
        let size = (u32::from(width), u32::from(height));
        self.origin = self
            .config
            .monitors
            .as_ref()
            .map_or((0, 0), |monitors| monitors.server_origin(size));
        self.surfaces
            .resize(size.0, size.1)
            .map_err(|err| RdpError::Protocol(err.to_string()))
    }

    /// Copies an updated region of the decoded desktop into the framebuffers. The region is
    /// clipped to the desktop: IronRDP already skips tiles outside it (xrdp sends a few at the
    /// new size before its Deactivate-Reactivate sequence), so nothing outside was drawn.
    fn copy_region(
        &self,
        image: &DecodedImage,
        region: &InclusiveRectangle,
    ) -> Result<(), RdpError> {
        let bounds = Rect::new(0, 0, u32::from(image.width()), u32::from(image.height()));
        let reported = Rect::new(
            u32::from(region.left),
            u32::from(region.top),
            u32::from(region.width()),
            u32::from(region.height()),
        );
        let Some(rect) = reported.intersection(&bounds) else {
            return Ok(());
        };
        let stride = image.stride();
        let data = image.data();
        let row_bytes = rect.width as usize * 4;
        let mut pixels = Vec::with_capacity(row_bytes * rect.height as usize);
        for row in rect.y..rect.y + rect.height {
            let start = row as usize * stride + rect.x as usize * 4;
            let source = data
                .get(start..start + row_bytes)
                .ok_or_else(|| RdpError::Protocol("update outside the desktop".into()))?;
            // Opaque: the alpha byte of a remote desktop means nothing.
            pixels.extend(
                source
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|p| [p[0], p[1], p[2], 0xFF]),
            );
        }
        let (x, y) = self.origin;
        let at = Rect::new(rect.x + x, rect.y + y, rect.width, rect.height);
        self.surfaces
            .apply_update(at, &pixels)
            .map_err(|err| RdpError::Protocol(err.to_string()))
    }

    /// The Deactivation-Reactivation sequence (MS-RDPBCGR 1.3.1.3): a new desktop size, and
    /// the updates that arrived before it finished (see [`reactivation_step`]).
    async fn reactivate(&mut self, active: &mut Active) -> Result<Reactivated, RdpError> {
        let mut sequence = active.activation.create();
        let mut buf = WriteBuf::new();
        let mut early = Vec::new();
        loop {
            let written =
                reactivation_step(&mut active.reader, &mut sequence, &mut buf, &mut early)
                    .await
                    .map_err(|e| RdpError::from_connector(&e))?;
            if written.size().is_some() {
                active
                    .writer
                    .write_all(buf.filled())
                    .await
                    .map_err(|e| RdpError::Io(e.to_string()))?;
            }
            let state = sequence.connection_activation_state();
            if let ConnectionActivationState::Redirected { redirection } = state {
                return Ok(Reactivated::Redirected(redirection.clone()));
            }
            if let ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                static_channel_chunk_size,
                enable_server_pointer,
                pointer_software_rendering,
                ..
            } = state
            {
                active.image =
                    DecodedImage::new(PixelFormat::RgbA32, desktop_size.width, desktop_size.height);
                // Keeps the bulk decompression history across the sequence.
                if !active.stage.reactivate(
                    sequence.io_channel_id(),
                    sequence.user_channel_id(),
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                ) {
                    return Err(RdpError::Protocol(
                        "invalid virtual channel chunk size".into(),
                    ));
                }
                self.resize_framebuffer(desktop_size.width, desktop_size.height)?;
                active.size = (desktop_size.width, desktop_size.height);
                return Ok(Reactivated::Desktop(
                    desktop_size.width,
                    desktop_size.height,
                    early,
                ));
            }
        }
    }

    /// Draws the slow-path updates that arrived during a reactivation, now that the new
    /// desktop is active; one that still fails is dropped (the server redraws after a
    /// reactivation anyway).
    fn replay(&self, active: &mut Active, early: &[Vec<u8>]) -> Result<(), RdpError> {
        for frame in early {
            match active
                .stage
                .process(&mut active.image, Action::X224, frame, None)
            {
                Ok(outputs) => {
                    for output in outputs {
                        if let ActiveStageOutput::GraphicsUpdate(region) = output {
                            self.copy_region(&active.image, &region)?;
                        }
                    }
                }
                Err(err) => tracing::debug!(error = %err, "an early update was dropped"),
            }
        }
        Ok(())
    }

    async fn active_loop(&mut self, active: &mut Active, cx: &mut Context) -> Ended {
        let frame_interval = Duration::from_secs(1) / TARGET_FRAME_RATE;
        let mut last_frame = Instant::now() - frame_interval;
        let mut frame_due: Option<Instant> = None;
        cx.drain_stale();
        loop {
            let resize_due = cx.negotiator.deadline();
            let outputs = tokio::select! {
                () = cx.close.cancelled() => {
                    shutdown(active).await;
                    return Ended::Closed;
                }
                frame = active.reader.read_pdu() => match frame {
                    Ok((action, payload)) => {
                        let optional = match self.channels.inspect(action, &payload) {
                            Ok(optional) => optional,
                            Err(err) => return Ended::Lost(err),
                        };
                        let received_at = active.reader.last_read_at();
                        match active.stage.process(&mut active.image, action, &payload, received_at) {
                            Err(_) if is_short_deactivate_all(&payload) => {
                                Ok(vec![ActiveStageOutput::DeactivateAll])
                            }
                            // A clipboard or drive fault costs that message, not the session.
                            Err(err) if optional.is_some() => {
                                tracing::warn!(channel = ?optional, error = %err, "RDP channel message dropped");
                                Ok(Vec::new())
                            }
                            result => result,
                        }
                    }
                    Err(err) => return Ended::Lost(RdpError::Io(err.to_string())),
                },
                command = cx.commands.recv() => match command {
                    Some(Command::Input(events)) => {
                        let events = multimonitor::to_server(events, self.origin);
                        let events = InputEncoder::encode(&events);
                        active.stage.process_fastpath_input(&mut active.image, &events)
                    }
                    Some(Command::Display(request)) => {
                        cx.negotiator.request(request, Instant::now());
                        Ok(Vec::new())
                    }
                    Some(Command::Clipboard(command)) => {
                        match self.channels.clipboard(command, &mut active.stage) {
                            Ok(frame) => Ok(frame.map(ActiveStageOutput::ResponseFrame).into_iter().collect()),
                            Err(err) => return Ended::Lost(err),
                        }
                    }
                    None => return Ended::Closed,
                },
                // Answers of the smart card threads.
                replies = self.channels.smartcard_replies() => {
                    match self.channels.smartcard(replies, &active.stage) {
                        Ok(frame) => Ok(frame.map(ActiveStageOutput::ResponseFrame).into_iter().collect()),
                        Err(err) => return Ended::Lost(err),
                    }
                }
                // WebAuthn answers that completed after the user's answer or the authenticator.
                output = next_webauthn(&mut self.webauthn) => match output {
                    WebAuthnOutput::Response { channel_id, response } => {
                        let frame = webauthn::response_frame(&mut active.stage, channel_id, response);
                        Ok(frame.map(ActiveStageOutput::ResponseFrame).into_iter().collect())
                    }
                    WebAuthnOutput::Event(event) => {
                        cx.emit(event).await;
                        Ok(Vec::new())
                    }
                },
                () = sleep_until(resize_due), if resize_due.is_some() => {
                    match cx.negotiator.take_due(Instant::now()) {
                        Some(layout) => encode_layout(active, layout),
                        None => Ok(Vec::new()),
                    }
                }
                () = sleep_until(frame_due), if frame_due.is_some() => {
                    frame_due = None;
                    last_frame = Instant::now();
                    if cx.events.try_send(RdpEvent::Frame).is_err() {
                        frame_due = Some(last_frame + frame_interval);
                    }
                    Ok(Vec::new())
                }
            };
            let outputs = match outputs {
                Ok(outputs) => outputs,
                Err(err) => return Ended::Lost(RdpError::from_session(&err)),
            };
            if let Some((width, height)) = output_resized(active) {
                if let Err(err) = self.resize_framebuffer(width, height) {
                    return Ended::Lost(err);
                }
                cx.emit(desktop_event(width, height, &cx.negotiator)).await;
            }
            let mut drew = false;
            for output in outputs {
                self.config.resume.observe(&output);
                match output {
                    ActiveStageOutput::ResponseFrame(frame) => {
                        if let Err(err) = active.writer.write_all(&frame).await {
                            return Ended::Lost(RdpError::Io(err.to_string()));
                        }
                    }
                    ActiveStageOutput::GraphicsUpdate(region) => {
                        if let Err(err) = self.copy_region(&active.image, &region) {
                            return Ended::Lost(err);
                        }
                        drew = true;
                    }
                    ActiveStageOutput::PointerDefault => cx.emit(RdpEvent::Cursor(None)).await,
                    ActiveStageOutput::PointerHidden => {
                        cx.emit(RdpEvent::Cursor(Some(CursorImage::hidden()))).await;
                    }
                    ActiveStageOutput::PointerBitmap(pointer) => {
                        if let Some(cursor) = cursor_image(&pointer) {
                            cx.emit(RdpEvent::Cursor(Some(cursor))).await;
                        }
                    }
                    ActiveStageOutput::DeactivateAll => match self.reactivate(active).await {
                        Ok(Reactivated::Redirected(pdu)) => return self.redirected(&pdu),
                        Ok(Reactivated::Desktop(width, height, early)) => {
                            cx.emit(desktop_event(width, height, &cx.negotiator)).await;
                            if let Err(err) = self.replay(active, &early) {
                                return Ended::Lost(err);
                            }
                            drew = true;
                        }
                        Err(err) => return Ended::Lost(err),
                    },
                    ActiveStageOutput::Terminate(reason) => {
                        return Ended::Terminated(reason.description());
                    }
                    ActiveStageOutput::ServerRedirection(pdu) => return self.redirected(&pdu),
                    ActiveStageOutput::PointerPosition { .. }
                    | ActiveStageOutput::MultitransportRequest(_)
                    | ActiveStageOutput::AutoDetect(_) => {}
                    // The layout asked for stays the one shown; a server that picks another
                    // desktop size leaves the part of a monitor it does not cover black.
                    ActiveStageOutput::MonitorLayout(monitors) => {
                        multimonitor::log_server_layout(&monitors);
                    }
                    // The cookie is kept by `config.resume` above. Never logged with their content
                    // (session info carries secrets).
                    ActiveStageOutput::SaveSessionInfo { .. }
                    | ActiveStageOutput::SessionId(_)
                    | ActiveStageOutput::LogonErrors(_)
                    | ActiveStageOutput::AutoReconnectCookie(_)
                    | ActiveStageOutput::AutoReconnectFailed
                    | ActiveStageOutput::WindowingOrders(_)
                    | ActiveStageOutput::WindowSurfaceUpdates(_) => {
                        tracing::trace!("RDP session output ignored");
                    }
                }
            }
            match self.channels.pump(&mut active.stage) {
                Ok((frame, events)) => {
                    if let Some(frame) = frame
                        && let Err(err) = active.writer.write_all(&frame).await
                    {
                        return Ended::Lost(RdpError::Io(err.to_string()));
                    }
                    for event in events {
                        cx.emit(event).await;
                    }
                }
                Err(err) => return Ended::Lost(err),
            }
            if !cx.negotiator.is_dynamic() && active.display_control.load(Ordering::Acquire) {
                cx.negotiator.set_dynamic();
                // A multi-monitor session switches to its layout now, unless it
                // announced the monitors at connect time (see multimonitor).
                let scale_override = cx.negotiator.scale_override();
                if let Some(monitors) = &self.config.monitors
                    && !active.monitors_announced
                    && let Err(err) = send_monitor_layout(active, monitors, scale_override).await
                {
                    return Ended::Lost(err);
                }
                let (width, height) = (active.image.width(), active.image.height());
                cx.emit(desktop_event(width, height, &cx.negotiator)).await;
            }
            if drew && !cx.shown {
                self.route.drew();
            }
            cx.shown |= drew;
            if drew && frame_due.is_none() {
                let now = Instant::now();
                if now >= last_frame + frame_interval && cx.events.try_send(RdpEvent::Frame).is_ok()
                {
                    last_frame = now;
                } else {
                    frame_due = Some((last_frame + frame_interval).max(now));
                }
            }
        }
    }
}

impl Driver for RdpDriver {
    async fn connect(&mut self, cx: &mut Context) -> Result<(), RdpError> {
        self.establish(cx).await
    }

    async fn run(&mut self, cx: &mut Context) -> Ended {
        let Some(mut active) = self.active.take() else {
            return Ended::Lost(RdpError::Protocol("not connected".into()));
        };
        let ended = self.active_loop(&mut active, cx).await;
        // A lost link reconnects to the saved server; only a redirect goes elsewhere.
        if !matches!(ended, Ended::Redirected(_)) {
            self.route.clear();
        }
        // A WebAuthn ceremony belongs to the connection that carried it.
        if let Some(event) = self.webauthn.as_mut().and_then(WebAuthnHub::cancel_all) {
            cx.emit(event).await;
        }
        ended
    }

    fn retarget(&mut self, target: RetryTarget) {
        self.config.host = target.host;
        self.config.port = target.port;
        self.config.security = target.security;
        self.dialer = target.dialer;
        self.route.clear();
        // The cookie belongs to a session on the server it came from.
        self.config.resume.clear();
    }

    fn redirect(&mut self, hop: RedirectHop) {
        self.route.pending = Some(hop);
    }
}

/// Whether `frame` is a Server Deactivate All PDU cut down to its 6-byte share control header
/// (no share id), as xrdp sends it. IronRDP refuses to decode it; FreeRDP and mstsc accept it.
fn is_short_deactivate_all(frame: &[u8]) -> bool {
    /// `PDUTYPE_DEACTIVATEALLPDU` in the low bits of `pduType` (MS-RDPBCGR 2.2.8.1.1.1.1).
    const DEACTIVATE_ALL: u16 = 0x6;
    let Ok(indication) = ironrdp_pdu::mcs::decode_send_data_indication(frame) else {
        return false;
    };
    match indication.user_data {
        [_, _, low, high, _, _] => u16::from_le_bytes([*low, *high]) & 0x0F == DEACTIVATE_ALL,
        _ => false,
    }
}

/// Whether `frame` is a slow-path graphics or pointer update (Share Data on the IO channel).
fn is_slow_path_update(frame: &[u8]) -> bool {
    let Ok(indication) = ironrdp_pdu::mcs::decode_send_data_indication(frame) else {
        return false;
    };
    matches!(
        indication.decode_user_data::<ShareControlHeader>(),
        Ok(ShareControlHeader {
            share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::Update(_) | ShareDataPdu::Pointer(_),
                ..
            }),
            ..
        })
    )
}

/// `single_sequence_step_read` for the reactivation sequence, keeping slow-path updates in
/// `early` for [`RdpDriver::replay`]: xrdp sends them before its Synchronize PDU when it applies
/// a multi-monitor layout, and the connector's finalization refuses them.
async fn reactivation_step(
    reader: &mut Reader,
    sequence: &mut dyn Sequence,
    buf: &mut WriteBuf,
    early: &mut Vec<Vec<u8>>,
) -> ConnectorResult<Written> {
    loop {
        buf.clear();
        let Some(hint) = sequence.next_pdu_hint() else {
            return sequence.step_no_input(buf);
        };
        let pdu = reader
            .read_by_hint(hint)
            .await
            .map_err(|e| ironrdp_connector::custom_err!("read frame by hint", e))?;
        // Checked before stepping: a refused frame leaves the sequence consumed, and an update
        // is never part of the activation sequence itself.
        if !is_slow_path_update(&pdu) {
            return sequence.step(&pdu, reader.last_read_at(), buf);
        }
        early.push(pdu.to_vec());
    }
}

/// The next WebAuthn answer or event; never resolves when WebAuthn is off.
async fn next_webauthn(hub: &mut Option<WebAuthnHub>) -> WebAuthnOutput {
    match hub {
        Some(hub) => hub.next().await,
        None => std::future::pending().await,
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// The new size of the session image when the graphics pipeline resized it (a `ResetGraphics`
/// in the PDU just processed), recorded as the framebuffers' size from now on.
fn output_resized(active: &mut Active) -> Option<(u16, u16)> {
    let size = (active.image.width(), active.image.height());
    (size != active.size).then(|| {
        active.size = size;
        size
    })
}

fn desktop_event(width: u16, height: u16, negotiator: &ResizeNegotiator) -> RdpEvent {
    RdpEvent::Desktop {
        width: u32::from(width),
        height: u32::from(height),
        scale: negotiator.negotiated_scale(),
    }
}

/// A monitor layout PDU for `layout` on the display control channel.
fn encode_layout(
    active: &mut Active,
    layout: DesktopLayout,
) -> ironrdp_session::SessionResult<Vec<ActiveStageOutput>> {
    tracing::debug!(?layout, "requesting a new RDP desktop layout");
    match active.stage.encode_resize(
        u32::from(layout.width),
        u32::from(layout.height),
        Some(layout.scale_percent),
        None,
    ) {
        Some(frame) => Ok(vec![ActiveStageOutput::ResponseFrame(frame?)]),
        None => Ok(Vec::new()),
    }
}

/// Sends the monitor layout of a multi-monitor session.
async fn send_monitor_layout(
    active: &mut Active,
    monitors: &MultiMonitor,
    scale_override: Option<u32>,
) -> Result<(), RdpError> {
    let layout = monitors.monitor_layout(scale_override)?;
    let Some(frame) = crate::multimonitor::encode(&mut active.stage, &layout) else {
        return Ok(());
    };
    let frame = frame.map_err(|err| RdpError::from_session(&err))?;
    active
        .writer
        .write_all(&frame)
        .await
        .map_err(|err| RdpError::Io(err.to_string()))
}

/// Asks the server to end the session politely, then gives it a moment to answer.
async fn shutdown(active: &mut Active) {
    if let Ok(outputs) = active.stage.graceful_shutdown() {
        for output in outputs {
            if let ActiveStageOutput::ResponseFrame(frame) = output
                && active.writer.write_all(&frame).await.is_err()
            {
                return;
            }
        }
    }
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, async {
        while let Ok((action, payload)) = active.reader.read_pdu().await {
            let received_at = active.reader.last_read_at();
            let Ok(outputs) =
                active
                    .stage
                    .process(&mut active.image, action, &payload, received_at)
            else {
                return;
            };
            if outputs
                .iter()
                .any(|output| matches!(output, ActiveStageOutput::Terminate(_)))
            {
                return;
            }
        }
    })
    .await;
}

/// A server pointer shape as a display cursor (straight-alpha RGBA, as IronRDP decodes it for
/// the non-software target).
fn cursor_image(pointer: &DecodedPointer) -> Option<CursorImage> {
    CursorImage::new(
        u32::from(pointer.width),
        u32::from(pointer.height),
        (u32::from(pointer.hotspot_x), u32::from(pointer.hotspot_y)),
        pointer.bitmap_data.clone(),
    )
    .inspect_err(|err| tracing::debug!(error = %err, "RDP pointer shape ignored"))
    .ok()
}

#[cfg(test)]
mod tests;
