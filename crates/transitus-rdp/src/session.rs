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
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use transitus_core::model::ConnectAttemptsSettings;
    use transitus_display::{Framebuffer, SharedFramebuffer};

    use super::*;
    use crate::pins::{MemoryPinStore, PinStore as _};
    use crate::tls::{
        CertificateInfo, RejectUntrusted, TrustDecision, TrustProblem, UntrustedCertificate,
    };

    /// A scripted connection: each `connect` pops the next outcome; a successful one is
    /// followed by the next `run` outcome.
    struct FakeDriver {
        connects: VecDeque<Result<(), RdpError>>,
        /// How long each connect takes before its outcome; none left is instant.
        delays: VecDeque<Duration>,
        runs: VecDeque<Run>,
        attempts: Arc<Mutex<Vec<Instant>>>,
        /// The endpoint the attempts go to, as `retarget` sets it.
        endpoint: String,
        /// The endpoint of each attempt.
        endpoints: Arc<Mutex<Vec<String>>>,
        /// Where the next attempt goes after a mid-session redirect.
        redirected: Option<String>,
    }

    impl FakeDriver {
        fn new(connects: Vec<Result<(), RdpError>>, delays: Vec<Duration>, runs: Vec<Run>) -> Self {
            Self {
                connects: connects.into(),
                delays: delays.into(),
                runs: runs.into(),
                attempts: Arc::default(),
                endpoint: "h:3389".into(),
                endpoints: Arc::default(),
                redirected: None,
            }
        }
    }

    impl Driver for FakeDriver {
        async fn connect(&mut self, _cx: &mut Context) -> Result<(), RdpError> {
            self.attempts.lock().expect("attempts").push(Instant::now());
            let endpoint = self
                .redirected
                .take()
                .unwrap_or_else(|| self.endpoint.clone());
            self.endpoints.lock().expect("endpoints").push(endpoint);
            if let Some(delay) = self.delays.pop_front() {
                tokio::time::sleep(delay).await;
            }
            self.connects
                .pop_front()
                .unwrap_or_else(|| Err(RdpError::Io("script ended".into())))
        }

        async fn run(&mut self, cx: &mut Context) -> Ended {
            let run = self.runs.pop_front().unwrap_or(Run {
                ended: Ended::Closed,
                shown: false,
            });
            cx.shown = run.shown;
            run.ended
        }

        fn retarget(&mut self, target: RetryTarget) {
            self.endpoint = format!("{}:{}", target.host, target.port);
        }

        fn redirect(&mut self, hop: RedirectHop) {
            self.redirected = Some(hop.endpoint());
        }
    }

    /// A scripted `run`: how it ends, and whether it drew the desktop first.
    struct Run {
        ended: Ended,
        shown: bool,
    }

    fn drawn(ended: Ended) -> Run {
        Run { ended, shown: true }
    }

    fn blank(ended: Ended) -> Run {
        Run {
            ended,
            shown: false,
        }
    }

    fn lost() -> RdpError {
        RdpError::Io("link down".into())
    }

    fn refused() -> RdpError {
        RdpError::Connect {
            endpoint: "h:3389".into(),
            source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
        }
    }

    struct Prompter(TrustDecision, Arc<Mutex<usize>>);

    impl TrustPrompter for Prompter {
        fn ask(&self, _: UntrustedCertificate) -> crate::BoxFuture<'static, TrustDecision> {
            *self.1.lock().expect("count") += 1;
            let decision = self.0;
            Box::pin(async move { decision })
        }
    }

    fn untrusted() -> RdpError {
        RdpError::Untrusted(Box::new(UntrustedCertificate {
            info: CertificateInfo {
                endpoint: "h:3389".into(),
                fingerprint: Fingerprint::of(b"cert"),
                subject: "CN=h".into(),
                issuer: "CN=h".into(),
                not_after: "2030".into(),
            },
            problem: TrustProblem::Unknown {
                reason: "self-signed".into(),
            },
            role: CertificateRole::Server,
        }))
    }

    /// Runs the supervisor over `driver` and returns the states it reported and the attempt
    /// times.
    async fn supervise(
        connects: Vec<Result<(), RdpError>>,
        runs: Vec<Run>,
        max_attempts: u32,
        prompter: Arc<dyn TrustPrompter>,
    ) -> (Vec<RdpEvent>, Vec<Instant>) {
        supervise_within(connects, runs, max_attempts, prompter, RDP_PROMPT_TIMEOUT).await
    }

    /// [`supervise`] with each connect taking the next of `delays`.
    async fn supervise_slow(
        connects: Vec<Result<(), RdpError>>,
        delays: Vec<Duration>,
        prompter: Arc<dyn TrustPrompter>,
    ) -> (Vec<RdpEvent>, Vec<Instant>) {
        let driver = FakeDriver::new(connects, delays, vec![drawn(Ended::Closed)]);
        run_supervisor(driver, 0, prompter, RDP_PROMPT_TIMEOUT).await
    }

    /// [`supervise`] with the certificate question timing out after `prompt_timeout`.
    async fn supervise_within(
        connects: Vec<Result<(), RdpError>>,
        runs: Vec<Run>,
        max_attempts: u32,
        prompter: Arc<dyn TrustPrompter>,
        prompt_timeout: Duration,
    ) -> (Vec<RdpEvent>, Vec<Instant>) {
        let driver = FakeDriver::new(connects, Vec::new(), runs);
        run_supervisor(driver, max_attempts, prompter, prompt_timeout).await
    }

    async fn run_supervisor(
        driver: FakeDriver,
        max_attempts: u32,
        prompter: Arc<dyn TrustPrompter>,
        prompt_timeout: Duration,
    ) -> (Vec<RdpEvent>, Vec<Instant>) {
        run_refreshing(driver, max_attempts, prompter, prompt_timeout, None).await
    }

    /// [`run_supervisor`] with `refresh` asked before every reconnect.
    async fn run_refreshing(
        driver: FakeDriver,
        max_attempts: u32,
        prompter: Arc<dyn TrustPrompter>,
        prompt_timeout: Duration,
        refresh: Option<Box<dyn RetryRefresh>>,
    ) -> (Vec<RdpEvent>, Vec<Instant>) {
        let supervisor = Supervisor {
            trust: Arc::new(CertificateTrust::pins_only(Arc::new(
                MemoryPinStore::default(),
            ))),
            gateway_trust: None,
            prompter,
            prompt_timeout,
            reconnector: Reconnector::new(ConnectAttempts::limited(
                max_attempts,
                RDP_CONNECT_TIMEOUT,
            )),
            refresh,
        };
        run_supervised(driver, supervisor).await
    }

    /// Runs `supervisor` over `driver`.
    async fn run_supervised(
        driver: FakeDriver,
        supervisor: Supervisor,
    ) -> (Vec<RdpEvent>, Vec<Instant>) {
        run_closing(driver, supervisor, None).await
    }

    /// [`run_supervised`] with the user disconnecting after `close_after`.
    async fn run_closing(
        driver: FakeDriver,
        supervisor: Supervisor,
        close_after: Option<Duration>,
    ) -> (Vec<RdpEvent>, Vec<Instant>) {
        let attempts = driver.attempts.clone();
        let (_commands, command_rx) = mpsc::channel(8);
        let (events, mut event_rx) = mpsc::channel(256);
        let close = CancellationToken::new();
        let mut cx = Context {
            commands: command_rx,
            events,
            negotiator: ResizeNegotiator::new(DesktopLayout::default(), None),
            close: close.clone(),
            shown: false,
        };
        let closer = async {
            if let Some(wait) = close_after {
                tokio::time::sleep(wait).await;
                close.cancel();
            }
        };
        tokio::join!(supervisor.run(driver, &mut cx), closer);
        drop(cx);
        let mut seen = Vec::new();
        while let Some(event) = event_rx.recv().await {
            seen.push(event);
        }
        let attempts = attempts.lock().expect("attempts").clone();
        (seen, attempts)
    }

    fn states(events: &[RdpEvent]) -> Vec<TransportState> {
        events
            .iter()
            .filter_map(|event| match event {
                RdpEvent::State(state) => Some(*state),
                _ => None,
            })
            .collect()
    }

    /// Answers each reconnect with the next of `answers` (then `Keep`) and counts the calls.
    struct ScriptedRefresh {
        answers: VecDeque<Refreshed>,
        calls: Arc<Mutex<usize>>,
    }

    impl RetryRefresh for ScriptedRefresh {
        fn refresh(&mut self) -> Refreshed {
            *self.calls.lock().expect("calls") += 1;
            self.answers.pop_front().unwrap_or(Refreshed::Keep)
        }
    }

    /// Runs the supervisor with `answers` as its refresh hook; returns the events, the endpoint
    /// of each attempt and the number of refreshes.
    async fn supervise_refreshing(
        connects: Vec<Result<(), RdpError>>,
        runs: Vec<Run>,
        max_attempts: u32,
        answers: Vec<Refreshed>,
    ) -> (Vec<RdpEvent>, Vec<String>, usize) {
        let driver = FakeDriver::new(connects, Vec::new(), runs);
        let endpoints = driver.endpoints.clone();
        let calls = Arc::new(Mutex::new(0));
        let refresh = ScriptedRefresh {
            answers: answers.into(),
            calls: calls.clone(),
        };
        let (events, _) = run_refreshing(
            driver,
            max_attempts,
            Arc::new(RejectUntrusted),
            RDP_PROMPT_TIMEOUT,
            Some(Box::new(refresh)),
        )
        .await;
        let endpoints = endpoints.lock().expect("endpoints").clone();
        let calls = *calls.lock().expect("calls");
        (events, endpoints, calls)
    }

    fn edited(max_attempts: u32) -> Refreshed {
        Refreshed::Update(RetryTarget {
            host: "edited".into(),
            port: 3391,
            security: RdpSecurity::Nla,
            dialer: Dialer::tcp("edited", 3391),
            connect: ConnectAttempts::limited(max_attempts, RDP_CONNECT_TIMEOUT),
        })
    }

    #[tokio::test(start_paused = true)]
    async fn an_update_sends_the_reconnect_to_the_new_endpoint_under_the_new_policy() {
        let (events, endpoints, calls) = supervise_refreshing(
            vec![Ok(()), Err(refused()), Err(refused())],
            vec![drawn(Ended::Lost(lost()))],
            5,
            vec![edited(1)],
        )
        .await;

        assert_eq!(endpoints, ["h:3389", "edited:3391"]);
        assert_eq!(
            calls, 1,
            "asked once per reconnect, never for the first connect"
        );
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Connect)),
            "the new policy allows one attempt, which was made"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn keep_asks_before_every_reconnect_and_leaves_the_endpoint() {
        let (_, endpoints, calls) = supervise_refreshing(
            vec![Ok(()), Err(refused()), Err(refused())],
            vec![drawn(Ended::Lost(lost()))],
            2,
            Vec::new(),
        )
        .await;

        assert_eq!(endpoints, ["h:3389", "h:3389", "h:3389"]);
        assert_eq!(calls, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_fails_the_session_with_its_reason_and_no_further_attempt() {
        let (events, endpoints, calls) = supervise_refreshing(
            vec![Ok(()), Ok(())],
            vec![drawn(Ended::Lost(lost())), drawn(Ended::Closed)],
            5,
            vec![Refreshed::Stop("the session was deleted".into())],
        )
        .await;

        assert_eq!(endpoints.len(), 1, "no attempt after the stop");
        assert_eq!(calls, 1);
        use TransportState::*;
        assert_eq!(
            states(&events),
            [
                Connecting,
                Connected,
                Reconnecting,
                Failed(ErrorKind::Connect)
            ]
        );
        let last_error = events.iter().rev().find_map(|event| match event {
            RdpEvent::Error(reason) => Some(reason.detail.as_str()),
            _ => None,
        });
        assert_eq!(last_error, Some("the session was deleted"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_killed_link_is_retried_with_backoff_up_to_the_configured_count() {
        let (events, attempts) = supervise(
            vec![Ok(()), Err(refused()), Err(refused()), Err(refused())],
            vec![drawn(Ended::Lost(lost()))],
            3,
            Arc::new(RejectUntrusted),
        )
        .await;

        use TransportState::*;
        assert_eq!(
            states(&events),
            [
                Connecting,
                Connected,
                Reconnecting,
                Connecting,
                Reconnecting,
                Connecting,
                Reconnecting,
                Connecting,
                Failed(ErrorKind::Connect)
            ]
        );
        let reconnects: Vec<(u32, u32)> = events
            .iter()
            .filter_map(|event| match event {
                RdpEvent::Reconnecting {
                    attempt,
                    max_attempts,
                    ..
                } => Some((*attempt, *max_attempts)),
                _ => None,
            })
            .collect();
        assert_eq!(reconnects, [(1, 3), (2, 3), (3, 3)]);
        // Four attempts: the first connect and three reconnects, spaced by growing backoff
        // (1 s base doubling per attempt, full jitter keeps each gap within [base/2, base]).
        assert_eq!(attempts.len(), 4);
        for (pair, base) in attempts.windows(2).zip([2, 4, 8]) {
            let gap = pair[1] - pair[0];
            let base = Duration::from_secs(base);
            assert!(gap >= base / 2 && gap <= base, "{gap:?} vs {base:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_reconnect_that_succeeds_goes_back_to_connected() {
        let (events, _) = supervise(
            vec![Ok(()), Err(refused()), Ok(())],
            vec![drawn(Ended::Lost(lost())), drawn(Ended::Closed)],
            5,
            Arc::new(RejectUntrusted),
        )
        .await;
        use TransportState::*;
        assert_eq!(
            states(&events),
            [
                Connecting,
                Connected,
                Reconnecting,
                Connecting,
                Reconnecting,
                Connecting,
                Connected,
                Closed
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_logoff_is_not_retried() {
        let (events, attempts) = supervise(
            vec![Ok(())],
            vec![drawn(Ended::Terminated("logged off".into()))],
            5,
            Arc::new(RejectUntrusted),
        )
        .await;
        assert_eq!(attempts.len(), 1);
        assert_eq!(states(&events).last(), Some(&TransportState::Closed));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RdpEvent::Error(reason) if reason.detail == "logged off"))
        );
    }

    /// A supervisor over a pin-only trust that rejects every unknown certificate.
    fn supervisor_with(connect: ConnectAttempts) -> Supervisor {
        Supervisor {
            trust: Arc::new(CertificateTrust::pins_only(Arc::new(
                MemoryPinStore::default(),
            ))),
            gateway_trust: None,
            prompter: Arc::new(RejectUntrusted),
            prompt_timeout: RDP_PROMPT_TIMEOUT,
            reconnector: Reconnector::new(connect),
            refresh: None,
        }
    }

    fn connect_attempts_seen(events: &[RdpEvent]) -> Vec<(u32, u32)> {
        events
            .iter()
            .filter_map(|event| match event {
                RdpEvent::ConnectAttempt { attempt, of } => Some((*attempt, *of)),
                _ => None,
            })
            .collect()
    }

    fn gaps(starts: &[Instant]) -> Vec<Duration> {
        starts.windows(2).map(|pair| pair[1] - pair[0]).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_first_connect_is_attempted_again_after_the_pause_up_to_the_attempts() {
        let (events, attempts) = supervise(
            vec![Err(refused()), Err(refused()), Err(refused()), Ok(())],
            vec![],
            3,
            Arc::new(RejectUntrusted),
        )
        .await;

        assert_eq!(attempts.len(), 3, "three attempts of three, not a fourth");
        assert_eq!(gaps(&attempts), [ConnectAttemptsSettings::PAUSE; 2]);
        assert_eq!(connect_attempts_seen(&events), [(1, 3), (2, 3), (3, 3)]);
        let retrying: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                RdpEvent::ConnectRetrying {
                    failed,
                    of,
                    delay,
                    reason,
                } => Some((*failed, *of, *delay, reason.detail.clone())),
                _ => None,
            })
            .collect();
        let why = refused().to_string();
        assert_eq!(
            retrying,
            [
                (1, 3, ConnectAttemptsSettings::PAUSE, why.clone()),
                (2, 3, ConnectAttemptsSettings::PAUSE, why)
            ],
            "each pause names the attempt that failed and why, and none follows the last"
        );
        let failures = events
            .iter()
            .filter(|event| matches!(event, RdpEvent::Error(_)))
            .count();
        assert_eq!(failures, 3, "each failed attempt reports its reason");
        assert!(events.iter().all(|event| match event {
            RdpEvent::Error(reason) | RdpEvent::ConnectRetrying { reason, .. } => {
                reason.summary == "Could not connect to h:3389"
            }
            _ => true,
        }));
        for (at, event) in events.iter().enumerate() {
            if let RdpEvent::ErrorSource { io, at: endpoint } = event {
                assert_eq!(*io, std::io::ErrorKind::ConnectionRefused);
                assert_eq!(endpoint.as_deref(), Some("h:3389"));
                assert!(
                    matches!(events[at + 1], RdpEvent::Error(_)),
                    "the source comes right before its error"
                );
            }
        }
        let sources = events
            .iter()
            .filter(|event| matches!(event, RdpEvent::ErrorSource { .. }))
            .count();
        assert_eq!(
            sources, 3,
            "each refused attempt names the I/O error behind it"
        );
        assert_eq!(
            states(&events),
            [
                TransportState::Connecting,
                TransportState::Failed(ErrorKind::Connect)
            ],
            "retried attempts are not reconnects"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_connect_that_times_out_is_attempted_again_with_the_configured_timeout() {
        let timeout = Duration::from_secs(7);
        let started = Instant::now();
        let driver = FakeDriver::new(
            vec![Ok(()), Ok(()), Ok(())],
            vec![timeout * 10; 3],
            Vec::new(),
        );
        let (events, attempts) = run_supervised(
            driver,
            supervisor_with(ConnectAttempts::limited(3, timeout)),
        )
        .await;

        assert_eq!(attempts.len(), 3);
        assert_eq!(
            gaps(&attempts),
            [timeout + ConnectAttemptsSettings::PAUSE; 2],
            "each attempt gets the configured timeout, then the pause"
        );
        assert_eq!(
            started.elapsed(),
            timeout * 3 + ConnectAttemptsSettings::PAUSE * 2
        );
        let timed_out = RdpError::ConnectTimedOut(timeout).to_string();
        assert!(events.iter().any(
            |e| matches!(e, RdpEvent::Error(reason) if reason.detail == timed_out
                    && reason.summary == "Connecting timed out"
                    && reason.kind == ErrorKind::Connect)
        ));
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Connect))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_connect_that_cannot_succeed_on_retry_is_made_once() {
        for fatal in [
            RdpError::Authentication("denied".into()),
            RdpError::GatewayAuthentication("denied".into()),
            RdpError::Tls("alert".into()),
            RdpError::Negotiation("no NLA".into()),
            untrusted(),
        ] {
            let (events, attempts) = supervise(
                vec![Err(fatal), Ok(())],
                vec![],
                5,
                Arc::new(RejectUntrusted),
            )
            .await;
            assert_eq!(attempts.len(), 1, "{events:?}");
            assert_eq!(connect_attempts_seen(&events), [(1, 5)]);
            assert!(matches!(
                states(&events).last(),
                Some(TransportState::Failed(_))
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn disconnecting_during_the_pause_stops_the_attempts() {
        let driver = FakeDriver::new(
            (0..5).map(|_| Err(refused())).collect(),
            Vec::new(),
            Vec::new(),
        );
        let (events, attempts) = run_closing(
            driver,
            supervisor_with(ConnectAttempts::limited(5, RDP_CONNECT_TIMEOUT)),
            Some(ConnectAttemptsSettings::PAUSE / 2),
        )
        .await;

        assert_eq!(attempts.len(), 1, "no attempt after the cancel");
        assert_eq!(connect_attempts_seen(&events), [(1, 5)]);
        assert_eq!(states(&events).last(), Some(&TransportState::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn a_reconnect_after_a_loss_makes_at_most_the_attempts_each_with_the_timeout() {
        let timeout = Duration::from_secs(7);
        // The first connect is instant; every reconnect try hangs until its timeout.
        let mut delays = vec![Duration::ZERO];
        delays.extend([timeout * 10; 4]);
        let driver = FakeDriver::new(
            (0..5).map(|_| Ok(())).collect(),
            delays,
            vec![drawn(Ended::Lost(lost()))],
        );
        let (events, attempts) = run_supervised(
            driver,
            supervisor_with(ConnectAttempts::limited(3, timeout)),
        )
        .await;

        assert_eq!(attempts.len(), 4, "the first connect and three tries");
        let tries: Vec<(u32, u32)> = events
            .iter()
            .filter_map(|event| match event {
                RdpEvent::Reconnecting {
                    attempt,
                    max_attempts,
                    ..
                } => Some((*attempt, *max_attempts)),
                _ => None,
            })
            .collect();
        assert_eq!(tries, [(1, 3), (2, 3), (3, 3)]);
        // Backoff grows from 1 s (jittered) and a try that hangs ends at the timeout.
        for gap in gaps(&attempts).into_iter().skip(1) {
            assert!(gap >= timeout, "{gap:?}");
        }
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Connect))
        );
        assert_eq!(
            connect_attempts_seen(&events),
            [(1, 3)],
            "reconnects report as reconnects"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_loss_before_the_first_frame_is_not_retried() {
        let (events, attempts) = supervise(
            vec![Ok(()), Ok(())],
            vec![blank(Ended::Lost(lost()))],
            5,
            Arc::new(RejectUntrusted),
        )
        .await;
        assert_eq!(
            attempts.len(),
            1,
            "the same credentials are not tried again"
        );
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Io))
        );
        assert!(!states(&events).contains(&TransportState::Reconnecting));
    }

    #[tokio::test(start_paused = true)]
    async fn a_reconnect_that_never_draws_does_not_start_the_count_over() {
        let (events, attempts) = supervise(
            vec![Ok(()), Ok(()), Ok(()), Ok(())],
            vec![
                drawn(Ended::Lost(lost())),
                blank(Ended::Lost(lost())),
                blank(Ended::Lost(lost())),
            ],
            2,
            Arc::new(RejectUntrusted),
        )
        .await;
        assert_eq!(attempts.len(), 3, "the first connect and two reconnects");
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Io))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_logon_denial_fails_without_retry() {
        use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};

        let denied =
            ErrorInfo::ProtocolIndependentCode(ProtocolIndependentCode::ServerDeniedConnection)
                .description();
        let (events, attempts) = supervise(
            vec![Ok(()), Ok(())],
            vec![blank(Ended::Terminated(denied.clone()))],
            5,
            Arc::new(RejectUntrusted),
        )
        .await;
        assert_eq!(attempts.len(), 1);
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Auth))
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RdpEvent::Error(reason) if reason.detail == denied))
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, RdpEvent::GatewaySignInRefused)),
            "the server refused, not a gateway"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_untrusted_certificate_needs_an_explicit_accept_to_go_on() {
        let asked = Arc::new(Mutex::new(0));
        let (events, attempts) = supervise(
            vec![Err(untrusted()), Ok(())],
            vec![drawn(Ended::Closed)],
            5,
            Arc::new(Prompter(TrustDecision::Reject, asked.clone())),
        )
        .await;
        assert_eq!(*asked.lock().expect("count"), 1);
        assert_eq!(attempts.len(), 1, "a rejection never reconnects");
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Untrusted))
        );

        let asked = Arc::new(Mutex::new(0));
        let (events, attempts) = supervise(
            vec![Err(untrusted()), Ok(())],
            vec![drawn(Ended::Closed)],
            5,
            Arc::new(Prompter(TrustDecision::AcceptOnce, asked.clone())),
        )
        .await;
        assert_eq!(attempts.len(), 2, "accepted: retried at once");
        assert_eq!(attempts[1], attempts[0], "without backoff");
        assert!(states(&events).contains(&TransportState::Connected));
    }

    fn untrusted_gateway() -> RdpError {
        let RdpError::Untrusted(mut certificate) = untrusted() else {
            unreachable!("untrusted() builds an Untrusted error");
        };
        certificate.info.endpoint = "gw:443".into();
        certificate.role = CertificateRole::Gateway;
        RdpError::Untrusted(certificate)
    }

    #[tokio::test(start_paused = true)]
    async fn a_gateway_certificate_is_decided_on_the_gateway_trust_and_an_accept_retries() {
        let server_pins = Arc::new(MemoryPinStore::default());
        let gateway_pins = Arc::new(MemoryPinStore::default());
        let asked = Arc::new(Mutex::new(0));
        let supervisor = Supervisor {
            trust: Arc::new(CertificateTrust::pins_only(server_pins.clone())),
            gateway_trust: Some(Arc::new(CertificateTrust::pins_only(gateway_pins.clone()))),
            prompter: Arc::new(Prompter(TrustDecision::AcceptAndRemember, asked.clone())),
            prompt_timeout: RDP_PROMPT_TIMEOUT,
            reconnector: Reconnector::new(ConnectAttempts::limited(5, RDP_CONNECT_TIMEOUT)),
            refresh: None,
        };
        let driver = FakeDriver::new(
            vec![Err(untrusted_gateway()), Ok(())],
            Vec::new(),
            vec![drawn(Ended::Closed)],
        );

        let (events, attempts) = run_supervised(driver, supervisor).await;

        assert_eq!(*asked.lock().expect("count"), 1);
        assert_eq!(attempts.len(), 2, "accepted: retried at once");
        assert!(states(&events).contains(&TransportState::Connected));
        assert_eq!(
            gateway_pins.pinned("gw:443").expect("pins"),
            Some(Fingerprint::of(b"cert"))
        );
        assert_eq!(server_pins.pinned("gw:443").expect("pins"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_gateway_certificate_without_a_gateway_trust_is_refused_without_asking() {
        let asked = Arc::new(Mutex::new(0));
        let (events, attempts) = supervise(
            vec![Err(untrusted_gateway()), Ok(())],
            vec![drawn(Ended::Closed)],
            5,
            Arc::new(Prompter(TrustDecision::AcceptAndRemember, asked.clone())),
        )
        .await;
        assert_eq!(*asked.lock().expect("count"), 0);
        assert_eq!(attempts.len(), 1);
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Untrusted))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_gateway_sign_in_fails_as_auth_and_is_never_retried() {
        let (events, attempts) = supervise(
            vec![
                Ok(()),
                Err(RdpError::GatewayAuthentication(
                    "gw:443 answered HTTP 401".into(),
                )),
                Ok(()),
            ],
            vec![drawn(Ended::Lost(lost()))],
            5,
            Arc::new(RejectUntrusted),
        )
        .await;
        assert_eq!(attempts.len(), 2, "the connect and one reconnect, no more");
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Auth))
        );
        let refused = events
            .iter()
            .position(|e| matches!(e, RdpEvent::GatewaySignInRefused))
            .expect("the gateway refusal is reported");
        assert!(
            matches!(&events[refused + 1], RdpEvent::Error(reason) if reason.detail.contains("RD Gateway")),
            "before its reason: {events:?}"
        );
    }

    /// Never answers; flags when the question is dropped.
    struct Silent(Arc<AtomicBool>);

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl TrustPrompter for Silent {
        fn ask(&self, _: UntrustedCertificate) -> crate::BoxFuture<'static, TrustDecision> {
            let flag = DropFlag(self.0.clone());
            Box::pin(async move {
                let _flag = flag;
                std::future::pending().await
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_certificate_question_fails_closed_after_the_timeout() {
        let dropped = Arc::new(AtomicBool::new(false));
        let started = Instant::now();
        let (events, attempts) = supervise_within(
            vec![Err(untrusted()), Ok(())],
            vec![drawn(Ended::Closed)],
            5,
            Arc::new(Silent(dropped.clone())),
            Duration::from_secs(7),
        )
        .await;
        assert_eq!(started.elapsed(), Duration::from_secs(7));
        assert!(dropped.load(Ordering::SeqCst), "the question is withdrawn");
        assert_eq!(attempts.len(), 1, "a timeout never connects or reconnects");
        assert!(events.iter().any(
            |e| matches!(e, RdpEvent::Error(reason) if reason.detail == "the certificate question timed out")
        ));
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Untrusted))
        );
    }

    /// Answers after `.0` of (paused) time.
    struct SlowPrompter(Duration, TrustDecision);

    impl TrustPrompter for SlowPrompter {
        fn ask(&self, _: UntrustedCertificate) -> crate::BoxFuture<'static, TrustDecision> {
            let (wait, decision) = (self.0, self.1);
            Box::pin(async move {
                tokio::time::sleep(wait).await;
                decision
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_that_never_finishes_fails_after_the_connect_timeout() {
        let started = Instant::now();
        let (events, attempts) = supervise_slow(
            vec![Ok(())],
            vec![RDP_CONNECT_TIMEOUT * 10],
            Arc::new(RejectUntrusted),
        )
        .await;
        assert_eq!(started.elapsed(), RDP_CONNECT_TIMEOUT);
        assert_eq!(attempts.len(), 1, "a single attempt is made");
        let timed_out = RdpError::ConnectTimedOut(RDP_CONNECT_TIMEOUT).to_string();
        assert!(timed_out.contains("timed out"));
        assert!(events.iter().any(
            |e| matches!(e, RdpEvent::Error(reason) if reason.detail == timed_out
                    && reason.summary == "Connecting timed out"
                    && reason.kind == ErrorKind::Connect)
        ));
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Connect))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_certificate_question_pauses_the_connect_timeout_but_connect_time_adds_up() {
        let third = RDP_CONNECT_TIMEOUT / 3;
        let accept = |wait| Arc::new(SlowPrompter(wait, TrustDecision::AcceptOnce));

        // Two thirds of the budget around a question far longer than the budget: connected.
        let (events, _) = supervise_slow(
            vec![Err(untrusted()), Ok(())],
            vec![third, third],
            accept(RDP_CONNECT_TIMEOUT * 3),
        )
        .await;
        assert_eq!(
            states(&events),
            [
                TransportState::Connecting,
                TransportState::Connected,
                TransportState::Closed
            ]
        );

        // Two thirds before the question and two thirds after it: over the budget.
        let (events, _) = supervise_slow(
            vec![Err(untrusted()), Ok(())],
            vec![third * 2, third * 2],
            accept(Duration::from_secs(1)),
        )
        .await;
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Connect))
        );
    }

    #[test]
    fn the_certificate_question_waits_as_long_as_the_ssh_and_vnc_prompts() {
        assert_eq!(RDP_PROMPT_TIMEOUT, Duration::from_secs(120));
    }

    #[tokio::test(start_paused = true)]
    async fn a_changed_certificate_is_never_accepted_once_and_a_refusal_does_not_reconnect() {
        let changed = || {
            let RdpError::Untrusted(mut certificate) = untrusted() else {
                unreachable!("untrusted() builds an Untrusted error");
            };
            certificate.problem = TrustProblem::Changed {
                pinned: Fingerprint::of(b"old"),
            };
            RdpError::Untrusted(certificate)
        };
        for decision in [TrustDecision::AcceptOnce, TrustDecision::Reject] {
            let asked = Arc::new(Mutex::new(0));
            let (events, attempts) = supervise(
                vec![Err(changed()), Ok(())],
                vec![drawn(Ended::Closed)],
                5,
                Arc::new(Prompter(decision, asked.clone())),
            )
            .await;
            assert_eq!(*asked.lock().expect("count"), 1, "{decision:?}");
            assert_eq!(attempts.len(), 1, "{decision:?}: no reconnect");
            assert_eq!(
                states(&events).last(),
                Some(&TransportState::Failed(ErrorKind::Untrusted)),
                "{decision:?}"
            );
        }

        let asked = Arc::new(Mutex::new(0));
        let (events, attempts) = supervise(
            vec![Err(changed()), Ok(())],
            vec![drawn(Ended::Closed)],
            5,
            Arc::new(Prompter(TrustDecision::AcceptAndRemember, asked)),
        )
        .await;
        assert_eq!(attempts.len(), 2, "the update connects at once");
        assert!(states(&events).contains(&TransportState::Connected));
    }

    fn indication(user_data: &[u8]) -> Vec<u8> {
        ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(
            ironrdp_pdu::mcs::SendDataIndication {
                initiator_id: 1002,
                channel_id: 1003,
                user_data: std::borrow::Cow::Borrowed(user_data),
            },
        ))
        .expect("encode")
    }

    fn hop_to(host: &str) -> RedirectHop {
        RedirectHop {
            host: host.into(),
            port: 3389,
            routing_token: None,
            session_id: 5,
            username: None,
            domain: None,
            password_cookie: None,
        }
    }

    fn redirection_to(host: &str) -> Box<ServerRedirectionPdu> {
        Box::new(ServerRedirectionPdu {
            session_id: 5,
            target_fqdn: Some(host.into()),
            ..ServerRedirectionPdu::default()
        })
    }

    fn test_context() -> (Context, mpsc::Receiver<RdpEvent>) {
        let (_commands, command_rx) = mpsc::channel(8);
        let (events, event_rx) = mpsc::channel(256);
        let cx = Context {
            commands: command_rx,
            events,
            negotiator: ResizeNegotiator::new(DesktopLayout::default(), None),
            close: CancellationToken::new(),
            shown: false,
        };
        (cx, event_rx)
    }

    fn redirecting(events: &mut mpsc::Receiver<RdpEvent>) -> Vec<String> {
        let mut seen = Vec::new();
        while let Ok(event) = events.try_recv() {
            if let RdpEvent::Redirecting { endpoint } = event {
                seen.push(endpoint);
            }
        }
        seen
    }

    /// Answers each attempt with the next scripted outcome and records its target.
    struct ScriptedAttempts {
        script: VecDeque<Result<Attempted<String>, RdpError>>,
        targets: Vec<String>,
    }

    impl ScriptedAttempts {
        fn new(script: Vec<Result<Attempted<String>, RdpError>>) -> Self {
            Self {
                script: script.into(),
                targets: Vec::new(),
            }
        }
    }

    impl Attempt for ScriptedAttempts {
        type Connected = String;

        async fn attempt(
            &mut self,
            target: &Target,
            dialer: &Dialer,
            _cx: &mut Context,
        ) -> Result<Attempted<String>, RdpError> {
            self.targets.push(target.endpoint());
            // Records where the route points the dialer.
            let _ = dialer.dial().await;
            self.script
                .pop_front()
                .unwrap_or_else(|| Err(RdpError::Io("script ended".into())))
        }
    }

    fn redirected_to(host: &str) -> Result<Attempted<String>, RdpError> {
        Ok(Attempted::Redirected(redirection_to(host)))
    }

    fn reached() -> Result<Attempted<String>, RdpError> {
        Ok(Attempted::Connected("done".into()))
    }

    /// A dialer that records its destinations and never connects.
    fn recording_dialer(dialled: &Arc<Mutex<Vec<String>>>) -> Dialer {
        let dialled = dialled.clone();
        Dialer::routed("farm", 3389, move |host, port| {
            dialled
                .lock()
                .expect("dialled")
                .push(format!("{host}:{port}"));
            Box::pin(async { Err(std::io::Error::other("closed")) })
        })
    }

    fn farm() -> Target {
        Target {
            host: "farm".into(),
            port: 3389,
            hop: None,
        }
    }

    #[tokio::test]
    async fn redirects_are_followed_hop_by_hop_through_the_same_route() {
        let dialled = Arc::default();
        let mut attempts = ScriptedAttempts::new(vec![
            redirected_to("host1"),
            redirected_to("host2"),
            reached(),
        ]);
        let (mut cx, mut events) = test_context();

        let (connected, target) = Route::default()
            .connect(&mut attempts, farm(), recording_dialer(&dialled), &mut cx)
            .await
            .expect("connected");

        assert_eq!(connected, "done");
        assert_eq!(target.endpoint(), "host2:3389");
        let hops = ["farm:3389", "host1:3389", "host2:3389"];
        assert_eq!(attempts.targets, hops);
        assert_eq!(*dialled.lock().expect("dialled"), hops, "the route follows");
        assert_eq!(redirecting(&mut events), ["host1:3389", "host2:3389"]);
    }

    #[tokio::test]
    async fn the_fourth_redirect_of_a_connect_fails() {
        let dialled = Arc::default();
        let mut attempts = ScriptedAttempts::new(vec![
            redirected_to("a"),
            redirected_to("b"),
            redirected_to("c"),
            redirected_to("d"),
            reached(),
        ]);
        let (mut cx, _events) = test_context();

        let error = Route::default()
            .connect(&mut attempts, farm(), recording_dialer(&dialled), &mut cx)
            .await
            .expect_err("too many redirects");

        assert!(
            matches!(&error, RdpError::Protocol(reason) if reason.contains("more than 3 times")),
            "{error:?}"
        );
        assert_eq!(
            attempts.targets.len(),
            4,
            "the fourth redirect is not followed"
        );
    }

    #[tokio::test]
    async fn an_untrusted_certificate_at_a_target_keeps_it_for_the_retry() {
        let dialled = Arc::default();
        let mut route = Route::default();
        let (mut cx, _events) = test_context();
        let mut first = ScriptedAttempts::new(vec![redirected_to("host1"), Err(untrusted())]);
        let error = route
            .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
            .await
            .expect_err("untrusted");
        assert!(matches!(error, RdpError::Untrusted(_)));

        let mut retry = ScriptedAttempts::new(vec![reached()]);
        route
            .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
            .await
            .expect("connected");

        assert_eq!(retry.targets, ["host1:3389"], "straight to the target");
        assert_eq!(
            dialled.lock().expect("dialled").last().map(String::as_str),
            Some("host1:3389")
        );
    }

    #[tokio::test]
    async fn any_other_failure_sends_the_next_attempt_to_the_saved_server() {
        let dialled = Arc::default();
        let mut route = Route::default();
        let (mut cx, _events) = test_context();
        let mut first = ScriptedAttempts::new(vec![redirected_to("host1"), Err(lost())]);
        route
            .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
            .await
            .expect_err("lost");

        let mut retry = ScriptedAttempts::new(vec![reached()]);
        route
            .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
            .await
            .expect("connected");

        assert_eq!(retry.targets, ["farm:3389"]);
    }

    #[tokio::test]
    async fn an_untrusted_certificate_at_the_saved_server_leaves_no_target_behind() {
        let dialled = Arc::default();
        let mut route = Route::default();
        let (mut cx, _events) = test_context();
        let mut first = ScriptedAttempts::new(vec![Err(untrusted())]);
        route
            .connect(&mut first, farm(), recording_dialer(&dialled), &mut cx)
            .await
            .expect_err("untrusted");

        let mut retry = ScriptedAttempts::new(vec![reached()]);
        route
            .connect(&mut retry, farm(), recording_dialer(&dialled), &mut cx)
            .await
            .expect("connected");

        assert_eq!(retry.targets, ["farm:3389"]);
    }

    #[tokio::test]
    async fn a_redirect_through_a_fixed_route_fails_clearly() {
        let mut attempts = ScriptedAttempts::new(vec![redirected_to("host1"), reached()]);
        let fixed = Dialer::new(|| Box::pin(async { Err(std::io::Error::other("closed")) }));
        let (mut cx, _events) = test_context();

        let error = Route::default()
            .connect(&mut attempts, farm(), fixed, &mut cx)
            .await
            .expect_err("cannot follow");

        assert!(
            matches!(&error, RdpError::Protocol(reason) if reason.contains("cannot follow")),
            "{error:?}"
        );
        assert_eq!(attempts.targets, ["farm:3389"]);
    }

    #[test]
    fn a_mid_session_redirect_needs_a_route_that_can_follow() {
        let pdu = redirection_to("host1");
        let fixed = Dialer::new(|| Box::pin(async { Err(std::io::Error::other("closed")) }));
        let routed = Dialer::tcp("farm", 3389);

        let fixed = Route::default().follow(&pdu, &farm(), &fixed);
        let routed = Route::default().follow(&pdu, &farm(), &routed);

        assert!(fixed.is_err());
        assert_eq!(routed.expect("followed").0.endpoint(), "host1:3389");
    }

    #[tokio::test(start_paused = true)]
    async fn a_mid_session_redirect_reconnects_to_the_target_at_once() {
        let driver = FakeDriver::new(
            vec![Ok(()), Ok(())],
            Vec::new(),
            vec![
                drawn(Ended::Redirected(hop_to("target"))),
                drawn(Ended::Closed),
            ],
        );
        let endpoints = driver.endpoints.clone();

        let (events, attempts) =
            run_supervisor(driver, 3, Arc::new(RejectUntrusted), RDP_PROMPT_TIMEOUT).await;

        assert_eq!(
            *endpoints.lock().expect("endpoints"),
            ["h:3389", "target:3389"]
        );
        assert_eq!(attempts[0], attempts[1], "no backoff sleep");
        assert_eq!(
            states(&events),
            [
                TransportState::Connecting,
                TransportState::Connected,
                TransportState::Connecting,
                TransportState::Connected,
                TransportState::Closed,
            ]
        );
        assert!(events.iter().any(
            |event| matches!(event, RdpEvent::Redirecting { endpoint } if endpoint == "target:3389")
        ));
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, RdpEvent::Reconnecting { .. }))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_redirect_does_not_use_up_a_reconnect_attempt() {
        // Two attempts allowed: the lost link is the first, the refused target the second.
        let driver = FakeDriver::new(
            vec![Ok(()), Ok(()), Err(refused()), Ok(())],
            Vec::new(),
            vec![
                drawn(Ended::Lost(lost())),
                blank(Ended::Redirected(hop_to("target"))),
            ],
        );

        let (events, _) =
            run_supervisor(driver, 2, Arc::new(RejectUntrusted), RDP_PROMPT_TIMEOUT).await;

        let counts: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                RdpEvent::Reconnecting { attempt, .. } => Some(*attempt),
                _ => None,
            })
            .collect();
        assert_eq!(
            counts,
            [1, 2],
            "the redirect between them counts for nothing"
        );
        assert_eq!(states(&events).last(), Some(&TransportState::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_link_after_a_redirect_reconnects_to_the_saved_server() {
        let driver = FakeDriver::new(
            vec![Ok(()), Ok(()), Ok(())],
            Vec::new(),
            vec![
                drawn(Ended::Redirected(hop_to("target"))),
                drawn(Ended::Lost(lost())),
            ],
        );
        let endpoints = driver.endpoints.clone();

        run_supervisor(driver, 3, Arc::new(RejectUntrusted), RDP_PROMPT_TIMEOUT).await;

        assert_eq!(
            *endpoints.lock().expect("endpoints"),
            ["h:3389", "target:3389", "h:3389"]
        );
    }
    #[test]
    fn xrdps_short_deactivate_all_is_recognised_and_nothing_else() {
        // totalLength 6, pduType DEACTIVATEALL | version 1, pduSource 1002.
        assert!(is_short_deactivate_all(&indication(&[
            6, 0, 0x16, 0, 0xEA, 0x03
        ])));
        // A demand active (type 1) of the same size, a full-size header, and garbage.
        assert!(!is_short_deactivate_all(&indication(&[
            6, 0, 0x11, 0, 0xEA, 0x03
        ])));
        assert!(!is_short_deactivate_all(&indication(&[
            10, 0, 0x16, 0, 0xEA, 0x03, 1, 0, 0, 0
        ])));
        assert!(!is_short_deactivate_all(&[3, 0, 0, 4]));
    }

    /// Share Data of type `pdu_type2` carrying `payload`, laid out as xrdp sends it on the IO
    /// channel (IronRDP cannot encode updates).
    fn share_data(pdu_type2: u8, payload: &[u8]) -> Vec<u8> {
        let total = u16::try_from(18 + payload.len()).expect("small");
        let mut data = Vec::new();
        data.extend(total.to_le_bytes());
        data.extend([0x17, 0x00, 0xEA, 0x03]); // PDUTYPE_DATAPDU, pduSource 1002
        data.extend(0x0001_03EA_u32.to_le_bytes()); // shareId
        data.extend([0, 1]); // pad1, STREAM_LOW
        data.extend(total.to_le_bytes()); // uncompressedLength
        data.extend([pdu_type2, 0, 0, 0]); // pduType2, no compression
        data.extend(payload);
        indication(&data)
    }

    #[test]
    fn slow_path_updates_are_recognised_and_finalization_messages_are_not() {
        const UPDATE: u8 = 0x02;
        const POINTER: u8 = 0x1B;
        const SYNCHRONIZE: u8 = 0x1F;
        assert!(is_slow_path_update(&share_data(UPDATE, &[1, 0, 0, 0])));
        assert!(is_slow_path_update(&share_data(POINTER, &[1, 0, 0, 0])));
        // messageType SYNCMSGTYPE_SYNC, targetUser 1002.
        assert!(!is_slow_path_update(&share_data(
            SYNCHRONIZE,
            &[1, 0, 0xEA, 0x03]
        )));
        assert!(!is_slow_path_update(&[3, 0, 0, 4]));
    }

    #[test]
    fn a_servers_monitor_layout_pdu_is_a_stage_output_and_no_error() {
        const MONITOR_LAYOUT: u8 = 0x37;
        // A monitor count of 1 followed by one 20-byte monitor definition: (0, 0) to
        // (1023, 767), primary.
        let mut one = 1_u32.to_le_bytes().to_vec();
        for edge in [0_i32, 0, 1023, 767] {
            one.extend(edge.to_le_bytes());
        }
        one.extend(1_u32.to_le_bytes());
        let frame = share_data(MONITOR_LAYOUT, &one);
        assert!(!is_slow_path_update(&frame));
        let mut stage = ActiveStageBuilder {
            static_channels: ironrdp_svc::StaticChannelSet::new(),
            user_channel_id: 1007,
            io_channel_id: 1003,
            message_channel_id: None,
            share_id: 0x0001_03EA,
            compression_type: None,
            enable_server_pointer: true,
            pointer_software_rendering: false,
        }
        .build();
        let mut image = DecodedImage::new(PixelFormat::RgbA32, 16, 16);

        let outputs = stage
            .process(&mut image, Action::X224, &frame, None)
            .expect("the stage takes the Monitor Layout PDU");

        assert!(
            matches!(outputs.as_slice(), [ActiveStageOutput::MonitorLayout(monitors)] if monitors.len() == 1),
            "{outputs:?}"
        );
    }

    #[tokio::test]
    async fn dropping_the_session_ends_its_task() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let config = RdpConfig::new(
            "127.0.0.1",
            port,
            crate::Credentials::new("u", transitus_core::logging::Secret::new("p".to_owned())),
        );
        let env = SessionEnv {
            dialer: Dialer::tcp("127.0.0.1", port),
            trust: Arc::new(CertificateTrust::pins_only(Arc::new(
                MemoryPinStore::default(),
            ))),
            gateway_trust: None,
            prompter: Arc::new(RejectUntrusted),
            connect: ConnectAttempts::limited(3, RDP_CONNECT_TIMEOUT),
            scale_override: None,
        };
        let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("fb"));
        let (session, mut events) = RdpSession::spawn(config, env, framebuffer).expect("spawn");
        // The server accepts and never answers: the session hangs in the X.224 exchange.
        let _socket = listener.accept().await.expect("accept");
        assert!(matches!(
            events.recv().await,
            Some(RdpEvent::State(TransportState::Connecting))
        ));

        drop(session);

        assert!(
            tokio::time::timeout(Duration::from_secs(5), async {
                while events.recv().await.is_some() {}
            })
            .await
            .is_ok(),
            "the task ends and drops its event sender"
        );
    }
}
