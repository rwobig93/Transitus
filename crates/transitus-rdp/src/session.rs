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
//! [`RdpError::denial_from_reason`]) ends as `Failed(Auth)`, never retried. An untrusted server
//! certificate stops the attempt and goes to the [`TrustPrompter`]; only an explicit
//! acceptance retries. A session spawned with a [`RetryRefresh`]
//! ([`RdpSession::spawn_refreshing`]) asks it after each backoff where the reconnect goes; a
//! stop ends the session as `Failed(Connect)` with the hook's reason, without another attempt.
//! Dropping the [`RdpSession`] cancels everything.
//!
//! # Connection sequence
//!
//! Dial ([`Dialer`]) -> X.224 negotiation (NLA offers CredSSP only) -> TLS with our
//! verification (`tls`) -> CredSSP (NTLM, or Kerberos when a KDC is found) -> capabilities and
//! channel join -> active stage. The desktop arrives as bitmap updates (RemoteFX, planar,
//! interleaved RLE, uncompressed; decoded by `ironrdp-session`), pointer shapes and
//! Deactivate-Reactivate sequences (resolution changes).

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
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput, fast_path};
use ironrdp_tokio::{FramedWrite as _, TokioFramed, split_tokio_framed};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transitus_core::model::RdpSecurity;
use transitus_display::{
    CursorImage, DesktopSurfaces, DisplayRequest, Rect, RemoteInputEvent, TARGET_FRAME_RATE,
};
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_proto::transport::{ErrorKind, TransportState};

use crate::channels::{Channels, ClipboardCommand, ClipboardFailure};
use crate::config::RdpConfig;
use crate::credssp::run_credssp;
use crate::display::{DesktopLayout, ResizeNegotiator};
use crate::error::RdpError;
use crate::input::InputEncoder;
use crate::kdc::KdcClient;
use crate::multimonitor::{self, MultiMonitor};
use crate::negotiation;
use crate::pins::Fingerprint;
use crate::reconnect::{Next, Reconnector, Refreshed, RetryRefresh, RetryTarget};
use crate::stream::{Dialer, RdpStream};
use crate::tls::{CertificateTrust, RDP_PROMPT_TIMEOUT, TrustPrompter, public_key};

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
    Error(String),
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
    Reconnecting {
        attempt: u32,
        max_attempts: u32,
        delay: Duration,
    },
    /// The server's clipboard holds text the session may bring home
    /// ([`RdpSession::request_clipboard`]); only sent when that direction is on.
    ClipboardOffered,
}

/// What a connection negotiated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub security: RdpSecurity,
    pub certificate: Fingerprint,
}

/// Everything a session needs besides its [`RdpConfig`].
#[derive(Clone)]
pub struct SessionEnv {
    pub dialer: Dialer,
    pub trust: Arc<CertificateTrust>,
    pub prompter: Arc<dyn TrustPrompter>,
    pub reconnect: ReconnectPolicy,
    /// Desktop scale override in percent (see `display`).
    pub scale_override: Option<u32>,
}

enum Command {
    Input(Vec<RemoteInputEvent>),
    Display(DisplayRequest),
    Clipboard(ClipboardCommand),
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
        // 7-3: a multi-monitor session keeps its layout whatever the widgets ask for.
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
            prompter: env.prompter,
            prompt_timeout: RDP_PROMPT_TIMEOUT,
            connect_timeout: RDP_CONNECT_TIMEOUT,
            reconnector: Reconnector::new(env.reconnect),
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
}

/// Connect, prompt, reconnect: the session's state machine (see the module docs).
struct Supervisor {
    trust: Arc<CertificateTrust>,
    prompter: Arc<dyn TrustPrompter>,
    /// How long a certificate question may stay unanswered before it counts as rejected.
    prompt_timeout: Duration,
    /// Bound on one connect, certificate questions excluded.
    connect_timeout: Duration,
    reconnector: Reconnector,
    /// Asked before every automatic reconnect.
    refresh: Option<Box<dyn RetryRefresh>>,
}

impl Supervisor {
    async fn run<D: Driver>(mut self, mut driver: D, cx: &mut Context) {
        cx.emit(RdpEvent::State(TransportState::Connecting)).await;
        let close = cx.close.clone();
        // Connect time of the current connect so far; an accepted certificate carries it over.
        let mut spent = Duration::ZERO;
        loop {
            cx.shown = false;
            let budget = self.connect_timeout.saturating_sub(spent);
            let started = Instant::now();
            let attempt = tokio::select! {
                () = close.cancelled() => Err(None),
                result = tokio::time::timeout(budget, driver.connect(cx)) => match result {
                    Ok(result) => result.map_err(Some),
                    Err(_) => Err(Some(RdpError::ConnectTimedOut(self.connect_timeout))),
                },
            };
            spent += started.elapsed();
            if !matches!(attempt, Err(Some(RdpError::Untrusted(_)))) {
                spent = Duration::ZERO;
            }
            let failure = match attempt {
                Err(None) => return cx.emit(RdpEvent::State(TransportState::Closed)).await,
                Ok(()) => {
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
                            cx.emit(RdpEvent::Error(reason)).await;
                            let state = match denial {
                                Some(denial) => TransportState::Failed(denial.kind()),
                                None => TransportState::Closed,
                            };
                            return cx.emit(RdpEvent::State(state)).await;
                        }
                        Ended::Lost(error) => error,
                    }
                }
                Err(Some(RdpError::Untrusted(certificate))) => {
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
                        Ok(decision) => match self.trust.decide(&certificate, decision).await {
                            // Accepted: try again right away.
                            Ok(()) => continue,
                            Err(error) => error,
                        },
                        // The dropped question withdraws its dialog.
                        Err(_) => RdpError::CertificatePromptTimedOut,
                    }
                }
                Err(Some(error)) => error,
            };
            match self.reconnector.on_failure(&failure) {
                Next::Retry { attempt, delay } => {
                    tracing::info!(attempt, ?delay, error = %failure, "RDP connection lost, reconnecting");
                    cx.emit(RdpEvent::Error(failure.to_string())).await;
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
                        cx.emit(RdpEvent::Error(reason)).await;
                        return cx
                            .emit(RdpEvent::State(TransportState::Failed(ErrorKind::Connect)))
                            .await;
                    }
                    cx.emit(RdpEvent::State(TransportState::Connecting)).await;
                }
                Next::GiveUp => {
                    tracing::info!(error = %failure, "RDP session failed");
                    cx.emit(RdpEvent::Error(failure.to_string())).await;
                    return cx
                        .emit(RdpEvent::State(TransportState::Failed(failure.kind())))
                        .await;
                }
            }
        }
    }

    /// Asks the refresh hook where the coming reconnect goes and applies its answer; the
    /// reason when it stops the session instead. The hook runs on this session's own thread,
    /// so a short blocking read there holds up no other session.
    fn refresh<D: Driver>(&mut self, driver: &mut D) -> Option<String> {
        match self.refresh.as_mut()?.refresh() {
            Refreshed::Keep => None,
            Refreshed::Update(target) => {
                self.reconnector.set_policy(target.reconnect.clone());
                driver.retarget(target);
                None
            }
            Refreshed::Stop(reason) => Some(reason),
        }
    }
}

type Reader = TokioFramed<ReadHalf<Box<dyn RdpStream>>>;
type Writer = TokioFramed<WriteHalf<Box<dyn RdpStream>>>;

/// The IronRDP state of one live connection.
struct Active {
    reader: Reader,
    writer: Writer,
    stage: ActiveStage,
    image: DecodedImage,
    activation: ironrdp_connector::connection_activation::ConnectionActivationFactory,
    /// Set by the display control channel when the server's capabilities arrive.
    display_control: Arc<AtomicBool>,
    /// The connection sent the monitor layout to the server (the server took extended client
    /// data), so the display control layout would repeat it.
    monitors_announced: bool,
}

/// The real [`Driver`]: IronRDP over the dialled stream.
struct RdpDriver {
    config: RdpConfig,
    dialer: Dialer,
    trust: Arc<CertificateTrust>,
    surfaces: DesktopSurfaces,
    /// 7-3: where the server desktop's top-left lies in the monitor layout (see
    /// `multimonitor`); (0, 0) otherwise.
    origin: (u32, u32),
    active: Option<Active>,
    /// Clipboard and drive (7-4), smart card (7-11).
    channels: Channels,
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
            config,
            dialer,
            trust,
            surfaces,
            origin: (0, 0),
            active: None,
        }
    }

    async fn establish(&mut self, cx: &mut Context) -> Result<(), RdpError> {
        self.active = None;
        let endpoint = self.config.endpoint();
        let layout = cx.negotiator.connect_layout();
        let connection = self
            .dialer
            .dial()
            .await
            .map_err(|source| RdpError::Connect {
                endpoint: endpoint.clone(),
                source,
            })?;
        let display_control = Arc::new(AtomicBool::new(false));
        let ready = display_control.clone();
        let drdynvc =
            DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(move |_caps| {
                ready.store(true, Ordering::Release);
                Ok(Vec::new())
            }));
        let mut connector = ClientConnector::new(
            self.config
                .connector_config(layout, cx.negotiator.scale_override())?,
            connection.local_addr,
        )
        .with_static_channel(drdynvc);
        self.channels
            .attach(&mut connector, &self.config.client_name);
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
        let (tls, certificate) = self
            .trust
            .upgrade(stream, &self.config.host, &endpoint)
            .await?;
        let nla = self.config.security_in_use() == RdpSecurity::Nla;
        let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
        let server_key = public_key(&certificate)?;
        let stream: Box<dyn RdpStream> = Box::new(tls);
        let mut framed = TokioFramed::new_with_leftover(stream, leftover);
        let server_name = ServerName::new(self.config.host.clone());
        if connector.should_perform_credssp() {
            run_credssp(
                &mut connector,
                &mut framed,
                &mut KdcClient,
                server_name.clone(),
                server_key.clone(),
                self.kerberos(),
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
            self.kerberos(),
        )
        .await
        .map_err(connector_error)?;
        let result = connected(outcome)?;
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
            activation: result.activation_factory,
            display_control,
            monitors_announced,
        });
        cx.emit(RdpEvent::Connected(ConnectionInfo {
            security: self.config.security_in_use(),
            certificate: Fingerprint::of(&certificate),
        }))
        .await;
        cx.emit(desktop_event(size.width, size.height, &cx.negotiator))
            .await;
        Ok(())
    }

    /// Kerberos (SPNEGO) when a KDC is known for the account's realm, plain NTLM otherwise:
    /// SPNEGO-wrapped NTLM is refused by some servers (FreeRDP 2), raw NTLM by none.
    fn kerberos(&self) -> Option<KerberosConfig> {
        let realm = crate::kdc::realm(&self.config.credentials)?;
        ironrdp_connector::sspi::detect_kdc_url(&realm)?;
        Some(KerberosConfig {
            kdc_proxy_url: None,
            hostname: self.config.client_name.clone(),
        })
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
    /// the updates that arrived before it finished (7-3, see [`reactivation_step`]).
    async fn reactivate(
        &mut self,
        active: &mut Active,
    ) -> Result<(u16, u16, Vec<Vec<u8>>), RdpError> {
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
            if let ConnectionActivationState::Redirected { .. } = state {
                return Err(RdpError::redirected());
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
                active.stage.set_fastpath_processor(
                    fast_path::ProcessorBuilder {
                        io_channel_id: sequence.io_channel_id(),
                        user_channel_id: sequence.user_channel_id(),
                        share_id,
                        enable_server_pointer,
                        pointer_software_rendering,
                    }
                    .build(),
                );
                if !active
                    .stage
                    .set_static_channel_chunk_size(static_channel_chunk_size)
                {
                    return Err(RdpError::Protocol(
                        "invalid virtual channel chunk size".into(),
                    ));
                }
                active.stage.set_share_id(share_id);
                active
                    .stage
                    .set_enable_server_pointer(enable_server_pointer);
                self.resize_framebuffer(desktop_size.width, desktop_size.height)?;
                return Ok((desktop_size.width, desktop_size.height, early));
            }
        }
    }

    /// Draws the slow-path updates that arrived during a reactivation (7-3), now that the new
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
                            // Remove once ironrdp-session handles the Monitor Layout PDU itself.
                            Err(_) if is_monitor_layout(&payload) => {
                                tracing::debug!("monitor layout PDU ignored");
                                Ok(Vec::new())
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
                // 7-11: answers of the smart card threads.
                replies = self.channels.smartcard_replies() => {
                    match self.channels.smartcard(replies, &active.stage) {
                        Ok(frame) => Ok(frame.map(ActiveStageOutput::ResponseFrame).into_iter().collect()),
                        Err(err) => return Ended::Lost(err),
                    }
                }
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
            let mut drew = false;
            for output in outputs {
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
                        Ok((width, height, early)) => {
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
                    ActiveStageOutput::ServerRedirection(_) => {
                        return Ended::Lost(RdpError::redirected());
                    }
                    ActiveStageOutput::PointerPosition { .. }
                    | ActiveStageOutput::MultitransportRequest(_)
                    | ActiveStageOutput::AutoDetect(_) => {}
                    // Not used yet; never logged with their content (session info carries secrets).
                    ActiveStageOutput::MonitorLayout(_)
                    | ActiveStageOutput::SaveSessionInfo { .. }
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
                // 7-3: a multi-monitor session switches to its layout now, unless it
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
        self.active_loop(&mut active, cx).await
    }

    fn retarget(&mut self, target: RetryTarget) {
        self.config.host = target.host;
        self.config.port = target.port;
        self.config.security = target.security;
        self.dialer = target.dialer;
    }
}

/// The connection of a finished connect; a server redirection is not followed yet.
fn connected(outcome: ConnectionOutcome) -> Result<ConnectionResult, RdpError> {
    match outcome {
        ConnectionOutcome::Connected(result) => Ok(result),
        ConnectionOutcome::Redirected(_) => Err(RdpError::redirected()),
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

/// Whether `frame` is a Monitor Layout PDU (Share Data on the IO channel), which ironrdp-session
/// rejects as an unhandled PDU.
fn is_monitor_layout(frame: &[u8]) -> bool {
    let Ok(indication) = ironrdp_pdu::mcs::decode_send_data_indication(frame) else {
        return false;
    };
    matches!(
        indication.decode_user_data::<ShareControlHeader>(),
        Ok(ShareControlHeader {
            share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::MonitorLayout(_),
                ..
            }),
            ..
        })
    )
}

/// `single_sequence_step_read` for the reactivation sequence, keeping slow-path updates in
/// `early` for [`RdpDriver::replay`]: xrdp sends them before its Synchronize PDU when it applies
/// a multi-monitor layout (7-3), and the connector's finalization refuses them.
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

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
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

/// Sends the monitor layout of a multi-monitor session (7-3).
async fn send_monitor_layout(
    active: &mut Active,
    monitors: &MultiMonitor,
    scale_override: Option<u32>,
) -> Result<(), RdpError> {
    let layout = monitors.monitor_layout(scale_override)?;
    let Some(frame) = crate::multimonitor::encode(&mut active.stage, layout) else {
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

    use transitus_display::{Framebuffer, SharedFramebuffer};

    use super::*;
    use crate::pins::MemoryPinStore;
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
            }
        }
    }

    impl Driver for FakeDriver {
        async fn connect(&mut self, _cx: &mut Context) -> Result<(), RdpError> {
            self.attempts.lock().expect("attempts").push(Instant::now());
            self.endpoints
                .lock()
                .expect("endpoints")
                .push(self.endpoint.clone());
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
        let attempts = driver.attempts.clone();
        let (_commands, command_rx) = mpsc::channel(8);
        let (events, mut event_rx) = mpsc::channel(256);
        let mut cx = Context {
            commands: command_rx,
            events,
            negotiator: ResizeNegotiator::new(DesktopLayout::default(), None),
            close: CancellationToken::new(),
            shown: false,
        };
        let supervisor = Supervisor {
            trust: Arc::new(CertificateTrust::pins_only(Arc::new(
                MemoryPinStore::default(),
            ))),
            prompter,
            prompt_timeout,
            connect_timeout: RDP_CONNECT_TIMEOUT,
            reconnector: Reconnector::new(Reconnector::policy(max_attempts)),
            refresh,
        };
        supervisor.run(driver, &mut cx).await;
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
            reconnect: Reconnector::policy(max_attempts),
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
            RdpEvent::Error(reason) => Some(reason.as_str()),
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
    async fn a_failed_first_connect_and_a_server_logoff_are_not_retried() {
        let (events, attempts) =
            supervise(vec![Err(refused())], vec![], 5, Arc::new(RejectUntrusted)).await;
        assert_eq!(attempts.len(), 1);
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Connect))
        );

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
                .any(|e| matches!(e, RdpEvent::Error(reason) if reason == "logged off"))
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
                .any(|e| matches!(e, RdpEvent::Error(reason) if *reason == denied))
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
            Some(&TransportState::Failed(ErrorKind::Connect))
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
            |e| matches!(e, RdpEvent::Error(reason) if reason == "the certificate question timed out")
        ));
        assert_eq!(
            states(&events).last(),
            Some(&TransportState::Failed(ErrorKind::Connect))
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
        assert_eq!(attempts.len(), 1, "a first connect is not retried");
        let timed_out = RdpError::ConnectTimedOut(RDP_CONNECT_TIMEOUT).to_string();
        assert!(timed_out.contains("timed out"));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RdpEvent::Error(reason) if *reason == timed_out))
        );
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
                Some(&TransportState::Failed(ErrorKind::Connect)),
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

    #[test]
    fn a_server_redirection_fails_the_connect_with_a_protocol_error() {
        let outcome = ConnectionOutcome::Redirected(Box::default());
        let error = connected(outcome).expect_err("not followed");
        assert!(
            matches!(&error, RdpError::Protocol(reason) if reason.contains("redirected")),
            "{error:?}"
        );
        assert!(!error.is_transient(), "never retried");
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
    fn only_a_monitor_layout_pdu_is_recognised_as_one() {
        const MONITOR_LAYOUT: u8 = 0x37;
        // A monitor count of 1 followed by one 20-byte monitor definition.
        let mut one = 1_u32.to_le_bytes().to_vec();
        one.extend([0; 20]);
        assert!(is_monitor_layout(&share_data(
            MONITOR_LAYOUT,
            &[0, 0, 0, 0]
        )));
        assert!(is_monitor_layout(&share_data(MONITOR_LAYOUT, &one)));
        assert!(!is_monitor_layout(&share_data(0x02, &[1, 0, 0, 0])));
        assert!(!is_monitor_layout(&share_data(0x1F, &[1, 0, 0xEA, 0x03])));
        assert!(!is_monitor_layout(&[3, 0, 0, 4]));
        assert!(!is_slow_path_update(&share_data(
            MONITOR_LAYOUT,
            &[0, 0, 0, 0]
        )));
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
            prompter: Arc::new(RejectUntrusted),
            reconnect: Reconnector::policy(3),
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
