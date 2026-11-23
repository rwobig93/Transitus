//! The [`RdpSession`] handle: starts the session thread and talks to it through channels.

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use transitus_display::{DesktopSurfaces, DisplayRequest, RemoteInputEvent};

use super::driver::RdpDriver;
use super::supervisor::Supervisor;
use super::{Context, RdpEvent, SessionEnv};
use crate::channels::{ClipboardCommand, ClipboardFailure};
use crate::config::RdpConfig;
use crate::display::ResizeNegotiator;
use crate::reconnect::{Reconnector, RetryRefresh};
use crate::tls::RDP_PROMPT_TIMEOUT;

/// Queued input and display requests; input beyond this is dropped (never blocks the UI).
const COMMAND_CAPACITY: usize = 512;
/// Events waiting for the UI.
const EVENT_CAPACITY: usize = 256;

pub(super) enum Command {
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

/// A running RDP session. See [`crate::session`].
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
        let reconnector =
            Reconnector::new(env.connect).guarding_password(config.sends_password_on_connect());
        let driver = RdpDriver::new(config, env.dialer, env.trust.clone(), surfaces);
        let supervisor = Supervisor {
            trust: env.trust,
            gateway_trust: env.gateway_trust,
            prompter: env.prompter,
            prompt_timeout: RDP_PROMPT_TIMEOUT,
            reconnector,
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
