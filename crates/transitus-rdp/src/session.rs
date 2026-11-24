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
//!
//! [`Reconnector`]: crate::reconnect::Reconnector
//! [`RetryRefresh`]: crate::reconnect::RetryRefresh

mod driver;
mod handle;
mod route;
mod supervisor;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use transitus_core::model::RdpSecurity;
use transitus_display::CursorImage;
use transitus_proto::attempts::ConnectAttempts;
use transitus_proto::transport::TransportState;

use self::handle::Command;
pub use self::handle::{InputProbe, RdpInput, RdpSession};
use crate::channels::webauthn::OperationKind;
use crate::display::ResizeNegotiator;
use crate::error::{RdpError, RdpFailure};
use crate::gateway::GatewayLimits;
use crate::graphics::H264Unavailable;
use crate::pins::Fingerprint;
use crate::reconnect::RetryTarget;
use crate::redirect::RedirectHop;
use crate::stream::Dialer;
use crate::tls::{CertificateTrust, TrustPrompter};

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
    ///
    /// [`TARGET_FRAME_RATE`]: transitus_display::TARGET_FRAME_RATE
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
    /// Why this connection draws with the classic codecs only: the graphics pipeline of an
    /// earlier connection of this session failed with this reason. `None` otherwise; a session
    /// started anew offers the pipeline again.
    pub graphics_pipeline_failed: Option<String>,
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
    /// The server redirected the session to another server (boxed: `Ended` is the error side of
    /// every step of the active loop).
    Redirected(Box<RedirectHop>),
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

#[cfg(test)]
mod tests;
