//! Session lifecycle: one call from a byte stream to framebuffer updates, and the
//! reconnecting connection the app runs per VNC tab.
//!
//! - [`SessionState`] is what the handshake leaves for the life of the connection, including
//!   the persistent weak-auth flag (`security.md` section 4).
//! - [`RfbSession`] is one connection: [`RfbSession::establish`] runs the security
//!   negotiation, `ClientInit`/`ServerInit`, asks for [`PREFERRED_PIXEL_FORMAT`] and
//!   advertises every decoder plus Extended Clipboard; the session loop then decodes
//!   updates into a [`FramebufferSink`] as RGBA and turns the app's [`SessionHandle`] calls
//!   into client messages.
//! - [`RfbConnection`] is the display-oriented `Transport`-style lifecycle: connect, run,
//!   reconnect with backoff after a transient loss ([`ReconnectPolicy`]), close. A
//!   user-initiated close, an authentication failure or a refused server identity never
//!   reconnects. An owner can decide each reconnect's stream and security again, or stop the
//!   reconnects ([`RfbConnection::spawn_respec`], [`Respec`]).
//!
//! # Rules the session enforces
//!
//! - **View-only** drops every outbound key, pointer and clipboard message while inbound
//!   updates keep being applied.
//! - **Clipboard** transfers are driven by the caller (the `ClipboardBridge` bounds them):
//!   the session announces local text with `Notify` and provides it on `Request`, and asks for
//!   remote text only when [`SessionHandle::request_clipboard`] is called. Its `Caps` accept no
//!   unsolicited data (every size 0), so nothing arrives unless the caller asked. A request the
//!   server never answers is the caller's timeout; a late answer is discarded.
//! - **Updates**: ContinuousUpdates once the server confirms it, incremental polling otherwise;
//!   a full refresh after every resize.
//! - **Screen layouts**: ExtendedDesktopSize layouts are reported as
//!   [`SessionEvent::DesktopLayout`]; only one that changes the framebuffer size resizes it (a
//!   same-size layout never triggers the full refresh, which would make the server answer with
//!   another layout forever). [`SessionHandle::set_desktop_size`] is sent only once the server
//!   has sent a layout, and never in view-only.
//! - **Flushing**: [`RfbClient`] never flushes, so the loop flushes before every wait.

use std::fmt;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};
use transitus_proto::attempts::ConnectAttempts;
use transitus_proto::timeout::pausable_timeout;

use crate::client::{RfbClient, ServerMessage};
use crate::decoder::{COPY_RECT_ENCODING, CopyRectSource, DecodedRectangle, DecoderRegistry};
use crate::decoders::common::PixelCodec;
use crate::decoders::{
    HEXTILE_ENCODING, TIGHT_ENCODING, TIGHT_PNG_ENCODING, TightCompressionLevel, TightJpegQuality,
    ZRLE_ENCODING,
};
use crate::encodings::{EncodingId, EncodingList};
use crate::error::{FailureKind, RfbError, RfbFailure};
use crate::handshake::HandshakeState;
use crate::multimonitor::{ExtendedDesktopSize, SetDesktopSize};
use crate::pixel_format::PixelFormat;
use crate::pseudo::continuous_updates::{EnableContinuousUpdates, UpdateMode};
use crate::pseudo::cursor::CursorImage;
use crate::pseudo::extended_clipboard::{
    ClipboardFormat, ClipboardFormats, ClipboardItem, ExtendedClipboardEncoding,
    ExtendedClipboardMessage,
};
use crate::pseudo::{PseudoRectangle, ServerFeatures};
use crate::security::{
    BoxFuture, Classification, NegotiatedSecurity, SecureStream, SecurityNegotiator,
    SecurityRegistry, ServerIdentity,
};
use crate::version::ProtocolVersion;

/// State carried for the life of an RFB connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionState {
    /// The negotiated protocol version.
    pub version: ProtocolVersion,
    /// The negotiated security type's wire id.
    pub security_type: u8,
    /// Set once, for the life of the session, when the negotiated security
    /// type leaves the connection without transport confidentiality (`None`
    /// or classic VNC auth). the VNC session layer surfaces this as a non-dismissable
    /// indicator for the session's duration, not a one-time toast (this
    /// item's brief step 4; `security.md` section 4's DES-only warning
    /// requirement).
    pub weak_auth: bool,
}

impl SessionState {
    /// Builds session state from a completed handshake, looking up the
    /// negotiated security type's [`crate::security::SecurityType::is_weak`]
    /// flag in `registry`. This works for any registered security type,
    /// including ones VNC trust adds later - the flag is derived from the trait,
    /// not a hardcoded list of ids, so a strong future type (e.g. VeNCrypt
    /// with TLS) correctly leaves the flag unset even though this item does
    /// not implement it.
    pub fn from_handshake(
        state: HandshakeState,
        registry: &SecurityRegistry,
    ) -> Result<Self, RfbError> {
        let HandshakeState::Authenticated {
            version,
            security_type,
        } = state
        else {
            return Err(RfbError::InvalidTransition(
                "SessionState::from_handshake requires an Authenticated handshake",
            ));
        };

        // A security type absent from the registry cannot have been chosen
        // by `Handshake::choose_security_type` (it only ever selects ids
        // present in the registry it was given), so this only happens if a
        // caller hand-builds a `HandshakeState::Authenticated` directly with
        // a type never registered anywhere. Treat that defensively as weak
        // rather than panicking or silently trusting an unknown type.
        let weak_auth = registry
            .get(security_type)
            .map(|security_type| security_type.is_weak())
            .unwrap_or(true);

        Ok(Self {
            version,
            security_type,
            weak_auth,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Types shared with the display layer
// ---------------------------------------------------------------------------------------------

/// The pixel format the session asks for: 32 bits, little-endian, red in the lowest byte, so
/// a pixel's bytes are already R, G, B (the display's RGBA8 minus alpha).
pub const PREFERRED_PIXEL_FORMAT: PixelFormat = PixelFormat {
    bits_per_pixel: 32,
    depth: 24,
    big_endian: false,
    true_colour: true,
    red_max: 255,
    green_max: 255,
    blue_max: 255,
    red_shift: 0,
    green_shift: 8,
    blue_shift: 16,
};

/// One drawing step of a framebuffer update, in remote framebuffer pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DrawOp {
    /// The framebuffer is now `width` x `height` (at connect and on DesktopSize).
    Resize { width: u16, height: u16 },
    /// Opaque RGBA8 pixels, row-major, for the rectangle; `encoding` is the wire encoding it
    /// arrived in (diagnostics only).
    Pixels {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        encoding: i32,
        rgba: Vec<u8>,
    },
    /// Copy the `width` x `height` block at (`src_x`, `src_y`) to (`x`, `y`) (CopyRect).
    Copy {
        src_x: u16,
        src_y: u16,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    },
}

/// Where decoded updates go (the VNC session layer implements it over the `SharedFramebuffer`). `apply` gets
/// one server update's steps, in order, so an implementation locks once per update. An error
/// (a rectangle outside the framebuffer, a size it refuses) ends the session as a protocol
/// error.
pub trait FramebufferSink: Send {
    fn apply(&mut self, ops: &[DrawOp]) -> Result<(), String>;
}

/// Default bound on one connect: dial, security handshake and init. Time a server identity
/// question waits on the user does not count.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The wait between a first-connect attempt failing and the next starting.
pub const CONNECT_PAUSE: Duration = Duration::from_secs(2);

/// Per-connection choices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOptions {
    /// `ClientInit` shared flag: leave other viewers connected.
    pub shared: bool,
    /// Start in view-only mode (see [`SessionHandle::set_view_only`]).
    pub view_only: bool,
    /// Tight JPEG quality 0-9; `None` keeps Tight lossless.
    pub jpeg_quality: Option<u8>,
    /// Tight zlib level 0-9; `None` leaves it to the server.
    pub compression_level: Option<u8>,
    /// The first connect's total attempts, the pause between them and the bound on each
    /// attempt (first connect and reconnects alike, identity questions excluded; without one
    /// [`DEFAULT_CONNECT_TIMEOUT`] applies).
    pub connect: ConnectAttempts,
    /// Offer only this real encoding (plus the Raw and CopyRect baseline) so the server has
    /// no other choice; `None` offers every decoder. For interop tests.
    pub only_encoding: Option<ForcedEncoding>,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            shared: true,
            view_only: false,
            jpeg_quality: None,
            compression_level: Some(2),
            connect: ConnectAttempts::new(1, Some(DEFAULT_CONNECT_TIMEOUT), CONNECT_PAUSE),
            only_encoding: None,
        }
    }
}

/// A real encoding [`SessionOptions::only_encoding`] can pin the offer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForcedEncoding {
    Raw,
    Hextile,
    Zrle,
    Tight,
}

impl ForcedEncoding {
    /// Parses `raw`, `hextile`, `zrle` or `tight` (any case).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "raw" => Some(Self::Raw),
            "hextile" => Some(Self::Hextile),
            "zrle" => Some(Self::Zrle),
            "tight" => Some(Self::Tight),
            _ => None,
        }
    }

    /// The encoding's wire value.
    pub const fn wire_value(self) -> i32 {
        match self {
            Self::Raw => EncodingId::Raw.wire_value(),
            Self::Hextile => HEXTILE_ENCODING,
            Self::Zrle => ZRLE_ENCODING,
            Self::Tight => TIGHT_ENCODING,
        }
    }
}

impl SessionOptions {
    /// The `SetEncodings` list: every decoder (or only the forced one and the baseline), the
    /// pseudo-encodings the session handles, Extended Clipboard and the optional Tight hints.
    pub fn encodings(&self) -> EncodingList {
        let mut list = match self.only_encoding {
            None => EncodingList::extended(),
            Some(forced) => {
                let mut list = EncodingList::new();
                if forced != ForcedEncoding::Raw {
                    list.push(EncodingId::Other(forced.wire_value()));
                }
                list.push(EncodingId::Raw).push(EncodingId::CopyRect);
                list.push_handled_pseudos();
                list
            }
        };
        list.push_pseudo(&ExtendedClipboardEncoding);
        if let Some(level) = self.compression_level {
            list.push_pseudo(&TightCompressionLevel::new(level));
        }
        if let Some(quality) = self.jpeg_quality {
            list.push_pseudo(&TightJpegQuality::new(quality));
        }
        list
    }
}

/// What a connection negotiated, for the session's status and warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// The desktop name from `ServerInit` (untrusted server text).
    pub name: String,
    pub width: u16,
    pub height: u16,
    pub state: SessionState,
    pub security: NegotiatedSecurity,
    /// The identity trust accepted (TLS certificate or RA2 key); `None` when the security type
    /// presents none.
    pub identity: Option<ServerIdentity>,
}

impl SessionInfo {
    /// The classification the persistent unencrypted-connection indicator reads.
    pub fn classification(&self) -> Classification {
        self.security.classification()
    }
}

/// Connection state reported by [`RfbConnection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkState {
    /// A first-connect attempt starts: number `attempt` of `of`, each bounded by the connect
    /// timeout. `last_error` is why the attempt before it failed.
    Connecting {
        attempt: u32,
        of: u32,
        last_error: Option<RfbFailure>,
    },
    /// The link was lost; attempt `attempt` of `max_attempts` starts after `delay`.
    Reconnecting {
        attempt: u32,
        max_attempts: u32,
        delay: Duration,
        reason: RfbFailure,
    },
    /// Ended for good: `None` when the user closed it, otherwise why.
    Closed { error: Option<RfbFailure> },
}

/// What a connection reports to its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    Link(LinkState),
    /// The kind of I/O error behind the [`LinkState::Closed`] error that follows, and the
    /// `host:port` it failed at when that is known (a jump host that refused).
    ErrorSource {
        io: std::io::ErrorKind,
        at: Option<String>,
    },
    Connected(SessionInfo),
    /// Updates reached the sink since the owner last called
    /// [`SessionHandle::redraw_taken`]; at most one is outstanding at a time.
    Redraw,
    Cursor(CursorImage),
    /// The server confirmed optional extensions (QEMU key events, ContinuousUpdates, ...).
    Features(ServerFeatures),
    Bell,
    /// Clipboard text the server pushed (legacy cut text, or an unrequested `Provide`).
    ClipboardText(String),
    /// The server announced clipboard text (Extended Clipboard `Notify`); fetch it with
    /// [`SessionHandle::request_clipboard`] if policy allows.
    ClipboardOffered,
    /// The server's screen layout, or its answer to [`SessionHandle::set_desktop_size`].
    /// A size change in it already reached the sink as a [`DrawOp::Resize`].
    DesktopLayout(ExtendedDesktopSize),
}

type Reply<T> = oneshot::Sender<Result<T, String>>;

enum Command {
    Key {
        down: bool,
        keysym: u32,
        keycode: Option<u32>,
    },
    Pointer {
        buttons: u8,
        x: u16,
        y: u16,
    },
    ViewOnly(bool),
    SendClipboard(String, Reply<()>),
    RequestClipboard(Reply<String>),
    Refresh,
    SetDesktopSize(SetDesktopSize),
    Close,
}

/// Commands queued while the network is slow before input is dropped.
const COMMAND_QUEUE: usize = 4096;

/// The owner's side of a connection: input, clipboard, view-only and close. Cheap to clone;
/// calls never block (input is dropped, not queued without bound, when the link stalls).
#[derive(Clone)]
pub struct SessionHandle {
    tx: mpsc::Sender<Command>,
    redraw: Arc<AtomicBool>,
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionHandle")
    }
}

impl SessionHandle {
    fn push(&self, command: Command) -> bool {
        self.tx.try_send(command).is_ok()
    }

    /// A key transition: `keysym` is an X11 keysym; `keycode` the QEMU "QNum" hardware code,
    /// sent in a QEMU extended key event when the server confirmed support.
    pub fn key(&self, down: bool, keysym: u32, keycode: Option<u32>) -> bool {
        self.push(Command::Key {
            down,
            keysym,
            keycode,
        })
    }

    /// The pointer position and button mask (bit N = button N+1 held).
    pub fn pointer(&self, buttons: u8, x: u16, y: u16) -> bool {
        self.push(Command::Pointer { buttons, x, y })
    }

    pub fn set_view_only(&self, view_only: bool) -> bool {
        self.push(Command::ViewOnly(view_only))
    }

    /// Asks for a full (non-incremental) update.
    pub fn refresh(&self) -> bool {
        self.push(Command::Refresh)
    }

    /// Asks the server for a desktop size and screen layout (checked against the client's
    /// ceiling when `request` was built). The answer arrives as [`SessionEvent::DesktopLayout`].
    /// Dropped in view-only and before the server has sent a layout
    /// ([`ServerFeatures::extended_desktop_size`]), since the spec forbids sending it then.
    pub fn set_desktop_size(&self, request: SetDesktopSize) -> bool {
        self.push(Command::SetDesktopSize(request))
    }

    /// Ends the connection for good (no reconnect).
    pub fn close(&self) -> bool {
        self.push(Command::Close)
    }

    /// Offers local clipboard text to the server. Resolves once announced (Extended Clipboard,
    /// provided when the server asks) or sent (legacy cut text, Latin-1). Refused in view-only.
    pub fn send_clipboard(
        &self,
        text: String,
    ) -> impl Future<Output = Result<(), String>> + Send + use<> {
        let (reply, answer) = oneshot::channel();
        let queued = self.push(Command::SendClipboard(text, reply));
        async move { settle(queued, answer).await }
    }

    /// Fetches the server's clipboard text (after [`SessionEvent::ClipboardOffered`]). Never
    /// resolves if the server never answers: bound it (the `ClipboardBridge`).
    pub fn request_clipboard(&self) -> impl Future<Output = Result<String, String>> + Send + use<> {
        let (reply, answer) = oneshot::channel();
        let queued = self.push(Command::RequestClipboard(reply));
        async move { settle(queued, answer).await }
    }

    /// Acknowledges a [`SessionEvent::Redraw`], so the next update sends another.
    pub fn redraw_taken(&self) {
        self.redraw.store(false, Ordering::Release);
    }
}

async fn settle<T>(
    queued: bool,
    answer: oneshot::Receiver<Result<T, String>>,
) -> Result<T, String> {
    if !queued {
        return Err("the session is not accepting commands".to_owned());
    }
    answer.await.unwrap_or_else(|_| {
        Err("the session ended or a newer transfer replaced this one".to_owned())
    })
}

/// Sends events, collapsing redraw notifications until the owner takes the last one.
struct Events {
    deliver: Box<dyn Fn(SessionEvent) -> bool + Send + Sync>,
    redraw: Arc<AtomicBool>,
}

impl Events {
    /// False when the owner is gone.
    fn send(&self, event: SessionEvent) -> bool {
        (self.deliver)(event)
    }

    fn redraw(&self) -> bool {
        if self.redraw.swap(true, Ordering::AcqRel) {
            return true;
        }
        self.send(SessionEvent::Redraw)
    }
}

// ---------------------------------------------------------------------------------------------
// One connection
// ---------------------------------------------------------------------------------------------

/// Why [`RfbSession::run`] returned without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    /// [`SessionHandle::close`].
    Closed,
    /// Every handle or the event receiver was dropped.
    OwnerGone,
}

/// One established RFB connection. See the module docs.
pub struct RfbSession<S> {
    client: RfbClient<BufReader<SecureStream<S>>>,
    format: PixelFormat,
    codec: PixelCodec,
    width: u16,
    height: u16,
    info: SessionInfo,
    view_only: bool,
    mode: UpdateMode,
    features: ServerFeatures,
    /// Local text announced with `Notify`, provided on `Request`.
    offered: Option<String>,
    /// The caller waiting for the server's `Provide`.
    waiting: Option<Reply<String>>,
}

impl<S> fmt::Debug for RfbSession<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RfbSession")
            .field("info", &self.info)
            .field("view_only", &self.view_only)
            .finish_non_exhaustive()
    }
}

impl<S> RfbSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Negotiates security over `stream`, initialises the session and asks for the first full
    /// update.
    pub async fn establish(
        stream: S,
        negotiator: &SecurityNegotiator,
        options: &SessionOptions,
    ) -> Result<Self, RfbError> {
        let negotiated = negotiator.negotiate(stream).await?;
        let state = negotiated.session();
        let security = negotiated.security();
        let identity = negotiated.identity().cloned();
        let mut client = negotiated
            .into_client()
            .with_decoder_registry(DecoderRegistry::with_extended())
            .map_stream(BufReader::new);
        let init = client.init(options.shared).await?;
        client.set_pixel_format(&PREFERRED_PIXEL_FORMAT).await?;
        client.set_encodings(&options.encodings()).await?;
        client
            .request_framebuffer_update(
                false,
                0,
                0,
                init.framebuffer_width,
                init.framebuffer_height,
            )
            .await?;
        client.stream_mut().flush().await?;
        let info = SessionInfo {
            name: init.name,
            width: init.framebuffer_width,
            height: init.framebuffer_height,
            state,
            security,
            identity,
        };
        Ok(Self {
            client,
            format: PREFERRED_PIXEL_FORMAT,
            codec: PixelCodec::new(&PREFERRED_PIXEL_FORMAT)?,
            width: info.width,
            height: info.height,
            info,
            view_only: options.view_only,
            mode: UpdateMode::Polling,
            features: ServerFeatures::default(),
            offered: None,
            waiting: None,
        })
    }

    pub fn info(&self) -> &SessionInfo {
        &self.info
    }

    /// Runs until the owner closes the session or the connection fails.
    async fn run(
        mut self,
        sink: &mut dyn FramebufferSink,
        commands: &mut mpsc::Receiver<Command>,
        events: &Events,
    ) -> Result<Ended, RfbError> {
        let initial = [DrawOp::Resize {
            width: self.width,
            height: self.height,
        }];
        sink.apply(&initial).map_err(RfbError::Protocol)?;
        loop {
            self.client.stream_mut().flush().await?;
            tokio::select! {
                command = commands.recv() => {
                    let Some(command) = command else {
                        return Ok(Ended::OwnerGone);
                    };
                    if self.command(command).await? {
                        return Ok(Ended::Closed);
                    }
                }
                ready = readable(self.client.stream_mut()) => {
                    ready?;
                    let message = self.client.read_server_message(&self.format).await?;
                    if !self.message(message, sink, events).await? {
                        return Ok(Ended::OwnerGone);
                    }
                }
            }
        }
    }

    /// Handles one command; true when it closes the session.
    async fn command(&mut self, command: Command) -> Result<bool, RfbError> {
        match command {
            Command::Key {
                down,
                keysym,
                keycode,
            } if !self.view_only => match keycode {
                Some(keycode) => {
                    self.client
                        .send_key_event_with_keycode(down, keysym, keycode)
                        .await?
                }
                None => self.client.send_key_event(down, keysym).await?,
            },
            Command::Pointer { buttons, x, y } if !self.view_only => {
                let x = x.min(self.width.saturating_sub(1));
                let y = y.min(self.height.saturating_sub(1));
                self.client.send_pointer_event(buttons, x, y).await?;
            }
            Command::SetDesktopSize(request) if !self.view_only => {
                if self.client.features().extended_desktop_size() {
                    self.client
                        .stream_mut()
                        .write_all(&request.to_bytes())
                        .await?;
                } else {
                    tracing::debug!("SetDesktopSize dropped: the server sent no screen layout");
                }
            }
            Command::Key { .. } | Command::Pointer { .. } | Command::SetDesktopSize(_) => {}
            Command::ViewOnly(view_only) => self.view_only = view_only,
            Command::SendClipboard(_, reply) if self.view_only => {
                let _ = reply.send(Err("view-only sessions send no clipboard".to_owned()));
            }
            Command::SendClipboard(text, reply) => {
                if self.extended_clipboard() {
                    self.offered = Some(text);
                    self.client
                        .send_extended_clipboard(&ExtendedClipboardMessage::Notify(
                            ClipboardFormats::text(),
                        ))
                        .await?;
                } else {
                    self.client.send_cut_text(&latin1(&text)).await?;
                }
                let _ = reply.send(Ok(()));
            }
            Command::RequestClipboard(reply) => {
                if self.extended_clipboard() {
                    // A newer request replaces an unanswered one (its caller sees an error).
                    self.waiting = Some(reply);
                    self.client
                        .send_extended_clipboard(&ExtendedClipboardMessage::Request(
                            ClipboardFormats::text(),
                        ))
                        .await?;
                } else {
                    let _ = reply.send(Err(
                        "the server pushes its clipboard as cut text; there is nothing to request"
                            .to_owned(),
                    ));
                }
            }
            Command::Refresh => {
                self.client
                    .request_framebuffer_update(false, 0, 0, self.width, self.height)
                    .await?;
            }
            Command::Close => return Ok(true),
        }
        Ok(false)
    }

    fn extended_clipboard(&self) -> bool {
        self.client.features().extended_clipboard()
    }

    /// Handles one server message; false when the owner is gone.
    async fn message(
        &mut self,
        message: ServerMessage,
        sink: &mut dyn FramebufferSink,
        events: &Events,
    ) -> Result<bool, RfbError> {
        let mut alive = true;
        match message {
            ServerMessage::FramebufferUpdate(rectangles) => {
                let Steps {
                    ops,
                    cursor,
                    resized,
                    layouts,
                } = self.draw_ops(&rectangles)?;
                if !ops.is_empty() {
                    sink.apply(&ops).map_err(RfbError::Protocol)?;
                    alive &= events.redraw();
                }
                if let Some(cursor) = cursor {
                    alive &= events.send(SessionEvent::Cursor(cursor));
                }
                for layout in layouts {
                    alive &= events.send(SessionEvent::DesktopLayout(layout));
                }
                if resized {
                    self.after_resize().await?;
                } else if self.mode == UpdateMode::Polling {
                    self.mode = self
                        .client
                        .request_updates(0, 0, self.width, self.height)
                        .await?;
                }
            }
            ServerMessage::EndOfContinuousUpdates => {
                self.mode = self
                    .client
                    .request_updates(0, 0, self.width, self.height)
                    .await?;
            }
            ServerMessage::Bell => alive &= events.send(SessionEvent::Bell),
            ServerMessage::ServerCutText(bytes) => {
                let text = bytes.iter().map(|byte| char::from(*byte)).collect();
                alive &= events.send(SessionEvent::ClipboardText(text));
            }
            ServerMessage::ExtendedClipboard(message) => {
                alive &= self.clipboard(message, events).await?;
            }
            ServerMessage::Fence(_) => {}
        }
        let features = self.client.features();
        if features != self.features {
            self.features = features;
            alive &= events.send(SessionEvent::Features(features));
        }
        Ok(alive)
    }

    async fn clipboard(
        &mut self,
        message: ExtendedClipboardMessage,
        events: &Events,
    ) -> Result<bool, RfbError> {
        match message {
            ExtendedClipboardMessage::Caps { .. } => {
                // Every size 0: the server announces with Notify and sends only what we ask.
                let caps = ExtendedClipboardMessage::Caps {
                    formats: ClipboardFormats::text(),
                    max_sizes: vec![0],
                };
                self.client.send_extended_clipboard(&caps).await?;
            }
            ExtendedClipboardMessage::Notify(formats) => {
                if formats.contains(ClipboardFormat::Text) {
                    return Ok(events.send(SessionEvent::ClipboardOffered));
                }
            }
            ExtendedClipboardMessage::Request(formats) => {
                if let (true, Some(text)) = (formats.contains(ClipboardFormat::Text), &self.offered)
                    && !self.view_only
                {
                    let provide =
                        ExtendedClipboardMessage::Provide(vec![ClipboardItem::from_text(text)]);
                    self.client.send_extended_clipboard(&provide).await?;
                }
            }
            ExtendedClipboardMessage::Peek => {
                let formats = if self.offered.is_some() && !self.view_only {
                    ClipboardFormats::text()
                } else {
                    ClipboardFormats::default()
                };
                self.client
                    .send_extended_clipboard(&ExtendedClipboardMessage::Notify(formats))
                    .await?;
            }
            ExtendedClipboardMessage::Provide(items) => {
                let Some(text) = items.iter().find_map(ClipboardItem::text) else {
                    return Ok(true);
                };
                match self.waiting.take() {
                    // The answer to a request whose caller gave up (timeout, abort) is dropped.
                    Some(reply) => {
                        let _ = reply.send(Ok(text));
                    }
                    None => return Ok(events.send(SessionEvent::ClipboardText(text))),
                }
            }
        }
        Ok(true)
    }

    /// The drawing steps of one update, the newest cursor shape, whether it resized and the
    /// screen layouts it carried.
    fn draw_ops(&mut self, rectangles: &[DecodedRectangle]) -> Result<Steps, RfbError> {
        let mut ops = Vec::with_capacity(rectangles.len());
        let mut cursor = None;
        let mut resized = false;
        let mut layouts = Vec::new();
        for rectangle in rectangles {
            let header = rectangle.header;
            match header.encoding {
                COPY_RECT_ENCODING => {
                    let source = CopyRectSource::from_payload(&rectangle.data)?;
                    ops.push(DrawOp::Copy {
                        src_x: source.src_x,
                        src_y: source.src_y,
                        x: header.x,
                        y: header.y,
                        width: header.width,
                        height: header.height,
                    });
                }
                encoding if is_pixel_encoding(encoding) => ops.push(DrawOp::Pixels {
                    x: header.x,
                    y: header.y,
                    width: header.width,
                    height: header.height,
                    encoding,
                    rgba: self.rgba(&rectangle.data)?,
                }),
                _ => match PseudoRectangle::from_rectangle(rectangle)? {
                    Some(PseudoRectangle::Cursor(image)) => cursor = Some(image),
                    Some(PseudoRectangle::DesktopSize(size)) => {
                        self.width = size.width;
                        self.height = size.height;
                        resized = true;
                        ops.push(DrawOp::Resize {
                            width: size.width,
                            height: size.height,
                        });
                    }
                    Some(PseudoRectangle::ExtendedDesktopSize(layout)) => {
                        let size = (layout.layout.width(), layout.layout.height());
                        // A refusal's fields are undefined; a same-size layout keeps the pixels.
                        if !layout.is_refusal() && size != (self.width, self.height) {
                            (self.width, self.height) = size;
                            resized = true;
                            ops.push(DrawOp::Resize {
                                width: size.0,
                                height: size.1,
                            });
                        }
                        layouts.push(layout);
                    }
                    // Extension markers (Fence, ContinuousUpdates, QEMU keys): features only.
                    None => {}
                },
            }
        }
        Ok(Steps {
            ops,
            cursor,
            resized,
            layouts,
        })
    }

    /// Converts decoded pixels in the negotiated format to opaque RGBA8.
    fn rgba(&self, data: &[u8]) -> Result<Vec<u8>, RfbError> {
        if self.format == PREFERRED_PIXEL_FORMAT {
            let mut rgba = data.to_vec();
            for pixel in rgba.as_chunks_mut::<4>().0 {
                pixel[3] = 255;
            }
            return Ok(rgba);
        }
        let bytes = self.codec.bytes_per_pixel();
        let mut rgba = Vec::with_capacity(data.len() / bytes * 4);
        for pixel in data.chunks_exact(bytes) {
            let (r, g, b) = self.codec.unpack_rgb(pixel)?;
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
        Ok(rgba)
    }

    /// After a resize: a full refresh of the new area, and ContinuousUpdates re-aimed at it.
    async fn after_resize(&mut self) -> Result<(), RfbError> {
        let (width, height) = (self.width, self.height);
        if self.mode == UpdateMode::Continuous {
            let enable = EnableContinuousUpdates {
                enable: true,
                x: 0,
                y: 0,
                width,
                height,
            };
            self.client
                .stream_mut()
                .write_all(&enable.to_bytes())
                .await?;
        }
        self.client
            .request_framebuffer_update(false, 0, 0, width, height)
            .await
    }
}

/// What one `FramebufferUpdate` asks of the sink and the owner.
struct Steps {
    ops: Vec<DrawOp>,
    cursor: Option<CursorImage>,
    resized: bool,
    layouts: Vec<ExtendedDesktopSize>,
}

fn is_pixel_encoding(encoding: i32) -> bool {
    matches!(
        encoding,
        crate::decoder::RAW_ENCODING
            | HEXTILE_ENCODING
            | TIGHT_ENCODING
            | ZRLE_ENCODING
            | TIGHT_PNG_ENCODING
    )
}

/// Waits until at least one byte is buffered, without consuming it (cancel-safe).
async fn readable<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<(), RfbError> {
    if reader.fill_buf().await?.is_empty() {
        return Err(RfbError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
    }
    Ok(())
}

/// Legacy cut text is ISO 8859-1: characters outside it become `?`.
fn latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The reconnecting connection
// ---------------------------------------------------------------------------------------------

/// When to reconnect after the link is lost. Only transport failures of a session that was up
/// are retried; see [`is_transient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Attempts after a loss before giving up; 0 disables reconnecting.
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
        }
    }
}

impl ReconnectPolicy {
    /// The base delay before attempt `attempt` (1-based): doubling from `initial_backoff`,
    /// capped.
    pub fn backoff(&self, attempt: u32) -> Duration {
        let factor = 1u32
            .checked_shl(attempt.saturating_sub(1).min(16))
            .unwrap_or(u32::MAX);
        self.initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }

    /// The wait before attempt `attempt`: the base delay scaled into `[0.5, 1.0]` by `sample`
    /// (a value in `[0, 1]`; out of range is clamped, NaN counts as 1), so clients that lost the
    /// same server do not retry in lockstep.
    pub fn backoff_jittered(&self, attempt: u32, sample: impl FnOnce() -> f64) -> Duration {
        let unit = sample();
        let unit = if unit.is_nan() {
            1.0
        } else {
            unit.clamp(0.0, 1.0)
        };
        self.backoff(attempt).mul_f64(0.5 + 0.5 * unit)
    }
}

/// Transport failures (reset, EOF, refused, timeout) are worth a reconnect; authentication,
/// identity, negotiation and protocol errors are not - retrying cannot fix them and could hide
/// an attack.
pub fn is_transient(error: &RfbError) -> bool {
    matches!(error, RfbError::Io(_) | RfbError::TimedOut(_))
}

/// Opens a fresh stream for one connection attempt.
pub type Connect<S> = Arc<dyn Fn() -> BoxFuture<'static, io::Result<S>> + Send + Sync>;

/// What the coming reconnect attempt uses, decided by the owner's [`RespecHook`].
pub enum Respec<S> {
    /// The stream opener and negotiator of the attempt before.
    Keep,
    /// These from this attempt on; view-only stays. `attempts`, when given, also applies as
    /// for [`Respec::Attempts`].
    Replace {
        connect: Connect<S>,
        negotiator: SecurityNegotiator,
        attempts: Option<ConnectAttempts>,
    },
    /// The stream opener and negotiator of the attempt before, with these attempts: the
    /// connect timeout of each try and how many tries a lost connection gets, counting from the
    /// next failure on.
    Attempts(ConnectAttempts),
    /// No more attempts: the connection ends with [`LinkState::Closed`] carrying the reason.
    Stop(String),
}

impl<S> fmt::Debug for Respec<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keep => f.write_str("Keep"),
            Self::Replace { .. } => f.write_str("Replace"),
            Self::Attempts(attempts) => f.debug_tuple("Attempts").field(attempts).finish(),
            Self::Stop(reason) => f.debug_tuple("Stop").field(reason).finish(),
        }
    }
}

/// Asked with the attempt number (1-based) after the backoff wait and before each reconnect
/// attempt; never before the first connect.
pub type RespecHook<S> = Box<dyn FnMut(u32) -> BoxFuture<'static, Respec<S>> + Send>;

/// Aborts the connection task when dropped.
#[derive(Debug)]
pub struct ConnectionTask(tokio::task::JoinHandle<()>);

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A running, reconnecting VNC connection: its handle, its events and its task (aborted on
/// drop). See the module docs.
#[derive(Debug)]
pub struct RfbConnection {
    pub handle: SessionHandle,
    pub events: mpsc::UnboundedReceiver<SessionEvent>,
    pub task: ConnectionTask,
}

impl RfbConnection {
    /// Starts connecting on the current tokio runtime. `connect` opens a fresh stream for every
    /// attempt (a TCP socket, an SSH tunnel, ...). Events arrive on [`Self::events`].
    pub fn spawn<F, Fut, S>(
        connect: F,
        negotiator: SecurityNegotiator,
        options: SessionOptions,
        policy: ReconnectPolicy,
        sink: Box<dyn FramebufferSink>,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<S>> + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, events) = mpsc::unbounded_channel();
        let deliver = move |event| tx.send(event).is_ok();
        let (handle, task) = Self::spawn_with(connect, negotiator, options, policy, sink, deliver);
        Self {
            handle,
            events,
            task,
        }
    }

    /// Like [`Self::spawn`], handing every event to `deliver` (false = the owner is gone, which
    /// ends the connection), for owners that tag and merge the events of many connections.
    pub fn spawn_with<F, Fut, S>(
        connect: F,
        negotiator: SecurityNegotiator,
        options: SessionOptions,
        policy: ReconnectPolicy,
        sink: Box<dyn FramebufferSink>,
        deliver: impl Fn(SessionEvent) -> bool + Send + Sync + 'static,
    ) -> (SessionHandle, ConnectionTask)
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<S>> + Send + 'static,
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connect: Connect<S> =
            Arc::new(move || -> BoxFuture<'static, io::Result<S>> { Box::pin(connect()) });
        Self::spawn_respec(connect, negotiator, options, policy, sink, deliver, None)
    }

    /// Like [`Self::spawn_with`], asking `respec` before every reconnect attempt what that
    /// attempt connects with (see [`Respec`]); `None` reconnects as [`Self::spawn_with`] does.
    pub fn spawn_respec<S>(
        connect: Connect<S>,
        negotiator: SecurityNegotiator,
        options: SessionOptions,
        policy: ReconnectPolicy,
        sink: Box<dyn FramebufferSink>,
        deliver: impl Fn(SessionEvent) -> bool + Send + Sync + 'static,
        respec: Option<RespecHook<S>>,
    ) -> (SessionHandle, ConnectionTask)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, rx) = mpsc::channel(COMMAND_QUEUE);
        let redraw = Arc::new(AtomicBool::new(false));
        let handle = SessionHandle {
            tx,
            redraw: redraw.clone(),
        };
        let supervisor = Supervisor {
            connect,
            respec,
            negotiator,
            options,
            policy,
            sink,
            commands: rx,
            events: Events {
                deliver: Box::new(deliver),
                redraw,
            },
        };
        let task = tokio::spawn(supervisor.run());
        (handle, ConnectionTask(task))
    }
}

async fn connect_once<S>(
    connect: &Connect<S>,
    negotiator: &SecurityNegotiator,
    options: &SessionOptions,
) -> Result<RfbSession<S>, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let stream = connect().await?;
    RfbSession::establish(stream, negotiator, options).await
}

struct Supervisor<S> {
    connect: Connect<S>,
    respec: Option<RespecHook<S>>,
    negotiator: SecurityNegotiator,
    options: SessionOptions,
    policy: ReconnectPolicy,
    sink: Box<dyn FramebufferSink>,
    commands: mpsc::Receiver<Command>,
    events: Events,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Supervisor<S> {
    async fn run(mut self) {
        let mut attempt = 0u32;
        let mut was_up = false;
        let of = self.options.connect.attempts();
        let mut connects = 1u32;
        if !self.events.send(SessionEvent::Link(LinkState::Connecting {
            attempt: 1,
            of,
            last_error: None,
        })) {
            return;
        }
        loop {
            let timeout = self.connect_timeout();
            let connecting = connect_once(&self.connect, &self.negotiator, &self.options);
            let outcome = pausable_timeout(timeout, self.negotiator.prompting(), connecting)
                .await
                .unwrap_or(Err(RfbError::TimedOut(timeout)));
            let error = match outcome {
                Ok(session) => {
                    attempt = 0;
                    was_up = true;
                    if !self
                        .events
                        .send(SessionEvent::Connected(session.info().clone()))
                    {
                        return;
                    }
                    match session
                        .run(self.sink.as_mut(), &mut self.commands, &self.events)
                        .await
                    {
                        Ok(Ended::Closed) => return self.closed(None),
                        Ok(Ended::OwnerGone) => return,
                        Err(error) => error,
                    }
                }
                Err(error) => error,
            };
            if !is_transient(&error) || (!was_up && connects >= of) {
                return self.failed(&error, RfbFailure::of(&error, was_up));
            }
            if !was_up {
                connects += 1;
                if !self.wait(self.options.connect.pause()).await {
                    return;
                }
                let state = LinkState::Connecting {
                    attempt: connects,
                    of,
                    last_error: Some(RfbFailure::of(&error, was_up)),
                };
                if !self.events.send(SessionEvent::Link(state)) {
                    return;
                }
                continue;
            }
            attempt += 1;
            if attempt > self.policy.max_attempts {
                let detail = format!(
                    "{error} (gave up after {} reconnect attempts)",
                    self.policy.max_attempts
                );
                return self.failed(&error, RfbFailure::of(&error, true).with_detail(detail));
            }
            let delay = self.policy.backoff_jittered(attempt, rand::random::<f64>);
            let state = LinkState::Reconnecting {
                attempt,
                max_attempts: self.policy.max_attempts,
                delay,
                reason: RfbFailure::of(&error, true),
            };
            if !self.events.send(SessionEvent::Link(state)) || !self.wait(delay).await {
                return;
            }
            if let Some(respec) = self.respec.as_mut() {
                match respec(attempt).await {
                    Respec::Keep => {}
                    Respec::Replace {
                        connect,
                        negotiator,
                        attempts,
                    } => {
                        self.connect = connect;
                        self.negotiator = negotiator;
                        if let Some(attempts) = attempts {
                            self.take_attempts(&attempts);
                        }
                    }
                    Respec::Attempts(attempts) => self.take_attempts(&attempts),
                    Respec::Stop(reason) => {
                        return self
                            .closed(Some(RfbFailure::message(FailureKind::Stopped, reason)));
                    }
                }
            }
        }
    }

    /// The bound on one connect attempt.
    fn connect_timeout(&self) -> Duration {
        self.options
            .connect
            .per_attempt()
            .unwrap_or(DEFAULT_CONNECT_TIMEOUT)
    }

    /// Takes the connect timeout of each try and the reconnect tries of `attempts`.
    fn take_attempts(&mut self, attempts: &ConnectAttempts) {
        let timeout = attempts.per_attempt().unwrap_or(self.connect_timeout());
        self.options.connect = ConnectAttempts::new(
            self.options.connect.attempts(),
            Some(timeout),
            self.options.connect.pause(),
        );
        self.policy.max_attempts = attempts.reconnect_tries();
    }

    /// Sleeps before a reconnect attempt, still honouring commands: input is dropped (nothing
    /// to send it to), view-only is remembered, close ends it. False when the connection ends.
    async fn wait(&mut self, delay: Duration) -> bool {
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => return true,
                command = self.commands.recv() => match command {
                    None => return false,
                    Some(Command::Close) => {
                        self.closed(None);
                        return false;
                    }
                    Some(Command::ViewOnly(view_only)) => self.options.view_only = view_only,
                    Some(Command::SendClipboard(_, reply)) => {
                        let _ = reply.send(Err("reconnecting".to_owned()));
                    }
                    Some(Command::RequestClipboard(reply)) => {
                        let _ = reply.send(Err("reconnecting".to_owned()));
                    }
                    Some(_) => {}
                },
            }
        }
    }

    /// Ends the connection with `failure` as the reason `error` brought it down, ahead of it the
    /// I/O error behind it when there is one.
    fn failed(&self, error: &RfbError, failure: RfbFailure) {
        if let Some(io) = error.io_kind() {
            let at = error.failed_at().map(str::to_owned);
            let _ = self.events.send(SessionEvent::ErrorSource { io, at });
        }
        self.closed(Some(failure));
    }

    fn closed(&self, error: Option<RfbFailure>) {
        let _ = self
            .events
            .send(SessionEvent::Link(LinkState::Closed { error }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multimonitor::{EXTENDED_DESKTOP_SIZE_ENCODING, LayoutReason, Screen};
    use crate::security::{Credentials, SecurityType, VNC_AUTH_ID, vnc_auth_response};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, DuplexStream};

    /// The pseudo-encodings, Extended Clipboard and the default compression-level hint every
    /// list ends with.
    const SESSION_TAIL: [i32; 10] = [
        -239,
        -240,
        -223,
        -308,
        -224,
        -313,
        -312,
        -258,
        crate::pseudo::extended_clipboard::EXTENDED_CLIPBOARD_ENCODING,
        -254,
    ];

    fn offered(only_encoding: Option<ForcedEncoding>) -> Vec<i32> {
        SessionOptions {
            only_encoding,
            ..SessionOptions::default()
        }
        .encodings()
        .values()
        .to_vec()
    }

    #[test]
    fn the_default_offer_lists_every_decoder_before_the_pseudo_encodings() {
        let mut expected = vec![7, 16, 5, 1, 0];
        expected.extend(SESSION_TAIL);
        assert_eq!(offered(None), expected);
    }

    #[test]
    fn a_forced_encoding_is_offered_before_the_baseline_and_alone() {
        for (forced, wire) in [
            (ForcedEncoding::Zrle, 16),
            (ForcedEncoding::Hextile, 5),
            (ForcedEncoding::Tight, 7),
        ] {
            let mut expected = vec![wire, 0, 1];
            expected.extend(SESSION_TAIL);
            assert_eq!(offered(Some(forced)), expected);
        }
        let mut raw = vec![0, 1];
        raw.extend(SESSION_TAIL);
        assert_eq!(offered(Some(ForcedEncoding::Raw)), raw);
    }

    #[test]
    fn forced_encodings_parse_by_name() {
        assert_eq!(
            ForcedEncoding::from_name("ZRLE"),
            Some(ForcedEncoding::Zrle)
        );
        assert_eq!(ForcedEncoding::from_name("raw"), Some(ForcedEncoding::Raw));
        assert_eq!(ForcedEncoding::from_name("copyrect"), None);
    }

    /// A hypothetical strong future security type (VeNCrypt's real id),
    /// standing in for the not-yet-implemented registrations to prove the
    /// weak-auth flag is derived from the framework, not a hardcoded list.
    struct StrongFutureSecurity;

    impl SecurityType for StrongFutureSecurity {
        fn id(&self) -> u8 {
            19
        }
        fn name(&self) -> &'static str {
            "VeNCrypt (stub)"
        }
        fn is_weak(&self) -> bool {
            false
        }
    }

    #[test]
    fn none_and_vnc_auth_set_the_weak_auth_flag() {
        let registry = SecurityRegistry::with_baseline();
        for security_type in [1u8, 2u8] {
            let state = HandshakeState::Authenticated {
                version: ProtocolVersion::Rfb38,
                security_type,
            };
            let session = SessionState::from_handshake(state, &registry).unwrap();
            assert!(
                session.weak_auth,
                "security type {security_type} should be weak"
            );
        }
    }

    #[test]
    fn a_framework_level_strong_security_type_leaves_the_flag_unset() {
        let mut registry = SecurityRegistry::with_baseline();
        registry.register(Arc::new(StrongFutureSecurity));

        let state = HandshakeState::Authenticated {
            version: ProtocolVersion::Rfb38,
            security_type: 19,
        };
        let session = SessionState::from_handshake(state, &registry).unwrap();
        assert!(!session.weak_auth);
    }

    #[test]
    fn from_handshake_rejects_a_non_authenticated_state_without_panicking() {
        let registry = SecurityRegistry::with_baseline();
        let state = HandshakeState::AwaitingVersion;
        let err = SessionState::from_handshake(state, &registry).unwrap_err();
        assert!(matches!(err, RfbError::InvalidTransition(_)));
    }

    // ---- a scripted server ----

    const PASSWORD: &[u8] = b"hunter2";
    const CHALLENGE: [u8; 16] = [7; 16];

    /// The server end of one connection, after ServerInit and the client's setup messages.
    struct Server {
        io: DuplexStream,
        encodings: Vec<i32>,
    }

    impl Server {
        /// Runs the server side up to the client's first update request. `security` is 1
        /// (None) or 2 (VNC auth with [`PASSWORD`]).
        async fn accept(mut io: DuplexStream, security: u8, width: u16, height: u16) -> Self {
            io.write_all(b"RFB 003.008\n").await.unwrap();
            let mut greeting = [0u8; 12];
            io.read_exact(&mut greeting).await.unwrap();
            io.write_all(&[1, security]).await.unwrap();
            assert_eq!(io.read_u8().await.unwrap(), security);
            if security == VNC_AUTH_ID {
                io.write_all(&CHALLENGE).await.unwrap();
                let mut response = [0u8; 16];
                io.read_exact(&mut response).await.unwrap();
                let ok = response == vnc_auth_response(PASSWORD, &CHALLENGE);
                io.write_u32(u32::from(!ok)).await.unwrap();
                if !ok {
                    io.write_u32(6).await.unwrap();
                    io.write_all(b"denied").await.unwrap();
                    return Self {
                        io,
                        encodings: Vec::new(),
                    };
                }
            } else {
                io.write_u32(0).await.unwrap();
            }
            let _shared = io.read_u8().await.unwrap();
            let mut init = Vec::new();
            init.extend_from_slice(&width.to_be_bytes());
            init.extend_from_slice(&height.to_be_bytes());
            init.extend_from_slice(&PixelFormat::rgb_888().to_bytes());
            init.extend_from_slice(&4u32.to_be_bytes());
            init.extend_from_slice(b"test");
            io.write_all(&init).await.unwrap();

            let mut set_pixel_format = [0u8; 20];
            io.read_exact(&mut set_pixel_format).await.unwrap();
            assert_eq!(set_pixel_format[0], 0);
            let mut header = [0u8; 4];
            io.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 2);
            let count = u16::from_be_bytes([header[2], header[3]]);
            let mut encodings = Vec::new();
            for _ in 0..count {
                encodings.push(io.read_i32().await.unwrap());
            }
            let mut request = [0u8; 10];
            io.read_exact(&mut request).await.unwrap();
            assert_eq!(request[..2], [3, 0], "a full update request first");
            Self { io, encodings }
        }

        /// A one-rectangle Raw update of `rgba`-ish pixels (the client asked for R,G,B,X).
        async fn raw_update(&mut self, x: u16, y: u16, width: u16, height: u16, rgbx: [u8; 4]) {
            let mut bytes = vec![0u8, 0, 0, 1];
            for value in [x, y, width, height] {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            bytes.extend_from_slice(&0i32.to_be_bytes());
            for _ in 0..usize::from(width) * usize::from(height) {
                bytes.extend_from_slice(&rgbx);
            }
            self.io.write_all(&bytes).await.unwrap();
        }

        async fn extended_clipboard(&mut self, message: &ExtendedClipboardMessage) {
            let mut wire = Vec::new();
            message.send(&mut wire).await.unwrap();
            wire[0] = 3; // ServerCutText
            self.io.write_all(&wire).await.unwrap();
        }

        /// Reads one client message of a type this server expects, returning its bytes.
        async fn client_message(&mut self) -> Vec<u8> {
            let kind = self.io.read_u8().await.unwrap();
            let rest = match kind {
                3 => 9,
                4 => 7,
                5 => 5,
                6 => {
                    let mut head = [0u8; 7];
                    self.io.read_exact(&mut head).await.unwrap();
                    let len = i32::from_be_bytes(head[3..7].try_into().unwrap());
                    let mut body = vec![0u8; len.unsigned_abs() as usize];
                    self.io.read_exact(&mut body).await.unwrap();
                    let mut all = vec![kind];
                    all.extend_from_slice(&head);
                    all.extend_from_slice(&body);
                    return all;
                }
                crate::multimonitor::SET_DESKTOP_SIZE_MESSAGE => {
                    let mut head = [0u8; 7];
                    self.io.read_exact(&mut head).await.unwrap();
                    let mut body = vec![0u8; usize::from(head[5]) * 16];
                    self.io.read_exact(&mut body).await.unwrap();
                    let mut all = vec![kind];
                    all.extend_from_slice(&head);
                    all.extend_from_slice(&body);
                    return all;
                }
                other => panic!("unexpected client message {other}"),
            };
            let mut body = vec![0u8; rest];
            self.io.read_exact(&mut body).await.unwrap();
            let mut all = vec![kind];
            all.extend_from_slice(&body);
            all
        }
    }

    /// Records what reached the sink.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<DrawOp>>>);

    impl FramebufferSink for Recorder {
        fn apply(&mut self, ops: &[DrawOp]) -> Result<(), String> {
            self.0.lock().unwrap().extend_from_slice(ops);
            Ok(())
        }
    }

    impl Recorder {
        fn pixels(&self) -> usize {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|op| matches!(op, DrawOp::Pixels { .. }))
                .count()
        }
    }

    type Accepted = mpsc::UnboundedReceiver<DuplexStream>;

    /// A connect function handing out duplex pipes; the far ends arrive on the receiver.
    fn pipes() -> (
        impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Send + Sync + 'static,
        Accepted,
        Arc<AtomicUsize>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        let connect = move || {
            counter.fetch_add(1, Ordering::SeqCst);
            let (near, far) = tokio::io::duplex(1 << 16);
            let _ = tx.send(far);
            std::future::ready(Ok(near))
        };
        (connect, rx, count)
    }

    fn negotiator(password: Option<&[u8]>) -> SecurityNegotiator {
        let credentials = match password {
            Some(password) => Credentials::new().with_password(password),
            None => Credentials::new(),
        };
        SecurityNegotiator::new("vnc.test", 5900).with_credentials(credentials)
    }

    async fn next(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> SessionEvent {
        tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("an event in time")
            .expect("the connection is alive")
    }

    async fn until(
        events: &mut mpsc::UnboundedReceiver<SessionEvent>,
        mut wanted: impl FnMut(&SessionEvent) -> bool,
    ) -> SessionEvent {
        loop {
            let event = next(events).await;
            if wanted(&event) {
                return event;
            }
        }
    }

    fn spawn(
        password: Option<&[u8]>,
        options: SessionOptions,
        policy: ReconnectPolicy,
    ) -> (RfbConnection, Accepted, Arc<AtomicUsize>, Recorder) {
        let (connect, accepted, count) = pipes();
        let recorder = Recorder::default();
        let connection = RfbConnection::spawn(
            connect,
            negotiator(password),
            options,
            policy,
            Box::new(recorder.clone()),
        );
        (connection, accepted, count, recorder)
    }

    #[tokio::test]
    async fn vnc_auth_connects_decodes_rgba_and_keeps_the_weak_auth_flag() {
        let (mut connection, mut accepted, _, recorder) = spawn(
            Some(PASSWORD),
            SessionOptions::default(),
            ReconnectPolicy::default(),
        );
        let far = accepted.recv().await.unwrap();
        let mut server = Server::accept(far, VNC_AUTH_ID, 64, 48).await;

        let SessionEvent::Connected(info) = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await
        else {
            unreachable!()
        };
        assert_eq!(
            (info.width, info.height, info.name.as_str()),
            (64, 48, "test")
        );
        assert!(info.state.weak_auth);
        assert!(info.classification().is_unencrypted());
        assert!(
            server
                .encodings
                .contains(&crate::pseudo::extended_clipboard::EXTENDED_CLIPBOARD_ENCODING)
        );

        server.raw_update(1, 2, 2, 1, [10, 20, 30, 0]).await;
        until(&mut connection.events, |e| *e == SessionEvent::Redraw).await;
        let ops = recorder.0.lock().unwrap().clone();
        assert_eq!(
            ops[0],
            DrawOp::Resize {
                width: 64,
                height: 48
            }
        );
        assert_eq!(
            ops[1],
            DrawOp::Pixels {
                x: 1,
                y: 2,
                width: 2,
                height: 1,
                encoding: 0,
                rgba: vec![10, 20, 30, 255, 10, 20, 30, 255],
            }
        );
        // Polling: the next incremental request follows the update.
        assert_eq!(server.client_message().await[..2], [3, 1]);
    }

    #[tokio::test]
    async fn a_wrong_password_fails_without_reconnecting_or_trying_again() {
        let (mut connection, mut accepted, count, _) = spawn(
            Some(b"wrong"),
            SessionOptions {
                connect: ConnectAttempts::new(5, Some(DEFAULT_CONNECT_TIMEOUT), CONNECT_PAUSE),
                ..SessionOptions::default()
            },
            ReconnectPolicy::default(),
        );
        let far = accepted.recv().await.unwrap();
        let _server = Server::accept(far, VNC_AUTH_ID, 8, 8).await;
        let event = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Link(LinkState::Closed { .. }))
        })
        .await;
        assert!(
            matches!(event, SessionEvent::Link(LinkState::Closed { error: Some(ref e) }) if e.detail.contains("denied"))
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn view_only_drops_every_outbound_event_but_still_applies_updates() {
        let options = SessionOptions {
            view_only: true,
            ..SessionOptions::default()
        };
        let (mut connection, mut accepted, _, recorder) =
            spawn(None, options, ReconnectPolicy::default());
        let far = accepted.recv().await.unwrap();
        let mut server = Server::accept(far, 1, 16, 16).await;
        until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await;

        let handle = connection.handle.clone();
        assert!(handle.key(true, 0x61, Some(0x1E)));
        assert!(handle.key(false, 0x61, None));
        assert!(handle.pointer(1, 3, 3));
        let refused = handle.send_clipboard("secret".into()).await;
        assert!(refused.is_err(), "no clipboard leaves a view-only session");

        server.raw_update(0, 0, 1, 1, [1, 2, 3, 0]).await;
        until(&mut connection.events, |e| *e == SessionEvent::Redraw).await;
        assert_eq!(recorder.pixels(), 1, "the inbound update was applied");

        // Leaving view-only sends again; the first thing on the wire after the incremental
        // request is this key, so nothing from before was sent.
        assert!(handle.set_view_only(false));
        assert!(handle.key(true, 0x62, None));
        assert_eq!(server.client_message().await[..2], [3, 1]);
        assert_eq!(
            server.client_message().await,
            vec![4, 1, 0, 0, 0, 0, 0, 0x62]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_clipboard_request_the_server_never_answers_times_out_in_the_bridge_pattern() {
        // The ClipboardBridge pattern: the transfer future is bounded by a hard timeout.
        const TIMEOUT: Duration = Duration::from_secs(2);
        let (mut connection, mut accepted, _, _) =
            spawn(None, SessionOptions::default(), ReconnectPolicy::default());
        let far = accepted.recv().await.unwrap();
        let mut server = Server::accept(far, 1, 8, 8).await;
        until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await;

        server
            .extended_clipboard(&ExtendedClipboardMessage::Caps {
                formats: ClipboardFormats::text(),
                max_sizes: vec![1 << 20],
            })
            .await;
        let caps = server.client_message().await;
        assert_eq!(caps[0], 6);
        let payload = ExtendedClipboardMessage::parse(&caps[8..]).unwrap();
        assert_eq!(
            payload,
            ExtendedClipboardMessage::Caps {
                formats: ClipboardFormats::text(),
                max_sizes: vec![0],
            }
        );
        server
            .extended_clipboard(&ExtendedClipboardMessage::Notify(ClipboardFormats::text()))
            .await;
        until(&mut connection.events, |e| {
            *e == SessionEvent::ClipboardOffered
        })
        .await;

        let started = tokio::time::Instant::now();
        let transfer = connection.handle.request_clipboard();
        let result = tokio::time::timeout(TIMEOUT, transfer).await;
        assert!(
            result.is_err(),
            "the unanswered request is cut off, not hung"
        );
        assert!(started.elapsed() >= TIMEOUT && started.elapsed() < TIMEOUT * 2);
        let request = server.client_message().await;
        assert_eq!(
            ExtendedClipboardMessage::parse(&request[8..]).unwrap(),
            ExtendedClipboardMessage::Request(ClipboardFormats::text())
        );

        // A late Provide is discarded, and the session lives on (the bell proves it was read).
        server
            .extended_clipboard(&ExtendedClipboardMessage::Provide(vec![
                ClipboardItem::from_text("late"),
            ]))
            .await;
        server.io.write_all(&[2]).await.unwrap();
        let after = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Bell | SessionEvent::ClipboardText(_))
        })
        .await;
        assert_eq!(
            after,
            SessionEvent::Bell,
            "the late answer is not delivered"
        );
        let answered = connection.handle.request_clipboard();
        let _ = server.client_message().await;
        server
            .extended_clipboard(&ExtendedClipboardMessage::Provide(vec![
                ClipboardItem::from_text("line\nnext"),
            ]))
            .await;
        assert_eq!(answered.await.unwrap(), "line\nnext");
    }

    #[tokio::test]
    async fn local_text_is_announced_and_provided_on_request() {
        let (mut connection, mut accepted, _, _) =
            spawn(None, SessionOptions::default(), ReconnectPolicy::default());
        let far = accepted.recv().await.unwrap();
        let mut server = Server::accept(far, 1, 8, 8).await;
        until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await;

        // Without Extended Clipboard: legacy Latin-1 cut text.
        connection.handle.send_clipboard("é€".into()).await.unwrap();
        assert_eq!(
            server.client_message().await,
            vec![6, 0, 0, 0, 0, 0, 0, 2, 0xE9, b'?']
        );

        server
            .extended_clipboard(&ExtendedClipboardMessage::Caps {
                formats: ClipboardFormats::text(),
                max_sizes: vec![0],
            })
            .await;
        let _caps = server.client_message().await;
        connection.handle.send_clipboard("hi".into()).await.unwrap();
        let notify = server.client_message().await;
        assert_eq!(
            ExtendedClipboardMessage::parse(&notify[8..]).unwrap(),
            ExtendedClipboardMessage::Notify(ClipboardFormats::text())
        );
        server
            .extended_clipboard(&ExtendedClipboardMessage::Request(ClipboardFormats::text()))
            .await;
        let provide = server.client_message().await;
        assert_eq!(
            ExtendedClipboardMessage::parse(&provide[8..]).unwrap(),
            ExtendedClipboardMessage::Provide(vec![ClipboardItem::from_text("hi")])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_link_reconnects_with_backoff_up_to_the_retry_cap() {
        let policy = ReconnectPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(250),
        };
        let (mut connection, mut accepted, count, _) =
            spawn(None, SessionOptions::default(), policy);
        let far = accepted.recv().await.unwrap();
        let server = Server::accept(far, 1, 8, 8).await;
        until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await;

        // Kill the link: every later attempt reaches a peer that hangs up at once.
        drop(server);
        let mut delays = Vec::new();
        let started = tokio::time::Instant::now();
        loop {
            match next(&mut connection.events).await {
                SessionEvent::Link(LinkState::Reconnecting {
                    attempt,
                    max_attempts,
                    delay,
                    ..
                }) => {
                    assert_eq!(max_attempts, 3);
                    assert_eq!(attempt as usize, delays.len() + 1);
                    delays.push(delay);
                    // The next attempt's peer is gone immediately.
                    let far = accepted.recv().await.unwrap();
                    drop(far);
                }
                SessionEvent::Link(LinkState::Closed { error }) => {
                    assert!(error.unwrap().detail.contains("gave up after 3"));
                    break;
                }
                _ => {}
            }
        }
        for (delay, base) in delays
            .iter()
            .zip([100, 200, 250].map(Duration::from_millis))
        {
            assert!(
                *delay >= base / 2 && *delay <= base,
                "{delay:?} is not jittered doubling backoff, capped, from {base:?}"
            );
        }
        assert!(started.elapsed() >= delays.iter().sum::<Duration>());
        assert_eq!(
            count.load(Ordering::SeqCst),
            4,
            "one connect plus three retries"
        );
    }

    #[tokio::test]
    async fn a_user_close_ends_without_reconnecting_and_an_unreachable_first_connect_is_not_retried()
     {
        let (mut connection, mut accepted, count, _) =
            spawn(None, SessionOptions::default(), ReconnectPolicy::default());
        let far = accepted.recv().await.unwrap();
        let _server = Server::accept(far, 1, 8, 8).await;
        until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await;
        assert!(connection.handle.close());
        assert_eq!(
            until(&mut connection.events, |e| matches!(
                e,
                SessionEvent::Link(_)
            ))
            .await,
            SessionEvent::Link(LinkState::Closed { error: None })
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);

        let mut failing = RfbConnection::spawn(
            || {
                std::future::ready(Err::<DuplexStream, _>(io::Error::from(
                    io::ErrorKind::ConnectionRefused,
                )))
            },
            negotiator(None),
            SessionOptions::default(),
            ReconnectPolicy::default(),
            Box::new(Recorder::default()),
        );
        let source = until(&mut failing.events, |e| {
            matches!(e, SessionEvent::ErrorSource { .. })
        })
        .await;
        assert_eq!(
            source,
            SessionEvent::ErrorSource {
                io: io::ErrorKind::ConnectionRefused,
                at: None
            }
        );
        let closed = until(&mut failing.events, |e| {
            matches!(e, SessionEvent::Link(LinkState::Closed { .. }))
        })
        .await;
        assert!(matches!(
            closed,
            SessionEvent::Link(LinkState::Closed { error: Some(_) })
        ));
    }

    #[tokio::test]
    async fn a_hop_that_refuses_is_named_in_the_error_source() {
        use transitus_proto::transport::TransportError;
        let mut failing = RfbConnection::spawn(
            || {
                let refused = TransportError::Network {
                    text: "refused".to_owned(),
                    kind: io::ErrorKind::ConnectionRefused,
                    at: Some("jump.lan:22".to_owned()),
                };
                std::future::ready(Err::<DuplexStream, _>(refused.into_io()))
            },
            negotiator(None),
            SessionOptions::default(),
            ReconnectPolicy::default(),
            Box::new(Recorder::default()),
        );
        let source = until(&mut failing.events, |e| {
            matches!(e, SessionEvent::ErrorSource { .. })
        })
        .await;
        assert_eq!(
            source,
            SessionEvent::ErrorSource {
                io: io::ErrorKind::ConnectionRefused,
                at: Some("jump.lan:22".to_owned()),
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_never_answers_closes_the_link_after_the_connect_timeout() {
        let (mut connection, mut accepted, count, _) =
            spawn(None, SessionOptions::default(), ReconnectPolicy::default());
        let _silent = accepted.recv().await.unwrap();
        let started = tokio::time::Instant::now();
        let closed = loop {
            if let SessionEvent::Link(LinkState::Closed { error }) =
                connection.events.recv().await.expect("alive")
            {
                break error;
            }
        };
        assert_eq!(started.elapsed(), DEFAULT_CONNECT_TIMEOUT);
        assert_eq!(
            closed,
            Some(RfbFailure::of(
                &RfbError::TimedOut(DEFAULT_CONNECT_TIMEOUT),
                false
            ))
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "a first connect is not retried"
        );
        assert!(is_transient(&RfbError::TimedOut(DEFAULT_CONNECT_TIMEOUT)));
    }

    /// A connection whose every connect is refused; the start of each connect is recorded.
    fn refusing(options: SessionOptions) -> (RfbConnection, Arc<Mutex<Vec<tokio::time::Instant>>>) {
        let starts = Arc::new(Mutex::new(Vec::new()));
        let recorded = starts.clone();
        let connection = RfbConnection::spawn(
            move || {
                recorded.lock().unwrap().push(tokio::time::Instant::now());
                std::future::ready(Err::<DuplexStream, _>(io::Error::from(
                    io::ErrorKind::ConnectionRefused,
                )))
            },
            negotiator(None),
            options,
            ReconnectPolicy::default(),
            Box::new(Recorder::default()),
        );
        (connection, starts)
    }

    /// The link states up to and including the one that closes the connection.
    async fn link_states(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> Vec<LinkState> {
        let mut seen = Vec::new();
        while let Some(event) = events.recv().await {
            if let SessionEvent::Link(state) = event {
                let closed = matches!(state, LinkState::Closed { .. });
                seen.push(state);
                if closed {
                    break;
                }
            }
        }
        seen
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_first_connect_is_attempted_again_after_the_pause_up_to_the_attempts() {
        let options = SessionOptions {
            connect: ConnectAttempts::new(3, Some(DEFAULT_CONNECT_TIMEOUT), CONNECT_PAUSE),
            ..SessionOptions::default()
        };
        let (mut connection, starts) = refusing(options);
        let states = link_states(&mut connection.events).await;

        let refused = RfbFailure::of(
            &RfbError::Io(io::ErrorKind::ConnectionRefused.into()),
            false,
        );
        assert_eq!(refused.kind, FailureKind::Transport);
        assert_eq!(refused.summary, "Could not connect");
        let connecting = |attempt, last_error: Option<&RfbFailure>| LinkState::Connecting {
            attempt,
            of: 3,
            last_error: last_error.cloned(),
        };
        assert_eq!(
            states,
            [
                connecting(1, None),
                connecting(2, Some(&refused)),
                connecting(3, Some(&refused)),
                LinkState::Closed {
                    error: Some(refused.clone())
                },
            ]
        );
        let starts = starts.lock().unwrap().clone();
        assert_eq!(starts.len(), 3, "three attempts of three");
        let gaps: Vec<_> = starts.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert_eq!(gaps, [CONNECT_PAUSE; 2]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_connect_that_times_out_is_attempted_again_with_the_configured_timeout() {
        let timeout = Duration::from_secs(7);
        let options = SessionOptions {
            connect: ConnectAttempts::new(3, Some(timeout), CONNECT_PAUSE),
            ..SessionOptions::default()
        };
        let (mut connection, mut accepted, count, _) =
            spawn(None, options, ReconnectPolicy::default());
        let started = tokio::time::Instant::now();
        let mut silent = Vec::new();
        let closed = loop {
            tokio::select! {
                Some(far) = accepted.recv() => silent.push(far),
                event = connection.events.recv() => {
                    if let SessionEvent::Link(LinkState::Closed { error }) = event.expect("alive") {
                        break error;
                    }
                }
            }
        };

        assert_eq!(
            closed,
            Some(RfbFailure::of(&RfbError::TimedOut(timeout), false))
        );
        assert_eq!(count.load(Ordering::SeqCst), 3);
        assert_eq!(started.elapsed(), timeout * 3 + CONNECT_PAUSE * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn disconnecting_during_the_pause_stops_the_attempts() {
        let options = SessionOptions {
            connect: ConnectAttempts::new(5, Some(DEFAULT_CONNECT_TIMEOUT), CONNECT_PAUSE),
            ..SessionOptions::default()
        };
        let (mut connection, starts) = refusing(options);
        let first = connection.events.recv().await.expect("alive");
        assert!(matches!(
            first,
            SessionEvent::Link(LinkState::Connecting { attempt: 1, .. })
        ));
        assert!(connection.handle.close());

        let states = link_states(&mut connection.events).await;
        assert_eq!(states, [LinkState::Closed { error: None }]);
        assert_eq!(
            starts.lock().unwrap().len(),
            1,
            "no attempt after the cancel"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_reconnect_makes_at_most_the_attempts_each_with_the_connect_timeout() {
        let timeout = Duration::from_secs(7);
        let options = SessionOptions {
            connect: ConnectAttempts::new(5, Some(timeout), CONNECT_PAUSE),
            ..SessionOptions::default()
        };
        let policy = ReconnectPolicy {
            max_attempts: 3,
            ..ReconnectPolicy::default()
        };
        let (mut connection, mut accepted, count, _) = spawn(None, options, policy);
        let far = accepted.recv().await.unwrap();
        let server = Server::accept(far, 1, 8, 8).await;
        until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await;

        drop(server);
        let lost_at = tokio::time::Instant::now();
        let mut delays = Vec::new();
        let mut silent = Vec::new();
        let closed = loop {
            let event = connection.events.recv().await.expect("alive");
            match event {
                SessionEvent::Link(LinkState::Reconnecting {
                    attempt,
                    max_attempts,
                    delay,
                    ..
                }) => {
                    assert_eq!((attempt as usize, max_attempts), (delays.len() + 1, 3));
                    delays.push(delay);
                    // This try reaches a peer that never answers.
                    silent.push(accepted.recv().await.unwrap());
                }
                SessionEvent::Link(LinkState::Closed { error }) => break error,
                _ => {}
            }
        };

        assert_eq!(delays.len(), 3);
        let closed = closed.unwrap();
        assert_eq!(closed.kind, FailureKind::TimedOut);
        assert_eq!(closed.summary, "Connecting timed out");
        assert!(closed.detail.contains("gave up after 3"), "{closed}");
        assert!(
            closed
                .detail
                .contains(&RfbError::TimedOut(timeout).to_string()),
            "{closed}"
        );
        assert_eq!(count.load(Ordering::SeqCst), 4, "one connect, three tries");
        // The timers tick in whole milliseconds, so allow a little over.
        let expected = delays.iter().sum::<Duration>() + timeout * 3;
        let elapsed = lost_at.elapsed();
        assert!(
            elapsed >= expected && elapsed <= expected + Duration::from_millis(50),
            "each try gets the connect timeout: {elapsed:?} vs {expected:?}"
        );
    }

    #[test]
    fn backoff_doubles_from_the_initial_delay_and_is_capped() {
        let policy = ReconnectPolicy {
            max_attempts: 10,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(3),
        };
        let delays: Vec<_> = (1..=5).map(|n| policy.backoff(n).as_millis()).collect();
        assert_eq!(delays, [500, 1000, 2000, 3000, 3000]);
        assert!(is_transient(&RfbError::Io(
            io::ErrorKind::ConnectionReset.into()
        )));
        assert!(!is_transient(&RfbError::Authentication("no".into())));
    }

    #[test]
    fn jittered_backoff_stays_between_half_the_base_and_the_base() {
        let policy = ReconnectPolicy {
            max_attempts: 20,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(3),
        };
        for attempt in 1..=20 {
            let base = policy.backoff(attempt);
            assert_eq!(policy.backoff_jittered(attempt, || 0.0), base / 2);
            assert_eq!(policy.backoff_jittered(attempt, || 1.0), base);
            for _ in 0..20 {
                let real = policy.backoff_jittered(attempt, rand::random::<f64>);
                assert!(
                    real >= base / 2 && real <= base,
                    "{real:?} outside {base:?}"
                );
                assert!(real <= policy.max_backoff);
            }
        }
        // Out of range or invalid samples cannot leave the bounds.
        let base = policy.backoff(3);
        assert_eq!(policy.backoff_jittered(3, || -4.0), base / 2);
        assert_eq!(policy.backoff_jittered(3, || 9.0), base);
        assert_eq!(policy.backoff_jittered(3, || f64::NAN), base);
    }

    #[test]
    fn real_jitter_differs_between_retries() {
        let policy = ReconnectPolicy::default();
        let delays: std::collections::HashSet<_> = (0..20)
            .map(|_| policy.backoff_jittered(4, rand::random::<f64>))
            .collect();
        assert!(delays.len() > 1, "twenty retries all waited {delays:?}");
    }

    /// An update holding one ExtendedDesktopSize rectangle.
    fn layout_update(
        reason: u16,
        status: u16,
        width: u16,
        height: u16,
        screens: &[Screen],
    ) -> Vec<u8> {
        let mut bytes = vec![0u8, 0, 0, 1];
        for value in [reason, status, width, height] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.extend_from_slice(&EXTENDED_DESKTOP_SIZE_ENCODING.to_be_bytes());
        bytes.extend_from_slice(&[screens.len() as u8, 0, 0, 0]);
        let request = SetDesktopSize::enclosing(screens.to_vec()).unwrap();
        bytes.extend_from_slice(&request.to_bytes()[8..]);
        bytes
    }

    fn head(id: u32, x: u16, width: u16, height: u16) -> Screen {
        Screen {
            id,
            x,
            y: 0,
            width,
            height,
            flags: 0,
        }
    }

    #[tokio::test]
    async fn screen_layouts_are_reported_and_only_a_new_size_resizes_and_refreshes() {
        let (mut connection, mut accepted, _, recorder) =
            spawn(None, SessionOptions::default(), ReconnectPolicy::default());
        let far = accepted.recv().await.unwrap();
        let mut server = Server::accept(far, 1, 16, 8).await;
        assert!(server.encodings.contains(&EXTENDED_DESKTOP_SIZE_ENCODING));
        until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await;

        // Before any layout the request is not allowed on the wire: the key queued after it is
        // the first thing the server reads.
        let request =
            SetDesktopSize::enclosing(vec![head(1, 0, 10, 8), head(2, 10, 10, 8)]).unwrap();
        assert!(connection.handle.set_desktop_size(request.clone()));
        assert!(connection.handle.key(true, 0x61, None));
        assert_eq!(server.client_message().await[0], 4);

        // The answer to the first full request: two heads in the current 16x8 framebuffer.
        let screens = [head(1, 0, 8, 8), head(2, 8, 8, 8)];
        server
            .io
            .write_all(&layout_update(0, 0, 16, 8, &screens))
            .await
            .unwrap();
        let SessionEvent::DesktopLayout(layout) = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::DesktopLayout(_))
        })
        .await
        else {
            unreachable!()
        };
        assert_eq!(layout.layout.screens(), &screens);
        let features = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Features(_))
        })
        .await;
        assert!(matches!(features, SessionEvent::Features(f) if f.extended_desktop_size()));
        // Same size: no resize, and an incremental (not full) request, so no layout loop.
        assert_eq!(server.client_message().await[..2], [3, 1]);
        assert_eq!(recorder.0.lock().unwrap().len(), 1, "only the initial size");

        // Now it goes out byte for byte, and the accepted answer resizes and refreshes.
        assert!(connection.handle.set_desktop_size(request.clone()));
        assert_eq!(server.client_message().await, request.to_bytes());
        server
            .io
            .write_all(&layout_update(1, 0, 20, 8, request.layout().screens()))
            .await
            .unwrap();
        until(
            &mut connection.events,
            |e| matches!(e, SessionEvent::DesktopLayout(l) if l.reason == LayoutReason::ThisClient),
        )
        .await;
        assert_eq!(server.client_message().await[..2], [3, 0], "a full refresh");
        assert_eq!(
            recorder.0.lock().unwrap().last(),
            Some(&DrawOp::Resize {
                width: 20,
                height: 8
            })
        );

        // A refusal carries undefined fields: reported, nothing resized.
        server
            .io
            .write_all(&layout_update(1, 3, 99, 99, &[head(0, 0, 99, 99)]))
            .await
            .unwrap();
        let SessionEvent::DesktopLayout(refused) = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::DesktopLayout(_))
        })
        .await
        else {
            unreachable!()
        };
        assert!(refused.is_refusal());
        assert_eq!(server.client_message().await[..2], [3, 1]);
        assert_eq!(recorder.0.lock().unwrap().len(), 2);

        // View-only sends none; the next thing on the wire is the key sent after leaving it.
        assert!(connection.handle.set_view_only(true));
        assert!(connection.handle.set_desktop_size(request));
        assert!(connection.handle.set_view_only(false));
        assert!(connection.handle.key(true, 0x61, None));
        assert_eq!(server.client_message().await[0], 4);
    }

    fn boxed(
        connect: impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Send + Sync + 'static,
    ) -> Connect<DuplexStream> {
        Arc::new(move || -> BoxFuture<'static, io::Result<DuplexStream>> { Box::pin(connect()) })
    }

    /// A connection over [`pipes`] without a password whose reconnects ask `respec`; the
    /// attempt numbers it was asked with are recorded.
    fn spawn_respecting(
        mut respec: impl FnMut(u32) -> Respec<DuplexStream> + Send + 'static,
    ) -> (
        RfbConnection,
        Accepted,
        Arc<AtomicUsize>,
        Arc<Mutex<Vec<u32>>>,
    ) {
        let (connect, accepted, count) = pipes();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = asked.clone();
        let hook: RespecHook<DuplexStream> = Box::new(move |attempt| {
            log.lock().unwrap().push(attempt);
            Box::pin(std::future::ready(respec(attempt)))
        });
        let policy = ReconnectPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(250),
        };
        let (tx, events) = mpsc::unbounded_channel();
        let (handle, task) = RfbConnection::spawn_respec(
            boxed(connect),
            negotiator(None),
            SessionOptions::default(),
            policy,
            Box::new(Recorder::default()),
            move |event| tx.send(event).is_ok(),
            Some(hook),
        );
        let connection = RfbConnection {
            handle,
            events,
            task,
        };
        (connection, accepted, count, asked)
    }

    async fn connected(connection: &mut RfbConnection) {
        until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Connected(_))
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_replacement_serves_the_next_reconnect_and_the_first_connect_is_not_asked_about() {
        let (fresh, mut fresh_accepted, fresh_count) = pipes();
        let mut replacement = Some(boxed(fresh));
        let (mut connection, mut accepted, count, asked) =
            spawn_respecting(move |_| match replacement.take() {
                Some(connect) => Respec::Replace {
                    connect,
                    negotiator: negotiator(Some(PASSWORD)),
                    attempts: None,
                },
                None => Respec::Keep,
            });
        let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
        connected(&mut connection).await;
        assert!(
            asked.lock().unwrap().is_empty(),
            "not asked before the first connect"
        );

        drop(server);
        // VNC authentication succeeds only with the replaced negotiator's password.
        let far = fresh_accepted.recv().await.unwrap();
        let _server = Server::accept(far, VNC_AUTH_ID, 8, 8).await;
        connected(&mut connection).await;
        assert_eq!(*asked.lock().unwrap(), [1]);
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "the old opener is not used again"
        );
        assert_eq!(fresh_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn keep_reconnects_with_the_same_opener_and_is_asked_before_every_attempt() {
        let (mut connection, mut accepted, count, asked) = spawn_respecting(|_| Respec::Keep);
        let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
        connected(&mut connection).await;

        drop(server);
        drop(accepted.recv().await.unwrap());
        let _server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
        connected(&mut connection).await;
        assert_eq!(*asked.lock().unwrap(), [1, 2]);
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn attempts_from_the_hook_bound_the_reconnect_tries_from_the_next_failure_on() {
        let attempts = ConnectAttempts::limited(1, Duration::from_secs(30));
        let (mut connection, mut accepted, count, asked) =
            spawn_respecting(move |_| Respec::Attempts(attempts));
        let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
        connected(&mut connection).await;

        drop(server);
        drop(accepted.recv().await.unwrap());
        let closed = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Link(LinkState::Closed { .. }))
        })
        .await;
        let SessionEvent::Link(LinkState::Closed { error: Some(error) }) = closed else {
            panic!("closed with a reason");
        };
        assert!(
            error.detail.contains("gave up after 1 reconnect attempts"),
            "{error}"
        );
        assert_eq!(*asked.lock().unwrap(), [1]);
        assert_eq!(
            count.load(Ordering::SeqCst),
            2,
            "the policy of 3 was cut to 1"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stop_closes_with_its_reason_and_makes_no_further_attempt() {
        let (mut connection, mut accepted, count, asked) =
            spawn_respecting(|_| Respec::Stop("the session was deleted".to_owned()));
        let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
        connected(&mut connection).await;

        drop(server);
        let closed = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Link(LinkState::Closed { .. }))
        })
        .await;
        assert_eq!(
            closed,
            SessionEvent::Link(LinkState::Closed {
                error: Some(RfbFailure::message(
                    FailureKind::Stopped,
                    "the session was deleted"
                ))
            })
        );
        assert_eq!(*asked.lock().unwrap(), [1]);
        assert_eq!(count.load(Ordering::SeqCst), 1, "no attempt after the stop");
        assert!(accepted.try_recv().is_err());
    }

    #[test]
    fn legacy_cut_text_is_latin1() {
        assert_eq!(latin1("aé€"), vec![b'a', 0xE9, b'?']);
    }
}
