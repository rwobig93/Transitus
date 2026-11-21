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
mod tests;
