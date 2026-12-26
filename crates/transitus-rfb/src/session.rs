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
//! - **Backlog**: an owner that reads late holds at most one value of each kind. Clipboard text,
//!   cursor shape, layout and layout refusal wait in a mailbox the handle takes them from, and a
//!   newer one replaces an unread one; their events, the clipboard offer and the bell are not
//!   repeated while one is unread.
//! - **Flushing**: [`RfbClient`] never flushes, so the loop flushes before every wait.
//! - **Input during a read**: a large or stalled server message holds back neither input nor a
//!   close. What waits for the link meanwhile is capped; key releases are the last to be dropped.
//!   Clipboard text goes out in order with the keys, or after the message when it is long.
//!
//! [`RfbClient`]: crate::client::RfbClient

mod established;
mod interleave;
mod mailbox;
mod policy;
mod supervisor;

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use transitus_proto::attempts::ConnectAttempts;

pub use self::established::RfbSession;
use self::mailbox::Mailbox;
pub use self::policy::{ReconnectPolicy, is_transient};
pub use self::supervisor::{Connect, ConnectionTask, Respec, RespecHook, RfbConnection};
use crate::decoders::{
    HEXTILE_ENCODING, TIGHT_ENCODING, TightCompressionLevel, TightJpegQuality, ZRLE_ENCODING,
};
use crate::encodings::{EncodingId, EncodingList};
use crate::error::{RfbError, RfbFailure};
use crate::handshake::HandshakeState;
use crate::multimonitor::{ExtendedDesktopSize, SetDesktopSize};
use crate::pixel_format::PixelFormat;
use crate::pseudo::ServerFeatures;
use crate::pseudo::cursor::CursorImage;
use crate::pseudo::extended_clipboard::ExtendedClipboardEncoding;
use crate::security::{Classification, NegotiatedSecurity, SecurityRegistry, ServerIdentity};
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
    /// indicator for the session's duration, not a one-time toast.
    pub weak_auth: bool,
}

impl SessionState {
    /// Builds session state from a completed handshake, looking up the
    /// negotiated security type's [`crate::security::SecurityType::is_weak`]
    /// flag in `registry`. This works for any registered security type,
    /// including ones VNC trust adds later - the flag is derived from the trait,
    /// not a hardcoded list of ids, so a strong future type (e.g. VeNCrypt
    /// with TLS) correctly leaves the flag unset.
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
    /// The server sent a pointer shape: take it with [`SessionHandle::take_cursor`].
    Cursor,
    /// The server confirmed optional extensions (QEMU key events, ContinuousUpdates, ...).
    Features(ServerFeatures),
    /// Not repeated until the owner calls [`SessionHandle::bell_taken`].
    Bell,
    /// The server pushed clipboard text (legacy cut text, or an unrequested `Provide`): take it
    /// with [`SessionHandle::take_clipboard_text`].
    ClipboardText,
    /// The server announced clipboard text (Extended Clipboard `Notify`); call
    /// [`SessionHandle::offer_taken`], then fetch it with
    /// [`SessionHandle::request_clipboard`] if policy allows.
    ClipboardOffered,
    /// The server sent its screen layout, or its answer to
    /// [`SessionHandle::set_desktop_size`]: take them with [`SessionHandle::take_layouts`].
    /// A size change in one already reached the sink as a [`DrawOp::Resize`].
    DesktopLayout,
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
    mailbox: Arc<Mutex<Mailbox>>,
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

    /// The newest unread clipboard text (after [`SessionEvent::ClipboardText`]).
    pub fn take_clipboard_text(&self) -> Option<String> {
        lock(&self.mailbox).clipboard_text.take()
    }

    /// The newest unread pointer shape (after [`SessionEvent::Cursor`]).
    pub fn take_cursor(&self) -> Option<CursorImage> {
        lock(&self.mailbox).cursor.take()
    }

    /// The unread screen layout and layout refusal, the older first (after
    /// [`SessionEvent::DesktopLayout`]).
    pub fn take_layouts(&self) -> Vec<ExtendedDesktopSize> {
        lock(&self.mailbox).take_layouts()
    }

    /// Acknowledges a [`SessionEvent::ClipboardOffered`], so the next offer sends another.
    pub fn offer_taken(&self) {
        lock(&self.mailbox).offered = false;
    }

    /// Acknowledges a [`SessionEvent::Bell`], so the next bell sends another.
    pub fn bell_taken(&self) {
        lock(&self.mailbox).bell = false;
    }
}

fn lock(mailbox: &Mutex<Mailbox>) -> MutexGuard<'_, Mailbox> {
    // Every update leaves the slots whole, so a poisoned lock is still usable.
    mailbox.lock().unwrap_or_else(PoisonError::into_inner)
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

/// Sends events, collapsing the repeatable ones until the owner takes the last one.
struct Events {
    deliver: Box<dyn Fn(SessionEvent) -> bool + Send + Sync>,
    redraw: Arc<AtomicBool>,
    mailbox: Arc<Mutex<Mailbox>>,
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

    /// Stores into the mailbox and sends the event `put` returns, if the owner needs one. False
    /// when the owner is gone.
    fn post(&self, put: impl FnOnce(&mut Mailbox) -> Option<SessionEvent>) -> bool {
        // The lock is released before the event goes out.
        let event = put(&mut lock(&self.mailbox));
        event.is_none_or(|event| self.send(event))
    }

    /// Drops the unread layouts of an earlier connection: an event still queued for them would
    /// otherwise take this connection's before the owner handles its
    /// [`SessionEvent::Connected`].
    fn forget_layouts(&self) {
        lock(&self.mailbox).take_layouts();
    }
}

#[cfg(test)]
mod tests;
