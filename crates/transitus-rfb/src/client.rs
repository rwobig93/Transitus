//! The async RFB client: drives the version/security handshake,
//! `ClientInit`/`ServerInit`, and the base client-to-server messages this
//! item defines.
//!
//! Generic over any `AsyncRead + AsyncWrite + Unpin + Send` transport
//! (matching the remote display/RDP support's `transitus-proto` `Transport`-style lifecycle where
//! it fits) rather than depending on `transitus-proto` directly: as of this
//! item, `transitus-proto`'s `Transport` trait is still an empty
//! skeleton landing in parallel, so this crate cannot depend on it yet.
//! Adapts whatever concrete socket type `Transport` produces to this
//! bound when it wires the client into the app.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::decoder::{DecodedRectangle, DecoderRegistry, FramebufferSize};
use crate::encodings::EncodingList;
use crate::error::RfbError;
use crate::handshake::{Handshake, HandshakeState, SecurityOffer, expects_security_result};
use crate::init::ServerInit;
use crate::pixel_format::PixelFormat;
use crate::pseudo::ServerFeatures;
use crate::pseudo::continuous_updates::{
    CONTINUOUS_UPDATES_MESSAGE, EnableContinuousUpdates, UpdateMode,
};
use crate::pseudo::extended_clipboard::{
    CutText, EXTENDED_CLIPBOARD_ENCODING, ExtendedClipboardMessage,
};
use crate::pseudo::fence::{FENCE_MESSAGE, Fence};
use crate::pseudo::qemu_key_event::QemuExtendedKeyEvent;
use crate::security::{self, SecurityRegistry};
use crate::session::SessionState;
use crate::version::ProtocolVersion;

/// A generous but finite cap on a `SecurityResult` failure-reason string
/// length, so a single 4-byte length field cannot force an unbounded
/// allocation.
pub const MAX_SECURITY_REASON_LEN: u32 = 64 * 1024;

/// A message received from the server outside of a specific request/response
/// exchange (RFC 6143 section 7.6). Message types this item does not parse
/// (`SetColourMapEntries`) surface as [`RfbError::Protocol`] rather than
/// being silently dropped or panicking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessage {
    FramebufferUpdate(Vec<DecodedRectangle>),
    Bell,
    ServerCutText(Vec<u8>),
    /// A server fence. The client has already answered it if it was a
    /// request (see [`Fence::response`]); this is informational.
    Fence(Fence),
    /// The server left ContinuousUpdates mode (or confirmed support for
    /// it); call [`RfbClient::request_updates`] to (re-)enable it.
    EndOfContinuousUpdates,
    /// An Extended Clipboard message; only produced after
    /// [`crate::pseudo::extended_clipboard::ExtendedClipboardEncoding`] was
    /// advertised via [`RfbClient::set_encodings`].
    ExtendedClipboard(ExtendedClipboardMessage),
}

/// An RFB/VNC client driving the protocol over any async, bidirectional,
/// byte-oriented transport.
pub struct RfbClient<S> {
    stream: S,
    handshake: Handshake,
    security_registry: SecurityRegistry,
    decoders: DecoderRegistry,
    features: ServerFeatures,
    continuous_updates_enabled: bool,
    extended_clipboard_advertised: bool,
    /// The Tight security type was negotiated, so `ServerInit` carries capability lists.
    tight_server_init: bool,
    /// The framebuffer size updates are checked against: `ServerInit`'s, then the latest resize.
    framebuffer: FramebufferSize,
}

impl<S> RfbClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Wraps an already-connected transport with this item's baseline
    /// security registry (`None` + VNC auth) and decoder registry (Raw +
    /// CopyRect). Call [`Self::handshake`] before sending any other
    /// message.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            handshake: Handshake::new(),
            security_registry: SecurityRegistry::with_baseline(),
            decoders: DecoderRegistry::with_baseline(),
            features: ServerFeatures::default(),
            continuous_updates_enabled: false,
            extended_clipboard_advertised: false,
            tight_server_init: false,
            framebuffer: FramebufferSize::MAX,
        }
    }

    /// A client over a stream whose handshake [`crate::security::SecurityNegotiator`] already
    /// completed.
    pub(crate) fn from_negotiated(
        stream: S,
        handshake: Handshake,
        security_registry: SecurityRegistry,
        tight_server_init: bool,
    ) -> Self {
        Self {
            handshake,
            security_registry,
            tight_server_init,
            ..Self::new(stream)
        }
    }

    /// The optional extensions the server has confirmed so far. Everything
    /// is off until the server signals it, so callers can rely on the
    /// fallbacks in [`Self::request_updates`],
    /// [`Self::send_key_event_with_keycode`] and the plain cut-text path.
    pub fn features(&self) -> ServerFeatures {
        self.features
    }

    /// Replaces the security registry used by [`Self::handshake`], which only
    /// drives `None` and VNC auth; the types (VeNCrypt, Tight, RA2/RA2ne,
    /// Apple ARD) go through [`crate::security::SecurityNegotiator`].
    pub fn with_security_registry(mut self, registry: SecurityRegistry) -> Self {
        self.security_registry = registry;
        self
    }

    /// Replaces the decoder registry - the VNC decoder set uses this to add Hextile/ZRLE/
    /// Tight/TightPNG before calling [`Self::read_server_message`].
    pub fn with_decoder_registry(mut self, registry: DecoderRegistry) -> Self {
        self.decoders = registry;
        self
    }

    /// Mutable access to the decoder registry, for registering decoders
    /// after construction.
    pub fn decoders_mut(&mut self) -> &mut DecoderRegistry {
        &mut self.decoders
    }

    /// Runs the version and security handshake to completion and returns
    /// the resulting [`SessionState`] (including the persistent weak-auth
    /// flag). `password` is only consulted if the negotiated security type
    /// is VNC auth.
    ///
    /// Only `None` and VNC auth are driven here; every other type needs a
    /// stream upgrade or more credentials, so use
    /// [`crate::security::SecurityNegotiator`] for them.
    pub async fn handshake(&mut self, password: &[u8]) -> Result<SessionState, RfbError> {
        let mut greeting = [0u8; 12];
        self.stream.read_exact(&mut greeting).await?;
        let version = self.handshake.negotiate_version(&greeting)?;
        self.stream.write_all(version.client_bytes()).await?;

        let offer = read_security_offer(&mut self.stream, version).await?;
        let chosen = self
            .handshake
            .choose_security_type(offer, &self.security_registry)?;
        if chosen != security::NONE_ID && chosen != security::VNC_AUTH_ID {
            return Err(RfbError::InvalidTransition(
                "RfbClient::handshake only drives None and VNC auth; use SecurityNegotiator",
            ));
        }

        if version.client_chooses_security_type() {
            self.stream.write_all(&[chosen]).await?;
        }

        if chosen == security::VNC_AUTH_ID {
            security::perform_vnc_auth(&mut self.stream, password).await?;
        }

        if expects_security_result(version, chosen) {
            read_security_result(&mut self.stream, version).await?;
        }

        self.handshake.complete()?;
        SessionState::from_handshake(self.handshake.state(), &self.security_registry)
    }

    /// The handshake's current state, mainly for diagnostics/logging.
    pub fn handshake_state(&self) -> HandshakeState {
        self.handshake.state()
    }

    /// The transport, for [`crate::session`]'s cancel-safe wait for input and its flushes.
    pub(crate) fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    /// The same client over `wrap(stream)` ([`crate::session`] buffers the stream so it can
    /// wait for input without losing bytes).
    pub(crate) fn map_stream<T>(self, wrap: impl FnOnce(S) -> T) -> RfbClient<T> {
        RfbClient {
            stream: wrap(self.stream),
            handshake: self.handshake,
            security_registry: self.security_registry,
            decoders: self.decoders,
            features: self.features,
            continuous_updates_enabled: self.continuous_updates_enabled,
            extended_clipboard_advertised: self.extended_clipboard_advertised,
            tight_server_init: self.tight_server_init,
            framebuffer: self.framebuffer,
        }
    }

    /// Sends `ClientInit` and reads `ServerInit` (RFC 6143 section 7.3).
    pub async fn init(&mut self, shared: bool) -> Result<ServerInit, RfbError> {
        if !self.handshake.is_authenticated() {
            return Err(RfbError::InvalidTransition(
                "init called before the handshake completed",
            ));
        }
        crate::init::send_client_init(&mut self.stream, shared).await?;
        let server_init = ServerInit::read(&mut self.stream).await?;
        if self.tight_server_init {
            security::skip_server_init_extension(&mut self.stream).await?;
        }
        self.framebuffer = FramebufferSize::clamped(
            server_init.framebuffer_width,
            server_init.framebuffer_height,
        );
        Ok(server_init)
    }

    /// Sends `SetPixelFormat`.
    pub async fn set_pixel_format(&mut self, format: &PixelFormat) -> Result<(), RfbError> {
        crate::messages::send_set_pixel_format(&mut self.stream, format).await
    }

    /// Sends `SetEncodings`.
    pub async fn set_encodings(&mut self, encodings: &EncodingList) -> Result<(), RfbError> {
        self.extended_clipboard_advertised =
            encodings.values().contains(&EXTENDED_CLIPBOARD_ENCODING);
        encodings.send(&mut self.stream).await
    }

    /// Asks for framebuffer updates for a region using the best mechanism
    /// the server offers: ContinuousUpdates once it has signalled support,
    /// otherwise an incremental `FramebufferUpdateRequest` (polling). Call
    /// it again after each update in polling mode, and after a resize or
    /// [`ServerMessage::EndOfContinuousUpdates`] in continuous mode.
    pub async fn request_updates(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    ) -> Result<UpdateMode, RfbError> {
        if !self.features.continuous_updates() {
            self.request_framebuffer_update(true, x, y, width, height)
                .await?;
            return Ok(UpdateMode::Polling);
        }
        if !self.continuous_updates_enabled {
            let message = EnableContinuousUpdates {
                enable: true,
                x,
                y,
                width,
                height,
            };
            self.stream.write_all(&message.to_bytes()).await?;
            self.continuous_updates_enabled = true;
        }
        Ok(UpdateMode::Continuous)
    }

    /// Sends a key event, using QEMU's extended key event (keysym plus
    /// hardware keycode) when the server signalled support and the base
    /// `KeyEvent` (keysym only) otherwise.
    pub async fn send_key_event_with_keycode(
        &mut self,
        down: bool,
        keysym: u32,
        keycode: u32,
    ) -> Result<(), RfbError> {
        if self.features.qemu_key_event() {
            let event = QemuExtendedKeyEvent {
                down,
                keysym,
                keycode,
            };
            self.stream.write_all(&event.to_bytes()).await?;
            Ok(())
        } else {
            self.send_key_event(down, keysym).await
        }
    }

    /// Sends a fence of your own (the server answers a request fence).
    pub async fn send_fence(&mut self, fence: &Fence) -> Result<(), RfbError> {
        self.stream.write_all(&fence.to_bytes()?).await?;
        Ok(())
    }

    /// Sends an Extended Clipboard message. Refused unless the encoding
    /// was advertised, and - other than the `Caps` reply - unless the
    /// server has sent its own `Caps`; use [`Self::send_cut_text`] then.
    pub async fn send_extended_clipboard(
        &mut self,
        message: &ExtendedClipboardMessage,
    ) -> Result<(), RfbError> {
        let is_caps = matches!(message, ExtendedClipboardMessage::Caps { .. });
        if !self.extended_clipboard_advertised || (!is_caps && !self.features.extended_clipboard())
        {
            return Err(RfbError::InvalidTransition(
                "Extended Clipboard is not negotiated; use plain cut text",
            ));
        }
        message.send(&mut self.stream).await
    }

    /// Sends `FramebufferUpdateRequest`.
    pub async fn request_framebuffer_update(
        &mut self,
        incremental: bool,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    ) -> Result<(), RfbError> {
        crate::messages::send_framebuffer_update_request(
            &mut self.stream,
            incremental,
            x,
            y,
            width,
            height,
        )
        .await
    }

    /// Sends `KeyEvent`.
    pub async fn send_key_event(&mut self, down: bool, key: u32) -> Result<(), RfbError> {
        crate::messages::send_key_event(&mut self.stream, down, key).await
    }

    /// Sends `PointerEvent`.
    pub async fn send_pointer_event(
        &mut self,
        button_mask: u8,
        x: u16,
        y: u16,
    ) -> Result<(), RfbError> {
        crate::messages::send_pointer_event(&mut self.stream, button_mask, x, y).await
    }

    /// Sends `ClientCutText`.
    pub async fn send_cut_text(&mut self, text: &[u8]) -> Result<(), RfbError> {
        crate::messages::send_client_cut_text(&mut self.stream, text).await
    }

    /// Reads and dispatches the next server message. `pixel_format` is the
    /// format most recently negotiated via [`Self::set_pixel_format`] (or
    /// the one `ServerInit` reported, if `SetPixelFormat` was never sent).
    pub async fn read_server_message(
        &mut self,
        pixel_format: &PixelFormat,
    ) -> Result<ServerMessage, RfbError> {
        let message_type = self.stream.read_u8().await?;
        match message_type {
            0 => {
                let rectangles = crate::decoder::read_framebuffer_update_within(
                    &mut self.stream,
                    pixel_format,
                    &mut self.decoders,
                    &mut self.framebuffer,
                )
                .await?;
                self.features.observe_rectangles(&rectangles);
                Ok(ServerMessage::FramebufferUpdate(rectangles))
            }
            2 => Ok(ServerMessage::Bell),
            3 => match CutText::read(&mut self.stream, self.extended_clipboard_advertised).await? {
                CutText::Plain(text) => Ok(ServerMessage::ServerCutText(text)),
                CutText::Extended(message) => {
                    if matches!(message, ExtendedClipboardMessage::Caps { .. }) {
                        self.features.mark_extended_clipboard();
                    }
                    Ok(ServerMessage::ExtendedClipboard(message))
                }
            },
            CONTINUOUS_UPDATES_MESSAGE => {
                self.features.mark_continuous_updates();
                self.continuous_updates_enabled = false;
                Ok(ServerMessage::EndOfContinuousUpdates)
            }
            FENCE_MESSAGE => {
                let fence = Fence::read(&mut self.stream).await?;
                self.features.mark_fence();
                if let Some(response) = fence.response() {
                    self.stream.write_all(&response.to_bytes()?).await?;
                }
                Ok(ServerMessage::Fence(fence))
            }
            other => Err(RfbError::Protocol(format!(
                "unsupported server message type {other} (SetColourMapEntries and beyond are out of this item's scope)"
            ))),
        }
    }
}

pub(crate) async fn read_security_offer<S: AsyncRead + Unpin>(
    stream: &mut S,
    version: ProtocolVersion,
) -> Result<SecurityOffer, RfbError> {
    if version.client_chooses_security_type() {
        let count = stream.read_u8().await?;
        if count == 0 {
            let reason = read_failure_reason(stream).await?;
            return Err(RfbError::SecurityHandshakeFailed(reason));
        }
        let mut types = vec![0u8; usize::from(count)];
        stream.read_exact(&mut types).await?;
        Ok(SecurityOffer::List(types))
    } else {
        let value = stream.read_u32().await?;
        if value == 0 {
            let reason = read_failure_reason(stream).await?;
            return Err(RfbError::SecurityHandshakeFailed(reason));
        }
        let id = u8::try_from(value).map_err(|_| {
            RfbError::Protocol(format!(
                "RFB 3.3 security type {value} does not fit in a byte"
            ))
        })?;
        Ok(SecurityOffer::Single(id))
    }
}

pub(crate) async fn read_security_result<S: AsyncRead + Unpin>(
    stream: &mut S,
    version: ProtocolVersion,
) -> Result<(), RfbError> {
    let status = stream.read_u32().await?;
    if status == 0 {
        return Ok(());
    }
    let reason = if version.has_security_result_reason() {
        read_failure_reason(stream).await?
    } else {
        String::new()
    };
    Err(RfbError::SecurityHandshakeFailed(reason))
}

async fn read_failure_reason<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String, RfbError> {
    let len = stream.read_u32().await?;
    if len > MAX_SECURITY_REASON_LEN {
        return Err(RfbError::Protocol(format!(
            "security failure reason length {len} exceeds the {MAX_SECURITY_REASON_LEN}-byte cap"
        )));
    }
    let mut bytes = vec![0u8; len as usize];
    stream.read_exact(&mut bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_negotiates_rfb_3_8_with_none_security_and_leaves_weak_auth_set() {
        let (mut server, client) = tokio::io::duplex(256);
        let mut rfb_client = RfbClient::new(client);

        let server_task = tokio::spawn(async move {
            server.write_all(b"RFB 003.008\n").await.unwrap();
            let mut client_greeting = [0u8; 12];
            server.read_exact(&mut client_greeting).await.unwrap();
            assert_eq!(&client_greeting, b"RFB 003.008\n");

            server.write_all(&[1, 1]).await.unwrap(); // one type offered: None
            let mut chosen = [0u8; 1];
            server.read_exact(&mut chosen).await.unwrap();
            assert_eq!(chosen, [1]);

            server.write_u32(0).await.unwrap(); // SecurityResult: OK (3.8 sends one even for None)
        });

        let session = rfb_client.handshake(b"").await.unwrap();
        server_task.await.unwrap();

        assert_eq!(session.version, ProtocolVersion::Rfb38);
        assert_eq!(session.security_type, 1);
        assert!(session.weak_auth);
    }

    #[tokio::test]
    async fn handshake_runs_vnc_auth_and_reports_the_negotiated_session() {
        let (mut server, client) = tokio::io::duplex(256);
        let mut rfb_client = RfbClient::new(client);
        let password = b"secret42";
        let challenge = [0x22u8; 16];

        let server_task = tokio::spawn(async move {
            server.write_all(b"RFB 003.008\n").await.unwrap();
            let mut client_greeting = [0u8; 12];
            server.read_exact(&mut client_greeting).await.unwrap();

            server.write_all(&[1, 2]).await.unwrap(); // one type offered: VNC auth
            let mut chosen = [0u8; 1];
            server.read_exact(&mut chosen).await.unwrap();
            assert_eq!(chosen, [2]);

            server.write_all(&challenge).await.unwrap();
            let mut response = [0u8; 16];
            server.read_exact(&mut response).await.unwrap();
            assert_eq!(response, security::vnc_auth_response(password, &challenge));

            server.write_u32(0).await.unwrap(); // SecurityResult: OK
        });

        let session = rfb_client.handshake(password).await.unwrap();
        server_task.await.unwrap();

        assert_eq!(session.security_type, security::VNC_AUTH_ID);
        assert!(session.weak_auth);
    }

    #[tokio::test]
    async fn init_before_handshake_completes_is_rejected_without_panicking() {
        let (_server, client) = tokio::io::duplex(64);
        let mut rfb_client = RfbClient::new(client);
        let result = rfb_client.init(true).await;
        assert!(matches!(result, Err(RfbError::InvalidTransition(_))));
    }

    #[tokio::test]
    async fn handshake_surfaces_a_security_handshake_failure_instead_of_panicking() {
        let (mut server, client) = tokio::io::duplex(256);
        let mut rfb_client = RfbClient::new(client);

        let server_task = tokio::spawn(async move {
            server.write_all(b"RFB 003.003\n").await.unwrap();
            // Read the client's version-echo reply before responding, so
            // this end of the duplex stays open for that write - otherwise
            // this task could race ahead, finish, and drop `server` before
            // the client ever gets to write anything.
            let mut client_greeting = [0u8; 12];
            server.read_exact(&mut client_greeting).await.unwrap();

            server.write_u32(0).await.unwrap(); // connection failed
            let reason = b"too many attempts";
            server.write_u32(reason.len() as u32).await.unwrap();
            server.write_all(reason).await.unwrap();
        });

        let result = rfb_client.handshake(b"").await;
        server_task.await.unwrap();

        assert!(
            matches!(result, Err(RfbError::SecurityHandshakeFailed(reason)) if reason == "too many attempts")
        );
    }

    /// A one-rectangle `FramebufferUpdate` (message type included) whose
    /// rectangle is a payload-less pseudo-encoding marker.
    fn marker_update(encoding: i32) -> Vec<u8> {
        let mut bytes = vec![0u8, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(&encoding.to_be_bytes());
        bytes
    }

    fn extended_client(client: tokio::io::DuplexStream) -> RfbClient<tokio::io::DuplexStream> {
        RfbClient::new(client).with_decoder_registry(DecoderRegistry::with_extended())
    }

    #[tokio::test]
    async fn updates_fall_back_to_incremental_polling_without_server_support() {
        let (mut server, client) = tokio::io::duplex(256);
        let mut rfb = extended_client(client);
        let format = PixelFormat::rgb_888();

        assert!(!rfb.features().continuous_updates());
        assert_eq!(
            rfb.request_updates(0, 0, 640, 480).await.unwrap(),
            UpdateMode::Polling
        );
        let mut request = [0u8; 10];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [3, 1, 0, 0, 0, 0, 0x02, 0x80, 0x01, 0xE0]);

        // A Fence marker alone does not enable ContinuousUpdates.
        server
            .write_all(&marker_update(crate::pseudo::fence::FENCE_ENCODING))
            .await
            .unwrap();
        rfb.read_server_message(&format).await.unwrap();
        assert!(rfb.features().fence());
        assert_eq!(
            rfb.request_updates(0, 0, 640, 480).await.unwrap(),
            UpdateMode::Polling
        );
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(request[0], 3);
    }

    #[tokio::test]
    async fn continuous_updates_are_enabled_once_signalled_and_re_enabled_after_the_server_ends_them()
     {
        let (mut server, client) = tokio::io::duplex(256);
        let mut rfb = extended_client(client);
        let format = PixelFormat::rgb_888();

        server
            .write_all(&marker_update(
                crate::pseudo::continuous_updates::CONTINUOUS_UPDATES_ENCODING,
            ))
            .await
            .unwrap();
        rfb.read_server_message(&format).await.unwrap();
        assert!(rfb.features().continuous_updates());

        let mut enable = [0u8; 10];
        assert_eq!(
            rfb.request_updates(0, 0, 640, 480).await.unwrap(),
            UpdateMode::Continuous
        );
        server.read_exact(&mut enable).await.unwrap();
        assert_eq!(enable, [150, 1, 0, 0, 0, 0, 0x02, 0x80, 0x01, 0xE0]);

        // Already enabled: nothing further is sent.
        assert_eq!(
            rfb.request_updates(0, 0, 640, 480).await.unwrap(),
            UpdateMode::Continuous
        );

        server.write_all(&[150]).await.unwrap();
        assert_eq!(
            rfb.read_server_message(&format).await.unwrap(),
            ServerMessage::EndOfContinuousUpdates
        );
        rfb.request_updates(0, 0, 800, 600).await.unwrap();
        server.read_exact(&mut enable).await.unwrap();
        // The next bytes on the wire are the re-enable, not a repeat of the earlier call.
        assert_eq!(enable, [150, 1, 0, 0, 0, 0, 0x03, 0x20, 0x02, 0x58]);
    }

    #[tokio::test]
    async fn a_server_fence_request_is_answered_automatically() {
        let (mut server, client) = tokio::io::duplex(256);
        let mut rfb = extended_client(client);
        let request = Fence {
            flags: crate::pseudo::fence::FENCE_REQUEST | crate::pseudo::fence::FENCE_BLOCK_BEFORE,
            payload: b"sync".to_vec(),
        };
        server
            .write_all(&request.to_bytes().unwrap())
            .await
            .unwrap();

        let message = rfb
            .read_server_message(&PixelFormat::rgb_888())
            .await
            .unwrap();
        assert_eq!(message, ServerMessage::Fence(request));
        assert!(rfb.features().fence());

        let mut reply = [0u8; 13];
        server.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], FENCE_MESSAGE);
        assert_eq!(
            u32::from_be_bytes(reply[4..8].try_into().unwrap()),
            crate::pseudo::fence::FENCE_BLOCK_BEFORE
        );
        assert_eq!(&reply[9..], b"sync");
    }

    #[tokio::test]
    async fn key_events_use_the_qemu_extended_message_only_after_the_server_signals_it() {
        let (mut server, client) = tokio::io::duplex(256);
        let mut rfb = extended_client(client);
        let format = PixelFormat::rgb_888();

        // Not signalled: the base 8-byte KeyEvent.
        rfb.send_key_event_with_keycode(true, 0xFF0D, 0x1C)
            .await
            .unwrap();
        let mut base = [0u8; 8];
        server.read_exact(&mut base).await.unwrap();
        assert_eq!(base, [4, 1, 0, 0, 0, 0, 0xFF, 0x0D]);

        server
            .write_all(&marker_update(
                crate::pseudo::qemu_key_event::QEMU_KEY_EVENT_ENCODING,
            ))
            .await
            .unwrap();
        rfb.read_server_message(&format).await.unwrap();
        rfb.send_key_event_with_keycode(true, 0xFF0D, 0x1C)
            .await
            .unwrap();
        let mut extended = [0u8; 12];
        server.read_exact(&mut extended).await.unwrap();
        assert_eq!(extended, [255, 0, 0, 1, 0, 0, 0xFF, 0x0D, 0, 0, 0, 0x1C]);
    }

    #[tokio::test]
    async fn extended_clipboard_needs_advertisement_and_server_caps_and_otherwise_falls_back() {
        use crate::pseudo::extended_clipboard::{ClipboardFormats, ExtendedClipboardMessage};
        let (mut server, client) = tokio::io::duplex(1024);
        let mut rfb = extended_client(client);
        let format = PixelFormat::rgb_888();
        let caps = ExtendedClipboardMessage::Caps {
            formats: ClipboardFormats::text(),
            max_sizes: vec![4096],
        };

        // Not advertised: refused, and a negative-length cut text is a protocol error.
        assert!(rfb.send_extended_clipboard(&caps).await.is_err());
        let mut wire = vec![3u8, 0, 0, 0];
        wire.extend_from_slice(&(-8i32).to_be_bytes());
        wire.extend_from_slice(&[0; 8]);
        server.write_all(&wire).await.unwrap();
        assert!(rfb.read_server_message(&format).await.is_err());
    }

    #[tokio::test]
    async fn extended_clipboard_flows_once_advertised_and_the_server_sent_caps() {
        use crate::pseudo::extended_clipboard::{
            ClipboardFormats, ExtendedClipboardEncoding, ExtendedClipboardMessage,
        };
        let (mut server, client) = tokio::io::duplex(1024);
        let mut rfb = extended_client(client);
        let format = PixelFormat::rgb_888();
        let mut encodings = EncodingList::baseline();
        encodings.push_pseudo(&ExtendedClipboardEncoding);
        rfb.set_encodings(&encodings).await.unwrap();
        let mut sent = vec![0u8; 4 + 3 * 4];
        server.read_exact(&mut sent).await.unwrap();

        let notify = ExtendedClipboardMessage::Notify(ClipboardFormats::text());
        let caps = ExtendedClipboardMessage::Caps {
            formats: ClipboardFormats::text(),
            max_sizes: vec![4096],
        };
        // Only Caps may be sent before the server's own Caps arrive.
        assert!(rfb.send_extended_clipboard(&notify).await.is_err());

        let mut wire = vec![3u8];
        let mut incoming = Vec::new();
        caps.send(&mut incoming).await.unwrap();
        wire.extend_from_slice(&incoming[1..]);
        server.write_all(&wire).await.unwrap();
        assert_eq!(
            rfb.read_server_message(&format).await.unwrap(),
            ServerMessage::ExtendedClipboard(caps.clone())
        );
        assert!(rfb.features().extended_clipboard());

        rfb.send_extended_clipboard(&caps).await.unwrap();
        rfb.send_extended_clipboard(&notify).await.unwrap();
        let mut reply = vec![0u8; (4 + 4 + 8) + (4 + 4 + 4)]; // Caps then Notify
        server.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 6);
    }
}
