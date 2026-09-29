//! The async RFB client: drives the version/security handshake,
//! `ClientInit`/`ServerInit`, and the base client-to-server messages this
//! item defines.
//!
//! Generic over any `AsyncRead + AsyncWrite + Unpin + Send` transport
//! (matching 7-1/7-2's `transitus-proto` `Transport`-style lifecycle where
//! it fits) rather than depending on `transitus-proto` directly: as of this
//! item, `transitus-proto`'s `Transport` trait (2-6) is still an empty
//! skeleton landing in parallel, so this crate cannot depend on it yet.
//! 7-9 adapts whatever concrete socket type `Transport` produces to this
//! bound when it wires the client into the app.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::decoder::{DecodedRectangle, DecoderRegistry};
use crate::encodings::EncodingList;
use crate::error::RfbError;
use crate::handshake::{Handshake, HandshakeState, SecurityOffer, expects_security_result};
use crate::init::ServerInit;
use crate::pixel_format::PixelFormat;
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
}

/// An RFB/VNC client driving the protocol over any async, bidirectional,
/// byte-oriented transport.
pub struct RfbClient<S> {
    stream: S,
    handshake: Handshake,
    security_registry: SecurityRegistry,
    decoders: DecoderRegistry,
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
        }
    }

    /// Replaces the security registry - 7-8 uses this to add VeNCrypt,
    /// Tight, RA2/RA2ne and Apple ARD before calling [`Self::handshake`].
    pub fn with_security_registry(mut self, registry: SecurityRegistry) -> Self {
        self.security_registry = registry;
        self
    }

    /// Replaces the decoder registry - 7-7 uses this to add Hextile/ZRLE/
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
    pub async fn handshake(&mut self, password: &[u8]) -> Result<SessionState, RfbError> {
        let mut greeting = [0u8; 12];
        self.stream.read_exact(&mut greeting).await?;
        let version = self.handshake.negotiate_version(&greeting)?;
        self.stream.write_all(version.client_bytes()).await?;

        let offer = read_security_offer(&mut self.stream, version).await?;
        let chosen = self
            .handshake
            .choose_security_type(offer, &self.security_registry)?;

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

    /// Sends `ClientInit` and reads `ServerInit` (RFC 6143 section 7.3).
    pub async fn init(&mut self, shared: bool) -> Result<ServerInit, RfbError> {
        if !self.handshake.is_authenticated() {
            return Err(RfbError::InvalidTransition(
                "init called before the handshake completed",
            ));
        }
        crate::init::send_client_init(&mut self.stream, shared).await?;
        ServerInit::read(&mut self.stream).await
    }

    /// Sends `SetPixelFormat`.
    pub async fn set_pixel_format(&mut self, format: &PixelFormat) -> Result<(), RfbError> {
        crate::messages::send_set_pixel_format(&mut self.stream, format).await
    }

    /// Sends `SetEncodings`.
    pub async fn set_encodings(&mut self, encodings: &EncodingList) -> Result<(), RfbError> {
        encodings.send(&mut self.stream).await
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
                let rectangles = crate::decoder::read_framebuffer_update(
                    &mut self.stream,
                    pixel_format,
                    &mut self.decoders,
                )
                .await?;
                Ok(ServerMessage::FramebufferUpdate(rectangles))
            }
            2 => Ok(ServerMessage::Bell),
            3 => {
                let text = crate::messages::read_server_cut_text(&mut self.stream).await?;
                Ok(ServerMessage::ServerCutText(text))
            }
            other => Err(RfbError::Protocol(format!(
                "unsupported server message type {other} (SetColourMapEntries and beyond are out of this item's scope)"
            ))),
        }
    }
}

async fn read_security_offer<S: AsyncRead + Unpin>(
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

async fn read_security_result<S: AsyncRead + Unpin>(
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
}
