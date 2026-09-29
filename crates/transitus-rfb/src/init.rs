//! RFC 6143 section 7.3 `ClientInit`/`ServerInit`.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::RfbError;
use crate::pixel_format::PixelFormat;

/// A generous but finite cap on the server-name length `ServerInit` may
/// claim, so a single malicious/broken 4-byte length field cannot force the
/// client to allocate unbounded memory.
pub const MAX_SERVER_NAME_LEN: u32 = 64 * 1024;

/// Sends the 1-byte `ClientInit` message: whether other clients may share
/// the session.
pub async fn send_client_init<S: AsyncWrite + Unpin>(
    stream: &mut S,
    shared: bool,
) -> Result<(), RfbError> {
    stream.write_all(&[u8::from(shared)]).await?;
    Ok(())
}

/// The parsed `ServerInit` message (RFC 6143 section 7.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInit {
    pub framebuffer_width: u16,
    pub framebuffer_height: u16,
    pub pixel_format: PixelFormat,
    pub name: String,
}

impl ServerInit {
    /// Reads and parses a `ServerInit` message. Never panics on malformed
    /// input: an oversized name-length field is rejected with
    /// [`RfbError::Protocol`] rather than driving an unbounded allocation,
    /// and the name bytes are decoded lossily (RFC 6143 does not guarantee
    /// the name is valid UTF-8) rather than failing the whole handshake over
    /// a cosmetic field.
    pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Self, RfbError> {
        let framebuffer_width = stream.read_u16().await?;
        let framebuffer_height = stream.read_u16().await?;

        let mut pixel_format_bytes = [0u8; PixelFormat::WIRE_LEN];
        stream.read_exact(&mut pixel_format_bytes).await?;
        let pixel_format = PixelFormat::from_bytes(&pixel_format_bytes);

        let name_len = stream.read_u32().await?;
        if name_len > MAX_SERVER_NAME_LEN {
            return Err(RfbError::Protocol(format!(
                "ServerInit name length {name_len} exceeds the {MAX_SERVER_NAME_LEN}-byte cap"
            )));
        }
        let mut name_bytes = vec![0u8; name_len as usize];
        stream.read_exact(&mut name_bytes).await?;
        let name = String::from_utf8_lossy(&name_bytes).into_owned();

        Ok(Self {
            framebuffer_width,
            framebuffer_height,
            pixel_format,
            name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn send_client_init_writes_the_shared_flag_byte() {
        let (mut server, mut client) = tokio::io::duplex(8);
        send_client_init(&mut client, true).await.unwrap();
        let mut byte = [0u8; 1];
        server.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, [1]);
    }

    #[tokio::test]
    async fn server_init_round_trips_through_the_wire_format() {
        let (mut server, mut client) = tokio::io::duplex(256);
        let pixel_format = PixelFormat::rgb_888();
        let name = b"transitus-test-desktop";

        server.write_u16(1920).await.unwrap();
        server.write_u16(1080).await.unwrap();
        server.write_all(&pixel_format.to_bytes()).await.unwrap();
        server.write_u32(name.len() as u32).await.unwrap();
        server.write_all(name).await.unwrap();

        let parsed = ServerInit::read(&mut client).await.unwrap();
        assert_eq!(parsed.framebuffer_width, 1920);
        assert_eq!(parsed.framebuffer_height, 1080);
        assert_eq!(parsed.pixel_format, pixel_format);
        assert_eq!(parsed.name, "transitus-test-desktop");
    }

    #[tokio::test]
    async fn server_init_rejects_an_oversized_name_length_without_allocating_it() {
        let (mut server, mut client) = tokio::io::duplex(64);
        server.write_u16(0).await.unwrap();
        server.write_u16(0).await.unwrap();
        server
            .write_all(&[0u8; PixelFormat::WIRE_LEN])
            .await
            .unwrap();
        server.write_u32(u32::MAX).await.unwrap();

        let result = ServerInit::read(&mut client).await;
        assert!(matches!(result, Err(RfbError::Protocol(_))));
    }
}
