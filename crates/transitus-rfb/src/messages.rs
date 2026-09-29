//! RFC 6143 section 7.5 client-to-server messages (`SetPixelFormat`,
//! `FramebufferUpdateRequest`, `KeyEvent`, `PointerEvent`, `ClientCutText`)
//! and the inbound `ServerCutText` reader - the base clipboard primitive
//! 7-9 wires into the 7-1 `ClipboardBridge`.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::RfbError;
use crate::pixel_format::PixelFormat;

/// A generous but finite cap on cut-text length, so a single 4-byte length
/// field cannot force an unbounded allocation.
pub const MAX_CUT_TEXT_LEN: u32 = 16 * 1024 * 1024;

/// Sends `SetPixelFormat` (message type 0).
pub async fn send_set_pixel_format<S: AsyncWrite + Unpin>(
    stream: &mut S,
    format: &PixelFormat,
) -> Result<(), RfbError> {
    stream.write_all(&[0u8, 0, 0, 0]).await?; // message-type + 3 padding bytes
    stream.write_all(&format.to_bytes()).await?;
    Ok(())
}

/// Sends `FramebufferUpdateRequest` (message type 3).
pub async fn send_framebuffer_update_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    incremental: bool,
    x: u16,
    y: u16,
    width: u16,
    height: u16,
) -> Result<(), RfbError> {
    stream.write_all(&[3u8, u8::from(incremental)]).await?;
    stream.write_u16(x).await?;
    stream.write_u16(y).await?;
    stream.write_u16(width).await?;
    stream.write_u16(height).await?;
    Ok(())
}

/// Sends `KeyEvent` (message type 4). `key` is an X11 keysym, per RFC 6143.
pub async fn send_key_event<S: AsyncWrite + Unpin>(
    stream: &mut S,
    down: bool,
    key: u32,
) -> Result<(), RfbError> {
    stream.write_all(&[4u8, u8::from(down), 0, 0]).await?; // message-type + down-flag + 2 padding bytes
    stream.write_u32(key).await?;
    Ok(())
}

/// Sends `PointerEvent` (message type 5). Bit N of `button_mask` set means
/// button N+1 is currently pressed.
pub async fn send_pointer_event<S: AsyncWrite + Unpin>(
    stream: &mut S,
    button_mask: u8,
    x: u16,
    y: u16,
) -> Result<(), RfbError> {
    stream.write_all(&[5u8, button_mask]).await?;
    stream.write_u16(x).await?;
    stream.write_u16(y).await?;
    Ok(())
}

/// Sends `ClientCutText` (message type 6). `text` is Latin-1 per RFC 6143;
/// charset conversion from the platform clipboard is the caller's
/// responsibility (7-9's `ClipboardBridge`).
pub async fn send_client_cut_text<S: AsyncWrite + Unpin>(
    stream: &mut S,
    text: &[u8],
) -> Result<(), RfbError> {
    if text.len() as u64 > u64::from(MAX_CUT_TEXT_LEN) {
        return Err(RfbError::Protocol(format!(
            "ClientCutText of {} bytes exceeds the {MAX_CUT_TEXT_LEN}-byte cap",
            text.len()
        )));
    }
    stream.write_all(&[6u8, 0, 0, 0]).await?; // message-type + 3 padding bytes
    stream.write_u32(text.len() as u32).await?;
    stream.write_all(text).await?;
    Ok(())
}

/// Reads a `ServerCutText` message body (message type 3 from the server),
/// after the caller has already consumed the leading message-type byte.
/// Never panics on an oversized length field.
pub async fn read_server_cut_text<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, RfbError> {
    let mut padding = [0u8; 3];
    stream.read_exact(&mut padding).await?;

    let len = stream.read_u32().await?;
    if len > MAX_CUT_TEXT_LEN {
        return Err(RfbError::Protocol(format!(
            "ServerCutText length {len} exceeds the {MAX_CUT_TEXT_LEN}-byte cap"
        )));
    }
    let mut text = vec![0u8; len as usize];
    stream.read_exact(&mut text).await?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn set_pixel_format_writes_type_padding_and_format() {
        let (mut server, mut client) = tokio::io::duplex(64);
        let format = PixelFormat::rgb_888();
        send_set_pixel_format(&mut client, &format).await.unwrap();

        let mut header = [0u8; 4];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [0, 0, 0, 0]);
        let mut body = [0u8; PixelFormat::WIRE_LEN];
        server.read_exact(&mut body).await.unwrap();
        assert_eq!(body, format.to_bytes());
    }

    #[tokio::test]
    async fn framebuffer_update_request_writes_all_fields_in_order() {
        let (mut server, mut client) = tokio::io::duplex(64);
        send_framebuffer_update_request(&mut client, true, 1, 2, 3, 4)
            .await
            .unwrap();

        let mut bytes = [0u8; 10];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes[0], 3);
        assert_eq!(bytes[1], 1);
        assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]), 1);
        assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), 2);
        assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 3);
        assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 4);
    }

    #[tokio::test]
    async fn key_event_writes_the_down_flag_and_keysym() {
        let (mut server, mut client) = tokio::io::duplex(64);
        send_key_event(&mut client, true, 0xFF0D).await.unwrap(); // Return

        let mut bytes = [0u8; 8];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes[0], 4);
        assert_eq!(bytes[1], 1);
        assert_eq!(
            u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            0xFF0D
        );
    }

    #[tokio::test]
    async fn pointer_event_writes_the_button_mask_and_coordinates() {
        let (mut server, mut client) = tokio::io::duplex(64);
        send_pointer_event(&mut client, 0b0000_0001, 100, 200)
            .await
            .unwrap();

        let mut bytes = [0u8; 6];
        server.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes[0], 5);
        assert_eq!(bytes[1], 1);
        assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]), 100);
        assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), 200);
    }

    #[tokio::test]
    async fn cut_text_round_trips_client_to_server_reader() {
        let (mut server, mut client) = tokio::io::duplex(256);
        send_client_cut_text(&mut client, b"hello clipboard")
            .await
            .unwrap();

        // ClientCutText and ServerCutText share the same body layout after
        // the message-type byte, so the server-side reader can parse what
        // the client-side sender wrote, skipping only the message-type byte
        // itself.
        let mut message_type = [0u8; 1];
        server.read_exact(&mut message_type).await.unwrap();
        assert_eq!(message_type, [6]);

        let text = read_server_cut_text(&mut server).await.unwrap();
        assert_eq!(text, b"hello clipboard");
    }

    #[tokio::test]
    async fn read_server_cut_text_rejects_an_oversized_length_without_allocating_it() {
        let (mut server, mut client) = tokio::io::duplex(64);
        server.write_all(&[0u8; 3]).await.unwrap(); // padding
        server.write_u32(u32::MAX).await.unwrap();

        let result = read_server_cut_text(&mut client).await;
        assert!(matches!(result, Err(RfbError::Protocol(_))));
    }
}
