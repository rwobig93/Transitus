//! LastRect pseudo-encoding (-224): a payload-less marker ending a
//! `FramebufferUpdate` whose header announced a larger rectangle count
//! (servers use 0xFFFF when they do not know it up front).
//! [`crate::decoder::read_framebuffer_update`] stops at it without needing
//! a registered decoder, and does not return the marker itself.

use crate::encodings::PseudoEncoding;

/// Wire value of the LastRect pseudo-encoding.
pub const LAST_RECT_ENCODING: i32 = -224;

/// Advertises LastRect support in `SetEncodings`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LastRectEncoding;

impl PseudoEncoding for LastRectEncoding {
    fn wire_value(&self) -> i32 {
        LAST_RECT_ENCODING
    }

    fn name(&self) -> &'static str {
        "LastRect"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::{DecoderRegistry, RAW_ENCODING, read_framebuffer_update};
    use crate::pixel_format::PixelFormat;

    fn header(width: u16, height: u16, encoding: i32) -> Vec<u8> {
        let mut bytes = vec![0, 0, 0, 0];
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&encoding.to_be_bytes());
        bytes
    }

    #[tokio::test]
    async fn an_update_announcing_0xffff_rectangles_ends_at_last_rect() {
        let mut wire = vec![0u8, 0xFF, 0xFF];
        wire.extend(header(1, 1, RAW_ENCODING));
        wire.extend_from_slice(&[1, 2, 3, 4]);
        wire.extend(header(0, 0, LAST_RECT_ENCODING));
        wire.push(0x55); // next message's first byte must be left alone
        let mut reader: &[u8] = &wire;

        let mut registry = DecoderRegistry::with_baseline();
        let rectangles =
            read_framebuffer_update(&mut reader, &PixelFormat::rgb_888(), &mut registry)
                .await
                .unwrap();
        assert_eq!(rectangles.len(), 1);
        assert_eq!(reader, [0x55]);
    }
}
