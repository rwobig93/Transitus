//! DesktopSize pseudo-encoding (-223): a payload-less rectangle whose
//! `width`/`height` are the framebuffer's new size. This is the single-
//! screen resize notification; the multi-screen ExtendedDesktopSize (-308)
//! layout is in [`crate::multimonitor`] (7-6).

use crate::decoder::DecodedRectangle;
use crate::encodings::PseudoEncoding;
use crate::error::RfbError;

/// Wire value of the DesktopSize pseudo-encoding.
pub const DESKTOP_SIZE_ENCODING: i32 = -223;

/// The framebuffer's new dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopSize {
    pub width: u16,
    pub height: u16,
}

impl DesktopSize {
    /// Reads a rectangle produced for [`DESKTOP_SIZE_ENCODING`].
    pub fn from_rectangle(rectangle: &DecodedRectangle) -> Result<Self, RfbError> {
        if rectangle.header.encoding != DESKTOP_SIZE_ENCODING {
            return Err(RfbError::Protocol(
                "rectangle is not a DesktopSize notification".to_string(),
            ));
        }
        Ok(Self {
            width: rectangle.header.width,
            height: rectangle.header.height,
        })
    }
}

/// Advertises DesktopSize support in `SetEncodings`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DesktopSizeEncoding;

impl PseudoEncoding for DesktopSizeEncoding {
    fn wire_value(&self) -> i32 {
        DESKTOP_SIZE_ENCODING
    }

    fn name(&self) -> &'static str {
        "DesktopSize"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::{DecoderRegistry, read_framebuffer_update};
    use crate::pixel_format::PixelFormat;
    use crate::pseudo::PseudoRectangle;

    #[tokio::test]
    async fn a_resize_rectangle_yields_the_new_size_without_consuming_payload() {
        // Update body: padding, 1 rectangle, header (0,0,1280x720, -223), then the next byte.
        let mut wire = vec![0u8, 0, 1, 0, 0, 0, 0];
        wire.extend_from_slice(&1280u16.to_be_bytes());
        wire.extend_from_slice(&720u16.to_be_bytes());
        wire.extend_from_slice(&DESKTOP_SIZE_ENCODING.to_be_bytes());
        wire.push(0xAA); // belongs to whatever follows the update
        let mut reader: &[u8] = &wire;

        let mut registry = DecoderRegistry::with_extended();
        let rectangles =
            read_framebuffer_update(&mut reader, &PixelFormat::rgb_888(), &mut registry)
                .await
                .unwrap();
        assert_eq!(reader, [0xAA]);
        assert_eq!(
            PseudoRectangle::from_rectangle(&rectangles[0]).unwrap(),
            Some(PseudoRectangle::DesktopSize(DesktopSize {
                width: 1280,
                height: 720
            }))
        );
    }
}
