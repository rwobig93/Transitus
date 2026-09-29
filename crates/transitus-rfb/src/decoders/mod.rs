//! Framebuffer encodings beyond Raw and CopyRect: Hextile, ZRLE and
//! Tight/TightPNG, plugged into [`crate::decoder::RfbDecoder`].
//!
//! Every decoder returns a rectangle's pixels as `width * height` pixels in
//! the negotiated pixel format, row-major - the same layout as Raw - so a
//! consumer treats all pixel encodings alike. Decoders parse untrusted
//! server input and fail with [`crate::RfbError`] instead of panicking.
//! Each also has a `decode_bytes` entry point over an in-memory payload,
//! which the fuzz targets drive.

pub mod common;
#[doc(hidden)]
pub mod fuzz_input;
pub mod hextile;
pub mod tight;
pub mod zrle;

use crate::decoder::DecoderRegistry;

pub use hextile::HextileDecoder;
pub use tight::{TightCompressionLevel, TightDecoder, TightJpegQuality, TightVariant};
pub use zrle::ZrleDecoder;

/// Wire value of the Hextile encoding.
pub const HEXTILE_ENCODING: i32 = 5;
/// Wire value of the Tight encoding.
pub const TIGHT_ENCODING: i32 = 7;
/// Wire value of the ZRLE encoding.
pub const ZRLE_ENCODING: i32 = 16;
/// Wire value of the TightPNG encoding.
pub const TIGHT_PNG_ENCODING: i32 = -260;

impl DecoderRegistry {
    /// The baseline decoders plus Hextile, ZRLE, Tight, TightPNG and the
    /// pseudo-encoding rectangle decoders (Cursor, XCursor, DesktopSize and
    /// the extension marker rectangles - see [`crate::pseudo`]).
    pub fn with_extended() -> Self {
        let mut registry = Self::with_baseline();
        registry
            .register(Box::new(HextileDecoder))
            .register(Box::new(ZrleDecoder::new()))
            .register(Box::new(TightDecoder::new(TightVariant::Tight)))
            .register(Box::new(TightDecoder::new(TightVariant::TightPng)));
        crate::pseudo::register_decoders(&mut registry);
        registry
    }
}
