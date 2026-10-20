//! Pseudo-encodings and protocol extensions layered on 7-5's registration
//! framework ([`crate::encodings::PseudoEncoding`],
//! [`crate::decoder::DecoderRegistry`]).
//!
//! Some pseudo-encodings arrive as rectangles inside a
//! `FramebufferUpdate` (Cursor, XCursor, DesktopSize, and the empty marker
//! rectangles servers use to signal ContinuousUpdates, Fence and QEMU
//! extended key event support); [`register_decoders`] installs their
//! decoders. Others change message framing (ContinuousUpdates, Fence,
//! ExtendedClipboard, QEMU extended key events) and are driven by
//! [`crate::client::RfbClient`], which records what the server signalled in
//! [`ServerFeatures`] and falls back to the base protocol when it did not.

pub mod continuous_updates;
pub mod cursor;
pub mod desktop_size;
pub mod extended_clipboard;
pub mod fence;
pub mod last_rect;
pub mod qemu_key_event;

use std::future::ready;

use tokio::io::AsyncRead;

use crate::decoder::{BoxFuture, DecodedRectangle, DecoderRegistry, RectangleHeader, RfbDecoder};
use crate::decoders::{HEXTILE_ENCODING, TIGHT_ENCODING, ZRLE_ENCODING};
use crate::encodings::{EncodingId, EncodingList};
use crate::error::RfbError;
use crate::multimonitor::{
    EXTENDED_DESKTOP_SIZE_ENCODING, ExtendedDesktopSize, ExtendedDesktopSizeEncoding,
};
use crate::pixel_format::PixelFormat;

use continuous_updates::{CONTINUOUS_UPDATES_ENCODING, ContinuousUpdatesEncoding};
use cursor::{CursorEncoding, CursorImage, XCursorEncoding};
use desktop_size::{DESKTOP_SIZE_ENCODING, DesktopSize, DesktopSizeEncoding};
use fence::{FENCE_ENCODING, FenceEncoding};
use last_rect::LastRectEncoding;
use qemu_key_event::{QEMU_KEY_EVENT_ENCODING, QemuKeyEventEncoding};

/// Decoder for pseudo-encoding rectangles that carry no payload: the
/// header alone (geometry or mere presence) is the message.
#[derive(Debug, Clone, Copy)]
pub struct NoDataDecoder {
    encoding: i32,
}

impl NoDataDecoder {
    pub const fn new(encoding: i32) -> Self {
        Self { encoding }
    }
}

impl RfbDecoder for NoDataDecoder {
    fn encoding(&self) -> i32 {
        self.encoding
    }

    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        _pixel_format: &'a PixelFormat,
        _reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>> {
        Box::pin(ready(Ok(DecodedRectangle {
            header,
            data: Vec::new(),
        })))
    }
}

/// Registers the decoders for every rectangle-borne pseudo-encoding.
pub fn register_decoders(registry: &mut DecoderRegistry) {
    registry
        .register(Box::new(CursorEncoding))
        .register(Box::new(XCursorEncoding))
        .register(Box::new(NoDataDecoder::new(DESKTOP_SIZE_ENCODING)))
        .register(Box::new(ExtendedDesktopSizeEncoding))
        .register(Box::new(NoDataDecoder::new(CONTINUOUS_UPDATES_ENCODING)))
        .register(Box::new(NoDataDecoder::new(FENCE_ENCODING)))
        .register(Box::new(NoDataDecoder::new(QEMU_KEY_EVENT_ENCODING)));
}

/// Optional server extensions the server has confirmed. Everything starts
/// `false`, and the client uses the base protocol until a signal arrives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerFeatures {
    continuous_updates: bool,
    fence: bool,
    qemu_key_event: bool,
    extended_clipboard: bool,
    extended_desktop_size: bool,
}

impl ServerFeatures {
    /// Records support signalled by marker rectangles in an update.
    pub fn observe_rectangles(&mut self, rectangles: &[DecodedRectangle]) {
        for rectangle in rectangles {
            match rectangle.header.encoding {
                CONTINUOUS_UPDATES_ENCODING => self.continuous_updates = true,
                FENCE_ENCODING => self.fence = true,
                QEMU_KEY_EVENT_ENCODING => self.qemu_key_event = true,
                // Any layout (even a refusal) proves SetDesktopSize may be sent (7-6).
                EXTENDED_DESKTOP_SIZE_ENCODING => self.extended_desktop_size = true,
                _ => {}
            }
        }
    }

    pub fn continuous_updates(&self) -> bool {
        self.continuous_updates
    }

    pub fn fence(&self) -> bool {
        self.fence
    }

    pub fn qemu_key_event(&self) -> bool {
        self.qemu_key_event
    }

    pub fn extended_clipboard(&self) -> bool {
        self.extended_clipboard
    }

    /// The server sent an ExtendedDesktopSize layout, so it accepts SetDesktopSize (7-6).
    pub fn extended_desktop_size(&self) -> bool {
        self.extended_desktop_size
    }

    pub(crate) fn mark_continuous_updates(&mut self) {
        self.continuous_updates = true;
    }

    pub(crate) fn mark_fence(&mut self) {
        self.fence = true;
    }

    pub(crate) fn mark_extended_clipboard(&mut self) {
        self.extended_clipboard = true;
    }
}

/// A decoded pseudo-encoding rectangle a display layer consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PseudoRectangle {
    /// New cursor shape (Cursor or XCursor).
    Cursor(CursorImage),
    /// The framebuffer was resized.
    DesktopSize(DesktopSize),
    /// The screen layout (and possibly the framebuffer size) changed, or a SetDesktopSize
    /// was answered (7-6).
    ExtendedDesktopSize(ExtendedDesktopSize),
}

impl PseudoRectangle {
    /// Interprets a decoded rectangle, returning `None` for encodings that
    /// are not display-facing pseudo-encodings.
    pub fn from_rectangle(rectangle: &DecodedRectangle) -> Result<Option<Self>, RfbError> {
        match rectangle.header.encoding {
            cursor::CURSOR_ENCODING | cursor::X_CURSOR_ENCODING => {
                Ok(Some(Self::Cursor(CursorImage::from_rectangle(rectangle)?)))
            }
            DESKTOP_SIZE_ENCODING => Ok(Some(Self::DesktopSize(DesktopSize::from_rectangle(
                rectangle,
            )?))),
            EXTENDED_DESKTOP_SIZE_ENCODING => Ok(Some(Self::ExtendedDesktopSize(
                ExtendedDesktopSize::from_rectangle(rectangle)?,
            ))),
            _ => Ok(None),
        }
    }
}

impl EncodingList {
    /// Every encoding this crate decodes, most efficient first, plus the
    /// rectangle-borne and message-framing pseudo-encodings it handles.
    ///
    /// Left out on purpose: TightPNG (rarely emitted outside noVNC-style
    /// servers), the JPEG-quality and compression-level hints (push
    /// [`crate::decoders::TightJpegQuality`] / [`crate::decoders::TightCompressionLevel`] to enable lossy
    /// Tight), and ExtendedClipboard (opt in with
    /// [`extended_clipboard::ExtendedClipboardEncoding`] once the caller
    /// is prepared to answer the server's capability message).
    pub fn extended() -> Self {
        let mut list = Self::new();
        list.push(EncodingId::Other(TIGHT_ENCODING))
            .push(EncodingId::Other(ZRLE_ENCODING))
            .push(EncodingId::Other(HEXTILE_ENCODING))
            .push(EncodingId::CopyRect)
            .push(EncodingId::Raw);
        list.push_handled_pseudos();
        list
    }

    /// Appends the rectangle-borne and message-framing pseudo-encodings [`Self::extended`] ends
    /// with, for a list that carries a narrower set of real encodings.
    pub fn push_handled_pseudos(&mut self) -> &mut Self {
        self.push_pseudo(&CursorEncoding)
            .push_pseudo(&XCursorEncoding)
            .push_pseudo(&DesktopSizeEncoding)
            .push_pseudo(&ExtendedDesktopSizeEncoding)
            .push_pseudo(&LastRectEncoding)
            .push_pseudo(&ContinuousUpdatesEncoding)
            .push_pseudo(&FenceEncoding)
            .push_pseudo(&QemuKeyEventEncoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::COPY_RECT_ENCODING;

    fn marker(encoding: i32) -> DecodedRectangle {
        DecodedRectangle {
            header: RectangleHeader {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
                encoding,
            },
            data: Vec::new(),
        }
    }

    #[test]
    fn features_start_off_and_turn_on_only_for_their_marker_rectangles() {
        let mut features = ServerFeatures::default();
        features.observe_rectangles(&[marker(COPY_RECT_ENCODING), marker(DESKTOP_SIZE_ENCODING)]);
        assert_eq!(features, ServerFeatures::default());

        features.observe_rectangles(&[marker(FENCE_ENCODING)]);
        assert!(features.fence());
        assert!(!features.continuous_updates());
        features.observe_rectangles(&[marker(CONTINUOUS_UPDATES_ENCODING)]);
        features.observe_rectangles(&[marker(QEMU_KEY_EVENT_ENCODING)]);
        assert!(features.continuous_updates() && features.qemu_key_event());
        assert!(!features.extended_clipboard());
        assert!(!features.extended_desktop_size());
        features.observe_rectangles(&[marker(EXTENDED_DESKTOP_SIZE_ENCODING)]);
        assert!(features.extended_desktop_size());
    }

    #[test]
    fn extended_encoding_list_advertises_decoders_then_pseudo_encodings() {
        let values = EncodingList::extended().values().to_vec();
        assert_eq!(&values[..5], &[7, 16, 5, 1, 0]);
        for wire in [-239, -240, -223, -308, -224, -313, -312, -258] {
            assert!(values.contains(&wire), "missing {wire}");
        }
        assert!(!values.contains(&extended_clipboard::EXTENDED_CLIPBOARD_ENCODING));
    }

    #[test]
    fn the_extended_registry_has_a_decoder_for_every_advertised_rectangle_encoding() {
        let registry = DecoderRegistry::with_extended();
        for wire in [
            7, 16, 5, 1, 0, -260, -239, -240, -223, -308, -313, -312, -258,
        ] {
            assert!(registry.contains(wire), "no decoder for {wire}");
        }
    }
}
