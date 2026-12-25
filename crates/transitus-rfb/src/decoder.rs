//! Inbound `FramebufferUpdate` parsing (RFC 6143 section 7.6.1) and the
//! decoder plug-in framework the VNC decoder set implements Hextile/ZRLE/Tight/TightPNG
//! against.

use std::collections::HashMap;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::decoders::common::MAX_RECT_BYTES;
use crate::error::RfbError;
use crate::multimonitor::{EXTENDED_DESKTOP_SIZE_ENCODING, MAX_DESKTOP_SIDE};
use crate::pixel_format::PixelFormat;
use crate::pseudo::desktop_size::DESKTOP_SIZE_ENCODING;
use crate::pseudo::last_rect::LAST_RECT_ENCODING;

/// The framebuffer size a `FramebufferUpdate` is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferSize {
    pub width: u16,
    pub height: u16,
}

impl FramebufferSize {
    /// The largest framebuffer the client supports.
    pub const MAX: Self = Self {
        width: MAX_DESKTOP_SIDE,
        height: MAX_DESKTOP_SIDE,
    };

    /// A size, clamped to what the client supports.
    pub fn clamped(width: u16, height: u16) -> Self {
        Self {
            width: width.min(MAX_DESKTOP_SIDE),
            height: height.min(MAX_DESKTOP_SIDE),
        }
    }

    fn contains(self, header: &RectangleHeader) -> bool {
        u32::from(header.x) + u32::from(header.width) <= u32::from(self.width)
            && u32::from(header.y) + u32::from(header.height) <= u32::from(self.height)
    }
}

/// Wire value of the Raw encoding (RFC 6143 section 7.7.1).
pub const RAW_ENCODING: i32 = 0;
/// Wire value of the CopyRect encoding (RFC 6143 section 7.7.2).
pub const COPY_RECT_ENCODING: i32 = 1;

/// Copied area one update may ask for, in framebuffers. A CopyRect is 4 bytes
/// on the wire whatever its size. TigerVNC sends copies that do not overlap (at
/// most one framebuffer), x11vnc with `-ncache` or scroll detection sends
/// several overlapping ones.
const COPY_FRAMEBUFFERS: u64 = 8;
/// Desktop size changes one update may carry. Each one reallocates the whole
/// framebuffer, and a server has no reason to resize several times at once.
const MAX_SIZE_CHANGES: u32 = 4;

/// A single rectangle header, common to every encoding (RFC 6143 section
/// 7.6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RectangleHeader {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub encoding: i32,
}

/// A decoded rectangle: the header plus an opaque payload whose shape
/// depends on `header.encoding` (raw pixel bytes for Raw, a 4-byte source
/// point for CopyRect - see [`CopyRectSource::from_payload`] - and whatever
/// shape the decoders produce for their own encodings). Interpreting
/// `data` is the caller's responsibility, which keeps this crate's decoder
/// trait free of any pixel-buffer or display dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRectangle {
    pub header: RectangleHeader,
    pub data: Vec<u8>,
}

pub(crate) use transitus_proto::BoxFuture;

/// Decodes one rectangle's encoding-specific payload from the wire.
///
/// Implements this trait for Hextile/ZRLE/Tight/TightPNG and registers
/// instances in a [`DecoderRegistry`] without touching the
/// `FramebufferUpdate` parsing loop ([`read_framebuffer_update`]).
pub trait RfbDecoder: Send + Sync {
    /// The encoding wire value this decoder handles.
    fn encoding(&self) -> i32;

    /// Reads exactly the bytes this rectangle's encoding needs from
    /// `reader` and returns the decoded rectangle. Implementations must
    /// read exactly their own rectangle's payload - no more, no less - so
    /// the caller's stream position stays aligned with the next rectangle
    /// header or message.
    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        pixel_format: &'a PixelFormat,
        reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>>;
}

/// Maps encoding wire values to registered decoders.
#[derive(Default)]
pub struct DecoderRegistry {
    decoders: HashMap<i32, Box<dyn RfbDecoder>>,
}

impl DecoderRegistry {
    /// An empty registry with no decoders registered.
    pub fn new() -> Self {
        Self::default()
    }

    /// The default registry, with the baseline decoders Raw and CopyRect, the
    /// two encodings every RFB server supports.
    pub fn with_baseline() -> Self {
        let mut registry = Self::new();
        registry
            .register(Box::new(RawDecoder))
            .register(Box::new(CopyRectDecoder));
        registry
    }

    /// Registers a decoder, overwriting any previous registration for the
    /// same encoding. This is the extension point the VNC decoder set uses to add
    /// Hextile/ZRLE/Tight/TightPNG without editing this crate.
    pub fn register(&mut self, decoder: Box<dyn RfbDecoder>) -> &mut Self {
        self.decoders.insert(decoder.encoding(), decoder);
        self
    }

    /// Whether a decoder is registered for `encoding`.
    pub fn contains(&self, encoding: i32) -> bool {
        self.decoders.contains_key(&encoding)
    }
}

/// Raw encoding (0): `width * height` pixels, each `bits_per_pixel / 8`
/// bytes wide, in row-major order (RFC 6143 section 7.7.1).
#[derive(Debug, Default)]
pub struct RawDecoder;

impl RfbDecoder for RawDecoder {
    fn encoding(&self) -> i32 {
        RAW_ENCODING
    }

    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        pixel_format: &'a PixelFormat,
        reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>> {
        Box::pin(async move {
            let bytes_per_pixel = usize::from(pixel_format.bits_per_pixel / 8).max(1);
            let len = usize::from(header.width)
                .checked_mul(usize::from(header.height))
                .and_then(|pixels| pixels.checked_mul(bytes_per_pixel))
                .filter(|len| *len <= MAX_RECT_BYTES)
                .ok_or_else(|| RfbError::Protocol("Raw rectangle is too large".to_string()))?;

            let mut data = vec![0u8; len];
            reader.read_exact(&mut data).await?;
            Ok(DecodedRectangle { header, data })
        })
    }
}

/// CopyRect encoding (1): a 4-byte source point elsewhere in the existing
/// framebuffer to copy this rectangle's pixels from (RFC 6143 section
/// 7.7.2). Use [`CopyRectSource::from_payload`] to interpret the returned
/// `data`.
#[derive(Debug, Default)]
pub struct CopyRectDecoder;

impl RfbDecoder for CopyRectDecoder {
    fn encoding(&self) -> i32 {
        COPY_RECT_ENCODING
    }

    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        _pixel_format: &'a PixelFormat,
        reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>> {
        Box::pin(async move {
            let mut data = vec![0u8; 4];
            reader.read_exact(&mut data).await?;
            Ok(DecodedRectangle { header, data })
        })
    }
}

/// The source point decoded from a CopyRect rectangle's 4-byte payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyRectSource {
    pub src_x: u16,
    pub src_y: u16,
}

impl CopyRectSource {
    /// Parses a CopyRect rectangle's `data` payload. Returns
    /// [`RfbError::Protocol`] rather than panicking if `data` is not
    /// exactly 4 bytes (which should only happen if the caller passes a
    /// `DecodedRectangle` from a different encoding by mistake).
    pub fn from_payload(data: &[u8]) -> Result<Self, RfbError> {
        let bytes: [u8; 4] = data.try_into().map_err(|_| {
            RfbError::Protocol(format!(
                "CopyRect payload must be 4 bytes, got {}",
                data.len()
            ))
        })?;
        Ok(Self {
            src_x: u16::from_be_bytes([bytes[0], bytes[1]]),
            src_y: u16::from_be_bytes([bytes[2], bytes[3]]),
        })
    }
}

/// Reads a `FramebufferUpdate` message body (RFC 6143 section 7.6.1), after
/// the caller has already consumed the leading message-type byte,
/// dispatching each rectangle to the matching registered decoder.
///
/// Returns [`RfbError::UnregisteredEncoding`] - never panics - for a
/// rectangle whose encoding has no registered decoder, so the VNC decoder set can add
/// decoders incrementally without this parser needing to know about them in
/// advance.
pub async fn read_framebuffer_update<S: AsyncRead + Unpin + Send>(
    stream: &mut S,
    pixel_format: &PixelFormat,
    decoders: &mut DecoderRegistry,
) -> Result<Vec<DecodedRectangle>, RfbError> {
    let mut framebuffer = FramebufferSize::MAX;
    read_framebuffer_update_within(stream, pixel_format, decoders, &mut framebuffer).await
}

/// [`read_framebuffer_update`] for a framebuffer of `framebuffer` size.
/// Rectangles of a pixel encoding must lie inside it, and the decoded bytes of
/// one update may not exceed twice its size, so a server cannot make the client
/// allocate more than the framebuffer allows. The area of its CopyRect
/// rectangles may not exceed eight times that size, and at most four of its
/// rectangles may change the size. DesktopSize and ExtendedDesktopSize
/// rectangles update `framebuffer` as they are read.
pub async fn read_framebuffer_update_within<S: AsyncRead + Unpin + Send>(
    stream: &mut S,
    pixel_format: &PixelFormat,
    decoders: &mut DecoderRegistry,
    framebuffer: &mut FramebufferSize,
) -> Result<Vec<DecodedRectangle>, RfbError> {
    let mut padding = [0u8; 1];
    stream.read_exact(&mut padding).await?;
    let rectangle_count = stream.read_u16().await?;

    let bytes_per_pixel = usize::from(pixel_format.bits_per_pixel / 8).max(1);
    let budget = |framebuffer: FramebufferSize| {
        usize::from(framebuffer.width)
            .saturating_mul(usize::from(framebuffer.height))
            .saturating_mul(bytes_per_pixel)
            .saturating_mul(2)
    };
    let copy_budget = |framebuffer: FramebufferSize| {
        u64::from(framebuffer.width) * u64::from(framebuffer.height) * COPY_FRAMEBUFFERS
    };
    let mut allowed = budget(*framebuffer);
    let mut used = 0usize;
    let mut copy_allowed = copy_budget(*framebuffer);
    let mut copied = 0u64;
    let mut size_changes = 0u32;
    let mut rectangles = Vec::with_capacity(usize::from(rectangle_count).min(64));
    for _ in 0..rectangle_count {
        let x = stream.read_u16().await?;
        let y = stream.read_u16().await?;
        let width = stream.read_u16().await?;
        let height = stream.read_u16().await?;
        let encoding = stream.read_i32().await?;
        let header = RectangleHeader {
            x,
            y,
            width,
            height,
            encoding,
        };

        // LastRect ends a batch whose header advertised a larger count; it
        // carries no payload and needs no decoder.
        if encoding == LAST_RECT_ENCODING {
            break;
        }

        if encoding >= 0 && !framebuffer.contains(&header) {
            return Err(RfbError::Protocol(format!(
                "rectangle {width}x{height} at ({x}, {y}) lies outside the {}x{} framebuffer",
                framebuffer.width, framebuffer.height
            )));
        }

        let decoder = decoders
            .decoders
            .get_mut(&encoding)
            .ok_or(RfbError::UnregisteredEncoding(encoding))?;
        let rectangle = decoder.decode(header, pixel_format, stream).await?;
        used = used.saturating_add(rectangle.data.len());
        if used > allowed {
            return Err(RfbError::Protocol(
                "framebuffer update decodes to too much data".to_string(),
            ));
        }
        if encoding == COPY_RECT_ENCODING {
            copied = copied.saturating_add(u64::from(width) * u64::from(height));
            if copied > copy_allowed {
                return Err(RfbError::Protocol(
                    "framebuffer update copies too much data".to_string(),
                ));
            }
        }
        if encoding == DESKTOP_SIZE_ENCODING || encoding == EXTENDED_DESKTOP_SIZE_ENCODING {
            if width > MAX_DESKTOP_SIDE || height > MAX_DESKTOP_SIDE {
                return Err(RfbError::Protocol(format!(
                    "{width}x{height} desktop is larger than this client supports"
                )));
            }
            let size = FramebufferSize { width, height };
            if size != *framebuffer {
                size_changes += 1;
                if size_changes > MAX_SIZE_CHANGES {
                    return Err(RfbError::Protocol(
                        "framebuffer update resizes too often".to_string(),
                    ));
                }
            }
            *framebuffer = size;
            allowed = allowed.max(budget(*framebuffer));
            copy_allowed = copy_allowed.max(copy_budget(*framebuffer));
        }
        rectangles.push(rectangle);
    }

    Ok(rectangles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn header_bytes(x: u16, y: u16, width: u16, height: u16, encoding: i32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&x.to_be_bytes());
        bytes.extend_from_slice(&y.to_be_bytes());
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&encoding.to_be_bytes());
        bytes
    }

    #[tokio::test]
    async fn dispatches_raw_and_copy_rect_rectangles_to_their_decoders() {
        let (mut server, mut client) = tokio::io::duplex(4096);
        let pixel_format = PixelFormat::rgb_888(); // 4 bytes per pixel

        // Message body after the (already-consumed) message-type byte:
        // 1 padding byte + rectangle count (2 rectangles).
        server.write_all(&[0u8]).await.unwrap();
        server.write_u16(2).await.unwrap();

        // Rectangle 1: Raw, 2x1 pixels @ 4 bytes/pixel = 8 bytes of payload.
        server
            .write_all(&header_bytes(0, 0, 2, 1, RAW_ENCODING))
            .await
            .unwrap();
        let raw_payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
        server.write_all(&raw_payload).await.unwrap();

        // Rectangle 2: CopyRect, source point (10, 20).
        server
            .write_all(&header_bytes(5, 5, 2, 2, COPY_RECT_ENCODING))
            .await
            .unwrap();
        server.write_u16(10).await.unwrap();
        server.write_u16(20).await.unwrap();

        let mut decoders = DecoderRegistry::with_baseline();
        let rectangles = read_framebuffer_update(&mut client, &pixel_format, &mut decoders)
            .await
            .unwrap();

        assert_eq!(rectangles.len(), 2);
        assert_eq!(rectangles[0].header.encoding, RAW_ENCODING);
        assert_eq!(rectangles[0].data, raw_payload);
        assert_eq!(rectangles[1].header.encoding, COPY_RECT_ENCODING);
        assert_eq!(
            CopyRectSource::from_payload(&rectangles[1].data).unwrap(),
            CopyRectSource {
                src_x: 10,
                src_y: 20
            }
        );
    }

    #[tokio::test]
    async fn an_unregistered_encoding_returns_a_clear_error_instead_of_panicking() {
        let (mut server, mut client) = tokio::io::duplex(256);
        let pixel_format = PixelFormat::rgb_888();

        server.write_all(&[0u8]).await.unwrap();
        server.write_u16(1).await.unwrap();
        // Encoding 99 has no registered decoder (not Raw, not CopyRect, and
        // nowhere near a real rfbproto id).
        server
            .write_all(&header_bytes(0, 0, 4, 4, 99))
            .await
            .unwrap();

        // Deliberately no baseline decoders registered for this rectangle's
        // encoding, proving the plug-in point rejects it cleanly before
        // The decoders exist.
        let mut decoders = DecoderRegistry::new();
        let result = read_framebuffer_update(&mut client, &pixel_format, &mut decoders).await;

        assert!(matches!(result, Err(RfbError::UnregisteredEncoding(99))));
    }

    async fn update_within(
        framebuffer: FramebufferSize,
        decoders: &mut DecoderRegistry,
        rectangles: &[(RectangleHeader, Vec<u8>)],
    ) -> Result<Vec<DecodedRectangle>, RfbError> {
        let (mut server, mut client) = tokio::io::duplex(1 << 20);
        server.write_all(&[0u8]).await.unwrap();
        server
            .write_u16(u16::try_from(rectangles.len()).unwrap())
            .await
            .unwrap();
        for (header, payload) in rectangles {
            let RectangleHeader {
                x,
                y,
                width,
                height,
                encoding,
            } = *header;
            server
                .write_all(&header_bytes(x, y, width, height, encoding))
                .await
                .unwrap();
            server.write_all(payload).await.unwrap();
        }
        let mut framebuffer = framebuffer;
        read_framebuffer_update_within(
            &mut client,
            &PixelFormat::rgb_888(),
            decoders,
            &mut framebuffer,
        )
        .await
    }

    fn header(x: u16, y: u16, width: u16, height: u16, encoding: i32) -> RectangleHeader {
        RectangleHeader {
            x,
            y,
            width,
            height,
            encoding,
        }
    }

    #[tokio::test]
    async fn a_huge_raw_rectangle_is_refused_before_it_is_allocated() {
        let mut decoders = DecoderRegistry::with_baseline();
        let result = update_within(
            FramebufferSize::MAX,
            &mut decoders,
            &[(header(0, 0, u16::MAX, u16::MAX, RAW_ENCODING), Vec::new())],
        )
        .await;
        assert!(matches!(result, Err(RfbError::Protocol(_))));
    }

    #[tokio::test]
    async fn a_rectangle_outside_the_framebuffer_is_refused() {
        let framebuffer = FramebufferSize::clamped(100, 100);
        let mut decoders = DecoderRegistry::with_baseline();
        decoders.register(Box::new(crate::decoders::TightDecoder::new(
            crate::decoders::TightVariant::Tight,
        )));
        let tight_fill = vec![0x80, 1, 2, 3];
        for rectangle in [
            (header(0, 0, 101, 1, RAW_ENCODING), Vec::new()),
            (header(99, 99, 2, 2, COPY_RECT_ENCODING), vec![0; 4]),
            (header(0, 0, 8192, 8192, 7), tight_fill.clone()),
        ] {
            let result = update_within(framebuffer, &mut decoders, &[rectangle]).await;
            assert!(matches!(result, Err(RfbError::Protocol(_))), "{result:?}");
        }
        let fits = (header(98, 98, 2, 2, 7), tight_fill);
        assert!(
            update_within(framebuffer, &mut decoders, &[fits])
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_resize_moves_the_bounds_within_one_update() {
        let mut decoders = DecoderRegistry::with_extended();
        let rectangles = [
            (header(0, 0, 200, 200, DESKTOP_SIZE_ENCODING), Vec::new()),
            (header(150, 150, 1, 1, RAW_ENCODING), vec![0; 4]),
        ];
        let framebuffer = FramebufferSize::clamped(100, 100);
        assert!(
            update_within(framebuffer, &mut decoders, &rectangles)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn an_update_that_decodes_to_more_than_the_framebuffer_twice_is_refused() {
        let mut decoders = DecoderRegistry::with_baseline();
        let framebuffer = FramebufferSize::clamped(16, 16);
        let full = || (header(0, 0, 16, 16, RAW_ENCODING), vec![0u8; 16 * 16 * 4]);
        assert!(
            update_within(framebuffer, &mut decoders, &[full(), full()])
                .await
                .is_ok()
        );
        let result = update_within(framebuffer, &mut decoders, &[full(), full(), full()]).await;
        assert!(matches!(result, Err(RfbError::Protocol(_))));
    }

    fn copy_rect(x: u16, y: u16, width: u16, height: u16) -> (RectangleHeader, Vec<u8>) {
        (header(x, y, width, height, COPY_RECT_ENCODING), vec![0; 4])
    }

    fn desktop_size(side: u16) -> (RectangleHeader, Vec<u8>) {
        (header(0, 0, side, side, DESKTOP_SIZE_ENCODING), Vec::new())
    }

    #[tokio::test]
    async fn copy_rects_beyond_the_copy_budget_are_refused() {
        let mut decoders = DecoderRegistry::with_baseline();
        let framebuffer = FramebufferSize::clamped(16, 16);
        let copies = vec![copy_rect(0, 0, 16, 16); 9];
        assert!(
            update_within(framebuffer, &mut decoders, &copies[..8])
                .await
                .is_ok()
        );
        let result = update_within(framebuffer, &mut decoders, &copies).await;
        assert!(matches!(result, Err(RfbError::Protocol(_))), "{result:?}");
    }

    #[tokio::test]
    async fn the_copy_budget_follows_a_resize_within_one_update() {
        let mut decoders = DecoderRegistry::with_extended();
        let mut rectangles = vec![desktop_size(32)];
        rectangles.extend(vec![copy_rect(0, 0, 32, 32); 8]);
        // Shrinking again does not take back what the larger size allowed.
        rectangles.push(desktop_size(16));
        let framebuffer = FramebufferSize::clamped(16, 16);
        assert!(
            update_within(framebuffer, &mut decoders, &rectangles)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_scroll_with_copies_and_new_pixels_is_accepted() {
        let mut decoders = DecoderRegistry::with_baseline();
        let framebuffer = FramebufferSize::clamped(64, 64);
        let mut rectangles = vec![
            copy_rect(0, 0, 64, 60),
            (header(0, 60, 64, 4, RAW_ENCODING), vec![0; 64 * 4 * 4]),
        ];
        rectangles.extend(vec![copy_rect(8, 8, 48, 40); 6]);
        assert!(
            update_within(framebuffer, &mut decoders, &rectangles)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn an_update_that_keeps_resizing_is_refused() {
        let mut decoders = DecoderRegistry::with_extended();
        let framebuffer = FramebufferSize::clamped(16, 16);
        let resizes: Vec<_> = [32, 16, 32, 16, 32].map(desktop_size).into();
        assert!(
            update_within(framebuffer, &mut decoders, &resizes[..4])
                .await
                .is_ok()
        );
        let result = update_within(framebuffer, &mut decoders, &resizes).await;
        assert!(matches!(result, Err(RfbError::Protocol(_))), "{result:?}");
    }

    #[tokio::test]
    async fn repeating_the_current_size_is_not_counted() {
        let mut decoders = DecoderRegistry::with_extended();
        let framebuffer = FramebufferSize::clamped(16, 16);
        let repeats = vec![desktop_size(16); 9];
        assert!(
            update_within(framebuffer, &mut decoders, &repeats)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn a_full_update_at_the_largest_size_is_accepted() {
        const STRIP: u16 = 512;
        let side = FramebufferSize::MAX.width;
        let strips = side / STRIP;
        // Every pixel sent new, then the whole desktop scrolled twice.
        let count = strips + 2;
        let mut wire = vec![0u8];
        wire.extend_from_slice(&count.to_be_bytes());
        for strip in 0..strips {
            wire.extend(header_bytes(0, strip * STRIP, side, STRIP, RAW_ENCODING));
            wire.resize(wire.len() + usize::from(side) * usize::from(STRIP) * 4, 0);
        }
        for _ in 0..2 {
            wire.extend(header_bytes(0, 0, side, side, COPY_RECT_ENCODING));
            wire.extend_from_slice(&[0; 4]);
        }

        let mut framebuffer = FramebufferSize::MAX;
        let rectangles = read_framebuffer_update_within(
            &mut wire.as_slice(),
            &PixelFormat::rgb_888(),
            &mut DecoderRegistry::with_baseline(),
            &mut framebuffer,
        )
        .await
        .unwrap();
        assert_eq!(rectangles.len(), usize::from(count));
    }
}
