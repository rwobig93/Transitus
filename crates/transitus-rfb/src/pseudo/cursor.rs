//! Cursor (-239) and XCursor (-240) pseudo-encodings.
//!
//! The rectangle header carries the hotspot in `x`/`y` and the cursor size
//! in `width`/`height`. Both decoders normalise the shape to straight-alpha
//! RGBA so the display layer (7-1's `RemoteDisplay`) consumes one plain
//! type, [`CursorImage`], whichever encoding the server chose.

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::decoder::{BoxFuture, DecodedRectangle, RectangleHeader, RfbDecoder};
use crate::decoders::common::{PixelCodec, malformed, read_bounded};
use crate::encodings::PseudoEncoding;
use crate::error::RfbError;
use crate::pixel_format::PixelFormat;

/// Wire value of the Cursor ("rich cursor") pseudo-encoding.
pub const CURSOR_ENCODING: i32 = -239;
/// Wire value of the XCursor pseudo-encoding.
pub const X_CURSOR_ENCODING: i32 = -240;

/// Upper bound on a cursor's decoded pixel bytes.
const MAX_CURSOR_BYTES: usize = 16 * 1024 * 1024;

/// A cursor bitmap and hotspot, ready for a display layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorImage {
    pub width: u16,
    pub height: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    /// `width * height` straight-alpha RGBA pixels, row-major. Alpha is
    /// 255 where the server's mask is set and 0 elsewhere.
    pub rgba: Vec<u8>,
}

impl CursorImage {
    /// A zero-sized cursor means the server wants the cursor hidden.
    pub fn is_hidden(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// Reads a rectangle produced by [`CursorEncoding`] or
    /// [`XCursorEncoding`].
    pub fn from_rectangle(rectangle: &DecodedRectangle) -> Result<Self, RfbError> {
        let header = rectangle.header;
        let expected = usize::from(header.width) * usize::from(header.height) * 4;
        if !matches!(header.encoding, CURSOR_ENCODING | X_CURSOR_ENCODING)
            || rectangle.data.len() != expected
        {
            return Err(malformed("rectangle is not a decoded cursor"));
        }
        Ok(Self {
            width: header.width,
            height: header.height,
            hotspot_x: header.x,
            hotspot_y: header.y,
            rgba: rectangle.data.clone(),
        })
    }
}

fn mask_len(header: &RectangleHeader) -> usize {
    usize::from(header.width).div_ceil(8) * usize::from(header.height)
}

fn mask_bit(mask: &[u8], header: &RectangleHeader, x: usize, y: usize) -> bool {
    let row = usize::from(header.width).div_ceil(8);
    mask.get(y * row + x / 8)
        .is_some_and(|byte| byte & (0x80 >> (x % 8)) != 0)
}

fn checked_pixel_bytes(
    header: &RectangleHeader,
    bytes_per_pixel: usize,
) -> Result<usize, RfbError> {
    usize::from(header.width)
        .checked_mul(usize::from(header.height))
        .and_then(|pixels| pixels.checked_mul(bytes_per_pixel))
        .filter(|len| *len <= MAX_CURSOR_BYTES)
        .ok_or_else(|| malformed("cursor is too large"))
}

/// Rich cursor: `width * height` pixels in the negotiated format followed
/// by a 1-bit-per-pixel transparency mask (rows padded to bytes).
#[derive(Debug, Clone, Copy, Default)]
pub struct CursorEncoding;

impl PseudoEncoding for CursorEncoding {
    fn wire_value(&self) -> i32 {
        CURSOR_ENCODING
    }

    fn name(&self) -> &'static str {
        "Cursor"
    }
}

impl CursorEncoding {
    async fn read<R: AsyncRead + Unpin + ?Sized>(
        header: RectangleHeader,
        pixel_format: &PixelFormat,
        reader: &mut R,
    ) -> Result<DecodedRectangle, RfbError> {
        let codec = PixelCodec::new(pixel_format)?;
        let bytes = codec.bytes_per_pixel();
        let pixel_len = checked_pixel_bytes(&header, bytes)?;
        let pixels = read_bounded(reader, pixel_len, MAX_CURSOR_BYTES).await?;
        let mask = read_bounded(reader, mask_len(&header), MAX_CURSOR_BYTES).await?;

        let width = usize::from(header.width);
        let mut data = Vec::with_capacity(pixel_len / bytes * 4);
        for (index, pixel) in pixels.chunks_exact(bytes).enumerate() {
            let (r, g, b) = codec.unpack_rgb(pixel)?;
            let opaque = mask_bit(&mask, &header, index % width, index / width);
            data.extend_from_slice(&[r, g, b, if opaque { 255 } else { 0 }]);
        }
        Ok(DecodedRectangle { header, data })
    }
}

impl RfbDecoder for CursorEncoding {
    fn encoding(&self) -> i32 {
        CURSOR_ENCODING
    }

    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        pixel_format: &'a PixelFormat,
        reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>> {
        Box::pin(Self::read(header, pixel_format, reader))
    }
}

/// X11-style cursor: two RGB colours, a 1-bit shape bitmap (set = first
/// colour, clear = second) and a 1-bit mask (set = opaque). Nothing is sent
/// for a zero-area cursor.
#[derive(Debug, Clone, Copy, Default)]
pub struct XCursorEncoding;

impl PseudoEncoding for XCursorEncoding {
    fn wire_value(&self) -> i32 {
        X_CURSOR_ENCODING
    }

    fn name(&self) -> &'static str {
        "XCursor"
    }
}

impl XCursorEncoding {
    async fn read<R: AsyncRead + Unpin + ?Sized>(
        header: RectangleHeader,
        reader: &mut R,
    ) -> Result<DecodedRectangle, RfbError> {
        if header.width == 0 || header.height == 0 {
            return Ok(DecodedRectangle {
                header,
                data: Vec::new(),
            });
        }
        checked_pixel_bytes(&header, 4)?;
        let mut colours = [0u8; 6];
        reader.read_exact(&mut colours).await?;
        let bitmap = read_bounded(reader, mask_len(&header), MAX_CURSOR_BYTES).await?;
        let mask = read_bounded(reader, mask_len(&header), MAX_CURSOR_BYTES).await?;

        let width = usize::from(header.width);
        let mut data = Vec::with_capacity(width * usize::from(header.height) * 4);
        for index in 0..width * usize::from(header.height) {
            let (x, y) = (index % width, index / width);
            let colour = if mask_bit(&bitmap, &header, x, y) {
                &colours[..3]
            } else {
                &colours[3..]
            };
            let opaque = mask_bit(&mask, &header, x, y);
            data.extend_from_slice(colour);
            data.push(if opaque { 255 } else { 0 });
        }
        Ok(DecodedRectangle { header, data })
    }
}

impl RfbDecoder for XCursorEncoding {
    fn encoding(&self) -> i32 {
        X_CURSOR_ENCODING
    }

    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        _pixel_format: &'a PixelFormat,
        reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>> {
        Box::pin(Self::read(header, reader))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(encoding: i32, hotspot: (u16, u16), size: (u16, u16)) -> RectangleHeader {
        RectangleHeader {
            x: hotspot.0,
            y: hotspot.1,
            width: size.0,
            height: size.1,
            encoding,
        }
    }

    #[tokio::test]
    async fn rich_cursor_produces_rgba_with_mask_alpha_and_the_hotspot() {
        // 3x2 cursor, little-endian rgb_888 pixels (B, G, R, x).
        let pixels: Vec<u8> = [
            [0, 0, 255, 0],  // red
            [0, 255, 0, 0],  // green
            [255, 0, 0, 0],  // blue
            [10, 20, 30, 0], // r=30 g=20 b=10
            [0, 0, 0, 0],    // transparent
            [255, 255, 255, 0],
        ]
        .concat();
        // Mask rows padded to one byte: row 0 = 110, row 1 = 101.
        let mask = [0b1100_0000u8, 0b1010_0000];
        let mut stream = pixels;
        stream.extend_from_slice(&mask);

        let mut reader: &[u8] = &stream;
        let mut decoder = CursorEncoding;
        let rectangle = decoder
            .decode(
                header(CURSOR_ENCODING, (1, 2), (3, 2)),
                &PixelFormat::rgb_888(),
                &mut reader,
            )
            .await
            .unwrap();
        assert!(
            reader.is_empty(),
            "the decoder must consume exactly its payload"
        );

        let cursor = CursorImage::from_rectangle(&rectangle).unwrap();
        assert_eq!((cursor.hotspot_x, cursor.hotspot_y), (1, 2));
        assert_eq!((cursor.width, cursor.height), (3, 2));
        assert_eq!(
            cursor.rgba,
            [
                255, 0, 0, 255, //
                0, 255, 0, 255, //
                0, 0, 255, 0, //
                30, 20, 10, 255, //
                0, 0, 0, 0, //
                255, 255, 255, 255,
            ]
        );
    }

    #[tokio::test]
    async fn x_cursor_maps_bitmap_bits_to_the_two_colours() {
        let mut stream = vec![255, 0, 0, 0, 0, 255]; // primary red, secondary blue
        stream.push(0b1010_0000); // bitmap row 0
        stream.push(0b1110_0000); // mask row 0
        let mut reader: &[u8] = &stream;
        let rectangle = XCursorEncoding
            .decode(
                header(X_CURSOR_ENCODING, (0, 0), (3, 1)),
                &PixelFormat::rgb_888(),
                &mut reader,
            )
            .await
            .unwrap();
        assert!(reader.is_empty());
        let cursor = CursorImage::from_rectangle(&rectangle).unwrap();
        assert_eq!(
            cursor.rgba,
            [255, 0, 0, 255, 0, 0, 255, 255, 255, 0, 0, 255]
        );
    }

    #[tokio::test]
    async fn zero_sized_cursors_hide_the_cursor_and_read_nothing() {
        let mut reader: &[u8] = &[];
        let rectangle = XCursorEncoding
            .decode(
                header(X_CURSOR_ENCODING, (0, 0), (0, 0)),
                &PixelFormat::rgb_888(),
                &mut reader,
            )
            .await
            .unwrap();
        assert!(CursorImage::from_rectangle(&rectangle).unwrap().is_hidden());

        let rich = CursorEncoding
            .decode(
                header(CURSOR_ENCODING, (0, 0), (0, 0)),
                &PixelFormat::rgb_888(),
                &mut reader,
            )
            .await
            .unwrap();
        assert!(CursorImage::from_rectangle(&rich).unwrap().is_hidden());
    }

    #[tokio::test]
    async fn truncated_cursor_data_is_an_error_not_a_panic() {
        for stream in [&[][..], &[1, 2, 3][..], &[0; 13][..]] {
            let mut reader: &[u8] = stream;
            assert!(
                CursorEncoding
                    .decode(
                        header(CURSOR_ENCODING, (0, 0), (4, 4)),
                        &PixelFormat::rgb_888(),
                        &mut reader
                    )
                    .await
                    .is_err()
            );
            let mut reader: &[u8] = stream;
            assert!(
                XCursorEncoding
                    .decode(
                        header(X_CURSOR_ENCODING, (0, 0), (4, 4)),
                        &PixelFormat::rgb_888(),
                        &mut reader
                    )
                    .await
                    .is_err()
            );
        }
    }

    #[test]
    fn from_rectangle_rejects_other_encodings_and_wrong_lengths() {
        let wrong_encoding = DecodedRectangle {
            header: header(0, (0, 0), (1, 1)),
            data: vec![0; 4],
        };
        assert!(CursorImage::from_rectangle(&wrong_encoding).is_err());
        let wrong_length = DecodedRectangle {
            header: header(CURSOR_ENCODING, (0, 0), (1, 1)),
            data: vec![0; 3],
        };
        assert!(CursorImage::from_rectangle(&wrong_length).is_err());
    }
}
