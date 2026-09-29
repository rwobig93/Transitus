//! Hextile encoding (5, RFC 6143 section 7.7.4): the rectangle is split
//! into 16x16 tiles, each carrying a subencoding mask that selects raw
//! pixels or a background/foreground colour with optional subrectangles.
//!
//! Written from RFC 6143; no code from other implementations is used.

use tokio::io::{AsyncRead, AsyncReadExt};

use super::HEXTILE_ENCODING;
use super::common::{PixelBuffer, PixelCodec, complete_on_slice, malformed};
use crate::decoder::{BoxFuture, DecodedRectangle, RectangleHeader, RfbDecoder};
use crate::error::RfbError;
use crate::pixel_format::PixelFormat;

const TILE: usize = 16;
const RAW: u8 = 1;
const BACKGROUND_SPECIFIED: u8 = 2;
const FOREGROUND_SPECIFIED: u8 = 4;
const ANY_SUBRECTS: u8 = 8;
const SUBRECTS_COLOURED: u8 = 16;

/// Decodes Hextile rectangles into pixels in the negotiated format.
#[derive(Debug, Default)]
pub struct HextileDecoder;

impl HextileDecoder {
    /// Decodes a Hextile payload held in memory for a `width` x `height`
    /// rectangle. This is the entry point the fuzz target drives: it never
    /// panics, and any trailing bytes are ignored.
    pub fn decode_bytes(
        data: &[u8],
        width: u16,
        height: u16,
        pixel_format: &PixelFormat,
    ) -> Result<Vec<u8>, RfbError> {
        let mut reader = data;
        complete_on_slice(Self::decode_from(&mut reader, width, height, pixel_format))?
    }

    /// Reads exactly one Hextile rectangle payload from `reader`.
    pub async fn decode_from<R: AsyncRead + Unpin + ?Sized>(
        reader: &mut R,
        width: u16,
        height: u16,
        pixel_format: &PixelFormat,
    ) -> Result<Vec<u8>, RfbError> {
        let codec = PixelCodec::new(pixel_format)?;
        let bytes = codec.bytes_per_pixel();
        let mut buffer = PixelBuffer::new(codec, width, height)?;
        let (width, height) = (buffer.width(), buffer.height());
        let mut background = [0u8; 4];
        let mut foreground = [0u8; 4];

        for tile_y in (0..height).step_by(TILE) {
            let tile_height = TILE.min(height - tile_y);
            for tile_x in (0..width).step_by(TILE) {
                let tile_width = TILE.min(width - tile_x);
                let mask = reader.read_u8().await?;

                if mask & RAW != 0 {
                    let mut row = vec![0u8; tile_width * bytes];
                    for y in 0..tile_height {
                        reader.read_exact(&mut row).await?;
                        buffer.write_row(tile_x, tile_y + y, &row);
                    }
                    continue;
                }

                if mask & BACKGROUND_SPECIFIED != 0 {
                    reader.read_exact(&mut background[..bytes]).await?;
                }
                if mask & FOREGROUND_SPECIFIED != 0 {
                    reader.read_exact(&mut foreground[..bytes]).await?;
                }
                buffer.fill_rect(tile_x, tile_y, tile_width, tile_height, &background);

                if mask & ANY_SUBRECTS == 0 {
                    continue;
                }
                let count = reader.read_u8().await?;
                for _ in 0..count {
                    let mut colour = foreground;
                    if mask & SUBRECTS_COLOURED != 0 {
                        colour = [0u8; 4];
                        reader.read_exact(&mut colour[..bytes]).await?;
                    }
                    let position = reader.read_u8().await?;
                    let size = reader.read_u8().await?;
                    let (x, y) = (usize::from(position >> 4), usize::from(position & 0x0F));
                    let (w, h) = (usize::from(size >> 4) + 1, usize::from(size & 0x0F) + 1);
                    if x + w > tile_width || y + h > tile_height {
                        return Err(malformed("Hextile subrectangle exceeds its tile"));
                    }
                    buffer.fill_rect(tile_x + x, tile_y + y, w, h, &colour);
                }
            }
        }
        Ok(buffer.into_bytes())
    }
}

impl RfbDecoder for HextileDecoder {
    fn encoding(&self) -> i32 {
        HEXTILE_ENCODING
    }

    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        pixel_format: &'a PixelFormat,
        reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>> {
        Box::pin(async move {
            let data = Self::decode_from(reader, header.width, header.height, pixel_format).await?;
            Ok(DecodedRectangle { header, data })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RED: [u8; 4] = [0, 0, 0xFF, 0];
    const GREEN: [u8; 4] = [0, 0xFF, 0, 0];
    const BLUE: [u8; 4] = [0xFF, 0, 0, 0];

    fn pixel_at(data: &[u8], width: usize, x: usize, y: usize) -> [u8; 4] {
        let at = (y * width + x) * 4;
        data[at..at + 4].try_into().unwrap()
    }

    fn decode(data: &[u8], width: u16, height: u16) -> Result<Vec<u8>, RfbError> {
        HextileDecoder::decode_bytes(data, width, height, &PixelFormat::rgb_888())
    }

    #[test]
    fn raw_tile_copies_pixels_verbatim() {
        let mut payload = vec![RAW];
        for value in 0u8..8 {
            payload.extend_from_slice(&[value, 0, 0, 0]);
        }
        let data = decode(&payload, 4, 2).unwrap();
        assert_eq!(data.len(), 32);
        assert_eq!(pixel_at(&data, 4, 3, 1), [7, 0, 0, 0]);
        assert_eq!(pixel_at(&data, 4, 0, 1), [4, 0, 0, 0]);
    }

    #[test]
    fn background_only_tile_fills_the_tile() {
        let mut payload = vec![BACKGROUND_SPECIFIED];
        payload.extend_from_slice(&GREEN);
        let data = decode(&payload, 3, 3).unwrap();
        assert!(data.chunks(4).all(|pixel| pixel == GREEN));
    }

    #[test]
    fn foreground_subrects_paint_over_the_background() {
        let mut payload = vec![BACKGROUND_SPECIFIED | FOREGROUND_SPECIFIED | ANY_SUBRECTS];
        payload.extend_from_slice(&GREEN);
        payload.extend_from_slice(&RED);
        payload.push(1); // one subrect
        payload.extend_from_slice(&[0x12, 0x10]); // x=1 y=2, 2 wide 1 high
        let data = decode(&payload, 4, 4).unwrap();
        assert_eq!(pixel_at(&data, 4, 1, 2), RED);
        assert_eq!(pixel_at(&data, 4, 2, 2), RED);
        assert_eq!(pixel_at(&data, 4, 3, 2), GREEN);
        assert_eq!(pixel_at(&data, 4, 0, 0), GREEN);
    }

    #[test]
    fn coloured_subrects_carry_their_own_pixel() {
        let mut payload = vec![BACKGROUND_SPECIFIED | ANY_SUBRECTS | SUBRECTS_COLOURED];
        payload.extend_from_slice(&GREEN);
        payload.push(2);
        payload.extend_from_slice(&RED);
        payload.extend_from_slice(&[0x00, 0x00]); // (0,0) 1x1
        payload.extend_from_slice(&BLUE);
        payload.extend_from_slice(&[0x33, 0x00]); // (3,3) 1x1
        let data = decode(&payload, 4, 4).unwrap();
        assert_eq!(pixel_at(&data, 4, 0, 0), RED);
        assert_eq!(pixel_at(&data, 4, 3, 3), BLUE);
        assert_eq!(pixel_at(&data, 4, 1, 1), GREEN);
    }

    #[test]
    fn background_and_foreground_persist_into_the_next_tile() {
        // 32x16: two tiles. The second tile specifies nothing and reuses both.
        let mut payload = vec![BACKGROUND_SPECIFIED | FOREGROUND_SPECIFIED];
        payload.extend_from_slice(&GREEN);
        payload.extend_from_slice(&RED);
        payload.push(ANY_SUBRECTS);
        payload.push(1);
        payload.extend_from_slice(&[0x00, 0x00]);
        let data = decode(&payload, 32, 16).unwrap();
        assert_eq!(pixel_at(&data, 32, 20, 5), GREEN);
        assert_eq!(pixel_at(&data, 32, 16, 0), RED);
    }

    #[test]
    fn edge_tiles_use_the_remaining_width_and_height() {
        // 17x1: a 16-wide tile then a 1-wide tile (raw, one pixel).
        let mut payload = vec![BACKGROUND_SPECIFIED];
        payload.extend_from_slice(&GREEN);
        payload.push(RAW);
        payload.extend_from_slice(&RED);
        let data = decode(&payload, 17, 1).unwrap();
        assert_eq!(pixel_at(&data, 17, 15, 0), GREEN);
        assert_eq!(pixel_at(&data, 17, 16, 0), RED);
    }

    #[test]
    fn a_subrect_outside_its_tile_is_rejected() {
        let mut payload = vec![ANY_SUBRECTS, 1];
        payload.extend_from_slice(&[0x33, 0x33]); // (3,3) 4x4 in a 4x4 tile
        assert!(decode(&payload, 4, 4).is_err());
    }

    #[test]
    fn truncated_and_garbage_input_fails_without_panicking() {
        let mut valid = vec![BACKGROUND_SPECIFIED | FOREGROUND_SPECIFIED | ANY_SUBRECTS];
        valid.extend_from_slice(&GREEN);
        valid.extend_from_slice(&RED);
        valid.extend_from_slice(&[1, 0x00, 0x00]);
        for len in 0..valid.len() {
            assert!(decode(&valid[..len], 4, 4).is_err(), "truncated at {len}");
        }
        for garbage in [
            &[0xFFu8; 64][..],
            &[0x00; 3][..],
            &[0x1B, 0xFF, 0x80][..],
            &[][..],
        ] {
            let _ = decode(garbage, 40, 40);
        }
        // Zero-sized and huge geometries are handled without panicking.
        assert!(decode(&[], 0, 0).unwrap().is_empty());
        assert!(decode(&[], u16::MAX, u16::MAX).is_err());
    }

    #[test]
    #[ignore = "writes fuzz/corpus/rfb_hextile seed files"]
    fn write_fuzz_seeds() {
        use crate::decoders::fuzz_input::{FuzzInput, write_seed};
        let mut raw = vec![RAW];
        for value in 0u8..8 {
            raw.extend_from_slice(&[value, 0, 0, 0]);
        }
        write_seed("rfb_hextile", "raw_tile", &FuzzInput::encode(0, 4, 2, &raw));

        let mut subrects = vec![BACKGROUND_SPECIFIED | FOREGROUND_SPECIFIED | ANY_SUBRECTS];
        subrects.extend_from_slice(&GREEN);
        subrects.extend_from_slice(&RED);
        subrects.extend_from_slice(&[1, 0x12, 0x10]);
        write_seed(
            "rfb_hextile",
            "foreground_subrects",
            &FuzzInput::encode(0, 4, 4, &subrects),
        );

        let mut coloured = vec![BACKGROUND_SPECIFIED | ANY_SUBRECTS | SUBRECTS_COLOURED];
        coloured.extend_from_slice(&GREEN);
        coloured.push(2);
        coloured.extend_from_slice(&RED);
        coloured.extend_from_slice(&[0x00, 0x00]);
        coloured.extend_from_slice(&BLUE);
        coloured.extend_from_slice(&[0x33, 0x00]);
        write_seed(
            "rfb_hextile",
            "coloured_subrects",
            &FuzzInput::encode(1, 4, 4, &coloured),
        );

        let mut two_tiles = vec![BACKGROUND_SPECIFIED | FOREGROUND_SPECIFIED];
        two_tiles.extend_from_slice(&GREEN);
        two_tiles.extend_from_slice(&RED);
        two_tiles.extend_from_slice(&[ANY_SUBRECTS, 1, 0x00, 0x00]);
        write_seed(
            "rfb_hextile",
            "two_tiles_persisting_colours",
            &FuzzInput::encode(0, 32, 16, &two_tiles),
        );
    }

    #[test]
    fn sixteen_bit_pixels_use_two_bytes() {
        let format = PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: false,
            true_colour: true,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        };
        let payload = [BACKGROUND_SPECIFIED, 0x1F, 0xF8];
        let data = HextileDecoder::decode_bytes(&payload, 2, 1, &format).unwrap();
        assert_eq!(data, [0x1F, 0xF8, 0x1F, 0xF8]);
    }
}
