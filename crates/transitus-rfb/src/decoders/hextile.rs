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
const MAX_SUBRECTS: usize = 255;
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
        // Each tile's data is read with one `read_exact` into these fixed stack buffers
        // (a raw tile is at most 16 x 16 x 4 bytes, a subrectangle list at most 255
        // entries of 2 + 4 bytes), so a tile costs a handful of reads instead of one
        // per pixel colour, position and size.
        let mut raw = [0u8; TILE * TILE * 4];
        let mut subrects = [0u8; MAX_SUBRECTS * (2 + 4)];

        for tile_y in (0..height).step_by(TILE) {
            let tile_height = TILE.min(height - tile_y);
            for tile_x in (0..width).step_by(TILE) {
                let tile_width = TILE.min(width - tile_x);
                let mask = reader.read_u8().await?;

                if mask & RAW != 0 {
                    let row_len = tile_width * bytes;
                    let tile = &mut raw[..row_len * tile_height];
                    reader.read_exact(tile).await?;
                    for (y, row) in tile.chunks_exact(row_len).enumerate() {
                        buffer.write_row(tile_x, tile_y + y, row);
                    }
                    continue;
                }

                // Background then foreground, when specified, are adjacent on the wire.
                let background_len = if mask & BACKGROUND_SPECIFIED != 0 {
                    bytes
                } else {
                    0
                };
                let foreground_len = if mask & FOREGROUND_SPECIFIED != 0 {
                    bytes
                } else {
                    0
                };
                if background_len + foreground_len != 0 {
                    let mut colours = [0u8; 8];
                    reader
                        .read_exact(&mut colours[..background_len + foreground_len])
                        .await?;
                    if background_len != 0 {
                        background[..bytes].copy_from_slice(&colours[..bytes]);
                    }
                    if foreground_len != 0 {
                        foreground[..bytes]
                            .copy_from_slice(&colours[background_len..background_len + bytes]);
                    }
                }
                buffer.fill_rect(tile_x, tile_y, tile_width, tile_height, &background);

                if mask & ANY_SUBRECTS == 0 {
                    continue;
                }
                let count = usize::from(reader.read_u8().await?);
                let coloured = mask & SUBRECTS_COLOURED != 0;
                let entry_len = 2 + if coloured { bytes } else { 0 };
                let list = &mut subrects[..count * entry_len];
                reader.read_exact(list).await?;
                for entry in list.chunks_exact(entry_len) {
                    let mut colour = foreground;
                    let (position, size) = if coloured {
                        colour = [0u8; 4];
                        colour[..bytes].copy_from_slice(&entry[..bytes]);
                        (entry[bytes], entry[bytes + 1])
                    } else {
                        (entry[0], entry[1])
                    };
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

    // The decoder before the 12-22 rewrite (one small read per colour, position and size,
    // per-pixel writes), kept verbatim as the byte-for-byte reference.
    fn reference_decode(
        data: &[u8],
        width: u16,
        height: u16,
        pixel_format: &PixelFormat,
    ) -> Result<Vec<u8>, RfbError> {
        async fn run(
            reader: &mut &[u8],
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
            let fill = |buffer: &mut PixelBuffer, x, y, w, h, pixel: &[u8; 4]| {
                for row in y..y + h {
                    for column in x..x + w {
                        buffer.put(column, row, pixel);
                    }
                }
            };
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
                    fill(
                        &mut buffer,
                        tile_x,
                        tile_y,
                        tile_width,
                        tile_height,
                        &background,
                    );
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
                        fill(&mut buffer, tile_x + x, tile_y + y, w, h, &colour);
                    }
                }
            }
            Ok(buffer.into_bytes())
        }
        let mut reader = data;
        complete_on_slice(run(&mut reader, width, height, pixel_format))?
    }

    /// Deterministic xorshift so the fixtures are reproducible without a dependency.
    struct Prng(u64);

    impl Prng {
        fn next(&mut self) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 32) as u32
        }

        fn below(&mut self, bound: usize) -> usize {
            self.next() as usize % bound
        }

        fn bytes(&mut self, out: &mut Vec<u8>, count: usize) {
            out.extend((0..count).map(|_| self.next() as u8));
        }
    }

    /// A payload that follows the Hextile grammar for `width` x `height` with random masks,
    /// colours and subrectangles; `invalid_percent` of subrectangles overflow their tile.
    fn structured_payload(
        rng: &mut Prng,
        width: usize,
        height: usize,
        bytes: usize,
        invalid_percent: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for tile_y in (0..height).step_by(TILE) {
            let tile_h = TILE.min(height - tile_y);
            for tile_x in (0..width).step_by(TILE) {
                let tile_w = TILE.min(width - tile_x);
                let mask = rng.next() as u8;
                out.push(mask);
                if mask & RAW != 0 {
                    rng.bytes(&mut out, tile_w * tile_h * bytes);
                    continue;
                }
                if mask & BACKGROUND_SPECIFIED != 0 {
                    rng.bytes(&mut out, bytes);
                }
                if mask & FOREGROUND_SPECIFIED != 0 {
                    rng.bytes(&mut out, bytes);
                }
                if mask & ANY_SUBRECTS == 0 {
                    continue;
                }
                let count = [0, 1, 7, 40, 255][rng.below(5)];
                out.push(count as u8);
                for _ in 0..count {
                    if mask & SUBRECTS_COLOURED != 0 {
                        rng.bytes(&mut out, bytes);
                    }
                    let (x, y) = (rng.below(tile_w), rng.below(tile_h));
                    let (w, h) = if rng.below(100) < invalid_percent {
                        (1 + rng.below(16), 1 + rng.below(16))
                    } else {
                        (1 + rng.below(tile_w - x), 1 + rng.below(tile_h - y))
                    };
                    out.push(((x << 4) | y) as u8);
                    out.push((((w - 1) << 4) | (h - 1)) as u8);
                }
            }
        }
        out
    }

    fn formats() -> Vec<PixelFormat> {
        let rgb565 = PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: true,
            true_colour: true,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        };
        let bgr233 = PixelFormat {
            bits_per_pixel: 8,
            depth: 8,
            big_endian: false,
            true_colour: true,
            red_max: 7,
            green_max: 7,
            blue_max: 3,
            red_shift: 0,
            green_shift: 3,
            blue_shift: 6,
        };
        vec![PixelFormat::rgb_888(), rgb565, bgr233]
    }

    const GEOMETRIES: [(u16, u16); 9] = [
        (1, 1),
        (16, 16),
        (17, 17),
        (33, 5),
        (3, 70),
        (40, 40),
        (64, 32),
        (15, 31),
        (100, 20),
    ];

    fn assert_same_as_reference(payload: &[u8], width: u16, height: u16, format: &PixelFormat) {
        let new = HextileDecoder::decode_bytes(payload, width, height, format);
        let old = reference_decode(payload, width, height, format);
        match (new, old) {
            (Ok(new), Ok(old)) => assert_eq!(new, old, "{width}x{height} output differs"),
            // Failures are compared by outcome: a hostile tile can fail on a truncated
            // read or on its geometry, and which is reported first is not part of the
            // contract.
            (Err(_), Err(_)) => {}
            (new, old) => panic!(
                "{width}x{height}: outcome differs, new ok={}, reference ok={}",
                new.is_ok(),
                old.is_ok()
            ),
        }
    }

    #[test]
    fn rewrite_matches_the_reference_on_valid_streams() {
        let mut rng = Prng(0x9E37_79B9_7F4A_7C15);
        for format in formats() {
            let bytes = usize::from(format.bits_per_pixel / 8);
            for (width, height) in GEOMETRIES {
                for _ in 0..12 {
                    let payload = structured_payload(
                        &mut rng,
                        usize::from(width),
                        usize::from(height),
                        bytes,
                        0,
                    );
                    let new = HextileDecoder::decode_bytes(&payload, width, height, &format)
                        .expect("valid stream decodes");
                    let old = reference_decode(&payload, width, height, &format)
                        .expect("valid stream decodes");
                    assert_eq!(new, old, "{width}x{height} {bytes} bytes per pixel");
                }
            }
        }
    }

    #[test]
    fn rewrite_matches_the_reference_on_invalid_truncated_and_random_streams() {
        let mut rng = Prng(0xD1B5_4A32_D192_ED03);
        for format in formats() {
            let bytes = usize::from(format.bits_per_pixel / 8);
            for (width, height) in GEOMETRIES {
                for round in 0..8 {
                    let payload = structured_payload(
                        &mut rng,
                        usize::from(width),
                        usize::from(height),
                        bytes,
                        if round < 4 { 2 } else { 30 },
                    );
                    assert_same_as_reference(&payload, width, height, &format);
                    for _ in 0..6 {
                        let cut = rng.below(payload.len() + 1);
                        assert_same_as_reference(&payload[..cut], width, height, &format);
                    }
                    let mut noise = Vec::new();
                    let noise_len = 1 + rng.below(600);
                    rng.bytes(&mut noise, noise_len);
                    assert_same_as_reference(&noise, width, height, &format);
                }
            }
        }
    }

    #[test]
    fn rewrite_matches_the_reference_on_the_hand_written_cases() {
        let mut coloured = vec![BACKGROUND_SPECIFIED | ANY_SUBRECTS | SUBRECTS_COLOURED];
        coloured.extend_from_slice(&GREEN);
        coloured.push(2);
        coloured.extend_from_slice(&RED);
        coloured.extend_from_slice(&[0x00, 0x00]);
        coloured.extend_from_slice(&BLUE);
        coloured.extend_from_slice(&[0x33, 0x00]);
        let mut persist = vec![BACKGROUND_SPECIFIED | FOREGROUND_SPECIFIED];
        persist.extend_from_slice(&GREEN);
        persist.extend_from_slice(&RED);
        persist.extend_from_slice(&[ANY_SUBRECTS, 1, 0x00, 0x00]);
        let format = PixelFormat::rgb_888();
        for (payload, width, height) in [(coloured, 4, 4), (persist, 32, 16)] {
            assert_same_as_reference(&payload, width, height, &format);
        }
    }
}
