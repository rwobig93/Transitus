//! ZRLE encoding (16, RFC 6143 section 7.7.6): a length-prefixed zlib
//! payload (one zlib stream per connection, so rectangles must be decoded
//! strictly in order) holding 64x64 tiles encoded like TRLE with CPIXELs.
//!
//! Written from RFC 6143; no code from other implementations is used.

use tokio::io::{AsyncRead, AsyncReadExt};

use super::ZRLE_ENCODING;
use super::common::{
    ByteCursor, PixelBuffer, PixelCodec, ZlibStream, complete_on_slice, malformed, read_bounded,
};
use crate::decoder::{BoxFuture, DecodedRectangle, RectangleHeader, RfbDecoder};
use crate::error::RfbError;
use crate::pixel_format::PixelFormat;

const TILE: usize = 64;
/// Hard ceiling on a rectangle's inflated payload regardless of geometry.
const MAX_INFLATED: usize = 1024 * 1024 * 1024;

/// Decodes ZRLE rectangles, keeping the connection-long zlib stream.
#[derive(Default)]
pub struct ZrleDecoder {
    stream: ZlibStream,
}

impl ZrleDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes a complete ZRLE payload (the 4-byte length prefix followed
    /// by zlib data) held in memory. This is the entry point the fuzz
    /// target drives: it never panics, and trailing bytes are ignored.
    /// The decoder's zlib stream persists across calls exactly as it does
    /// on a live connection.
    pub fn decode_bytes(
        &mut self,
        data: &[u8],
        width: u16,
        height: u16,
        pixel_format: &PixelFormat,
    ) -> Result<Vec<u8>, RfbError> {
        let mut reader = data;
        complete_on_slice(self.decode_from(&mut reader, width, height, pixel_format))?
    }

    /// Reads exactly one ZRLE rectangle payload from `reader`.
    pub async fn decode_from<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        width: u16,
        height: u16,
        pixel_format: &PixelFormat,
    ) -> Result<Vec<u8>, RfbError> {
        let codec = PixelCodec::new(pixel_format)?;
        let mut buffer = PixelBuffer::new(codec, width, height)?;

        // Worst case per tile: a full palette plus one control byte, and
        // per pixel a CPIXEL plus a run-length byte.
        let cpixel = codec.cpixel_len();
        let tiles = buffer.width().div_ceil(TILE) * buffer.height().div_ceil(TILE);
        let max_inflated = tiles
            .checked_mul(1 + 127 * cpixel)
            .and_then(|palettes| {
                buffer
                    .width()
                    .checked_mul(buffer.height())?
                    .checked_mul(cpixel + 1)?
                    .checked_add(palettes)
            })
            .filter(|max| *max <= MAX_INFLATED)
            .ok_or_else(|| malformed("ZRLE rectangle is too large to decode"))?;

        let compressed_len = reader.read_u32().await? as usize;
        let compressed = read_bounded(reader, compressed_len, max_inflated + 1024).await?;
        let inflated = self.stream.inflate(&compressed, max_inflated)?;

        let mut cursor = ByteCursor::new(&inflated);
        let (width, height) = (buffer.width(), buffer.height());
        for tile_y in (0..height).step_by(TILE) {
            for tile_x in (0..width).step_by(TILE) {
                let tile_width = TILE.min(width - tile_x);
                let tile_height = TILE.min(height - tile_y);
                let mut tile = Tile {
                    buffer: &mut buffer,
                    x: tile_x,
                    y: tile_y,
                    width: tile_width,
                    height: tile_height,
                    written: 0,
                };
                decode_tile(&mut cursor, &codec, &mut tile)?;
            }
        }
        Ok(buffer.into_bytes())
    }
}

/// A tile being filled in raster order.
struct Tile<'a> {
    buffer: &'a mut PixelBuffer,
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    written: usize,
}

impl Tile<'_> {
    fn pixel_count(&self) -> usize {
        self.width * self.height
    }

    fn push_run(&mut self, pixel: &[u8; 4], run: usize) -> Result<(), RfbError> {
        if run > self.pixel_count() - self.written {
            return Err(malformed("ZRLE run overflows its tile"));
        }
        for _ in 0..run {
            let (dx, dy) = (self.written % self.width, self.written / self.width);
            self.buffer.put(self.x + dx, self.y + dy, pixel);
            self.written += 1;
        }
        Ok(())
    }
}

fn read_cpixel(cursor: &mut ByteCursor<'_>, codec: &PixelCodec) -> Result<[u8; 4], RfbError> {
    codec.expand_cpixel(cursor.take(codec.cpixel_len())?)
}

fn read_palette(
    cursor: &mut ByteCursor<'_>,
    codec: &PixelCodec,
    size: usize,
) -> Result<Vec<[u8; 4]>, RfbError> {
    (0..size).map(|_| read_cpixel(cursor, codec)).collect()
}

fn read_run_length(cursor: &mut ByteCursor<'_>) -> Result<usize, RfbError> {
    let mut length = 1usize;
    loop {
        let byte = cursor.u8()?;
        length += usize::from(byte);
        if byte != 255 {
            return Ok(length);
        }
    }
}

fn decode_tile(
    cursor: &mut ByteCursor<'_>,
    codec: &PixelCodec,
    tile: &mut Tile<'_>,
) -> Result<(), RfbError> {
    let subencoding = cursor.u8()?;
    let rle = subencoding & 0x80 != 0;
    let palette_size = usize::from(subencoding & 0x7F);
    let pixels = tile.pixel_count();

    match (rle, palette_size) {
        (false, 0) => {
            for _ in 0..pixels {
                let pixel = read_cpixel(cursor, codec)?;
                tile.push_run(&pixel, 1)?;
            }
        }
        (false, 1) => {
            let pixel = read_cpixel(cursor, codec)?;
            tile.push_run(&pixel, pixels)?;
        }
        (false, 2..=16) => {
            let palette = read_palette(cursor, codec, palette_size)?;
            let bits = match palette_size {
                2 => 1,
                3..=4 => 2,
                _ => 4,
            };
            for _ in 0..tile.height {
                let row = cursor.take((tile.width * bits).div_ceil(8))?;
                for column in 0..tile.width {
                    let bit = column * bits;
                    let shift = 8 - bits - (bit % 8);
                    let index = usize::from((row[bit / 8] >> shift) & ((1 << bits) - 1));
                    let pixel = palette
                        .get(index)
                        .ok_or_else(|| malformed("ZRLE palette index out of range"))?;
                    tile.push_run(pixel, 1)?;
                }
            }
        }
        (true, 0) => {
            while tile.written < pixels {
                let pixel = read_cpixel(cursor, codec)?;
                let run = read_run_length(cursor)?;
                tile.push_run(&pixel, run)?;
            }
        }
        (true, 2..=127) => {
            let palette = read_palette(cursor, codec, palette_size)?;
            while tile.written < pixels {
                let index_byte = cursor.u8()?;
                let run = if index_byte & 0x80 != 0 {
                    read_run_length(cursor)?
                } else {
                    1
                };
                let pixel = palette
                    .get(usize::from(index_byte & 0x7F))
                    .ok_or_else(|| malformed("ZRLE palette index out of range"))?;
                tile.push_run(pixel, run)?;
            }
        }
        _ => {
            return Err(malformed(format!("invalid ZRLE subencoding {subencoding}")));
        }
    }
    Ok(())
}

impl RfbDecoder for ZrleDecoder {
    fn encoding(&self) -> i32 {
        ZRLE_ENCODING
    }

    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        pixel_format: &'a PixelFormat,
        reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>> {
        Box::pin(async move {
            let data = self
                .decode_from(reader, header.width, header.height, pixel_format)
                .await?;
            Ok(DecodedRectangle { header, data })
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    /// Test-side ZRLE encoder helper: one persistent sync-flushed stream.
    pub(crate) struct ZrleWriter {
        compressor: Compress,
    }

    impl ZrleWriter {
        pub(crate) fn new() -> Self {
            Self {
                compressor: Compress::new(Compression::default(), true),
            }
        }

        /// Wraps raw tile bytes as a length-prefixed zlib payload.
        pub(crate) fn payload(&mut self, tiles: &[u8]) -> Vec<u8> {
            let mut compressed = Vec::with_capacity(tiles.len() + 64);
            self.compressor
                .compress_vec(tiles, &mut compressed, FlushCompress::Sync)
                .unwrap();
            let mut out = (compressed.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(&compressed);
            out
        }
    }

    // CPIXEL bytes for rgb_888 little-endian are B, G, R.
    const RED: [u8; 3] = [0, 0, 0xFF];
    const GREEN: [u8; 3] = [0, 0xFF, 0];
    const BLUE: [u8; 3] = [0xFF, 0, 0];

    fn pixel_at(data: &[u8], width: usize, x: usize, y: usize) -> [u8; 3] {
        let at = (y * width + x) * 4;
        data[at..at + 3].try_into().unwrap()
    }

    fn decode(tiles: &[u8], width: u16, height: u16) -> Result<Vec<u8>, RfbError> {
        let payload = ZrleWriter::new().payload(tiles);
        ZrleDecoder::new().decode_bytes(&payload, width, height, &PixelFormat::rgb_888())
    }

    #[test]
    fn raw_tile_round_trips() {
        let mut tiles = vec![0u8];
        tiles.extend_from_slice(&RED);
        tiles.extend_from_slice(&GREEN);
        tiles.extend_from_slice(&BLUE);
        tiles.extend_from_slice(&RED);
        let data = decode(&tiles, 2, 2).unwrap();
        assert_eq!(pixel_at(&data, 2, 0, 0), RED);
        assert_eq!(pixel_at(&data, 2, 1, 0), GREEN);
        assert_eq!(pixel_at(&data, 2, 0, 1), BLUE);
        assert_eq!(pixel_at(&data, 2, 1, 1), RED);
    }

    #[test]
    fn solid_tile_fills_the_tile() {
        let mut tiles = vec![1u8];
        tiles.extend_from_slice(&GREEN);
        let data = decode(&tiles, 5, 3).unwrap();
        assert!((0..15).all(|i| pixel_at(&data, 5, i % 5, i / 5) == GREEN));
    }

    #[test]
    fn packed_palette_tiles_use_one_two_and_four_bit_indices() {
        // 2 colours, 1 bit per pixel: row 0b1010_0000 on a 4-wide tile.
        let mut tiles = vec![2u8];
        tiles.extend_from_slice(&RED);
        tiles.extend_from_slice(&BLUE);
        tiles.push(0b1010_0000);
        let data = decode(&tiles, 4, 1).unwrap();
        let row: Vec<_> = (0..4).map(|x| pixel_at(&data, 4, x, 0)).collect();
        assert_eq!(row, [BLUE, RED, BLUE, RED]);

        // 4 colours, 2 bits per pixel, two rows of 3 pixels (rows are byte padded).
        let mut tiles = vec![4u8];
        for colour in [RED, GREEN, BLUE, [1, 2, 3]] {
            tiles.extend_from_slice(&colour);
        }
        tiles.push(0b00_01_10_00); // 0,1,2
        tiles.push(0b11_00_00_00); // 3
        let data = decode(&tiles, 3, 2).unwrap();
        assert_eq!(pixel_at(&data, 3, 2, 0), BLUE);
        assert_eq!(pixel_at(&data, 3, 0, 1), [1, 2, 3]);

        // 5 colours, 4 bits per pixel.
        let mut tiles = vec![5u8];
        for colour in [RED, GREEN, BLUE, [1, 2, 3], [4, 5, 6]] {
            tiles.extend_from_slice(&colour);
        }
        tiles.push(0x40); // indices 4, 0
        let data = decode(&tiles, 2, 1).unwrap();
        assert_eq!(pixel_at(&data, 2, 0, 0), [4, 5, 6]);
        assert_eq!(pixel_at(&data, 2, 1, 0), RED);
    }

    #[test]
    fn plain_rle_expands_runs_including_multi_byte_lengths() {
        // A 64x5 tile (320 pixels): 300 red (1 + 255 + 44) then 20 green.
        let mut tiles = vec![128u8];
        tiles.extend_from_slice(&RED);
        tiles.extend_from_slice(&[255, 44]);
        tiles.extend_from_slice(&GREEN);
        tiles.push(19);
        let data = decode(&tiles, 64, 5).unwrap();
        assert!((0..300).all(|i| pixel_at(&data, 64, i % 64, i / 64) == RED));
        assert!((300..320).all(|i| pixel_at(&data, 64, i % 64, i / 64) == GREEN));
    }

    #[test]
    fn palette_rle_mixes_single_pixels_and_runs() {
        let mut tiles = vec![128 + 2];
        tiles.extend_from_slice(&RED);
        tiles.extend_from_slice(&GREEN);
        tiles.push(0); // red x1
        tiles.push(0x81); // green run...
        tiles.push(2); // ...of length 3
        let data = decode(&tiles, 4, 1).unwrap();
        let row: Vec<_> = (0..4).map(|x| pixel_at(&data, 4, x, 0)).collect();
        assert_eq!(row, [RED, GREEN, GREEN, GREEN]);
    }

    #[test]
    fn multiple_tiles_are_placed_in_raster_order_across_64_pixel_boundaries() {
        // 65x1: a 64-wide solid tile then a 1-wide solid tile.
        let mut tiles = vec![1u8];
        tiles.extend_from_slice(&RED);
        tiles.push(1);
        tiles.extend_from_slice(&BLUE);
        let data = decode(&tiles, 65, 1).unwrap();
        assert_eq!(pixel_at(&data, 65, 63, 0), RED);
        assert_eq!(pixel_at(&data, 65, 64, 0), BLUE);
    }

    #[test]
    #[ignore = "writes fuzz/corpus/rfb_zrle seed files"]
    fn write_fuzz_seeds() {
        use crate::decoders::fuzz_input::{FuzzInput, write_seed};
        let seed = |name: &str, format: u8, width: u16, height: u16, tiles: &[u8]| {
            let payload = ZrleWriter::new().payload(tiles);
            write_seed(
                "rfb_zrle",
                name,
                &FuzzInput::encode(format, width, height, &payload),
            );
        };

        let mut raw = vec![0u8];
        for colour in [RED, GREEN, BLUE, RED] {
            raw.extend_from_slice(&colour);
        }
        seed("raw_tile", 0, 2, 2, &raw);

        let mut solid = vec![1u8];
        solid.extend_from_slice(&GREEN);
        seed("solid_tile", 0, 5, 3, &solid);

        let mut packed = vec![2u8];
        packed.extend_from_slice(&RED);
        packed.extend_from_slice(&BLUE);
        packed.push(0b1010_0000);
        seed("packed_palette", 0, 4, 1, &packed);

        let mut rle = vec![128u8];
        rle.extend_from_slice(&RED);
        rle.extend_from_slice(&[255, 44]);
        rle.extend_from_slice(&GREEN);
        rle.push(19);
        seed("plain_rle", 1, 64, 5, &rle);

        let mut palette_rle = vec![128 + 2];
        palette_rle.extend_from_slice(&RED);
        palette_rle.extend_from_slice(&GREEN);
        palette_rle.extend_from_slice(&[0, 0x81, 2]);
        seed("palette_rle", 0, 4, 1, &palette_rle);

        let mut two_tiles = vec![1u8];
        two_tiles.extend_from_slice(&RED);
        two_tiles.push(1);
        two_tiles.extend_from_slice(&BLUE);
        seed("two_tiles", 4, 65, 1, &two_tiles);
    }

    #[test]
    fn the_zlib_stream_persists_across_rectangles() {
        let mut writer = ZrleWriter::new();
        let mut solid = |colour: [u8; 3]| {
            let mut tiles = vec![1u8];
            tiles.extend_from_slice(&colour);
            writer.payload(&tiles)
        };
        let (first, second) = (solid(RED), solid(BLUE));
        let mut decoder = ZrleDecoder::new();
        let format = PixelFormat::rgb_888();
        let one = decoder.decode_bytes(&first, 1, 1, &format).unwrap();
        let two = decoder.decode_bytes(&second, 1, 1, &format).unwrap();
        assert_eq!(pixel_at(&one, 1, 0, 0), RED);
        assert_eq!(pixel_at(&two, 1, 0, 0), BLUE);
    }

    #[test]
    fn invalid_subencodings_and_overflowing_runs_are_rejected() {
        assert!(decode(&[17], 2, 2).is_err()); // unused palette size
        assert!(decode(&[129, 0, 0, 0, 0], 2, 2).is_err()); // reserved
        let mut overflow = vec![128u8];
        overflow.extend_from_slice(&RED);
        overflow.push(200); // 201 pixels into a 4 pixel tile
        assert!(decode(&overflow, 2, 2).is_err());
        // Palette index outside a 3 entry palette in a 2 bit row.
        let mut bad_index = vec![3u8];
        bad_index.extend_from_slice(&[RED, GREEN, BLUE].concat());
        bad_index.push(0b11_000000);
        assert!(decode(&bad_index, 1, 1).is_err());
    }

    #[test]
    fn truncated_and_garbage_input_fails_without_panicking() {
        let mut tiles = vec![0u8];
        for _ in 0..4 {
            tiles.extend_from_slice(&RED);
        }
        let payload = ZrleWriter::new().payload(&tiles);
        let format = PixelFormat::rgb_888();
        for len in 0..payload.len() {
            let result = ZrleDecoder::new().decode_bytes(&payload[..len], 2, 2, &format);
            assert!(result.is_err(), "truncated at {len}");
        }
        for garbage in [
            &[0xFFu8; 64][..],
            &[0, 0, 0, 4, 1, 2, 3, 4][..],
            &[0x7F, 0xFF, 0xFF, 0xFF][..],
            &[][..],
        ] {
            let _ = ZrleDecoder::new().decode_bytes(garbage, 70, 70, &format);
        }
    }

    #[test]
    fn a_decompression_bomb_is_refused() {
        // 2 MiB of zeros compresses to a couple of KiB, but a 64x64
        // rectangle may inflate to at most ~17 KiB.
        let bomb = ZrleWriter::new().payload(&vec![0u8; 2 * 1024 * 1024]);
        assert!(bomb.len() < 4096);
        let result = ZrleDecoder::new().decode_bytes(&bomb, 64, 64, &PixelFormat::rgb_888());
        assert!(matches!(result, Err(RfbError::Protocol(reason)) if reason.contains("inflates")));
    }
}
