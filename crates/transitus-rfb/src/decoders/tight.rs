//! Tight (7) and TightPNG (-260) encodings, plus the JPEG-quality and
//! compression-level pseudo-encodings that steer a Tight server.
//!
//! A rectangle starts with a compression-control byte. Its low four bits
//! reset the four persistent zlib streams; the high nibble selects fill
//! (`0x8`), JPEG (`0x9`), PNG (`0xA`, TightPNG only) or, when bit 7 is
//! clear, basic zlib compression with a stream number and an optional
//! filter (copy, palette or gradient).
//!
//! JPEG is decoded with `zune-jpeg` and PNG with `png`; both are
//! MIT/Apache-2.0 (zune-jpeg also Zlib) and pure Rust. Zlib streams use
//! `flate2`. Written from the TightVNC/rfbproto description; no code from
//! other implementations is used.

use std::io::Cursor;

use png::{BitDepth, ColorType, Decoder as PngDecoder, Transformations};
use tokio::io::{AsyncRead, AsyncReadExt};
use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

use super::common::{
    MAX_RECT_BYTES, Pixel, PixelBuffer, PixelCodec, ZlibStream, complete_on_slice, malformed,
    read_bounded, read_bounded_into, read_compact_length, trim_scratch,
};
use super::{TIGHT_ENCODING, TIGHT_PNG_ENCODING};
use crate::decoder::{BoxFuture, DecodedRectangle, RectangleHeader, RfbDecoder};
use crate::encodings::PseudoEncoding;
use crate::error::RfbError;
use crate::pixel_format::PixelFormat;

/// Below this many uncompressed bytes Tight sends the data without zlib.
const MIN_COMPRESSED_LEN: usize = 12;
/// Cap on an embedded JPEG/PNG image's byte length.
const MAX_IMAGE_BYTES: usize = 64 * 1024 * 1024;

const FILTER_COPY: u8 = 0;
const FILTER_PALETTE: u8 = 1;
const FILTER_GRADIENT: u8 = 2;

/// Wire value of the lowest JPEG quality pseudo-encoding (quality 0).
pub const JPEG_QUALITY_BASE: i32 = -32;
/// Wire value of the lowest compression-level pseudo-encoding (level 0).
pub const COMPRESSION_LEVEL_BASE: i32 = -256;

/// Which Tight flavour a decoder speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TightVariant {
    /// Encoding 7: fill, JPEG and basic zlib rectangles.
    Tight,
    /// Encoding -260: fill, JPEG and PNG rectangles; no basic mode.
    TightPng,
}

/// Decodes Tight and TightPNG rectangles, keeping the four zlib streams.
pub struct TightDecoder {
    variant: TightVariant,
    streams: [ZlibStream; 4],
    /// Compressed and filtered-pixel buffers reused across rectangles; each is cleared
    /// before use, so a rectangle never sees bytes of an earlier one.
    compressed: Vec<u8>,
    pixel_data: Vec<u8>,
}

impl TightDecoder {
    pub fn new(variant: TightVariant) -> Self {
        Self {
            variant,
            streams: Default::default(),
            compressed: Vec::new(),
            pixel_data: Vec::new(),
        }
    }

    /// Decodes one Tight payload held in memory for a `width` x `height`
    /// rectangle. This is the entry point the fuzz target drives: it never
    /// panics, and trailing bytes are ignored. The zlib streams persist
    /// across calls as they do on a live connection.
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

    /// Reads exactly one Tight rectangle payload from `reader`.
    pub async fn decode_from<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        width: u16,
        height: u16,
        pixel_format: &PixelFormat,
    ) -> Result<Vec<u8>, RfbError> {
        let codec = PixelCodec::new(pixel_format)?;
        let mut buffer = PixelBuffer::new(codec, width, height)?;
        let control = reader.read_u8().await?;
        for (index, stream) in self.streams.iter_mut().enumerate() {
            if control & (1 << index) != 0 {
                stream.reset();
            }
        }

        match control >> 4 {
            0x8 => {
                let pixel = read_tpixel(reader, &codec).await?;
                let (w, h) = (buffer.width(), buffer.height());
                buffer.fill_rect(0, 0, w, h, &pixel);
            }
            0x9 => {
                let image = read_image(reader).await?;
                decode_jpeg(&image, &codec, &mut buffer)?;
            }
            0xA if self.variant == TightVariant::TightPng => {
                let image = read_image(reader).await?;
                decode_png(&image, &codec, &mut buffer)?;
            }
            basic if basic < 0x8 && self.variant == TightVariant::Tight => {
                let outcome = self.decode_basic(reader, basic, &codec, &mut buffer).await;
                trim_scratch(&mut self.compressed);
                trim_scratch(&mut self.pixel_data);
                outcome?;
            }
            other => {
                return Err(malformed(format!(
                    "unsupported Tight compression control nibble {other:#x} for {:?}",
                    self.variant
                )));
            }
        }
        Ok(buffer.into_bytes())
    }

    async fn decode_basic<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        nibble: u8,
        codec: &PixelCodec,
        buffer: &mut PixelBuffer,
    ) -> Result<(), RfbError> {
        let Self {
            streams,
            compressed,
            pixel_data,
            ..
        } = self;
        let stream = &mut streams[usize::from(nibble & 0x3)];
        let filter = if nibble & 0x4 != 0 {
            reader.read_u8().await?
        } else {
            FILTER_COPY
        };
        let (width, height) = (buffer.width(), buffer.height());
        let bytes = codec.bytes_per_pixel();
        let tpixel = codec.tpixel_len();

        match filter {
            FILTER_COPY => {
                read_pixel_data(
                    reader,
                    stream,
                    compressed,
                    pixel_data,
                    width * height * tpixel,
                )
                .await?;
                // The rectangle buffer has the data's row-major layout, so the whole
                // rectangle converts in one pass.
                if codec.tpixel_is_rgb24() {
                    let packer = codec.rgb_packer()?;
                    packer.pack_slice(pixel_data, buffer.as_bytes_mut());
                } else {
                    buffer.as_bytes_mut().copy_from_slice(pixel_data);
                }
            }
            FILTER_PALETTE => {
                let colours = usize::from(reader.read_u8().await?) + 1;
                if colours < 2 {
                    return Err(malformed("Tight palette must hold at least 2 colours"));
                }
                let mut palette = Vec::with_capacity(colours);
                for _ in 0..colours {
                    palette.push(read_tpixel(reader, codec).await?);
                }
                let bitmap = colours == 2;
                let row_bytes = if bitmap { width.div_ceil(8) } else { width };
                read_pixel_data(reader, stream, compressed, pixel_data, row_bytes * height).await?;
                for y in 0..height {
                    let row = &pixel_data[y * row_bytes..(y + 1) * row_bytes];
                    let dst = buffer.row_mut(0, y, width);
                    let valid = match bytes {
                        4 => paint_indexed_row::<4>(dst, row, bitmap, &palette),
                        2 => paint_indexed_row::<2>(dst, row, bitmap, &palette),
                        _ => paint_indexed_row::<1>(dst, row, bitmap, &palette),
                    };
                    if !valid {
                        return Err(malformed("Tight palette index out of range"));
                    }
                }
            }
            FILTER_GRADIENT => {
                if !codec.tpixel_is_rgb24() {
                    return Err(malformed(
                        "Tight gradient filter is only supported for 24-bit RGB pixel formats",
                    ));
                }
                read_pixel_data(reader, stream, compressed, pixel_data, width * height * 3).await?;
                let packer = codec.rgb_packer()?;
                let row_len = width * 3;
                let mut previous = vec![0u8; row_len];
                let mut current = vec![0u8; row_len];
                for y in 0..height {
                    let residuals = &pixel_data[y * row_len..(y + 1) * row_len];
                    for (index, residual) in residuals.iter().enumerate() {
                        // The pixel one to the left is three bytes back; it and the corner
                        // are zero in the first column.
                        let (left, corner) = if index >= 3 {
                            (current[index - 3], previous[index - 3])
                        } else {
                            (0, 0)
                        };
                        let predicted = (i32::from(left) + i32::from(previous[index])
                            - i32::from(corner))
                        .clamp(0, 255) as u8;
                        current[index] = residual.wrapping_add(predicted);
                    }
                    packer.pack_slice(&current, buffer.row_mut(0, y, width));
                    std::mem::swap(&mut previous, &mut current);
                }
            }
            other => {
                return Err(malformed(format!("unknown Tight filter id {other}")));
            }
        }
        Ok(())
    }
}

/// Reads `len` bytes of filtered pixel data into `data`: raw when short, otherwise a compact
/// length followed by a chunk of the selected zlib stream. `data` holds exactly `len` bytes
/// on success.
async fn read_pixel_data<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    stream: &mut ZlibStream,
    compressed: &mut Vec<u8>,
    data: &mut Vec<u8>,
    len: usize,
) -> Result<(), RfbError> {
    if len < MIN_COMPRESSED_LEN {
        return read_bounded_into(reader, len, MIN_COMPRESSED_LEN, data).await;
    }
    let compressed_len = read_compact_length(reader).await?;
    read_bounded_into(reader, compressed_len, len + len / 4 + 1024, compressed).await?;
    stream.inflate_into(compressed, len, data)?;
    if data.len() != len {
        return Err(malformed("Tight zlib data is shorter than the rectangle"));
    }
    Ok(())
}

/// Paints one row of palette indices (one bit per pixel for a two-colour palette, otherwise
/// one byte); false when an index names no colour.
fn paint_indexed_row<const N: usize>(
    dst: &mut [u8],
    row: &[u8],
    bitmap: bool,
    palette: &[Pixel],
) -> bool {
    for (x, pixel) in dst.as_chunks_mut::<N>().0.iter_mut().enumerate() {
        let index = if bitmap {
            usize::from((row[x / 8] >> (7 - x % 8)) & 1)
        } else {
            usize::from(row[x])
        };
        let Some(colour) = palette.get(index) else {
            return false;
        };
        pixel.copy_from_slice(&colour[..N]);
    }
    true
}

async fn read_tpixel<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    codec: &PixelCodec,
) -> Result<[u8; 4], RfbError> {
    let mut bytes = [0u8; 4];
    let len = codec.tpixel_len();
    reader.read_exact(&mut bytes[..len]).await?;
    codec.tpixel_to_pixel(&bytes[..len])
}

async fn read_image<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> Result<Vec<u8>, RfbError> {
    let len = read_compact_length(reader).await?;
    read_bounded(reader, len, MAX_IMAGE_BYTES).await
}

/// Packs decoded image pixels of `S` bytes each (red, green and blue at `offsets`) into the
/// rectangle buffer, which shares the image's row-major layout.
fn write_rgb<const S: usize>(
    buffer: &mut PixelBuffer,
    codec: &PixelCodec,
    source: &[u8],
    offsets: [usize; 3],
) -> Result<(), RfbError> {
    if source.len() < S {
        return Ok(());
    }
    codec
        .rgb_packer()?
        .pack_strided::<S>(source, offsets, buffer.as_bytes_mut());
    Ok(())
}

fn decode_jpeg(image: &[u8], codec: &PixelCodec, buffer: &mut PixelBuffer) -> Result<(), RfbError> {
    let (width, height) = (buffer.width(), buffer.height());
    let options = DecoderOptions::default()
        .set_max_width(width)
        .set_max_height(height)
        .jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(image), options);
    let jpeg_error = |error: zune_jpeg::errors::DecodeErrors| malformed(format!("JPEG: {error:?}"));
    decoder.decode_headers().map_err(jpeg_error)?;
    if decoder.dimensions() != Some((width, height)) {
        return Err(malformed("JPEG dimensions do not match the rectangle"));
    }
    let rgb = decoder.decode().map_err(jpeg_error)?;
    if rgb.len() != width * height * 3 {
        return Err(malformed("JPEG did not decode to RGB"));
    }
    write_rgb::<3>(buffer, codec, &rgb, [0, 1, 2])
}

fn decode_png(image: &[u8], codec: &PixelCodec, buffer: &mut PixelBuffer) -> Result<(), RfbError> {
    let (width, height) = (buffer.width(), buffer.height());
    let mut decoder = PngDecoder::new(Cursor::new(image));
    decoder.set_transformations(Transformations::normalize_to_color8());
    let png_error = |error: png::DecodingError| malformed(format!("PNG: {error}"));
    let mut reader = decoder.read_info().map_err(png_error)?;
    if reader.info().size() != (width as u32, height as u32) {
        return Err(malformed("PNG dimensions do not match the rectangle"));
    }
    let (color, depth) = reader.output_color_type();
    let size = reader
        .output_buffer_size()
        .filter(|size| *size <= MAX_RECT_BYTES)
        .ok_or_else(|| malformed("PNG output is too large"))?;
    let mut data = vec![0u8; size];
    reader.next_frame(&mut data).map_err(png_error)?;
    if depth != BitDepth::Eight {
        return Err(malformed("PNG did not decode to 8 bits per channel"));
    }
    match color {
        ColorType::Rgb => write_rgb::<3>(buffer, codec, &data, [0, 1, 2]),
        ColorType::Rgba => write_rgb::<4>(buffer, codec, &data, [0, 1, 2]),
        ColorType::Grayscale => write_rgb::<1>(buffer, codec, &data, [0, 0, 0]),
        ColorType::GrayscaleAlpha => write_rgb::<2>(buffer, codec, &data, [0, 0, 0]),
        ColorType::Indexed => Err(malformed("PNG palette was not expanded")),
    }
}

impl RfbDecoder for TightDecoder {
    fn encoding(&self) -> i32 {
        match self.variant {
            TightVariant::Tight => TIGHT_ENCODING,
            TightVariant::TightPng => TIGHT_PNG_ENCODING,
        }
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

/// JPEG quality hint for a Tight server (quality 0 lowest to 9 highest),
/// advertised in `SetEncodings`. Without one, servers send lossless data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TightJpegQuality(u8);

impl TightJpegQuality {
    /// Levels above 9 are clamped to 9.
    pub fn new(level: u8) -> Self {
        Self(level.min(9))
    }

    pub fn level(self) -> u8 {
        self.0
    }
}

impl PseudoEncoding for TightJpegQuality {
    fn wire_value(&self) -> i32 {
        JPEG_QUALITY_BASE + i32::from(self.0)
    }

    fn name(&self) -> &'static str {
        "JpegQualityLevel"
    }
}

/// Zlib compression-level hint for a Tight server (0 fastest to 9
/// smallest), advertised in `SetEncodings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TightCompressionLevel(u8);

impl TightCompressionLevel {
    /// Levels above 9 are clamped to 9.
    pub fn new(level: u8) -> Self {
        Self(level.min(9))
    }

    pub fn level(self) -> u8 {
        self.0
    }
}

impl PseudoEncoding for TightCompressionLevel {
    fn wire_value(&self) -> i32 {
        COMPRESSION_LEVEL_BASE + i32::from(self.0)
    }

    fn name(&self) -> &'static str {
        "CompressionLevel"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compress, Compression, FlushCompress};

    const RED: [u8; 4] = [0, 0, 0xFF, 0];
    const GREEN: [u8; 4] = [0, 0xFF, 0, 0];
    const BLUE: [u8; 4] = [0xFF, 0, 0, 0];

    /// Test-side Tight encoder helper: four persistent sync-flushed streams.
    struct TightWriter {
        streams: [Compress; 4],
    }

    impl TightWriter {
        fn new() -> Self {
            Self {
                streams: std::array::from_fn(|_| Compress::new(Compression::default(), true)),
            }
        }

        fn compact_length(len: usize) -> Vec<u8> {
            if len < 0x80 {
                vec![len as u8]
            } else if len < 0x4000 {
                vec![(len & 0x7F) as u8 | 0x80, (len >> 7) as u8]
            } else {
                vec![
                    (len & 0x7F) as u8 | 0x80,
                    ((len >> 7) & 0x7F) as u8 | 0x80,
                    (len >> 14) as u8,
                ]
            }
        }

        /// Data section of a basic rectangle: raw when short, else zlib.
        fn data(&mut self, stream: usize, data: &[u8]) -> Vec<u8> {
            if data.len() < MIN_COMPRESSED_LEN {
                return data.to_vec();
            }
            let mut compressed = Vec::with_capacity(data.len() + 64);
            self.streams[stream]
                .compress_vec(data, &mut compressed, FlushCompress::Sync)
                .unwrap();
            let mut out = Self::compact_length(compressed.len());
            out.extend_from_slice(&compressed);
            out
        }
    }

    fn decoder() -> TightDecoder {
        TightDecoder::new(TightVariant::Tight)
    }

    fn decode(payload: &[u8], width: u16, height: u16) -> Result<Vec<u8>, RfbError> {
        decoder().decode_bytes(payload, width, height, &PixelFormat::rgb_888())
    }

    fn pixel_at(data: &[u8], width: usize, x: usize, y: usize) -> [u8; 4] {
        let at = (y * width + x) * 4;
        data[at..at + 4].try_into().unwrap()
    }

    fn near(actual: [u8; 4], expected_rgb: (u8, u8, u8), tolerance: i16) -> bool {
        let (b, g, r) = (actual[0], actual[1], actual[2]);
        [
            (r, expected_rgb.0),
            (g, expected_rgb.1),
            (b, expected_rgb.2),
        ]
        .iter()
        .all(|(a, e)| (i16::from(*a) - i16::from(*e)).abs() <= tolerance)
    }

    #[test]
    fn fill_uses_a_three_byte_rgb_tpixel() {
        // Control 0x80, then R G B.
        let data = decode(&[0x80, 0x10, 0x20, 0x30], 3, 2).unwrap();
        assert_eq!(data.len(), 24);
        assert!(data.chunks(4).all(|p| p == [0x30, 0x20, 0x10, 0]));
    }

    #[test]
    fn short_copy_data_is_sent_without_zlib() {
        // 1x2 px = 6 bytes (< 12): control 0x00 (stream 0, no filter), raw RGB.
        let payload = [0x00, 1, 2, 3, 4, 5, 6];
        let data = decode(&payload, 1, 2).unwrap();
        assert_eq!(pixel_at(&data, 1, 0, 0), [3, 2, 1, 0]);
        assert_eq!(pixel_at(&data, 1, 0, 1), [6, 5, 4, 0]);
    }

    #[test]
    fn compressed_copy_data_uses_a_compact_length_and_the_zlib_stream() {
        let mut writer = TightWriter::new();
        let mut rgb = Vec::new();
        for pixel in 0..16u8 {
            rgb.extend_from_slice(&[pixel, pixel + 1, pixel + 2]);
        }
        let mut payload = vec![0x00];
        payload.extend(writer.data(0, &rgb));
        let data = decode(&payload, 4, 4).unwrap();
        assert_eq!(pixel_at(&data, 4, 3, 3), [17, 16, 15, 0]);
        assert_eq!(pixel_at(&data, 4, 0, 0), [2, 1, 0, 0]);
    }

    #[test]
    fn streams_persist_until_a_reset_flag_clears_them() {
        let mut writer = TightWriter::new();
        let rgb = vec![7u8; 4 * 4 * 3];
        let mut first = vec![0x00];
        first.extend(writer.data(0, &rgb));
        let mut second = vec![0x00];
        second.extend(writer.data(0, &rgb));

        let mut decoder = decoder();
        let format = PixelFormat::rgb_888();
        assert!(decoder.decode_bytes(&first, 4, 4, &format).is_ok());
        assert!(decoder.decode_bytes(&second, 4, 4, &format).is_ok());

        // A fresh decoder cannot read the continuation segment...
        assert!(
            self::decoder()
                .decode_bytes(&second, 4, 4, &format)
                .is_err()
        );

        // ...but with a reset flag and a fresh compressor it can.
        let mut fresh = TightWriter::new();
        let mut reset = vec![0x01]; // reset stream 0
        reset.extend(fresh.data(0, &rgb));
        assert!(decoder.decode_bytes(&reset, 4, 4, &format).is_ok());
    }

    #[test]
    fn palette_filter_decodes_two_colour_bitmaps_and_byte_indices() {
        let mut writer = TightWriter::new();
        // Two colours: 1 bit per pixel, rows padded to bytes. 10x2 => 2 bytes/row = 4 bytes (raw).
        let mut payload = vec![0x40, FILTER_PALETTE, 1];
        payload.extend_from_slice(&[0xFF, 0, 0]); // colour 0: red
        payload.extend_from_slice(&[0, 0, 0xFF]); // colour 1: blue
        payload.extend(writer.data(0, &[0b1000_0000, 0b0100_0000, 0b0000_0000, 0b1100_0000]));
        let data = decode(&payload, 10, 2).unwrap();
        assert_eq!(pixel_at(&data, 10, 0, 0), BLUE);
        assert_eq!(pixel_at(&data, 10, 1, 0), RED);
        assert_eq!(pixel_at(&data, 10, 9, 0), BLUE);
        assert_eq!(pixel_at(&data, 10, 8, 1), BLUE);
        assert_eq!(pixel_at(&data, 10, 0, 1), RED);

        // Three colours: one index byte per pixel (12 bytes => zlib).
        let mut payload = vec![0x40, FILTER_PALETTE, 2];
        for colour in [[0xFFu8, 0, 0], [0, 0xFF, 0], [0, 0, 0xFF]] {
            payload.extend_from_slice(&colour);
        }
        let indices: Vec<u8> = (0..12u8).map(|i| i % 3).collect();
        payload.extend(writer.data(0, &indices));
        let data = decode(&payload, 4, 3).unwrap();
        assert_eq!(pixel_at(&data, 4, 0, 0), RED);
        assert_eq!(pixel_at(&data, 4, 1, 0), GREEN);
        assert_eq!(pixel_at(&data, 4, 2, 0), BLUE);
    }

    #[test]
    fn palette_indices_beyond_the_palette_are_rejected() {
        let mut payload = vec![0x40, FILTER_PALETTE, 2];
        payload.extend_from_slice(&[0; 9]);
        payload.extend(TightWriter::new().data(0, &[9; 12])); // index 9 of 3 colours
        assert!(decode(&payload, 4, 3).is_err());
    }

    #[test]
    fn gradient_filter_reconstructs_from_predictions() {
        let mut writer = TightWriter::new();
        // 2x2 pixels; residuals chosen so the reconstruction is easy to follow.
        // Row 0: predictions are left only (up/corner 0): (10,20,30) then +5 => (15,25,35).
        // Row 1: x=0 predicts up: (10,20,30)+1 => (11,21,31);
        //        x=1 predicts left+up-corner = (11+15-10, ...) => (16,26,36) + 0.
        let residuals = [
            10, 20, 30, 5, 5, 5, //
            1, 1, 1, 0, 0, 0,
        ];
        let mut payload = vec![0x40, FILTER_GRADIENT];
        payload.extend(writer.data(0, &residuals));
        let data = decode(&payload, 2, 2).unwrap();
        assert_eq!(pixel_at(&data, 2, 0, 0), [30, 20, 10, 0]);
        assert_eq!(pixel_at(&data, 2, 1, 0), [35, 25, 15, 0]);
        assert_eq!(pixel_at(&data, 2, 0, 1), [31, 21, 11, 0]);
        assert_eq!(pixel_at(&data, 2, 1, 1), [36, 26, 16, 0]);
    }

    #[test]
    fn unknown_filters_and_short_palettes_are_rejected() {
        assert!(decode(&[0x40, 9], 2, 2).is_err());
        assert!(decode(&[0x40, FILTER_PALETTE, 0, 0, 0, 0], 2, 2).is_err());
    }

    #[test]
    fn sixteen_bit_formats_use_native_tpixels() {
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
        let data = decoder()
            .decode_bytes(&[0x80, 0x1F, 0xF8], 2, 1, &format)
            .unwrap();
        assert_eq!(data, [0x1F, 0xF8, 0x1F, 0xF8]);
    }

    fn jpeg_two_tone() -> Vec<u8> {
        // 16x16, left half red, right half blue.
        let mut rgb = Vec::new();
        for _y in 0..16 {
            for x in 0..16 {
                rgb.extend_from_slice(if x < 8 { &[255, 0, 0] } else { &[0, 0, 255] });
            }
        }
        let mut jpeg = Vec::new();
        jpeg_encoder::Encoder::new(&mut jpeg, 100)
            .encode(&rgb, 16, 16, jpeg_encoder::ColorType::Rgb)
            .unwrap();
        jpeg
    }

    #[test]
    fn jpeg_rectangles_decode_to_the_expected_colours() {
        let jpeg = jpeg_two_tone();
        let mut payload = vec![0x90];
        payload.extend(TightWriter::compact_length(jpeg.len()));
        payload.extend_from_slice(&jpeg);
        let data = decode(&payload, 16, 16).unwrap();
        assert!(near(pixel_at(&data, 16, 2, 8), (255, 0, 0), 40));
        assert!(near(pixel_at(&data, 16, 13, 8), (0, 0, 255), 40));
    }

    #[test]
    fn jpeg_with_the_wrong_dimensions_or_garbage_is_rejected() {
        let jpeg = jpeg_two_tone();
        let mut payload = vec![0x90];
        payload.extend(TightWriter::compact_length(jpeg.len()));
        payload.extend_from_slice(&jpeg);
        assert!(decode(&payload, 8, 8).is_err());
        assert!(decode(&payload[..payload.len() / 2], 16, 16).is_err());

        let mut garbage = vec![0x90, 8];
        garbage.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0x00, 1, 2, 3, 4]);
        assert!(decode(&garbage, 16, 16).is_err());
    }

    fn png_two_tone(color: png::ColorType) -> Vec<u8> {
        let channels = if color == png::ColorType::Rgba { 4 } else { 3 };
        let mut pixels = Vec::new();
        for _y in 0..4 {
            for x in 0..4 {
                let rgb: [u8; 3] = if x < 2 { [255, 0, 0] } else { [0, 255, 0] };
                pixels.extend_from_slice(&rgb);
                if channels == 4 {
                    pixels.push(128);
                }
            }
        }
        let mut png_bytes = Vec::new();
        let mut encoder = png::Encoder::new(&mut png_bytes, 4, 4);
        encoder.set_color(color);
        encoder.set_depth(png::BitDepth::Eight);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&pixels)
            .unwrap();
        png_bytes
    }

    #[test]
    fn tight_png_rectangles_decode_rgb_and_rgba_images() {
        for color in [png::ColorType::Rgb, png::ColorType::Rgba] {
            let png_bytes = png_two_tone(color);
            let mut payload = vec![0xA0];
            payload.extend(TightWriter::compact_length(png_bytes.len()));
            payload.extend_from_slice(&png_bytes);
            let data = TightDecoder::new(TightVariant::TightPng)
                .decode_bytes(&payload, 4, 4, &PixelFormat::rgb_888())
                .unwrap();
            assert_eq!(pixel_at(&data, 4, 0, 3), RED);
            assert_eq!(pixel_at(&data, 4, 3, 0), GREEN);
        }
    }

    #[test]
    fn png_dimension_mismatch_and_garbage_are_rejected() {
        let png_bytes = png_two_tone(png::ColorType::Rgb);
        let mut payload = vec![0xA0];
        payload.extend(TightWriter::compact_length(png_bytes.len()));
        payload.extend_from_slice(&png_bytes);
        let mut png_decoder = TightDecoder::new(TightVariant::TightPng);
        let format = PixelFormat::rgb_888();
        assert!(png_decoder.decode_bytes(&payload, 5, 4, &format).is_err());
        assert!(
            png_decoder
                .decode_bytes(&payload[..payload.len() - 6], 4, 4, &format)
                .is_err()
        );
    }

    #[test]
    #[ignore = "writes fuzz/corpus/rfb_tight seed files"]
    fn write_fuzz_seeds() {
        use crate::decoders::fuzz_input::{FuzzInput, write_seed};
        let seed = |name: &str, format: u8, width: u16, height: u16, payload: &[u8]| {
            write_seed(
                "rfb_tight",
                name,
                &FuzzInput::encode(format, width, height, payload),
            );
        };

        seed("fill", 0, 3, 2, &[0x80, 0x10, 0x20, 0x30]);
        seed("short_copy", 0, 1, 2, &[0x00, 1, 2, 3, 4, 5, 6]);

        let mut writer = TightWriter::new();
        let mut rgb = Vec::new();
        for pixel in 0..16u8 {
            rgb.extend_from_slice(&[pixel, pixel + 1, pixel + 2]);
        }
        let mut copy = vec![0x00];
        copy.extend(writer.data(0, &rgb));
        seed("compressed_copy", 0, 4, 4, &copy);

        let mut palette2 = vec![0x40, FILTER_PALETTE, 1, 0xFF, 0, 0, 0, 0, 0xFF];
        palette2.extend(writer.data(0, &[0b1000_0000, 0b0100_0000, 0, 0b1100_0000]));
        seed("palette_two_colours", 0, 10, 2, &palette2);

        let mut palette3 = vec![0x40, FILTER_PALETTE, 2, 0xFF, 0, 0, 0, 0xFF, 0, 0, 0, 0xFF];
        palette3.extend(writer.data(0, &(0..12u8).map(|i| i % 3).collect::<Vec<_>>()));
        seed("palette_three_colours", 0, 4, 3, &palette3);

        let mut gradient = vec![0x40, FILTER_GRADIENT];
        gradient.extend(writer.data(0, &[10, 20, 30, 5, 5, 5, 1, 1, 1, 0, 0, 0]));
        seed("gradient", 0, 2, 2, &gradient);

        let jpeg = jpeg_two_tone();
        let mut jpeg_payload = vec![0x90];
        jpeg_payload.extend(TightWriter::compact_length(jpeg.len()));
        jpeg_payload.extend_from_slice(&jpeg);
        seed("jpeg", 0, 16, 16, &jpeg_payload);

        let png_bytes = png_two_tone(png::ColorType::Rgba);
        let mut png_payload = vec![0xA0];
        png_payload.extend(TightWriter::compact_length(png_bytes.len()));
        png_payload.extend_from_slice(&png_bytes);
        seed("png", 0, 4, 4, &png_payload);
    }

    #[test]
    fn variants_reject_each_others_sub_modes() {
        assert!(decode(&[0xA0, 0], 1, 1).is_err()); // PNG in plain Tight
        let mut png_decoder = TightDecoder::new(TightVariant::TightPng);
        let format = PixelFormat::rgb_888();
        assert!(
            png_decoder
                .decode_bytes(&[0x00, 1, 2, 3], 1, 1, &format)
                .is_err()
        );
        // Fill still works in TightPNG.
        assert!(
            png_decoder
                .decode_bytes(&[0x80, 1, 2, 3], 1, 1, &format)
                .is_ok()
        );
        assert!(decode(&[0xF0], 1, 1).is_err());
    }

    #[test]
    fn truncated_and_garbage_input_fails_without_panicking() {
        let mut writer = TightWriter::new();
        let mut rgb = Vec::new();
        for pixel in 0..16u8 {
            rgb.extend_from_slice(&[pixel; 3]);
        }
        let mut valid = vec![0x00];
        valid.extend(writer.data(0, &rgb));
        for len in 0..valid.len() {
            assert!(decode(&valid[..len], 4, 4).is_err(), "truncated at {len}");
        }
        for garbage in [
            &[0xFFu8; 32][..],
            &[0x90, 0xFF, 0xFF, 0xFF, 1, 2][..],
            &[0x00, 0x80, 0x80, 0x80][..],
            &[0x40, 1, 1][..],
            &[][..],
        ] {
            let _ = decode(garbage, 30, 30);
            let _ = TightDecoder::new(TightVariant::TightPng).decode_bytes(
                garbage,
                30,
                30,
                &PixelFormat::rgb_888(),
            );
        }
    }

    #[test]
    fn quality_and_compression_pseudo_encodings_map_levels_to_wire_values() {
        assert_eq!(TightJpegQuality::new(0).wire_value(), -32);
        assert_eq!(TightJpegQuality::new(9).wire_value(), -23);
        assert_eq!(TightJpegQuality::new(200).level(), 9);
        assert_eq!(TightCompressionLevel::new(0).wire_value(), -256);
        assert_eq!(TightCompressionLevel::new(9).wire_value(), -247);
    }

    /// The decoder before the 12-23 rewrite (per-pixel `tpixel_to_pixel`/`put`/`pack_rgb`
    /// conversion, a fresh buffer per inflate, a `Vec` per gradient row), kept verbatim as the
    /// byte-for-byte reference.
    mod reference {
        use std::io::Cursor;

        use png::{BitDepth, ColorType, Decoder as PngDecoder, Transformations};
        use tokio::io::{AsyncRead, AsyncReadExt};
        use zune_core::bytestream::ZCursor;
        use zune_core::colorspace::ColorSpace;
        use zune_core::options::DecoderOptions;
        use zune_jpeg::JpegDecoder;

        use crate::decoders::common::{
            MAX_RECT_BYTES, PixelBuffer, PixelCodec, ZlibStream, complete_on_slice, malformed,
            read_bounded, read_compact_length,
        };
        use crate::decoders::tight::{
            FILTER_COPY, FILTER_GRADIENT, FILTER_PALETTE, MAX_IMAGE_BYTES, MIN_COMPRESSED_LEN,
            TightVariant,
        };
        use crate::error::RfbError;
        use crate::pixel_format::PixelFormat;

        pub struct ReferenceTight {
            variant: TightVariant,
            streams: [ZlibStream; 4],
        }

        impl ReferenceTight {
            pub fn new(variant: TightVariant) -> Self {
                Self {
                    variant,
                    streams: Default::default(),
                }
            }

            /// Decodes one Tight payload held in memory for a `width` x `height`
            /// rectangle. This is the entry point the fuzz target drives: it never
            /// panics, and trailing bytes are ignored. The zlib streams persist
            /// across calls as they do on a live connection.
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

            /// Reads exactly one Tight rectangle payload from `reader`.
            pub async fn decode_from<R: AsyncRead + Unpin + ?Sized>(
                &mut self,
                reader: &mut R,
                width: u16,
                height: u16,
                pixel_format: &PixelFormat,
            ) -> Result<Vec<u8>, RfbError> {
                let codec = PixelCodec::new(pixel_format)?;
                let mut buffer = PixelBuffer::new(codec, width, height)?;
                let control = reader.read_u8().await?;
                for (index, stream) in self.streams.iter_mut().enumerate() {
                    if control & (1 << index) != 0 {
                        stream.reset();
                    }
                }

                match control >> 4 {
                    0x8 => {
                        let pixel = read_tpixel(reader, &codec).await?;
                        let (w, h) = (buffer.width(), buffer.height());
                        buffer.fill_rect(0, 0, w, h, &pixel);
                    }
                    0x9 => {
                        let image = read_image(reader).await?;
                        decode_jpeg(&image, &codec, &mut buffer)?;
                    }
                    0xA if self.variant == TightVariant::TightPng => {
                        let image = read_image(reader).await?;
                        decode_png(&image, &codec, &mut buffer)?;
                    }
                    basic if basic < 0x8 && self.variant == TightVariant::Tight => {
                        self.decode_basic(reader, basic, &codec, &mut buffer)
                            .await?;
                    }
                    other => {
                        return Err(malformed(format!(
                            "unsupported Tight compression control nibble {other:#x} for {:?}",
                            self.variant
                        )));
                    }
                }
                Ok(buffer.into_bytes())
            }

            async fn decode_basic<R: AsyncRead + Unpin + ?Sized>(
                &mut self,
                reader: &mut R,
                nibble: u8,
                codec: &PixelCodec,
                buffer: &mut PixelBuffer,
            ) -> Result<(), RfbError> {
                let stream = usize::from(nibble & 0x3);
                let filter = if nibble & 0x4 != 0 {
                    reader.read_u8().await?
                } else {
                    FILTER_COPY
                };
                let (width, height) = (buffer.width(), buffer.height());
                let tpixel = codec.tpixel_len();

                match filter {
                    FILTER_COPY => {
                        let data = self
                            .read_pixel_data(reader, stream, width * height * tpixel)
                            .await?;
                        for (index, chunk) in data.chunks_exact(tpixel).enumerate() {
                            let pixel = codec.tpixel_to_pixel(chunk)?;
                            buffer.put(index % width, index / width, &pixel);
                        }
                    }
                    FILTER_PALETTE => {
                        let colours = usize::from(reader.read_u8().await?) + 1;
                        if colours < 2 {
                            return Err(malformed("Tight palette must hold at least 2 colours"));
                        }
                        let mut palette = Vec::with_capacity(colours);
                        for _ in 0..colours {
                            palette.push(read_tpixel(reader, codec).await?);
                        }
                        let row_bytes = if colours == 2 {
                            width.div_ceil(8)
                        } else {
                            width
                        };
                        let data = self
                            .read_pixel_data(reader, stream, row_bytes * height)
                            .await?;
                        for y in 0..height {
                            let row = &data[y * row_bytes..(y + 1) * row_bytes];
                            for x in 0..width {
                                let index = if colours == 2 {
                                    usize::from((row[x / 8] >> (7 - x % 8)) & 1)
                                } else {
                                    usize::from(row[x])
                                };
                                let pixel = palette
                                    .get(index)
                                    .ok_or_else(|| malformed("Tight palette index out of range"))?;
                                buffer.put(x, y, pixel);
                            }
                        }
                    }
                    FILTER_GRADIENT => {
                        if !codec.tpixel_is_rgb24() {
                            return Err(malformed(
                                "Tight gradient filter is only supported for 24-bit RGB pixel formats",
                            ));
                        }
                        let data = self
                            .read_pixel_data(reader, stream, width * height * 3)
                            .await?;
                        let mut previous = vec![[0u8; 3]; width];
                        for y in 0..height {
                            let mut current = vec![[0u8; 3]; width];
                            for x in 0..width {
                                for channel in 0..3 {
                                    let left = if x > 0 { current[x - 1][channel] } else { 0 };
                                    let above = previous[x][channel];
                                    let corner = if x > 0 { previous[x - 1][channel] } else { 0 };
                                    let predicted = (i32::from(left) + i32::from(above)
                                        - i32::from(corner))
                                    .clamp(0, 255)
                                        as u8;
                                    current[x][channel] =
                                        data[(y * width + x) * 3 + channel].wrapping_add(predicted);
                                }
                                let [r, g, b] = current[x];
                                buffer.put(x, y, &codec.pack_rgb(r, g, b)?);
                            }
                            previous = current;
                        }
                    }
                    other => {
                        return Err(malformed(format!("unknown Tight filter id {other}")));
                    }
                }
                Ok(())
            }

            /// Reads `len` bytes of filtered pixel data: raw when short, otherwise
            /// a compact length followed by a chunk of the selected zlib stream.
            async fn read_pixel_data<R: AsyncRead + Unpin + ?Sized>(
                &mut self,
                reader: &mut R,
                stream: usize,
                len: usize,
            ) -> Result<Vec<u8>, RfbError> {
                if len < MIN_COMPRESSED_LEN {
                    return read_bounded(reader, len, MIN_COMPRESSED_LEN).await;
                }
                let compressed_len = read_compact_length(reader).await?;
                let compressed = read_bounded(reader, compressed_len, len + len / 4 + 1024).await?;
                let data = self.streams[stream].inflate(&compressed, len)?;
                if data.len() != len {
                    return Err(malformed("Tight zlib data is shorter than the rectangle"));
                }
                Ok(data)
            }
        }

        async fn read_tpixel<R: AsyncRead + Unpin + ?Sized>(
            reader: &mut R,
            codec: &PixelCodec,
        ) -> Result<[u8; 4], RfbError> {
            let mut bytes = [0u8; 4];
            let len = codec.tpixel_len();
            reader.read_exact(&mut bytes[..len]).await?;
            codec.tpixel_to_pixel(&bytes[..len])
        }

        async fn read_image<R: AsyncRead + Unpin + ?Sized>(
            reader: &mut R,
        ) -> Result<Vec<u8>, RfbError> {
            let len = read_compact_length(reader).await?;
            read_bounded(reader, len, MAX_IMAGE_BYTES).await
        }

        fn write_rgb(
            buffer: &mut PixelBuffer,
            codec: &PixelCodec,
            rgb: impl Iterator<Item = (u8, u8, u8)>,
        ) -> Result<(), RfbError> {
            let width = buffer.width();
            for (index, (r, g, b)) in rgb.enumerate() {
                buffer.put(index % width, index / width, &codec.pack_rgb(r, g, b)?);
            }
            Ok(())
        }

        fn decode_jpeg(
            image: &[u8],
            codec: &PixelCodec,
            buffer: &mut PixelBuffer,
        ) -> Result<(), RfbError> {
            let (width, height) = (buffer.width(), buffer.height());
            let options = DecoderOptions::default()
                .set_max_width(width)
                .set_max_height(height)
                .jpeg_set_out_colorspace(ColorSpace::RGB);
            let mut decoder = JpegDecoder::new_with_options(ZCursor::new(image), options);
            let jpeg_error =
                |error: zune_jpeg::errors::DecodeErrors| malformed(format!("JPEG: {error:?}"));
            decoder.decode_headers().map_err(jpeg_error)?;
            if decoder.dimensions() != Some((width, height)) {
                return Err(malformed("JPEG dimensions do not match the rectangle"));
            }
            let rgb = decoder.decode().map_err(jpeg_error)?;
            if rgb.len() != width * height * 3 {
                return Err(malformed("JPEG did not decode to RGB"));
            }
            write_rgb(
                buffer,
                codec,
                rgb.as_chunks::<3>().0.iter().map(|[r, g, b]| (*r, *g, *b)),
            )
        }

        fn decode_png(
            image: &[u8],
            codec: &PixelCodec,
            buffer: &mut PixelBuffer,
        ) -> Result<(), RfbError> {
            let (width, height) = (buffer.width(), buffer.height());
            let mut decoder = PngDecoder::new(Cursor::new(image));
            decoder.set_transformations(Transformations::normalize_to_color8());
            let png_error = |error: png::DecodingError| malformed(format!("PNG: {error}"));
            let mut reader = decoder.read_info().map_err(png_error)?;
            if reader.info().size() != (width as u32, height as u32) {
                return Err(malformed("PNG dimensions do not match the rectangle"));
            }
            let (color, depth) = reader.output_color_type();
            let size = reader
                .output_buffer_size()
                .filter(|size| *size <= MAX_RECT_BYTES)
                .ok_or_else(|| malformed("PNG output is too large"))?;
            let mut data = vec![0u8; size];
            reader.next_frame(&mut data).map_err(png_error)?;
            if depth != BitDepth::Eight {
                return Err(malformed("PNG did not decode to 8 bits per channel"));
            }
            match color {
                ColorType::Rgb => write_rgb(
                    buffer,
                    codec,
                    data.as_chunks::<3>().0.iter().map(|[r, g, b]| (*r, *g, *b)),
                ),
                ColorType::Rgba => write_rgb(
                    buffer,
                    codec,
                    data.as_chunks::<4>()
                        .0
                        .iter()
                        .map(|[r, g, b, _]| (*r, *g, *b)),
                ),
                ColorType::Grayscale => write_rgb(buffer, codec, data.iter().map(|g| (*g, *g, *g))),
                ColorType::GrayscaleAlpha => write_rgb(
                    buffer,
                    codec,
                    data.as_chunks::<2>().0.iter().map(|[g, _]| (*g, *g, *g)),
                ),
                ColorType::Indexed => Err(malformed("PNG palette was not expanded")),
            }
        }
    }

    use reference::ReferenceTight;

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

        fn bytes(&mut self, count: usize) -> Vec<u8> {
            (0..count).map(|_| self.next() as u8).collect()
        }
    }

    fn formats() -> Vec<PixelFormat> {
        let mut big_endian = PixelFormat::rgb_888();
        big_endian.big_endian = true;
        let mut high_byte = PixelFormat::rgb_888();
        high_byte.red_shift = 24;
        high_byte.green_shift = 16;
        high_byte.blue_shift = 8;
        let mut huge_shift = PixelFormat::rgb_888();
        huge_shift.green_shift = 255;
        huge_shift.blue_shift = 64;
        let mut depth_32 = PixelFormat::rgb_888();
        depth_32.depth = 32;
        let mut narrow_red = PixelFormat::rgb_888();
        narrow_red.red_max = 127;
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
        let colour_map = PixelFormat {
            bits_per_pixel: 8,
            depth: 8,
            big_endian: false,
            true_colour: false,
            red_max: 0,
            green_max: 0,
            blue_max: 0,
            red_shift: 0,
            green_shift: 0,
            blue_shift: 0,
        };
        vec![
            PixelFormat::rgb_888(),
            big_endian,
            high_byte,
            huge_shift,
            depth_32,
            narrow_red,
            rgb565,
            bgr233,
            colour_map,
        ]
    }

    const GEOMETRIES: [(u16, u16); 8] = [
        (1, 1),
        (3, 2),
        (7, 5),
        (16, 16),
        (33, 17),
        (64, 64),
        (65, 3),
        (100, 40),
    ];

    fn new_compressor() -> Compress {
        Compress::new(Compression::default(), true)
    }

    fn jpeg_image(rng: &mut Prng, width: u16, height: u16) -> Vec<u8> {
        let rgb = rng.bytes(usize::from(width) * usize::from(height) * 3);
        let mut jpeg = Vec::new();
        jpeg_encoder::Encoder::new(&mut jpeg, 90)
            .encode(&rgb, width, height, jpeg_encoder::ColorType::Rgb)
            .unwrap();
        jpeg
    }

    fn png_image(rng: &mut Prng, width: u16, height: u16) -> Vec<u8> {
        let (color, channels) = [
            (png::ColorType::Rgb, 3),
            (png::ColorType::Rgba, 4),
            (png::ColorType::Grayscale, 1),
            (png::ColorType::GrayscaleAlpha, 2),
        ][rng.below(4)];
        let pixels = rng.bytes(usize::from(width) * usize::from(height) * channels);
        let mut png_bytes = Vec::new();
        let mut encoder = png::Encoder::new(&mut png_bytes, u32::from(width), u32::from(height));
        encoder.set_color(color);
        encoder.set_depth(png::BitDepth::Eight);
        encoder
            .write_header()
            .unwrap()
            .write_image_data(&pixels)
            .unwrap();
        png_bytes
    }

    /// One random rectangle payload: fill, copy, two-colour or many-colour palette, gradient
    /// or an embedded image (PNG for TightPNG, otherwise JPEG), with stream-reset flags the
    /// writer mirrors. `invalid` lets palette indices run past the palette.
    fn random_rect(
        rng: &mut Prng,
        writer: &mut TightWriter,
        format: &PixelFormat,
        (width, height): (u16, u16),
        png: bool,
        invalid: bool,
        gradient: bool,
    ) -> Vec<u8> {
        let codec = PixelCodec::new(format).unwrap();
        let tpixel = codec.tpixel_len();
        let (w, h) = (usize::from(width), usize::from(height));
        let stream = rng.below(4);
        let mask = if rng.below(5) == 0 { rng.below(16) } else { 0 } as u8;
        for index in 0..4 {
            if mask & (1 << index) != 0 {
                writer.streams[index] = new_compressor();
            }
        }
        let control = |nibble: usize| ((nibble as u8) << 4) | mask;
        let kind = rng.below(6);
        match if kind == 4 && !gradient { 1 } else { kind } {
            0 => {
                let mut payload = vec![control(8)];
                payload.extend(rng.bytes(tpixel));
                payload
            }
            1 => {
                let mut payload = vec![control(stream)];
                let data = rng.bytes(w * h * tpixel);
                payload.extend(writer.data(stream, &data));
                payload
            }
            2 | 3 => {
                let colours = if rng.below(2) == 0 {
                    2
                } else {
                    [3, 17, 256][rng.below(3)]
                };
                let mut payload = vec![control(4 | stream), FILTER_PALETTE, (colours - 1) as u8];
                payload.extend(rng.bytes(colours * tpixel));
                let data = if colours == 2 {
                    rng.bytes(w.div_ceil(8) * h)
                } else {
                    let limit = if invalid { 256 } else { colours };
                    (0..w * h).map(|_| rng.below(limit) as u8).collect()
                };
                payload.extend(writer.data(stream, &data));
                payload
            }
            4 => {
                let mut payload = vec![control(4 | stream), FILTER_GRADIENT];
                let data = rng.bytes(w * h * 3);
                payload.extend(writer.data(stream, &data));
                payload
            }
            _ => {
                let image = if png {
                    png_image(rng, width, height)
                } else {
                    jpeg_image(rng, width, height)
                };
                let mut payload = vec![control(if png { 0xA } else { 0x9 })];
                payload.extend(TightWriter::compact_length(image.len()));
                payload.extend(image);
                payload
            }
        }
    }

    /// Both decoders must agree on the output of valid rectangles; failures are compared by
    /// outcome (which of several problems is reported first is not part of the contract).
    fn assert_same(
        new: &mut TightDecoder,
        old: &mut ReferenceTight,
        payload: &[u8],
        (width, height): (u16, u16),
        format: &PixelFormat,
    ) -> bool {
        let got = new.decode_bytes(payload, width, height, format);
        let want = old.decode_bytes(payload, width, height, format);
        match (got, want) {
            (Ok(got), Ok(want)) => {
                assert_eq!(got, want, "{width}x{height} output differs");
                true
            }
            (Err(_), Err(_)) => false,
            (got, want) => panic!(
                "{width}x{height}: outcome differs, new ok={}, reference ok={}",
                got.is_ok(),
                want.is_ok()
            ),
        }
    }

    #[test]
    fn rewrite_matches_the_reference_on_valid_streams_across_formats_and_rectangles() {
        let mut rng = Prng(0x9E37_79B9_7F4A_7C15);
        for format in formats() {
            let rgb24 = PixelCodec::new(&format).unwrap().tpixel_is_rgb24();
            for variant in [TightVariant::Tight, TightVariant::TightPng] {
                // One decoder pair per format so the four zlib streams and the reused buffers
                // carry over from rectangle to rectangle. Gradient rectangles fail before
                // touching their stream outside 24-bit RGB formats, which would desynchronise
                // the writer, so only those formats get them.
                let (mut new, mut old) = (TightDecoder::new(variant), ReferenceTight::new(variant));
                let mut writer = TightWriter::new();
                let png = variant == TightVariant::TightPng;
                let mut decoded = 0;
                for _ in 0..5 {
                    for geometry in GEOMETRIES {
                        let payload = random_rect(
                            &mut rng,
                            &mut writer,
                            &format,
                            geometry,
                            png,
                            false,
                            rgb24,
                        );
                        decoded += usize::from(assert_same(
                            &mut new, &mut old, &payload, geometry, &format,
                        ));
                    }
                }
                if !format.true_colour {
                    continue;
                }
                let wanted = if png { 5 } else { 20 };
                assert!(decoded > wanted, "valid rectangles decode ({decoded})");
            }
        }
    }

    #[test]
    fn rewrite_matches_the_reference_on_invalid_truncated_and_random_streams() {
        let mut rng = Prng(0xD1B5_4A32_D192_ED03);
        for format in formats() {
            let mut failures = 0;
            for variant in [TightVariant::Tight, TightVariant::TightPng] {
                let png = variant == TightVariant::TightPng;
                for geometry in GEOMETRIES {
                    for _ in 0..6 {
                        // Fresh decoders and writer per rectangle: a failure leaves the
                        // writer and the decoders in different stream states.
                        let mut writer = TightWriter::new();
                        let payload =
                            random_rect(&mut rng, &mut writer, &format, geometry, png, true, true);
                        let mut variants = vec![payload.clone()];
                        variants.push(payload[..rng.below(payload.len() + 1)].to_vec());
                        let mut flipped = payload.clone();
                        let at = rng.below(flipped.len());
                        flipped[at] ^= 1 << rng.below(8);
                        variants.push(flipped);
                        let noise_len = 1 + rng.below(300);
                        variants.push(rng.bytes(noise_len));
                        for variant_payload in variants {
                            failures += usize::from(!assert_same(
                                &mut TightDecoder::new(variant),
                                &mut ReferenceTight::new(variant),
                                &variant_payload,
                                geometry,
                                &format,
                            ));
                        }
                    }
                }
            }
            assert!(failures > 0, "the corpus exercises failing rectangles");
        }
    }

    #[test]
    fn a_short_rectangle_after_a_large_one_never_reads_the_earlier_bytes() {
        // The decoder reuses its inflate buffer: a later rectangle whose zlib data is shorter
        // than its pixels must fail instead of picking up the previous contents.
        let format = PixelFormat::rgb_888();
        let mut writer = TightWriter::new();
        let mut decoder = decoder();
        let mut first = vec![0x00];
        first.extend(writer.data(0, &vec![0xAB; 64 * 64 * 3]));
        assert!(decoder.decode_bytes(&first, 64, 64, &format).is_ok());

        let mut short = vec![0x00];
        short.extend(writer.data(0, &[0xCD; 100]));
        assert!(decoder.decode_bytes(&short, 8, 8, &format).is_err());

        let mut small = vec![0x00];
        small.extend(writer.data(0, &[7; 12]));
        let data = decoder.decode_bytes(&small, 2, 2, &format).unwrap();
        assert_eq!(data, [7, 7, 7, 0].repeat(4));
    }
}
