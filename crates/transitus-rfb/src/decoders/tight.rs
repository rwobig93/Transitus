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
    MAX_RECT_BYTES, PixelBuffer, PixelCodec, ZlibStream, complete_on_slice, malformed,
    read_bounded, read_compact_length,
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
}

impl TightDecoder {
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
                            let predicted = (i32::from(left) + i32::from(above) - i32::from(corner))
                                .clamp(0, 255) as u8;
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

async fn read_image<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> Result<Vec<u8>, RfbError> {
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
    write_rgb(
        buffer,
        codec,
        rgb.as_chunks::<3>().0.iter().map(|[r, g, b]| (*r, *g, *b)),
    )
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
}
