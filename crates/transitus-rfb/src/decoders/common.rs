//! Building blocks shared by the Hextile, ZRLE and Tight decoders:
//! pixel packing per the negotiated `PIXEL_FORMAT`, a bounds-checked pixel
//! buffer, a bounds-checked byte cursor, a persistent zlib stream and a
//! helper to run a decoder against an in-memory slice (the fuzz entry
//! points).
//!
//! Every decoder here parses untrusted server bytes, so nothing in this
//! module indexes by an unchecked wire value and nothing panics on
//! malformed input: failures surface as [`RfbError`].

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use flate2::{Decompress, FlushDecompress, Status};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::RfbError;
use crate::pixel_format::PixelFormat;

/// Upper bound on one decoded rectangle's pixel buffer: the largest
/// framebuffer the client supports at 4 bytes per pixel.
pub const MAX_RECT_BYTES: usize = 8192 * 8192 * 4;

/// A pixel in the negotiated format's byte order; only the first
/// [`PixelCodec::bytes_per_pixel`] bytes are meaningful.
pub type Pixel = [u8; 4];

pub(crate) fn malformed(reason: impl Into<String>) -> RfbError {
    RfbError::Protocol(reason.into())
}

/// Interprets and produces pixels for one negotiated [`PixelFormat`],
/// including the 3-byte CPIXEL (ZRLE) and TPIXEL (Tight) compact forms.
#[derive(Debug, Clone, Copy)]
pub struct PixelCodec {
    format: PixelFormat,
    bytes: usize,
    /// [`Self::cpixel_dropped_byte`], computed once because the tile loops ask per pixel.
    cpixel_dropped: Option<usize>,
}

impl PixelCodec {
    /// Rejects pixel formats whose width is not 8, 16 or 32 bits.
    pub fn new(format: &PixelFormat) -> Result<Self, RfbError> {
        match format.bits_per_pixel {
            8 | 16 | 32 => Ok(Self {
                format: *format,
                bytes: usize::from(format.bits_per_pixel / 8),
                cpixel_dropped: Self::cpixel_dropped_byte(format),
            }),
            other => Err(malformed(format!(
                "unsupported bits-per-pixel {other} (decoders handle 8, 16 and 32)"
            ))),
        }
    }

    pub fn bytes_per_pixel(&self) -> usize {
        self.bytes
    }

    pub fn is_true_colour(&self) -> bool {
        self.format.true_colour
    }

    fn channel_mask(max: u16, shift: u8) -> Option<u64> {
        u64::from(max).checked_shl(u32::from(shift))
    }

    /// Index of the insignificant byte dropped from a 32-bit pixel to form
    /// a CPIXEL, or `None` when CPIXEL is the full pixel (RFC 6143 section
    /// 7.7.5).
    fn cpixel_dropped_byte(f: &PixelFormat) -> Option<usize> {
        if f.bits_per_pixel != 32 || !f.true_colour || f.depth > 24 {
            return None;
        }
        let mask = Self::channel_mask(f.red_max, f.red_shift)?
            | Self::channel_mask(f.green_max, f.green_shift)?
            | Self::channel_mask(f.blue_max, f.blue_shift)?;
        if mask < (1 << 24) {
            Some(if f.big_endian { 0 } else { 3 })
        } else if mask & 0xFF == 0 {
            Some(if f.big_endian { 3 } else { 0 })
        } else {
            None
        }
    }

    pub fn cpixel_len(&self) -> usize {
        if self.cpixel_dropped.is_some() {
            3
        } else {
            self.bytes
        }
    }

    /// Expands a CPIXEL to a full pixel in the negotiated byte order.
    pub fn expand_cpixel(&self, bytes: &[u8]) -> Result<Pixel, RfbError> {
        let mut pixel = [0u8; 4];
        match self.cpixel_dropped {
            Some(dropped) if bytes.len() == 3 => {
                let mut source = bytes.iter();
                for (index, slot) in pixel.iter_mut().take(4).enumerate() {
                    if index != dropped {
                        *slot = *source.next().unwrap_or(&0);
                    }
                }
            }
            None if bytes.len() == self.bytes => pixel[..self.bytes].copy_from_slice(bytes),
            _ => return Err(malformed("CPIXEL has the wrong length")),
        }
        Ok(pixel)
    }

    /// Expands consecutive CPIXELs in `src` into full pixels in `dst`, as
    /// [`Self::expand_cpixel`] does one at a time. Stops at the shorter side.
    pub fn expand_cpixels(&self, src: &[u8], dst: &mut [u8]) {
        match (self.cpixel_dropped, self.bytes) {
            (Some(0), 4) => {
                for (cpixel, pixel) in src
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0)
                {
                    pixel[0] = 0;
                    pixel[1..].copy_from_slice(cpixel);
                }
            }
            (Some(_), 4) => {
                for (cpixel, pixel) in src
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0)
                {
                    pixel[..3].copy_from_slice(cpixel);
                    pixel[3] = 0;
                }
            }
            _ => {
                let len = src.len().min(dst.len());
                dst[..len].copy_from_slice(&src[..len]);
            }
        }
    }

    /// Builds the bulk packer for 8-bit RGB sources, failing for colour-map formats
    /// exactly where [`Self::pack_rgb`] would.
    pub fn rgb_packer(&self) -> Result<RgbPacker, RfbError> {
        let f = &self.format;
        if !f.true_colour {
            return Err(malformed("colour-map pixel formats are not supported here"));
        }
        // A shift of 64 or more moves the channel out of the value entirely.
        let channel = |max: u16, shift: u8| {
            if shift >= 64 {
                (0, 0)
            } else {
                (u64::from(max), u32::from(shift))
            }
        };
        let (red_max, red_shift) = channel(f.red_max, f.red_shift);
        let (green_max, green_shift) = channel(f.green_max, f.green_shift);
        let (blue_max, blue_shift) = channel(f.blue_max, f.blue_shift);
        Ok(RgbPacker {
            max: [red_max, green_max, blue_max],
            shift: [red_shift, green_shift, blue_shift],
            full_range: [red_max, green_max, blue_max] == [255; 3],
            bytes: self.bytes,
            big_endian: f.big_endian,
        })
    }

    /// Whether Tight sends TPIXELs as 3 bytes in R, G, B order.
    pub fn tpixel_is_rgb24(&self) -> bool {
        let f = &self.format;
        f.bits_per_pixel == 32
            && f.true_colour
            && f.depth == 24
            && f.red_max == 255
            && f.green_max == 255
            && f.blue_max == 255
    }

    pub fn tpixel_len(&self) -> usize {
        if self.tpixel_is_rgb24() {
            3
        } else {
            self.bytes
        }
    }

    /// Converts a TPIXEL to a full pixel in the negotiated format.
    pub fn tpixel_to_pixel(&self, bytes: &[u8]) -> Result<Pixel, RfbError> {
        if self.tpixel_is_rgb24() && bytes.len() == 3 {
            self.pack_rgb(bytes[0], bytes[1], bytes[2])
        } else if !self.tpixel_is_rgb24() && bytes.len() == self.bytes {
            let mut pixel = [0u8; 4];
            pixel[..self.bytes].copy_from_slice(bytes);
            Ok(pixel)
        } else {
            Err(malformed("TPIXEL has the wrong length"))
        }
    }

    /// Packs 8-bit RGB into the negotiated true-colour format.
    pub fn pack_rgb(&self, r: u8, g: u8, b: u8) -> Result<Pixel, RfbError> {
        let f = &self.format;
        if !f.true_colour {
            return Err(malformed("colour-map pixel formats are not supported here"));
        }
        let scale = |value: u8, max: u16| u64::from(value) * u64::from(max) / 255;
        let shifted = |value: u8, max: u16, shift: u8| {
            scale(value, max).checked_shl(u32::from(shift)).unwrap_or(0)
        };
        let value = shifted(r, f.red_max, f.red_shift)
            | shifted(g, f.green_max, f.green_shift)
            | shifted(b, f.blue_max, f.blue_shift);
        let mut pixel = [0u8; 4];
        for index in 0..self.bytes {
            let byte = (value >> (8 * index)) as u8;
            let slot = if f.big_endian {
                self.bytes - 1 - index
            } else {
                index
            };
            pixel[slot] = byte;
        }
        Ok(pixel)
    }

    /// Unpacks a pixel in the negotiated true-colour format to 8-bit RGB.
    pub fn unpack_rgb(&self, pixel: &[u8]) -> Result<(u8, u8, u8), RfbError> {
        let f = &self.format;
        if !f.true_colour {
            return Err(malformed("colour-map pixel formats are not supported here"));
        }
        if pixel.len() != self.bytes {
            return Err(malformed("pixel has the wrong length"));
        }
        let mut value = 0u64;
        for (index, byte) in pixel.iter().enumerate() {
            let position = if f.big_endian {
                self.bytes - 1 - index
            } else {
                index
            };
            value |= u64::from(*byte) << (8 * position);
        }
        let channel = |max: u16, shift: u8| -> u8 {
            if max == 0 {
                return 0;
            }
            let raw = value.checked_shr(u32::from(shift)).unwrap_or(0) & u64::from(max);
            (raw * 255 / u64::from(max)) as u8
        };
        Ok((
            channel(f.red_max, f.red_shift),
            channel(f.green_max, f.green_shift),
            channel(f.blue_max, f.blue_shift),
        ))
    }
}

/// Packs runs of 8-bit RGB into the negotiated true-colour format, producing exactly what
/// [`PixelCodec::pack_rgb`] does per pixel without re-deriving the format for each one.
#[derive(Debug, Clone, Copy)]
pub struct RgbPacker {
    max: [u64; 3],
    shift: [u32; 3],
    /// All channel maxima are 255, so scaling is the identity.
    full_range: bool,
    bytes: usize,
    big_endian: bool,
}

impl RgbPacker {
    #[inline]
    fn value(&self, r: u8, g: u8, b: u8) -> u64 {
        if self.full_range {
            (u64::from(r) << self.shift[0])
                | (u64::from(g) << self.shift[1])
                | (u64::from(b) << self.shift[2])
        } else {
            let scaled = |value: u8, channel: usize| {
                (u64::from(value) * self.max[channel] / 255) << self.shift[channel]
            };
            scaled(r, 0) | scaled(g, 1) | scaled(b, 2)
        }
    }

    /// Packs 3-byte R, G, B pixels from `rgb` into `dst` (bytes-per-pixel each); stops at the
    /// shorter side.
    pub fn pack_slice(&self, rgb: &[u8], dst: &mut [u8]) {
        self.pack_strided::<3>(rgb, [0, 1, 2], dst);
    }

    /// Packs `S`-byte source pixels whose red, green and blue bytes sit at `offsets` (all
    /// below `S`) into `dst`; stops at the shorter side.
    pub fn pack_strided<const S: usize>(&self, src: &[u8], offsets: [usize; 3], dst: &mut [u8]) {
        match self.bytes {
            4 => self.pack_into::<S, 4>(src, offsets, dst),
            2 => self.pack_into::<S, 2>(src, offsets, dst),
            _ => self.pack_into::<S, 1>(src, offsets, dst),
        }
    }

    fn pack_into<const S: usize, const N: usize>(
        &self,
        src: &[u8],
        offsets: [usize; 3],
        dst: &mut [u8],
    ) {
        let [r, g, b] = offsets;
        let pixels = src
            .as_chunks::<S>()
            .0
            .iter()
            .zip(dst.as_chunks_mut::<N>().0);
        for (source, out) in pixels {
            let le = self.value(source[r], source[g], source[b]).to_le_bytes();
            if self.big_endian {
                for (index, byte) in out.iter_mut().enumerate() {
                    *byte = le[N - 1 - index];
                }
            } else {
                out.copy_from_slice(&le[..N]);
            }
        }
    }
}

/// A rectangle's pixels in the negotiated format, row-major - the same
/// layout the Raw decoder produces.
#[derive(Debug)]
pub struct PixelBuffer {
    codec: PixelCodec,
    width: usize,
    height: usize,
    data: Vec<u8>,
}

impl PixelBuffer {
    /// Allocates a zeroed `width * height` buffer, refusing sizes beyond
    /// [`MAX_RECT_BYTES`].
    pub fn new(codec: PixelCodec, width: u16, height: u16) -> Result<Self, RfbError> {
        let (width, height) = (usize::from(width), usize::from(height));
        let len = width
            .checked_mul(height)
            .and_then(|pixels| pixels.checked_mul(codec.bytes_per_pixel()))
            .filter(|len| *len <= MAX_RECT_BYTES)
            .ok_or_else(|| malformed("rectangle is too large to decode"))?;
        Ok(Self {
            codec,
            width,
            height,
            data: vec![0; len],
        })
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn height(&self) -> usize {
        self.height
    }

    fn offset(&self, x: usize, y: usize) -> usize {
        (y * self.width + x) * self.codec.bytes_per_pixel()
    }

    /// Writes one pixel; out-of-bounds coordinates are ignored.
    pub fn put(&mut self, x: usize, y: usize, pixel: &Pixel) {
        if x < self.width && y < self.height {
            let bytes = self.codec.bytes_per_pixel();
            let at = self.offset(x, y);
            self.data[at..at + bytes].copy_from_slice(&pixel[..bytes]);
        }
    }

    /// Fills `count` pixels of row `y` starting at column `x`, clamped to the buffer.
    pub fn fill_span(&mut self, x: usize, y: usize, count: usize, pixel: &Pixel) {
        let bytes = self.codec.bytes_per_pixel();
        let span = self.row_mut(x, y, count);
        let [a, b, c, d] = *pixel;
        match bytes {
            4 => span.as_chunks_mut::<4>().0.fill([a, b, c, d]),
            2 => span.as_chunks_mut::<2>().0.fill([a, b]),
            _ => span.fill(a),
        }
    }

    /// The bytes of `count` pixels of row `y` starting at column `x`, clamped to the buffer
    /// (empty when the position is outside it).
    pub fn row_mut(&mut self, x: usize, y: usize, count: usize) -> &mut [u8] {
        if x >= self.width || y >= self.height {
            return &mut [];
        }
        let bytes = self.codec.bytes_per_pixel();
        let count = count.min(self.width - x);
        let at = self.offset(x, y);
        &mut self.data[at..at + count * bytes]
    }

    /// All pixel bytes, row-major.
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Fills a rectangle, clamped to the buffer.
    pub fn fill_rect(&mut self, x: usize, y: usize, width: usize, height: usize, pixel: &Pixel) {
        let x_end = x.saturating_add(width).min(self.width);
        let y_end = y.saturating_add(height).min(self.height);
        if x >= x_end || y >= y_end {
            return;
        }
        // Fill the first row pixel by pixel, then replicate it with plain copies.
        let bytes = self.codec.bytes_per_pixel();
        let row_len = (x_end - x) * bytes;
        let first = self.offset(x, y);
        for chunk in self.data[first..first + row_len].chunks_exact_mut(bytes) {
            chunk.copy_from_slice(&pixel[..bytes]);
        }
        for row in y + 1..y_end {
            let at = self.offset(x, row);
            self.data.copy_within(first..first + row_len, at);
        }
    }

    /// Copies `pixels` (already in the negotiated format) into the row `y`
    /// starting at column `x`, clamped to the buffer.
    pub fn write_row(&mut self, x: usize, y: usize, pixels: &[u8]) {
        let bytes = self.codec.bytes_per_pixel();
        if y >= self.height || x >= self.width {
            return;
        }
        let count = (pixels.len() / bytes).min(self.width - x);
        let at = self.offset(x, y);
        self.data[at..at + count * bytes].copy_from_slice(&pixels[..count * bytes]);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }
}

/// A forward-only cursor over an in-memory payload.
pub struct ByteCursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> ByteCursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], RfbError> {
        let end = self
            .position
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| malformed("payload ended before the rectangle was complete"))?;
        let slice = &self.data[self.position..end];
        self.position = end;
        Ok(slice)
    }

    pub fn u8(&mut self) -> Result<u8, RfbError> {
        Ok(self.take(1)?[0])
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.position
    }
}

/// A persistent zlib inflate stream (ZRLE uses one per connection, Tight
/// uses four), fed one sync-flushed segment per rectangle.
pub struct ZlibStream {
    inner: Decompress,
}

impl Default for ZlibStream {
    fn default() -> Self {
        Self::new()
    }
}

impl ZlibStream {
    pub fn new() -> Self {
        Self {
            inner: Decompress::new(true),
        }
    }

    /// Discards all stream state, as Tight's reset flags require.
    pub fn reset(&mut self) {
        self.inner.reset(true);
    }

    /// Inflates one segment, failing if it would expand beyond `max_out`.
    /// A failed stream is reset so its corrupt state is never reused.
    pub fn inflate(&mut self, input: &[u8], max_out: usize) -> Result<Vec<u8>, RfbError> {
        let mut out = Vec::new();
        self.inflate_into(input, max_out, &mut out)?;
        Ok(out)
    }

    /// [`Self::inflate`] into a caller-owned buffer so one allocation serves every
    /// rectangle: `out` is cleared first, so nothing from an earlier rectangle survives,
    /// and holds exactly the inflated bytes on success.
    pub fn inflate_into(
        &mut self,
        input: &[u8],
        max_out: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), RfbError> {
        out.clear();
        let result = self.inflate_inner(input, max_out, out);
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn inflate_inner(
        &mut self,
        input: &[u8],
        max_out: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), RfbError> {
        const CHUNK: usize = 64 * 1024;
        out.reserve(max_out.min(CHUNK));
        let mut consumed = 0usize;
        loop {
            if out.capacity() == out.len() {
                out.reserve(CHUNK);
            }
            let (in_before, out_before) = (self.inner.total_in(), self.inner.total_out());
            let status = self
                .inner
                .decompress_vec(&input[consumed..], out, FlushDecompress::Sync)
                .map_err(|error| malformed(format!("zlib stream error: {error}")))?;
            let read = (self.inner.total_in() - in_before) as usize;
            let written = (self.inner.total_out() - out_before) as usize;
            consumed += read;
            if out.len() > max_out {
                return Err(malformed("zlib payload inflates beyond the allowed size"));
            }
            if status == Status::StreamEnd {
                return Ok(());
            }
            if consumed >= input.len() && out.capacity() > out.len() {
                return Ok(());
            }
            if read == 0 && written == 0 {
                return Err(malformed("zlib stream made no progress"));
            }
        }
    }
}

/// Reads exactly `len` bytes, growing the buffer as bytes arrive so a
/// hostile length prefix cannot force a large up-front allocation.
pub async fn read_bounded<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    len: usize,
    cap: usize,
) -> Result<Vec<u8>, RfbError> {
    let mut buffer = Vec::new();
    read_bounded_into(reader, len, cap, &mut buffer).await?;
    Ok(buffer)
}

/// [`read_bounded`] into a caller-owned buffer that is cleared first, so a decoder reuses
/// one allocation across rectangles and never sees bytes of an earlier one.
pub async fn read_bounded_into<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    len: usize,
    cap: usize,
    buffer: &mut Vec<u8>,
) -> Result<(), RfbError> {
    buffer.clear();
    if len > cap {
        return Err(malformed(format!(
            "payload length {len} exceeds the {cap}-byte cap"
        )));
    }
    let read = (&mut *reader).take(len as u64).read_to_end(buffer).await?;
    if read != len {
        return Err(RfbError::Io(std::io::ErrorKind::UnexpectedEof.into()));
    }
    Ok(())
}

/// Largest capacity a decoder keeps in a reusable scratch buffer between rectangles.
const SCRATCH_KEEP: usize = 16 * 1024 * 1024;

/// Drops a scratch buffer that one oversized rectangle grew past [`SCRATCH_KEEP`], so a
/// reused buffer never pins a large allocation for the rest of the session.
pub fn trim_scratch(buffer: &mut Vec<u8>) {
    if buffer.capacity() > SCRATCH_KEEP {
        *buffer = Vec::new();
    }
}

/// Reads a Tight "compact length" (1 to 3 bytes, 7 bits each, low bits
/// first; the third byte contributes all 8 bits).
pub async fn read_compact_length<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<usize, RfbError> {
    let first = reader.read_u8().await?;
    let mut len = usize::from(first & 0x7F);
    if first & 0x80 != 0 {
        let second = reader.read_u8().await?;
        len |= usize::from(second & 0x7F) << 7;
        if second & 0x80 != 0 {
            len |= usize::from(reader.read_u8().await?) << 14;
        }
    }
    Ok(len)
}

/// Runs a decode future that reads from an in-memory slice to completion.
/// A slice reader never returns `Pending`, so one poll suffices; anything
/// else is reported as an error rather than hanging.
pub fn complete_on_slice<F: Future>(future: F) -> Result<F::Output, RfbError> {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err(malformed("decoder waited for data beyond the given slice")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codec_bgrx() -> PixelCodec {
        PixelCodec::new(&PixelFormat::rgb_888()).unwrap()
    }

    #[test]
    fn rgb_888_little_endian_packs_and_unpacks() {
        let codec = codec_bgrx();
        let pixel = codec.pack_rgb(0x11, 0x22, 0x33).unwrap();
        assert_eq!(pixel, [0x33, 0x22, 0x11, 0x00]);
        assert_eq!(codec.unpack_rgb(&pixel).unwrap(), (0x11, 0x22, 0x33));
    }

    #[test]
    fn cpixel_drops_the_unused_byte_for_little_and_big_endian() {
        let little = codec_bgrx();
        assert_eq!(little.cpixel_len(), 3);
        assert_eq!(
            little.expand_cpixel(&[0x33, 0x22, 0x11]).unwrap(),
            [0x33, 0x22, 0x11, 0]
        );

        let mut format = PixelFormat::rgb_888();
        format.big_endian = true;
        let big = PixelCodec::new(&format).unwrap();
        assert_eq!(big.cpixel_len(), 3);
        // Big-endian 0x00RRGGBB is sent as 00 RR GG BB; the CPIXEL drops the 00.
        assert_eq!(
            big.expand_cpixel(&[0x11, 0x22, 0x33]).unwrap(),
            [0, 0x11, 0x22, 0x33]
        );
    }

    #[test]
    fn a_format_using_the_high_byte_uses_the_most_significant_three_bytes() {
        let mut format = PixelFormat::rgb_888();
        format.red_shift = 24;
        format.green_shift = 16;
        format.blue_shift = 8;
        let codec = PixelCodec::new(&format).unwrap();
        assert_eq!(codec.cpixel_len(), 3);
        // Little-endian: bytes are [unused, b, g, r]; the CPIXEL drops byte 0.
        assert_eq!(
            codec.expand_cpixel(&[0x33, 0x22, 0x11]).unwrap(),
            [0, 0x33, 0x22, 0x11]
        );
    }

    #[test]
    fn sixteen_bit_pixels_keep_their_full_width() {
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
        let codec = PixelCodec::new(&format).unwrap();
        assert_eq!(codec.cpixel_len(), 2);
        assert_eq!(codec.tpixel_len(), 2);
        let pixel = codec.pack_rgb(255, 0, 255).unwrap();
        assert_eq!(u16::from_le_bytes([pixel[0], pixel[1]]), 0xF81F);
    }

    #[test]
    fn unsupported_pixel_widths_are_rejected() {
        let mut format = PixelFormat::rgb_888();
        format.bits_per_pixel = 24;
        assert!(PixelCodec::new(&format).is_err());
    }

    #[test]
    fn extreme_shifts_never_panic() {
        let mut format = PixelFormat::rgb_888();
        format.red_shift = 255;
        format.green_shift = 200;
        let codec = PixelCodec::new(&format).unwrap();
        let _ = codec.cpixel_len();
        let pixel = codec.pack_rgb(1, 2, 3).unwrap();
        let _ = codec.unpack_rgb(&pixel[..4]);
    }

    #[test]
    fn pixel_buffer_clamps_out_of_range_writes() {
        let mut buffer = PixelBuffer::new(codec_bgrx(), 2, 2).unwrap();
        buffer.fill_rect(1, 1, 10, 10, &[9, 9, 9, 9]);
        buffer.put(50, 50, &[1, 1, 1, 1]);
        buffer.write_row(1, 0, &[7; 40]);
        let bytes = buffer.into_bytes();
        assert_eq!(bytes.len(), 16);
        assert_eq!(&bytes[12..16], &[9, 9, 9, 9]);
    }

    #[test]
    fn oversized_rectangles_are_refused() {
        assert!(PixelBuffer::new(codec_bgrx(), u16::MAX, u16::MAX).is_err());
    }

    #[test]
    fn byte_cursor_fails_closed_past_the_end() {
        let mut cursor = ByteCursor::new(&[1, 2, 3]);
        assert_eq!(cursor.take(2).unwrap(), &[1, 2]);
        assert!(cursor.take(2).is_err());
        assert_eq!(cursor.u8().unwrap(), 3);
        assert!(cursor.u8().is_err());
    }

    #[test]
    fn zlib_stream_inflates_sync_flushed_segments_in_order_and_enforces_the_cap() {
        use flate2::{Compress, Compression, FlushCompress};
        let mut compressor = Compress::new(Compression::default(), true);
        let mut segment = |data: &[u8]| {
            let mut out = Vec::with_capacity(256);
            compressor
                .compress_vec(data, &mut out, FlushCompress::Sync)
                .unwrap();
            out
        };
        let first = segment(b"hello hello hello hello");
        let second = segment(b"hello world");

        let mut stream = ZlibStream::new();
        assert_eq!(
            stream.inflate(&first, 1024).unwrap(),
            b"hello hello hello hello"
        );
        assert_eq!(stream.inflate(&second, 1024).unwrap(), b"hello world");
        assert!(ZlibStream::new().inflate(&first, 4).is_err());
        assert!(ZlibStream::new().inflate(&[0xFF, 0xFF, 0xFF], 64).is_err());
    }

    fn sample_formats() -> Vec<PixelFormat> {
        let mut big_endian = PixelFormat::rgb_888();
        big_endian.big_endian = true;
        let mut high_byte = PixelFormat::rgb_888();
        high_byte.red_shift = 24;
        high_byte.green_shift = 16;
        high_byte.blue_shift = 8;
        let mut huge_shift = PixelFormat::rgb_888();
        huge_shift.green_shift = 255;
        huge_shift.blue_shift = 64;
        let mut narrow_red = PixelFormat::rgb_888();
        narrow_red.red_max = 127;
        let mut depth_32 = PixelFormat::rgb_888();
        depth_32.depth = 32;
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
        vec![
            PixelFormat::rgb_888(),
            big_endian,
            high_byte,
            huge_shift,
            narrow_red,
            depth_32,
            rgb565,
            bgr233,
        ]
    }

    #[test]
    fn rgb_packer_matches_pack_rgb_for_every_sample_in_every_format() {
        for format in sample_formats() {
            let codec = PixelCodec::new(&format).unwrap();
            let packer = codec.rgb_packer().unwrap();
            let bytes = codec.bytes_per_pixel();
            let mut source = Vec::new();
            let mut expected = Vec::new();
            for r in (0..=255u8).step_by(15) {
                for g in (0..=255u8).step_by(17) {
                    for b in [0u8, 1, 127, 128, 254, 255] {
                        source.extend_from_slice(&[r, g, b]);
                        expected.extend_from_slice(&codec.pack_rgb(r, g, b).unwrap()[..bytes]);
                    }
                }
            }
            let mut packed = vec![0u8; expected.len()];
            packer.pack_slice(&source, &mut packed);
            assert_eq!(packed, expected, "{format:?}");

            // Strided sources (RGBA, grey) pick the same channels.
            let rgba: Vec<u8> = source
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|[r, g, b]| [*r, *g, *b, 9])
                .collect();
            packed.fill(0);
            packer.pack_strided::<4>(&rgba, [0, 1, 2], &mut packed);
            assert_eq!(packed, expected, "{format:?} RGBA");
            let grey: Vec<u8> = source.iter().step_by(3).copied().collect();
            let grey_expected: Vec<u8> = grey
                .iter()
                .flat_map(|g| codec.pack_rgb(*g, *g, *g).unwrap()[..bytes].to_vec())
                .collect();
            let mut grey_packed = vec![0u8; grey_expected.len()];
            packer.pack_strided::<1>(&grey, [0, 0, 0], &mut grey_packed);
            assert_eq!(grey_packed, grey_expected, "{format:?} grey");
        }
        let mut colour_map = PixelFormat::rgb_888();
        colour_map.true_colour = false;
        assert!(PixelCodec::new(&colour_map).unwrap().rgb_packer().is_err());
    }

    #[test]
    fn expand_cpixels_matches_expand_cpixel_one_at_a_time() {
        for format in sample_formats() {
            let codec = PixelCodec::new(&format).unwrap();
            let (cpixel, bytes) = (codec.cpixel_len(), codec.bytes_per_pixel());
            let source: Vec<u8> = (0..cpixel * 11).map(|i| (i * 37 + 5) as u8).collect();
            let expected: Vec<u8> = source
                .chunks_exact(cpixel)
                .flat_map(|chunk| codec.expand_cpixel(chunk).unwrap()[..bytes].to_vec())
                .collect();
            let mut expanded = vec![0u8; expected.len()];
            codec.expand_cpixels(&source, &mut expanded);
            assert_eq!(expanded, expected, "{format:?}");
        }
    }

    #[test]
    fn fill_span_and_row_mut_clamp_to_the_buffer() {
        let mut buffer = PixelBuffer::new(codec_bgrx(), 3, 2).unwrap();
        buffer.fill_span(1, 0, 10, &[1, 2, 3, 4]);
        buffer.fill_span(0, 5, 2, &[9, 9, 9, 9]);
        buffer.fill_span(7, 0, 2, &[9, 9, 9, 9]);
        assert!(buffer.row_mut(3, 0, 1).is_empty());
        assert_eq!(buffer.row_mut(2, 1, 5).len(), 4);
        let bytes = buffer.into_bytes();
        assert_eq!(&bytes[..12], &[0, 0, 0, 0, 1, 2, 3, 4, 1, 2, 3, 4]);
        assert!(bytes[12..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn inflate_into_clears_the_buffer_and_keeps_the_cap() {
        use flate2::{Compress, Compression, FlushCompress};
        let mut compressor = Compress::new(Compression::default(), true);
        let mut segment = |data: &[u8]| {
            let mut out = Vec::with_capacity(256);
            compressor
                .compress_vec(data, &mut out, FlushCompress::Sync)
                .unwrap();
            out
        };
        let first = segment(&[7u8; 5000]);
        let second = segment(b"short");
        let third = segment(&[1u8; 5000]);

        let mut stream = ZlibStream::new();
        let mut out = Vec::new();
        stream.inflate_into(&first, 8192, &mut out).unwrap();
        assert_eq!(out, [7u8; 5000]);
        stream.inflate_into(&second, 8192, &mut out).unwrap();
        assert_eq!(out, b"short");
        assert!(stream.inflate_into(&third, 100, &mut out).is_err());
    }

    #[tokio::test]
    async fn read_bounded_into_clears_the_buffer_and_refuses_oversized_lengths() {
        let mut buffer = vec![1, 2, 3, 4, 5];
        let mut data: &[u8] = &[9, 8];
        read_bounded_into(&mut data, 2, 4, &mut buffer)
            .await
            .unwrap();
        assert_eq!(buffer, [9, 8]);
        let mut data: &[u8] = &[9, 8];
        assert!(
            read_bounded_into(&mut data, 5, 4, &mut buffer)
                .await
                .is_err()
        );
        assert!(buffer.is_empty());
    }

    #[test]
    fn trim_scratch_drops_only_oversized_buffers() {
        let mut small = Vec::with_capacity(1024);
        small.push(1u8);
        trim_scratch(&mut small);
        assert_eq!(small.capacity(), 1024);
        let mut large: Vec<u8> = Vec::with_capacity(SCRATCH_KEEP + 1);
        large.push(1);
        trim_scratch(&mut large);
        assert_eq!(large.capacity(), 0);
    }

    #[tokio::test]
    async fn compact_length_decodes_one_to_three_byte_forms() {
        let mut one: &[u8] = &[0x7F];
        assert_eq!(read_compact_length(&mut one).await.unwrap(), 127);
        let mut two: &[u8] = &[0x80, 0x01];
        assert_eq!(read_compact_length(&mut two).await.unwrap(), 128);
        let mut three: &[u8] = &[0xFF, 0xFF, 0xFF];
        assert_eq!(
            read_compact_length(&mut three).await.unwrap(),
            127 | (127 << 7) | (255 << 14)
        );
        let mut short: &[u8] = &[0x80];
        assert!(read_compact_length(&mut short).await.is_err());
    }

    #[tokio::test]
    async fn read_bounded_rejects_short_streams_and_oversized_lengths() {
        let mut data: &[u8] = &[1, 2, 3];
        assert!(read_bounded(&mut data, 4, 100).await.is_err());
        let mut data: &[u8] = &[1, 2, 3];
        assert!(read_bounded(&mut data, 3, 2).await.is_err());
        let mut data: &[u8] = &[1, 2, 3];
        assert_eq!(read_bounded(&mut data, 3, 3).await.unwrap(), [1, 2, 3]);
    }
}
