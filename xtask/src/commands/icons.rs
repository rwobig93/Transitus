//! `xtask icons`: builds `packaging/icons/transitus.ico` from the one source PNG.
//!
//! The `.ico` is committed so a normal build never depends on this command; `--check` (and the
//! `committed_icon_is_current` test, which `xtask ci` runs) fails when the committed file no
//! longer matches what this command produces. Output is deterministic: sizes are resampled with
//! exact integer arithmetic and the PNG encoder writes no timestamps.

use super::{XtaskCommand, workspace_root};
use anyhow::{Context, Result, bail, ensure};
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

/// Entry sizes of the generated icon, in pixels (Explorer, taskbar, shortcuts, high DPI).
const SIZES: [u32; 7] = [16, 24, 32, 48, 64, 128, 256];

/// The icon art, relative to the workspace root.
const SOURCE: &str = "packaging/appimage/transitus.png";

/// The generated icon, relative to the workspace root.
const OUTPUT: &str = "packaging/icons/transitus.ico";

/// A square 8-bit RGBA image.
struct Raster {
    size: u32,
    rgba: Vec<u8>,
}

impl Raster {
    /// Decodes an 8-bit RGB or RGBA PNG; the image must be square.
    fn from_png(bytes: &[u8]) -> Result<Self> {
        let mut decoder = png::Decoder::new(Cursor::new(bytes));
        decoder.set_transformations(png::Transformations::EXPAND);
        let mut reader = decoder
            .read_info()
            .context("failed to read the PNG header")?;
        let mut buffer = vec![0; reader.output_buffer_size().context("PNG too large")?];
        let frame = reader
            .next_frame(&mut buffer)
            .context("failed to decode the PNG")?;
        ensure!(
            frame.width == frame.height,
            "icon source must be square, got {}x{}",
            frame.width,
            frame.height
        );
        ensure!(
            frame.bit_depth == png::BitDepth::Eight,
            "icon source must be 8 bits per channel"
        );
        buffer.truncate(frame.buffer_size());
        let rgba = match frame.color_type {
            png::ColorType::Rgba => buffer,
            png::ColorType::Rgb => buffer
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|pixel| [pixel[0], pixel[1], pixel[2], 255])
                .collect(),
            other => bail!("icon source must be RGB or RGBA, got {other:?}"),
        };
        Ok(Self {
            size: frame.width,
            rgba,
        })
    }

    /// Area-average (box) filter: every destination pixel is the coverage-weighted mean of the
    /// source pixels it spans. Computed in integers, so the result is identical on every host.
    /// Applied per axis, horizontal then vertical, each rounding to nearest.
    fn resized(&self, size: u32) -> Self {
        let wide = Self::average_axis(&self.rgba, self.size, self.size, size, true);
        let rgba = Self::average_axis(&wide, size, self.size, size, false);
        Self { size, rgba }
    }

    /// One pass over `data` (`width` x `height` pixels) that reduces one axis to `to` pixels.
    fn average_axis(data: &[u8], width: u32, height: u32, to: u32, horizontal: bool) -> Vec<u8> {
        let (width, height, to) = (u64::from(width), u64::from(height), u64::from(to));
        let from = if horizontal { width } else { height };
        let (out_width, out_height) = if horizontal {
            (to, height)
        } else {
            (width, to)
        };
        let mut out = Vec::with_capacity((out_width * out_height * 4) as usize);
        for y in 0..out_height {
            for x in 0..out_width {
                let dest = if horizontal { x } else { y };
                // Source pixel i spans [i*to, (i+1)*to) and destination pixel d spans
                // [d*from, (d+1)*from) on a common axis, so each overlap is an integer and the
                // overlaps of one destination pixel sum to `from`.
                let (start, end) = (dest * from, (dest + 1) * from);
                let mut sums = [0u64; 4];
                for i in start / to..end.div_ceil(to) {
                    let overlap = ((i + 1) * to).min(end) - (i * to).max(start);
                    let (sx, sy) = if horizontal { (i, y) } else { (x, i) };
                    let at = ((sy * width + sx) * 4) as usize;
                    for (sum, value) in sums.iter_mut().zip(&data[at..at + 4]) {
                        *sum += overlap * u64::from(*value);
                    }
                }
                out.extend(sums.map(|sum| ((sum + from / 2) / from) as u8));
            }
        }
        out
    }

    fn to_png(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut encoder = png::Encoder::new(&mut out, self.size, self.size);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        // fdeflate is fixed code; the Balanced and High levels go through flate2, whose backend
        // other crates in the workspace may switch, changing the bytes.
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .context("failed to write the PNG header")?;
        writer
            .write_image_data(&self.rgba)
            .context("failed to encode the PNG")?;
        writer.finish().context("failed to finish the PNG")?;
        Ok(out)
    }
}

/// Builds a Windows `.ico` container whose entries are PNG images (valid since Vista).
struct IcoFile;

impl IcoFile {
    const HEADER_LEN: usize = 6;
    const ENTRY_LEN: usize = 16;

    fn build(source: &Raster, sizes: &[u32]) -> Result<Vec<u8>> {
        let images = sizes
            .iter()
            .map(|&size| source.resized(size).to_png())
            .collect::<Result<Vec<_>>>()?;
        let mut out = Vec::new();
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
        let mut offset = Self::HEADER_LEN + Self::ENTRY_LEN * sizes.len();
        for (&size, image) in sizes.iter().zip(&images) {
            // A stored 0 means 256.
            let byte = if size >= 256 { 0 } else { size as u8 };
            out.extend_from_slice(&[byte, byte, 0, 0]);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&32u16.to_le_bytes());
            out.extend_from_slice(&(image.len() as u32).to_le_bytes());
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += image.len();
        }
        for image in &images {
            out.extend_from_slice(image);
        }
        Ok(out)
    }
}

/// Regenerates the icon, or with `check` verifies the committed one is current.
pub struct IconsCommand {
    pub check: bool,
}

impl IconsCommand {
    fn render() -> Result<Vec<u8>> {
        let path = workspace_root().join(SOURCE);
        let bytes =
            fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
        IcoFile::build(&Raster::from_png(&bytes)?, &SIZES)
    }

    fn output() -> PathBuf {
        workspace_root().join(OUTPUT)
    }
}

impl XtaskCommand for IconsCommand {
    fn name(&self) -> &'static str {
        "icons"
    }

    fn run(&self) -> Result<()> {
        let expected = Self::render()?;
        let output = Self::output();
        if self.check {
            let committed = fs::read(&output)
                .with_context(|| format!("failed to read {}", output.display()))?;
            ensure!(
                committed == expected,
                "{OUTPUT} is out of date; run `cargo xtask icons`"
            );
            println!("{OUTPUT} is current");
            return Ok(());
        }
        fs::create_dir_all(output.parent().expect("the icon path has a parent"))?;
        fs::write(&output, &expected)
            .with_context(|| format!("failed to write {}", output.display()))?;
        println!("wrote {OUTPUT} ({} bytes)", expected.len());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads (width, height, png offset, png length) of every directory entry.
    fn entries(ico: &[u8]) -> Vec<(u32, u32, usize, usize)> {
        assert_eq!(&ico[..4], &[0, 0, 1, 0], "reserved 0, type 1 (icon)");
        let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
        (0..count)
            .map(|n| {
                let at = IcoFile::HEADER_LEN + n * IcoFile::ENTRY_LEN;
                let dimension = |b: u8| if b == 0 { 256 } else { u32::from(b) };
                let length = u32::from_le_bytes(ico[at + 8..at + 12].try_into().unwrap());
                let offset = u32::from_le_bytes(ico[at + 12..at + 16].try_into().unwrap());
                (
                    dimension(ico[at]),
                    dimension(ico[at + 1]),
                    offset as usize,
                    length as usize,
                )
            })
            .collect()
    }

    fn solid(size: u32, pixel: [u8; 4]) -> Raster {
        Raster {
            size,
            rgba: pixel.repeat((size * size) as usize),
        }
    }

    #[test]
    fn committed_icon_holds_the_seven_sizes_as_png_entries() {
        let ico = fs::read(IconsCommand::output()).unwrap();
        let found = entries(&ico);
        let sizes: Vec<u32> = found.iter().map(|entry| entry.0).collect();
        assert_eq!(sizes, SIZES);
        for (width, height, offset, length) in found {
            let png = &ico[offset..offset + length];
            assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
            let decoded = Raster::from_png(png).unwrap();
            assert_eq!((decoded.size, decoded.size), (width, height));
        }
    }

    #[test]
    fn committed_icon_is_current() {
        let committed = fs::read(IconsCommand::output()).unwrap();
        assert!(
            committed == IconsCommand::render().unwrap(),
            "{OUTPUT} is out of date; run `cargo xtask icons`"
        );
    }

    #[test]
    fn resizing_to_the_same_size_is_the_identity() {
        let source = Raster {
            size: 4,
            rgba: (0..64).collect(),
        };
        assert_eq!(source.resized(4).rgba, source.rgba);
    }

    #[test]
    fn a_solid_image_stays_solid_at_every_size() {
        let source = solid(256, [10, 200, 30, 255]);
        for size in SIZES {
            assert_eq!(
                source.resized(size).rgba,
                solid(size, [10, 200, 30, 255]).rgba
            );
        }
    }

    #[test]
    fn downscaling_averages_the_covered_pixels() {
        let two = Raster {
            size: 2,
            rgba: [
                [0, 0, 0, 255],
                [100, 0, 0, 255],
                [100, 0, 0, 255],
                [200, 0, 0, 255],
            ]
            .concat(),
        };
        assert_eq!(two.resized(1).rgba, [100, 0, 0, 255]);

        // 3 -> 2: the top-left output pixel weights the middle source row and column by 1/3,
        // so a lone middle pixel of 90 contributes 90 * 1/3 * 1/3 = 10.
        let mut three = solid(3, [0, 0, 0, 255]);
        three.rgba[16..20].copy_from_slice(&[90, 0, 0, 255]);
        assert_eq!(&three.resized(2).rgba[..4], &[10, 0, 0, 255]);
    }
}
