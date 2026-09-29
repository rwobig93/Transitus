//! Input framing shared by the `rfb_hextile`, `rfb_zrle` and `rfb_tight`
//! fuzz targets (`fuzz/fuzz_targets/`) and the tests that seed their
//! corpora, so the targets stay a few lines each.
//!
//! A fuzz input is three header bytes followed by the encoded payload:
//! a pixel-format selector, `width - 1` and `height - 1` (rectangles up
//! to 256x256, which keeps each run cheap while still spanning several
//! Hextile/ZRLE tiles).

use crate::pixel_format::PixelFormat;

/// A parsed fuzz input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzInput<'a> {
    pub pixel_format: PixelFormat,
    pub width: u16,
    pub height: u16,
    pub payload: &'a [u8],
}

impl<'a> FuzzInput<'a> {
    pub const HEADER_LEN: usize = 3;

    /// The pixel formats the selector byte chooses between.
    pub fn pixel_formats() -> [PixelFormat; 5] {
        let mut big_endian = PixelFormat::rgb_888();
        big_endian.big_endian = true;
        let mut high_bytes = PixelFormat::rgb_888();
        high_bytes.red_shift = 24;
        high_bytes.green_shift = 16;
        high_bytes.blue_shift = 8;
        [
            PixelFormat::rgb_888(),
            big_endian,
            PixelFormat {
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
            },
            PixelFormat {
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
            },
            high_bytes,
        ]
    }

    /// Splits a raw fuzz input; `None` when it is too short to hold the
    /// header.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (header, payload) = data.split_at_checked(Self::HEADER_LEN)?;
        let formats = Self::pixel_formats();
        Some(Self {
            pixel_format: formats[usize::from(header[0]) % formats.len()],
            width: u16::from(header[1]) + 1,
            height: u16::from(header[2]) + 1,
            payload,
        })
    }

    /// Builds a fuzz input (used to write seed corpus files).
    pub fn encode(format_index: u8, width: u16, height: u16, payload: &[u8]) -> Vec<u8> {
        let mut input = vec![
            format_index,
            (width.max(1) - 1).min(255) as u8,
            (height.max(1) - 1).min(255) as u8,
        ];
        input.extend_from_slice(payload);
        input
    }
}

/// Writes one seed file under `fuzz/corpus/<target>/`. Used by the
/// `#[ignore]`d `write_fuzz_seeds` tests next to each decoder; regenerate
/// with `cargo test -p transitus-rfb -- --ignored write_fuzz_seeds`.
#[cfg(test)]
pub(crate) fn write_seed(target: &str, name: &str, input: &[u8]) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(name), input).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trips_encode_and_rejects_short_input() {
        let input = FuzzInput::encode(2, 40, 17, &[9, 8, 7]);
        let parsed = FuzzInput::parse(&input).unwrap();
        assert_eq!(parsed.pixel_format.bits_per_pixel, 16);
        assert_eq!((parsed.width, parsed.height), (40, 17));
        assert_eq!(parsed.payload, [9, 8, 7]);
        assert!(FuzzInput::parse(&[1, 2]).is_none());
    }

    #[test]
    fn every_selector_value_maps_to_a_format() {
        for selector in 0..=255u8 {
            assert!(FuzzInput::parse(&[selector, 0, 0]).is_some());
        }
    }
}
