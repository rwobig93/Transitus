//! The H.264 decoder the graphics pipeline paints AVC420 and AVC444 frames with: `rust_h264`, a
//! decoder written in Rust. It hands the pipeline the 4:2:0 planes of each picture, which
//! `ironrdp-egfx` converts with the colour transform MS-RDPEGFX specifies and, for AVC444, first
//! combines in pairs.

use std::panic::{AssertUnwindSafe, catch_unwind};

use ironrdp_egfx::decode::{DecodedFrame, DecoderError, DecoderResult, H264Decoder, Yuv420Frame};
use ironrdp_egfx::pdu::is_avc_format;
use rust_h264::decoder::{ChromaFormat, Decoder, Frame};
use rust_h264::nal::{NalUnit, NalUnitType, parse_annex_b, parse_avcc, parse_sps_info};

/// The planes of one decoded 4:2:0 picture, rows `stride` bytes apart.
pub(crate) struct Planes<'a> {
    pub width: usize,
    pub height: usize,
    pub y: &'a [u8],
    pub y_stride: usize,
    pub u: &'a [u8],
    pub v: &'a [u8],
    pub chroma_stride: usize,
}

impl Planes<'_> {
    /// The picture as an owned 4:2:0 frame, as the pipeline takes it for AVC420 and AVC444.
    pub(crate) fn to_yuv420(&self) -> DecoderResult<Yuv420Frame> {
        let (Ok(width), Ok(height)) = (u16::try_from(self.width), u16::try_from(self.height))
        else {
            return Err(DecoderError::msg("picture larger than 65535 pixels"));
        };
        Yuv420Frame::new(
            width,
            height,
            self.y.to_vec(),
            self.y_stride,
            self.u.to_vec(),
            self.v.to_vec(),
            self.chroma_stride,
        )
    }

    /// The picture in RGBA, through the full-range BT.709 transform of MS-RDPEGFX 3.3.8.3.1
    /// that `ironrdp-egfx` implements.
    pub(crate) fn to_rgba(&self) -> DecoderResult<DecodedFrame> {
        Ok(self.to_yuv420()?.to_rgba())
    }

    /// The planes of `frame`, which `rust_h264` returns without row padding. Only 8-bit 4:2:0
    /// pictures (and monochrome ones, which it returns as 4:2:0) can be painted.
    fn of(frame: &Frame) -> DecoderResult<Planes<'_>> {
        if frame.bit_depth != 8 || frame.chroma_format != ChromaFormat::Yuv420 {
            return Err(DecoderError::msg(format!(
                "H.264 picture with {} bits and {:?} chroma; only 8-bit 4:2:0 is drawn",
                frame.bit_depth, frame.chroma_format
            )));
        }
        let width = frame.width as usize;
        Ok(Planes {
            width,
            height: frame.height as usize,
            y: &frame.y,
            y_stride: width,
            u: &frame.u,
            v: &frame.v,
            chroma_stride: frame.chroma_width() as usize,
        })
    }
}

/// The stream sizes a decoder accepts, from the largest H.264 level (6.2): a server cannot make
/// it allocate more than a conforming stream at any level would. Checked on every sequence
/// parameter set before the decoder sees it, as `rust_h264` sizes its pictures from it unchecked.
struct StreamLimits;

impl StreamLimits {
    /// MaxFS: macroblocks in one picture.
    const MAX_FRAME_MACROBLOCKS: u64 = 139_264;
    /// MaxDpbMbs: macroblocks across the reference pictures kept.
    const MAX_DPB_MACROBLOCKS: u64 = 696_320;

    fn check(sps: &NalUnit<'_>) -> DecoderResult<()> {
        let info = parse_sps_info(sps).map_err(|err| DecoderError::new("H.264 SPS", err))?;
        if info.bit_depth_luma != 8 || info.bit_depth_chroma != 8 || info.chroma_format > 1 {
            return Err(DecoderError::msg(format!(
                "H.264 stream with {}-bit samples and chroma format {}; only 8-bit 4:2:0 is drawn",
                info.bit_depth_luma, info.chroma_format
            )));
        }
        let macroblocks = u64::from(info.coded_width / 16) * u64::from(info.coded_height / 16);
        let kept = macroblocks * u64::from(info.reference_frames.max(1));
        if macroblocks > Self::MAX_FRAME_MACROBLOCKS || kept > Self::MAX_DPB_MACROBLOCKS {
            return Err(DecoderError::msg(format!(
                "H.264 stream of {}x{} with {} reference pictures is larger than any H.264 level allows",
                info.coded_width, info.coded_height, info.reference_frames
            )));
        }
        Ok(())
    }
}

/// `rust_h264` behind the pipeline's decoder interface. It returns the YUV planes as well, so
/// the pipeline also decodes AVC444 with it. Creating one is cheap: it holds no library and no
/// state beyond the stream it decodes.
pub(crate) struct RustH264Decoder {
    decoder: Decoder,
}

impl RustH264Decoder {
    pub(crate) fn new() -> Self {
        Self {
            decoder: Decoder::new(),
        }
    }

    /// Decodes `data` and passes the planes of its picture to `convert`.
    ///
    /// The server's bytes are untrusted and `rust_h264` is young, so a panic inside it becomes
    /// a decode error (which ends the pipeline; the session reconnects without it) and the
    /// decoder starts over.
    fn decode_planes<T>(
        &mut self,
        data: &[u8],
        convert: impl FnOnce(&Planes<'_>) -> DecoderResult<T>,
    ) -> DecoderResult<T> {
        let decoder = &mut self.decoder;
        let picture = match catch_unwind(AssertUnwindSafe(|| Self::picture(decoder, data))) {
            Ok(picture) => picture?,
            Err(_) => {
                self.decoder = Decoder::new();
                return Err(DecoderError::msg("the H.264 decoder failed on this stream"));
            }
        };
        convert(&Planes::of(&picture)?)
    }

    /// The picture `data` carries. `decode_nal` hands back a picture only once the next one
    /// starts, so the decoder is flushed after the last NAL unit: the pipeline needs the
    /// picture of this update now (AVC444 pairs each call with the view it passed in), and RDP
    /// streams carry no B-frames, so decode order is display order. A flushed picture stays a
    /// reference for the next update.
    fn picture(decoder: &mut Decoder, data: &[u8]) -> DecoderResult<Frame> {
        // MS-RDPEGFX streams are Annex B; some servers send 4-byte length-prefixed NAL units.
        let units = if is_avc_format(data) {
            parse_avcc(data, 4)
        } else {
            parse_annex_b(data)
        };
        let mut finished = None;
        for unit in &units {
            let fed = if unit.nal_unit_type == NalUnitType::Sps {
                StreamLimits::check(unit)
            } else {
                Ok(())
            }
            .and_then(|()| {
                decoder
                    .decode_nal(unit)
                    .map_err(|err| DecoderError::new("H.264 decode failed", err))
            });
            match fed {
                Ok(Some(frame)) => finished = Some(frame),
                Ok(None) => {}
                Err(err) => {
                    // A partly decoded picture must not come back with the next update.
                    decoder.flush();
                    return Err(err);
                }
            }
        }
        decoder
            .flush()
            .or(finished)
            .ok_or_else(|| DecoderError::msg("no H.264 picture in the update"))
    }
}

impl H264Decoder for RustH264Decoder {
    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        self.decode_planes(data, |planes| planes.to_rgba())
    }

    fn decode_yuv420(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        self.decode_planes(data, |planes| planes.to_yuv420())
    }

    fn supports_yuv420(&self) -> bool {
        true
    }

    /// A new stream starts with its own parameter sets; nothing of the old one is kept.
    fn reset(&mut self) {
        self.decoder = Decoder::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(frame: &DecodedFrame, x: usize, y: usize) -> [u8; 4] {
        let at = (y * frame.width() as usize + x) * 4;
        frame.data()[at..at + 4].try_into().expect("a pixel")
    }

    /// A 3x3 picture with padded rows: four chroma samples cover it, each shared by the luma
    /// samples of its 2x2 block (the last column and row by one or two of them).
    #[test]
    fn a_tiny_yuv420_picture_converts_to_the_expected_rgba() {
        #[rustfmt::skip]
        let y = [
            0, 255, 128, 9,
            128, 128, 128, 9,
            76, 76, 255, 9,
        ];
        // Neutral chroma left; full red-difference top right; full blue-difference bottom left.
        #[rustfmt::skip]
        let u = [
            128, 128, 9,
            255, 128, 9,
        ];
        #[rustfmt::skip]
        let v = [
            128, 255, 9,
            128, 128, 9,
        ];
        let frame = Planes {
            width: 3,
            height: 3,
            y: &y,
            y_stride: 4,
            u: &u,
            v: &v,
            chroma_stride: 3,
        }
        .to_rgba()
        .expect("converted");

        assert_eq!((frame.width(), frame.height()), (3, 3));
        assert_eq!(frame.data().len(), 3 * 3 * 4);
        // Neutral chroma is grey at the luma value.
        assert_eq!(pixel(&frame, 0, 0), [0, 0, 0, 255]);
        assert_eq!(pixel(&frame, 1, 0), [255, 255, 255, 255]);
        assert_eq!(pixel(&frame, 0, 1), [128, 128, 128, 255]);
        assert_eq!(pixel(&frame, 1, 1), [128, 128, 128, 255]);
        // Y 128, V 255: R = 128 + 1.574 * 127 clamps, G = 128 - 0.468 * 127, B = 128.
        assert_eq!(pixel(&frame, 2, 0), [255, 68, 128, 255]);
        assert_eq!(pixel(&frame, 2, 1), [255, 68, 128, 255]);
        // Y 76, U 255: R = 76, G = 76 - 0.187 * 127, B = 76 + 1.856 * 127 clamps.
        assert_eq!(pixel(&frame, 0, 2), [76, 52, 255, 255]);
        assert_eq!(pixel(&frame, 1, 2), [76, 52, 255, 255]);
        // The last block is neutral again.
        assert_eq!(pixel(&frame, 2, 2), [255, 255, 255, 255]);
    }

    /// The frame the pipeline gets for AVC420 and AVC444 carries the decoded planes row for row
    /// and paints the same as the RGBA path.
    #[test]
    fn the_yuv420_frame_carries_the_planes_and_paints_like_the_rgba_path() {
        #[rustfmt::skip]
        let y = [
            10, 20, 30, 99,
            40, 50, 60, 99,
            70, 80, 90, 99,
        ];
        let u = [128, 200, 99, 30, 128, 99];
        let v = [255, 128, 99, 128, 0, 99];
        let planes = Planes {
            width: 3,
            height: 3,
            y: &y,
            y_stride: 4,
            u: &u,
            v: &v,
            chroma_stride: 3,
        };

        let frame = planes.to_yuv420().expect("planes");
        assert_eq!((frame.width(), frame.height()), (3, 3));
        assert_eq!(frame.luma_row(1), Some(&[40, 50, 60][..]));
        assert_eq!(frame.luma_row(3), None);
        assert_eq!(frame.u_row(1), Some(&[30, 128][..]));
        assert_eq!(frame.v_row(0), Some(&[255, 128][..]));
        let rgba = planes.to_rgba().expect("rgba");
        assert_eq!(frame.to_rgba().data(), rgba.data());
    }

    #[test]
    fn planes_shorter_than_their_rows_are_an_error_not_a_panic() {
        let short = Planes {
            width: 4,
            height: 4,
            y: &[0; 15],
            y_stride: 4,
            u: &[128; 4],
            v: &[128; 4],
            chroma_stride: 2,
        };
        assert!(short.to_rgba().is_err());
        assert!(short.to_yuv420().is_err());
    }

    const MAIN_CABAC: &[u8] = include_bytes!("../../tests/data/h264/main-cabac.h264");
    const HIGH_8X8: &[u8] = include_bytes!("../../tests/data/h264/high-8x8.h264");
    const HIGH_422: &[u8] = include_bytes!("../../tests/data/h264/high422.h264");

    /// SHA-256 of FFmpeg's decode of each picture of `MAIN_CABAC` (Y, U and V planes in turn).
    const MAIN_CABAC_PICTURES: [&str; 3] = [
        "ee796496ed554486451f8a1083ed73bd43fdaee6b3b80b10ae2da000d97f03e3",
        "6719e318138af3c7967918b907b54e60edaed6b65d6d9e8f97cb713881f24cf1",
        "c75de31f248511d5be1b8f2635b003d8e96b1ffc08dcbb5500448e93ee2368f9",
    ];
    /// The same for the one picture of `HIGH_8X8`.
    const HIGH_8X8_PICTURE: &str =
        "d8b4c07216607e0bd94514de13b8e326e5451a523fad97f2732b57275f60b3b0";

    /// The access units of a clip, as the server sends one per update: each starts with an
    /// access unit delimiter.
    fn access_units(clip: &[u8]) -> Vec<&[u8]> {
        const DELIMITER: [u8; 5] = [0, 0, 0, 1, 9];
        let starts: Vec<usize> = clip
            .windows(DELIMITER.len())
            .enumerate()
            .filter(|(_, window)| *window == DELIMITER)
            .map(|(at, _)| at)
            .collect();
        let ends = starts.iter().skip(1).copied().chain([clip.len()]);
        starts
            .iter()
            .zip(ends)
            .map(|(&start, end)| &clip[start..end])
            .collect()
    }

    /// The NAL units of an Annex B access unit, each behind a 4-byte length.
    fn length_prefixed(unit: &[u8]) -> Vec<u8> {
        let mut starts = Vec::new();
        let mut at = 0;
        while at + 3 <= unit.len() {
            if unit[at..at + 3] == [0, 0, 1] {
                starts.push(at + 3);
                at += 3;
            } else {
                at += 1;
            }
        }
        let mut out = Vec::new();
        for (index, &start) in starts.iter().enumerate() {
            let mut end = starts.get(index + 1).map_or(unit.len(), |next| next - 3);
            while end > start && unit[end - 1] == 0 {
                end -= 1;
            }
            let length = u32::try_from(end - start).expect("a short unit");
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(&unit[start..end]);
        }
        out
    }

    fn digest(frame: &Yuv420Frame) -> String {
        use sha2::{Digest as _, Sha256};

        let mut hash = Sha256::new();
        let luma = usize::from(frame.height());
        let chroma = luma.div_ceil(2);
        (0..luma).for_each(|row| hash.update(frame.luma_row(row).expect("luma row")));
        (0..chroma).for_each(|row| hash.update(frame.u_row(row).expect("u row")));
        (0..chroma).for_each(|row| hash.update(frame.v_row(row).expect("v row")));
        hash.finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// One update per picture, as RDP sends them: each call returns the picture it was given,
    /// not the one before, and the P pictures predict from the flushed ones (Main profile,
    /// CABAC, cropped from 80x48), matching FFmpeg sample for sample.
    #[test]
    fn each_update_returns_its_own_picture_as_ffmpeg_decodes_it() {
        let units = access_units(MAIN_CABAC);
        assert_eq!(units.len(), 3);
        let mut decoder = RustH264Decoder::new();

        for (unit, expected) in units.iter().zip(MAIN_CABAC_PICTURES) {
            let frame = decoder.decode_yuv420(unit).expect("a picture");
            assert_eq!((frame.width(), frame.height()), (72, 40));
            assert_eq!(digest(&frame), expected);
        }
    }

    #[test]
    fn a_high_profile_picture_with_the_8x8_transform_decodes_as_ffmpeg_does() {
        let frame = RustH264Decoder::new()
            .decode_yuv420(HIGH_8X8)
            .expect("a picture");

        assert_eq!(digest(&frame), HIGH_8X8_PICTURE);
    }

    #[test]
    fn length_prefixed_units_decode_like_annex_b_and_rgba_has_the_same_size() {
        let first = access_units(MAIN_CABAC)[0];
        let frame = RustH264Decoder::new()
            .decode_yuv420(&length_prefixed(first))
            .expect("a picture");
        assert_eq!(digest(&frame), MAIN_CABAC_PICTURES[0]);

        let rgba = RustH264Decoder::new().decode(first).expect("a picture");
        assert_eq!((rgba.width(), rgba.height()), (72, 40));
        assert_eq!(rgba.data(), frame.to_rgba().data());
    }

    #[test]
    fn a_stream_other_than_8_bit_4_2_0_is_refused() {
        let err = RustH264Decoder::new()
            .decode_yuv420(HIGH_422)
            .expect_err("4:2:2 is refused");

        assert!(err.to_string().contains("only 8-bit 4:2:0"), "{err}");
    }

    /// A reset drops the stream: a P picture whose parameter sets and reference came before it
    /// no longer decodes.
    #[test]
    fn a_reset_forgets_the_stream() {
        let units = access_units(MAIN_CABAC);
        let mut decoder = RustH264Decoder::new();
        decoder.decode_yuv420(units[0]).expect("the IDR picture");

        decoder.reset();

        assert!(decoder.decode_yuv420(units[1]).is_err());
    }

    /// Writes the bits of a sequence parameter set.
    #[derive(Default)]
    struct Bits(Vec<bool>);

    impl Bits {
        fn put(&mut self, value: u32, count: u32) {
            self.0
                .extend((0..count).rev().map(|bit| value >> bit & 1 == 1));
        }

        fn ue(&mut self, value: u32) {
            let code = value + 1;
            let length = u32::BITS - code.leading_zeros();
            self.put(0, length - 1);
            self.put(code, length);
        }

        fn bytes(mut self) -> Vec<u8> {
            self.put(1, 1);
            while !self.0.len().is_multiple_of(8) {
                self.0.push(false);
            }
            self.0
                .chunks(8)
                .map(|byte| byte.iter().fold(0, |acc, &bit| acc << 1 | u8::from(bit)))
                .collect()
        }
    }

    /// An Annex B Baseline SPS for a `width` x `height` macroblock picture.
    fn sps(width: u32, height: u32, references: u32) -> Vec<u8> {
        let mut bits = Bits::default();
        bits.put(66, 8); // profile_idc: Baseline
        bits.put(0, 8); // constraint flags
        bits.put(62, 8); // level_idc: 6.2
        bits.ue(0); // seq_parameter_set_id
        bits.ue(0); // log2_max_frame_num_minus4
        bits.ue(2); // pic_order_cnt_type
        bits.ue(references); // max_num_ref_frames
        bits.put(0, 1); // gaps_in_frame_num_value_allowed_flag
        bits.ue(width - 1);
        bits.ue(height - 1);
        bits.put(0b1100, 4); // frame_mbs_only, direct_8x8_inference, no cropping, no VUI
        let mut unit = vec![0, 0, 0, 1, 0x67];
        unit.extend(bits.bytes());
        let parsed = parse_sps_info(&parse_annex_b(&unit)[0]).expect("a valid SPS");
        assert_eq!(
            (parsed.coded_width, parsed.coded_height),
            (width * 16, height * 16)
        );
        unit
    }

    /// The size check runs on the SPS: a stream larger than any level allows is refused before
    /// the decoder sizes a picture for it, while a 1080p one passes (and has no picture yet).
    #[test]
    fn a_stream_larger_than_any_level_is_refused_at_its_sps() {
        let mut decoder = RustH264Decoder::new();
        for (width, height, references) in [(1024, 1024, 1), (400, 200, 16)] {
            let err = decoder
                .decode_yuv420(&sps(width, height, references))
                .expect_err("too large");
            assert!(err.to_string().contains("larger than any"), "{err}");
        }

        let err = decoder
            .decode_yuv420(&sps(120, 68, 4))
            .expect_err("no picture");
        assert!(err.to_string().contains("no H.264 picture"), "{err}");
    }

    /// Garbage is an error, and no cut or damaged update makes the decoder panic.
    #[test]
    fn damaged_updates_are_errors_not_panics() {
        let mut decoder = RustH264Decoder::new();
        assert!(decoder.decode_yuv420(b"not H.264 at all").is_err());
        assert!(decoder.decode_yuv420(&[]).is_err());

        let units = access_units(MAIN_CABAC);
        let idr = units[0];
        for cut in (8..idr.len()).step_by(7) {
            let _ = RustH264Decoder::new().decode_yuv420(&idr[..cut]);
        }
        for at in (40..idr.len()).step_by(11) {
            let mut damaged = idr.to_vec();
            damaged[at] ^= 0x5a;
            let mut decoder = RustH264Decoder::new();
            let _ = decoder.decode_yuv420(&damaged);
            let _ = decoder.decode_yuv420(units[1]);
        }
    }
}
