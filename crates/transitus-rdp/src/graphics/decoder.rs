//! The H.264 decoder the graphics pipeline paints AVC420 frames with: Cisco's OpenH264, loaded
//! by [`super::load`], and the colour conversion MS-RDPEGFX specifies for AVC420.

use ironrdp_egfx::decode::{DecodedFrame, DecoderError, DecoderResult, H264Decoder, Yuv420Frame};
use ironrdp_egfx::pdu::{avc_to_annex_b_into, is_avc_format};
use openh264::OpenH264API;
use openh264::decoder::{Decoder, DecoderConfig};
use openh264::formats::YUVSource as _;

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
    /// The picture in RGBA, through the full-range BT.709 transform of MS-RDPEGFX 3.3.8.3.1
    /// that `ironrdp-egfx` implements.
    pub(crate) fn to_rgba(&self) -> DecoderResult<DecodedFrame> {
        let (Ok(width), Ok(height)) = (u16::try_from(self.width), u16::try_from(self.height))
        else {
            return Err(DecoderError::msg("picture larger than 65535 pixels"));
        };
        Ok(Yuv420Frame::new(
            width,
            height,
            self.y.to_vec(),
            self.y_stride,
            self.u.to_vec(),
            self.v.to_vec(),
            self.chroma_stride,
        )?
        .to_rgba())
    }
}

/// OpenH264 behind the pipeline's decoder interface. It returns RGBA only (no YUV planes),
/// so the pipeline never treats it as able to decode AVC444.
pub(crate) struct OpenH264Decoder {
    decoder: Decoder,
    annex_b: Vec<u8>,
}

impl OpenH264Decoder {
    pub(crate) fn new(api: OpenH264API) -> Result<Self, String> {
        let decoder =
            Decoder::with_api_config(api, DecoderConfig::new()).map_err(|err| err.to_string())?;
        Ok(Self {
            decoder,
            annex_b: Vec::new(),
        })
    }
}

impl H264Decoder for OpenH264Decoder {
    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        // MS-RDPEGFX streams are Annex B; some servers send length-prefixed NAL units, which
        // OpenH264 does not read.
        let stream = if is_avc_format(data) {
            avc_to_annex_b_into(data, &mut self.annex_b);
            self.annex_b.as_slice()
        } else {
            data
        };
        let picture = self
            .decoder
            .decode(stream)
            .map_err(|err| DecoderError::new("OpenH264 decode failed", err))?
            .ok_or_else(|| DecoderError::msg("OpenH264 returned no picture"))?;
        let (width, height) = picture.dimensions();
        let (y_stride, u_stride, v_stride) = picture.strides();
        if u_stride != v_stride {
            return Err(DecoderError::msg("chroma planes with different strides"));
        }
        Planes {
            width,
            height,
            y: picture.y(),
            y_stride,
            u: picture.u(),
            v: picture.v(),
            chroma_stride: u_stride,
        }
        .to_rgba()
    }

    // `reset` keeps the decoder: a new stream starts with its own SPS and PPS, which OpenH264
    // takes as they come, and a new decoder would need the library loaded and checked again.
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
    }
}
