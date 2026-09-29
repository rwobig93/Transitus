#![no_main]

use libfuzzer_sys::fuzz_target;
use transitus_rfb::decoders::fuzz_input::FuzzInput;
use transitus_rfb::decoders::{TightDecoder, TightVariant};

// Input: 3 header bytes (pixel format, width - 1, height - 1) + Tight payload,
// decoded as both Tight and TightPNG (which share the fill and JPEG modes).
fuzz_target!(|data: &[u8]| {
    if let Some(input) = FuzzInput::parse(data) {
        for variant in [TightVariant::Tight, TightVariant::TightPng] {
            let _ = TightDecoder::new(variant).decode_bytes(
                input.payload,
                input.width,
                input.height,
                &input.pixel_format,
            );
        }
    }
});
