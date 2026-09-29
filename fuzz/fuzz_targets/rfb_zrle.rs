#![no_main]

use libfuzzer_sys::fuzz_target;
use transitus_rfb::decoders::ZrleDecoder;
use transitus_rfb::decoders::fuzz_input::FuzzInput;

// Input: 3 header bytes (pixel format, width - 1, height - 1) + ZRLE payload
// (4-byte length prefix and zlib data).
fuzz_target!(|data: &[u8]| {
    if let Some(input) = FuzzInput::parse(data) {
        let _ = ZrleDecoder::new().decode_bytes(
            input.payload,
            input.width,
            input.height,
            &input.pixel_format,
        );
    }
});
