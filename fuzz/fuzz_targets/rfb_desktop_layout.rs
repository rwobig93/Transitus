#![no_main]

use libfuzzer_sys::fuzz_target;
use transitus_rfb::decoder::RectangleHeader;
use transitus_rfb::multimonitor::{EXTENDED_DESKTOP_SIZE_ENCODING, ExtendedDesktopSize};

// Input: 8 header bytes (x = reason, y = status, width, height; big-endian u16) + the
// ExtendedDesktopSize payload (count, 3 padding bytes, 16-byte screens).
fuzz_target!(|data: &[u8]| {
    let Some((head, payload)) = data.split_first_chunk::<8>() else {
        return;
    };
    let field = |i: usize| u16::from_be_bytes([head[i], head[i + 1]]);
    let header = RectangleHeader {
        x: field(0),
        y: field(2),
        width: field(4),
        height: field(6),
        encoding: EXTENDED_DESKTOP_SIZE_ENCODING,
    };
    if let Ok(parsed) = ExtendedDesktopSize::parse(header, payload) {
        // Every screen a server sends is clipped into the framebuffer and non-empty.
        let layout = &parsed.layout;
        for screen in layout.screens() {
            assert!(screen.width > 0 && screen.height > 0);
            assert!(screen.right() <= u32::from(layout.width()));
            assert!(screen.bottom() <= u32::from(layout.height()));
        }
    }
});
