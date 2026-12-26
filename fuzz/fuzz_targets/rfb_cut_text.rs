#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/rfb_cut_text.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::rfb_cut_text::run(data);
});
