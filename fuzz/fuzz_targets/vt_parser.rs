#![no_main]

use libfuzzer_sys::fuzz_target;

// Input: 4 header bytes (gate policy / flags, rows, columns, chunk size) + host byte stream.
// Layout and invariants: fuzz/src/vt_parser.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::vt_parser::run(data);
});
