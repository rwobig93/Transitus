#![no_main]

use libfuzzer_sys::fuzz_target;

// Input: 2 header bytes (chunk size / flags, requested top-level name) + the peer's byte stream.
// Layout and invariants: fuzz/src/scp_parser.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::scp_parser::run(data);
});
