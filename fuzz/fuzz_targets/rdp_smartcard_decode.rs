#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/rdp_smartcard_decode.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::rdp_smartcard_decode::run(data);
});
