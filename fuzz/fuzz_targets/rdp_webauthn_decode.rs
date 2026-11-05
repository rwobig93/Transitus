#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/rdp_webauthn.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::rdp_webauthn::run(data);
});
