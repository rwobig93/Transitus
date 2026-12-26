#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/script_manifest.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::script_manifest::run(data);
});
