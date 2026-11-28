#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/storage_load.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::storage_load::run(data);
});
