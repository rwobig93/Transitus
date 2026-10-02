#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/transfer_names.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::transfer_names::run(data);
});
