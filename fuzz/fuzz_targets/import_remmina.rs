#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/import_remmina.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::import_remmina::run(data);
});
