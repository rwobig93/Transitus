#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/import_securecrt.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::import_securecrt::run(data);
});
