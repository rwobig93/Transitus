#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/import_ssh_config.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::import_ssh_config::run(data);
});
