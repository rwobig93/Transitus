#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/bitwarden_items.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::bitwarden_items::run(data);
});
