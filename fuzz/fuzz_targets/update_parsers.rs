#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: crates/transitus-update/src/fuzzing.rs.
fuzz_target!(|data: &[u8]| {
    transitus_update::fuzzing::run(data);
});
