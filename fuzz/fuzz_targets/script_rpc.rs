#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/script_rpc.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::script_rpc::run(data);
});
