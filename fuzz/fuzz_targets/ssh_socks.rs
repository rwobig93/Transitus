#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/ssh_socks.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::ssh_socks::run(data);
});
