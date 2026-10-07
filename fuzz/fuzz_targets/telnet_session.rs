#![no_main]

use libfuzzer_sys::fuzz_target;

// Input layout and invariants: fuzz/src/telnet_session.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::telnet_session::run(data);
});
