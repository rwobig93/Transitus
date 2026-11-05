#![no_main]

use libfuzzer_sys::fuzz_target;

// Input: 1 header byte (the `ls` form) + what the server's `ls` printed. Layout and invariants:
// fuzz/src/scp_ls.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::scp_ls::run(data);
});
