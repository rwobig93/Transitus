#![no_main]

use libfuzzer_sys::fuzz_target;

// Input: 1 header byte (mode: MLSD, LIST, control replies or MLST lines; feed chunk size) + the
// server's bytes. Layout and invariants: fuzz/src/ftp_listing.rs.
fuzz_target!(|data: &[u8]| {
    transitus_fuzz::ftp_listing::run(data);
});
