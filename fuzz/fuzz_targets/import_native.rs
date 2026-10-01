#![no_main]

use libfuzzer_sys::fuzz_target;
use transitus_import::format::HEADER_LEN;
use transitus_import::{Envelope, ImportBundle};

// Input: arbitrary bytes, read both as a native export file (header + ciphertext) and as a
// decrypted payload. `NativeImporter::parse` is not fuzzed: it runs Argon2 (up to 256 MiB) per
// input that passes the header bounds.
fuzz_target!(|data: &[u8]| {
    if Envelope::parse(data).is_ok() {
        assert!(
            data.len() > HEADER_LEN,
            "an accepted envelope has a ciphertext"
        );
    }
    if let Ok(bundle) = ImportBundle::from_payload(data) {
        bundle.validate().expect("a decoded payload validates");
    }
});
