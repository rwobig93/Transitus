//! `import_native` target: arbitrary bytes read both as a native export file (header +
//! ciphertext) and as a decrypted payload.
//!
//! `NativeImporter::parse` is not run: it derives an Argon2 key (up to 256 MiB) per input that
//! passes the header bounds. A decoded payload must validate.
//!
//! Seeds in `fuzz/corpus/import_native/` are small envelopes and payloads.

use crate::bundle_check;
use transitus_import::format::HEADER_LEN;
use transitus_import::{Envelope, ImportBundle};

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    if Envelope::parse(data).is_ok() {
        assert!(
            data.len() > HEADER_LEN,
            "an accepted envelope has a ciphertext"
        );
    }
    if let Ok(bundle) = ImportBundle::from_payload(data) {
        bundle_check::assert_valid(&bundle);
    }
}
