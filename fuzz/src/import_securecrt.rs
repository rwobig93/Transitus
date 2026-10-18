//! `import_securecrt` target: the bytes of one SecureCRT session `.ini` file through
//! `SecureCrtImporter::parse`. A bundle the importer returns must validate.
//!
//! Seeds in `fuzz/corpus/import_securecrt/` are copies of the `transitus-import` fixtures.

use crate::bundle_check;
use transitus_import::{Importer, SecureCrtImporter};

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    if let Ok(bundle) = SecureCrtImporter::new().parse(data) {
        bundle_check::assert_valid(&bundle);
    }
}
