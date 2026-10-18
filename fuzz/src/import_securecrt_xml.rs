//! `import_securecrt_xml` target: the bytes of a SecureCRT "Export Settings" XML file through
//! `SecureCrtImporter::parse_xml`. A bundle the importer returns must validate.
//!
//! Seeds in `fuzz/corpus/import_securecrt_xml/` are the `transitus-import` fixture plus small
//! exports with a DTD, an entity reference and deep nesting.

use crate::bundle_check;
use transitus_import::SecureCrtImporter;

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    if let Ok(bundle) = SecureCrtImporter::new().parse_xml(data) {
        bundle_check::assert_valid(&bundle);
    }
}
