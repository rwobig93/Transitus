#![no_main]

use libfuzzer_sys::fuzz_target;
use transitus_import::{Importer, SecureCrtImporter};

// Input: the bytes of one SecureCRT session `.ini` file.
fuzz_target!(|data: &[u8]| {
    if let Ok(bundle) = SecureCrtImporter::new().parse(data) {
        bundle.validate().expect("an imported bundle validates");
    }
});
