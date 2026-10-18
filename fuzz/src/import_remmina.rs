//! `import_remmina` target: 1 mode byte (modulo 3) + bytes. 0: one `.remmina` profile. 1: a
//! `remmina.pref` file. 2: a `remmina.pref`, a NUL byte, then a profile imported with that
//! secret (password decryption). A bundle the importer returns must validate.
//!
//! Seeds in `fuzz/corpus/import_remmina/` are the `transitus-import` fixtures prefixed with the
//! mode byte.

use crate::bundle_check;
use transitus_import::{Importer, RemminaImporter, RemminaSecret};

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => check(RemminaImporter::new(), body),
        1 => {
            let _ = RemminaSecret::from_pref(body);
        }
        _ => {
            let split = body.iter().position(|&b| b == 0).unwrap_or(body.len());
            let (pref, profile) = body.split_at(split);
            if let Ok(secret) = RemminaSecret::from_pref(pref) {
                let profile = profile.get(1..).unwrap_or_default();
                check(
                    RemminaImporter::new().with_password_decryption(secret),
                    profile,
                );
            }
        }
    }
}

fn check(importer: RemminaImporter, profile: &[u8]) {
    if let Ok(bundle) = importer.parse(profile) {
        bundle_check::assert_valid(&bundle);
    }
}
