//! `import_ssh_config` target: 1 mode byte (modulo 2) + bytes. The bytes are one OpenSSH client
//! configuration read by `SshConfigImporter::parse`; an odd mode byte gives the importer a home
//! folder, so `~` paths in `IdentityFile` are expanded too. A bundle the importer returns must
//! validate, and reading the same bytes again must give the same bundle.
//!
//! Seeds in `fuzz/corpus/import_ssh_config/` are the `transitus-import` fixtures prefixed with
//! the mode byte, plus small configs with quoting, negation, a jump chain and an `Include`.

use crate::bundle_check;
use transitus_import::{ImportBundle, Importer, SshConfigImporter};

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    let mut importer = SshConfigImporter::new();
    if mode % 2 == 1 {
        importer = importer.with_home_dir("/home/fuzz");
    }
    let first = importer.parse(body);
    let second = importer.parse(body);
    match (first, second) {
        (Ok(first), Ok(second)) => {
            bundle_check::assert_valid(&first);
            assert_same(&first, &second);
        }
        (Err(first), Err(second)) => assert_eq!(first.to_string(), second.to_string()),
        _ => panic!("the same input gave a bundle once and an error once"),
    }
}

fn assert_same(first: &ImportBundle, second: &ImportBundle) {
    assert_eq!(first.entities, second.entities);
    assert_eq!(first.unmapped, second.unmapped);
    let ids = |bundle: &ImportBundle| bundle.credentials.iter().map(|e| e.id).collect::<Vec<_>>();
    assert_eq!(ids(first), ids(second));
}
