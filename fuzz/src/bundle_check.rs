//! The check every import harness applies to a bundle an importer returned: it must validate.
//! It lives in one function so a test can show it panics on an invalid bundle (no importer
//! returns one, so no fuzz input reaches that path) and that every harness calls it.

use transitus_import::ImportBundle;

/// Panics with the validation error when `bundle` does not validate.
#[track_caller]
pub fn assert_valid(bundle: &ImportBundle) {
    if let Err(error) = bundle.validate() {
        panic!("an imported bundle validates: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_core::model::{Folder, FolderId};

    fn folder() -> Folder {
        Folder {
            id: FolderId::random(),
            name: "folder".to_owned(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        }
    }

    #[test]
    fn an_empty_bundle_is_valid() {
        assert_valid(&ImportBundle::default());
    }

    #[test]
    fn a_bundle_with_distinct_folders_is_valid() {
        let mut bundle = ImportBundle::default();
        bundle.entities.folders = vec![folder(), folder()];
        assert_valid(&bundle);
    }

    #[test]
    #[should_panic(expected = "appears more than once")]
    fn a_duplicate_id_panics() {
        let mut bundle = ImportBundle::default();
        let first = folder();
        bundle.entities.folders = vec![first.clone(), first];
        assert_valid(&bundle);
    }

    #[test]
    #[should_panic(expected = "has schema version 0")]
    fn a_stale_schema_version_panics() {
        let mut bundle = ImportBundle::default();
        bundle.entities.folders = vec![Folder {
            schema_version: 0,
            ..folder()
        }];
        assert_valid(&bundle);
    }

    #[test]
    fn every_import_harness_checks_through_assert_valid() {
        let harnesses = [
            ("import_native", include_str!("import_native.rs")),
            ("import_putty", include_str!("import_putty.rs")),
            ("import_remmina", include_str!("import_remmina.rs")),
            ("import_securecrt", include_str!("import_securecrt.rs")),
            (
                "import_securecrt_xml",
                include_str!("import_securecrt_xml.rs"),
            ),
            ("import_ssh_config", include_str!("import_ssh_config.rs")),
        ];
        for (name, source) in harnesses {
            assert!(
                source.contains("bundle_check::assert_valid"),
                "{name} does not call bundle_check::assert_valid"
            );
            assert!(
                !source.contains(".validate()"),
                "{name} validates a bundle directly"
            );
        }
    }
}
