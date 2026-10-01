//! The checked-in schema and typings are generated from the API model; these tests fail when
//! they drift from it. `scripts/regenerate-api.sh` reruns them with `TRANSITUS_REGENERATE_API=1`,
//! which writes the files instead of comparing.

use std::path::{Path, PathBuf};

use transitus_script::api::{ApiSchema, Typings, TypingsTarget};

const REGENERATE: &str = "TRANSITUS_REGENERATE_API";

fn crate_file(dir: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(dir).join(name)
}

fn check(path: &Path, generated: &str) {
    if std::env::var_os(REGENERATE).is_some() {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        std::fs::write(path, generated).expect("write");
        return;
    }
    let on_disk = std::fs::read_to_string(path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        on_disk == generated,
        "{} is out of date with the API model; run scripts/regenerate-api.sh and commit the result",
        path.display()
    );
}

#[test]
fn the_checked_in_schema_matches_the_model() {
    let schema = ApiSchema::generate();

    check(
        &crate_file("schema", &ApiSchema::file_name()),
        &schema.to_file_contents(),
    );
}

#[test]
fn the_checked_in_typings_match_the_model() {
    let typings = Typings::from_schema(&ApiSchema::generate()).expect("supported schema");

    for target in TypingsTarget::ALL {
        let text = typings.render(target).expect("render");
        check(&crate_file("typings", target.file_name()), &text);
    }
}
