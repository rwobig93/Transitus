use super::*;

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const KINDS: [(&str, &str); 6] = [
    ("msi", "windows-x86_64.msi"),
    ("zip", "windows-x86_64.zip"),
    ("deb", "linux-x86_64.deb"),
    ("appimage", "linux-x86_64.AppImage"),
    ("tarball", "linux-x86_64.tar.gz"),
    ("flatpak", "linux-x86_64.flatpak"),
];

/// The release notes `scripts/release/regenerate-contract-fixtures.sh` seeds the 1.2.4
/// fixture with (keep the two byte-identical): CRLF lines, surrounding blank space, a
/// non-ASCII character, a BEL control character that cleaning drops, a tab, quotes and
/// backslashes for the JSON escaping.
const NOTES_SEED: &str = "  ## [1.2.4] - 2026-10-03\r\n\r\n### Features\r\n\r\n- R\u{e9}sum\u{e9} downloads\u{7} after a dropped connection\r\n- Signed notes:\t\"quoted\" and \\backslash\\\r\n\r\n";

/// The Markdown notes of the same fixture, seeded like [`NOTES_SEED`].
const MARKDOWN_SEED: &str = "## New features\r\n\r\n- **Transfers:** R\u{e9}sum\u{e9} downloads after a `dropped` connection\r\n";

/// Builds the manifest the way `scripts/release/regenerate-contract-fixtures.sh` does: every
/// asset's content is its own file name, with one `SHA256SUMS.<kind>` fragment per kind.
fn build_json(version: &str, notes: Option<(&str, &str)>) -> String {
    let dir = tempfile::tempdir().unwrap();
    for (kind, suffix) in KINDS {
        let name = format!("transitus-{version}-{suffix}");
        let path = dir.path().join(&name);
        fs::write(&path, name.as_bytes()).unwrap();
        sha256sums::write_kind_fragment(dir.path(), kind, std::slice::from_ref(&path)).unwrap();
    }
    let (notes, markdown) = match notes {
        Some((plain, markdown)) => {
            let file = dir.path().join("release-notes.txt");
            fs::write(&file, plain).unwrap();
            let markdown_file = dir.path().join("release-notes.app.md");
            fs::write(&markdown_file, markdown).unwrap();
            (
                ReleaseNotes::load(Some(&file), None).unwrap(),
                Some(ReleaseNotes::load_markdown(&markdown_file).unwrap()),
            )
        }
        None => (None, None),
    };
    ReleaseManifestBuilder::new(dir.path(), version)
        .unwrap()
        .with_markdown_notes(markdown)
        .build(Some(COMMIT.to_string()), notes)
        .unwrap()
        .to_json()
        .unwrap()
}

#[test]
fn builder_output_without_notes_has_no_release_notes_key() {
    let json = build_json("1.2.3", None);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(value.get("release_notes").is_none());
    assert!(!json.contains("release_notes"));
    assert_eq!(value["schema_version"], 1);
}

#[test]
fn builder_output_equals_the_committed_client_fixture() {
    assert_eq!(
        build_json("1.2.3", None),
        include_str!(
            "../../../../crates/transitus-update/tests/fixtures/release-contract/release-manifest-1.2.3.json"
        ),
        "release-manifest.json drifted from the update client's fixture; if the change is \
             intended, run scripts/release/regenerate-contract-fixtures.sh and update transitus-update"
    );
}

#[test]
fn builder_output_equals_the_committed_older_client_fixture() {
    assert_eq!(
        build_json("1.2.2", None),
        include_str!(
            "../../../../crates/transitus-update/tests/fixtures/release-contract/release-manifest-1.2.2.json"
        ),
    );
}

#[test]
fn builder_output_with_notes_equals_the_committed_client_fixture() {
    let json = build_json("1.2.4", Some((NOTES_SEED, MARKDOWN_SEED)));
    assert_eq!(
        json,
        include_str!(
            "../../../../crates/transitus-update/tests/fixtures/release-contract/release-manifest-1.2.4.json"
        ),
        "the manifest with release notes drifted from the update client's fixture"
    );
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        value["release_notes"],
        "## [1.2.4] - 2026-10-03\n\n### Features\n\n- R\u{e9}sum\u{e9} downloads after a dropped connection\n- Signed notes:\t\"quoted\" and \\backslash\\"
    );
    assert_eq!(
        value["release_notes_markdown"],
        "## New features\n\n- **Transfers:** R\u{e9}sum\u{e9} downloads after a `dropped` connection"
    );
    assert!(
        json.trim_end().ends_with("\"\n}") && json.contains("\n  \"release_notes\": \""),
        "release_notes is the last top-level line (publish-release.sh reads it there)"
    );
}
