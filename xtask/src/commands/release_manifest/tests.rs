use super::*;
use crate::cli::Command;
use crate::commands::dispatch;

const ALL_KINDS: [&str; 6] = [
    "transitus-1.2.3-windows-x86_64.msi",
    "transitus-1.2.3-windows-x86_64.zip",
    "transitus-1.2.3-linux-x86_64.deb",
    "transitus-1.2.3-linux-x86_64.AppImage",
    "transitus-1.2.3-linux-x86_64.tar.gz",
    "transitus-1.2.3-linux-x86_64.flatpak",
];

// Parallel to ALL_KINDS: the CLI/fragment-suffix name of each entry's kind.
const ALL_KIND_NAMES: [&str; 6] = ["msi", "zip", "deb", "appimage", "tarball", "flatpak"];

fn seed(dir: &Path, names: &[&str]) {
    for name in names {
        fs::write(dir.join(name), name.as_bytes()).unwrap();
    }
}

/// Writes a correct `SHA256SUMS.<kind>` fragment for every entry in
/// `ALL_KINDS`, exactly as `xtask package <kind>` would from a real
/// `package:*` CI job - through the same production
/// `sha256sums::write_kind_fragment` the packagers call.
fn seed_fragments(dir: &Path) {
    for (name, kind) in ALL_KINDS.iter().zip(ALL_KIND_NAMES.iter()) {
        let path = dir.join(name);
        sha256sums::write_kind_fragment(dir, kind, std::slice::from_ref(&path)).unwrap();
    }
}

#[test]
fn dispatch_maps_release_manifest_variant() {
    let command = dispatch(&Command::ReleaseManifest {
        dist: PathBuf::from("d"),
        version: None,
        commit: None,
        output_dir: PathBuf::from("o"),
        notes_file: None,
        markdown_notes_file: None,
    });
    assert_eq!(command.name(), "release-manifest");
}

#[test]
fn rejects_dev_and_malformed_versions() {
    for bad in ["0.0.0-dev", "v1.2.3", "1.2", "", "1.2.3-rc.1"] {
        assert!(ReleaseManifestBuilder::new("d", bad).is_err(), "{bad}");
    }
    assert!(ReleaseManifestBuilder::new("d", "0.10.0").is_ok());
}

#[test]
fn builds_sorted_manifest_ignoring_other_versions_and_files() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), &ALL_KINDS);
    seed(
        dir.path(),
        &[
            "transitus-1.2.2-linux-x86_64.deb",
            "transitus-1.2.30-linux-x86_64.deb",
            "notes.txt",
            "transitus-1.2.3-linux-x86_64.deb.bak",
        ],
    );
    // Every kind's own SHA256SUMS.<kind> fragment (as ci/package.yml's
    // package:* jobs publish them) is present and merged without collision.
    seed_fragments(dir.path());
    let manifest = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
        .unwrap()
        .build(Some("abc123".to_string()), None)
        .unwrap();

    let names: Vec<&str> = manifest.assets.iter().map(|a| a.name.as_str()).collect();
    let mut expected = ALL_KINDS.to_vec();
    expected.sort_unstable();
    assert_eq!(names, expected);
    assert_eq!(manifest.tag, "v1.2.3");
    assert_eq!(manifest.schema_version, 1);

    let appimage = manifest
        .assets
        .iter()
        .find(|a| a.kind == "appimage")
        .unwrap();
    assert_eq!(appimage.os, "linux");
    assert_eq!(appimage.arch, "x86_64");
    assert_eq!(appimage.size, appimage.name.len() as u64);
    assert_eq!(
        appimage.sha256,
        sha256sums::hash_file(&dir.path().join(&appimage.name)).unwrap()
    );
}

#[test]
fn lists_this_versions_sbom_as_an_asset_of_kind_sbom() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), &ALL_KINDS);
    seed(
        dir.path(),
        &["transitus-1.2.3.cdx.json", "transitus-1.2.2.cdx.json"],
    );
    seed_fragments(dir.path());
    let manifest = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
        .unwrap()
        .build(None, None)
        .unwrap();

    let sbom: Vec<&ManifestAsset> = manifest
        .assets
        .iter()
        .filter(|a| a.kind == "sbom")
        .collect();
    assert_eq!(sbom.len(), 1);
    assert_eq!(sbom[0].name, "transitus-1.2.3.cdx.json");
    assert_eq!((sbom[0].os.as_str(), sbom[0].arch.as_str()), ("any", "any"));
    assert!(
        manifest
            .sha256sums()
            .contains("  transitus-1.2.3.cdx.json\n")
    );
    assert!(!manifest.sha256sums().contains("1.2.2.cdx.json"));
}

#[test]
fn fails_closed_when_a_package_kind_is_missing() {
    for (missing, kind) in ALL_KINDS.iter().zip(ALL_KIND_NAMES) {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), &ALL_KINDS);
        seed_fragments(dir.path());
        fs::remove_file(dir.path().join(missing)).unwrap();
        let error = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
            .unwrap()
            .build(None, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains(&format!("kind(s) {kind} in")), "{error}");
    }
}

#[test]
fn fragment_mismatch_or_missing_listed_file_fails() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), &ALL_KINDS);
    seed_fragments(dir.path());
    let builder = ReleaseManifestBuilder::new(dir.path(), "1.2.3").unwrap();
    let msi_fragment = dir.path().join("SHA256SUMS.msi");

    let good = sha256sums::hash_file(&dir.path().join(ALL_KINDS[0])).unwrap();
    let stale = "0".repeat(64);
    // Other-version lines (stale runner state) are ignored; matching lines pass.
    fs::write(
        &msi_fragment,
        format!(
            "{good}  {}\n{stale}  transitus-0.9.0-windows-x86_64.msi\n",
            ALL_KINDS[0]
        ),
    )
    .unwrap();
    assert!(builder.build(None, None).is_ok());

    fs::write(&msi_fragment, format!("{stale}  {}\n", ALL_KINDS[0])).unwrap();
    assert!(
        builder
            .build(None, None)
            .unwrap_err()
            .to_string()
            .contains("mismatch")
    );

    fs::write(
        &msi_fragment,
        format!("{stale}  transitus-1.2.3-linux-aarch64.deb\n"),
    )
    .unwrap();
    assert!(
        builder
            .build(None, None)
            .unwrap_err()
            .to_string()
            .contains("not in")
    );
}

#[test]
fn fails_closed_when_a_kind_fragment_is_missing() {
    for kind in ALL_KIND_NAMES {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), &ALL_KINDS);
        seed_fragments(dir.path());
        // Every asset is there (require_all_kinds passes), only the fragment is not.
        fs::remove_file(sha256sums::fragment_path(dir.path(), kind)).unwrap();

        let error = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
            .unwrap()
            .build(None, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains(&format!("SHA256SUMS.{kind}`")), "{error}");
    }
}

#[test]
fn fails_closed_on_conflicting_fragment_hashes_for_the_same_file() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), &ALL_KINDS);
    seed_fragments(dir.path());

    // msi's fragment also (wrongly) lists zip's asset, with a hash that
    // disagrees with zip's own fragment for the same file name.
    let stale = "0".repeat(64);
    let msi_fragment = dir.path().join("SHA256SUMS.msi");
    let mut contents = fs::read_to_string(&msi_fragment).unwrap();
    contents.push_str(&format!("{stale}  {}\n", ALL_KINDS[1]));
    fs::write(&msi_fragment, contents).unwrap();

    let error = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
        .unwrap()
        .build(None, None)
        .unwrap_err();
    assert!(error.to_string().contains("hashes differently"), "{error}");
}

#[test]
fn writes_sha256sums_and_json_with_trailing_newline() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    seed(dir.path(), &ALL_KINDS);
    seed_fragments(dir.path());
    let manifest = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
        .unwrap()
        .build(None, None)
        .unwrap();
    let (sums, json) = manifest.write(&out).unwrap();

    let sums = fs::read_to_string(sums).unwrap();
    assert_eq!(sums.lines().count(), ALL_KINDS.len());
    assert!(
        sums.lines()
            .all(|l| l.split("  ").next().unwrap().len() == 64)
    );

    let json = fs::read_to_string(json).unwrap();
    assert!(json.ends_with("}\n"));
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["version"], "1.2.3");
    assert!(value.get("commit").is_none());
    assert_eq!(value["assets"].as_array().unwrap().len(), ALL_KINDS.len());
}

fn cleaned(raw: &str) -> Option<String> {
    ReleaseNotes::clean(raw).map(|notes| notes.text)
}

#[test]
fn release_notes_fold_crlf_drop_control_characters_and_trim() {
    assert_eq!(
        cleaned("\r\n  ## 1.2.3\r\n\r\n- caf\u{e9}\u{7} \u{1b}[1mbold\u{7f}\u{85}\u{0}\r\n\t- tab\there\r\n\r\n")
            .as_deref(),
        Some("## 1.2.3\n\n- caf\u{e9} [1mbold\n\t- tab\there")
    );
    assert_eq!(
        cleaned("a\rb").as_deref(),
        Some("ab"),
        "a lone CR is dropped"
    );
    assert_eq!(cleaned(" \r\n\t\u{7} "), None);
    assert_eq!(cleaned(""), None);
}

#[test]
fn long_release_notes_are_cut_at_a_char_boundary_ending_in_a_marker_line() {
    let exact = "a".repeat(MAX_RELEASE_NOTES_BYTES);
    let notes = ReleaseNotes::clean(&exact).unwrap();
    assert_eq!(
        (notes.text.as_str(), notes.truncated),
        (exact.as_str(), false)
    );

    // Two-byte characters with an odd budget: the cut falls inside one.
    let long = "\u{e9}".repeat(MAX_RELEASE_NOTES_BYTES);
    let notes = ReleaseNotes::clean(&long).unwrap();
    assert!(notes.truncated);
    assert!(notes.text.len() <= MAX_RELEASE_NOTES_BYTES);
    assert!(notes.text.ends_with("\u{e9}\n..."));
    assert_eq!(
        ReleaseNotes::clean(&notes.text).map(|again| again.text),
        Some(notes.text.clone()),
        "cleaning is idempotent, so the client reads back exactly what was written"
    );
}

#[test]
fn release_notes_are_required_in_a_tag_pipeline_and_optional_elsewhere() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.md");
    let empty = dir.path().join("empty.md");
    fs::write(&empty, " \r\n").unwrap();
    let good = dir.path().join("notes.md");
    fs::write(&good, "## 1.2.3\n").unwrap();
    let tag = Some("v1.2.3");

    for path in [None, Some(missing.as_path()), Some(empty.as_path())] {
        let error = ReleaseNotes::load(path, tag).unwrap_err();
        assert!(
            error.to_string().contains("signed release notes"),
            "{error}"
        );
        assert_eq!(ReleaseNotes::load(path, None).unwrap(), None);
        assert_eq!(
            ReleaseNotes::load(path, Some(" ")).unwrap(),
            None,
            "blank tag"
        );
    }
    assert_eq!(
        ReleaseNotes::load(Some(&good), tag)
            .unwrap()
            .map(|n| n.text),
        Some("## 1.2.3".to_string())
    );

    let not_utf8 = dir.path().join("latin1.md");
    fs::write(&not_utf8, b"caf\xe9").unwrap();
    assert!(ReleaseNotes::load(Some(&not_utf8), None).is_err());
}

#[test]
fn notes_are_written_last_and_omitted_when_absent() {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), &ALL_KINDS);
    seed_fragments(dir.path());
    let builder = ReleaseManifestBuilder::new(dir.path(), "1.2.3").unwrap();

    let without = builder.build(None, None).unwrap().to_json().unwrap();
    assert!(!without.contains("release_notes"));

    let notes = ReleaseNotes::clean("## 1.2.3\r\n\r\n- \"x\"\t\\y").unwrap();
    let with = builder.build(None, Some(notes)).unwrap().to_json().unwrap();
    let value: serde_json::Value = serde_json::from_str(&with).unwrap();
    assert_eq!(value["release_notes"], "## 1.2.3\n\n- \"x\"\t\\y");
    assert_eq!(value["schema_version"], 1);
    let last_field = with.trim_end().lines().rev().nth(1).unwrap();
    assert_eq!(
        last_field,
        r###"  "release_notes": "## 1.2.3\n\n- \"x\"\t\\y""###
    );
}

/// A builder over a dist directory that holds every package kind of 1.2.3.
fn complete_dist() -> (tempfile::TempDir, ReleaseManifestBuilder) {
    let dir = tempfile::tempdir().unwrap();
    seed(dir.path(), &ALL_KINDS);
    seed_fragments(dir.path());
    let builder = ReleaseManifestBuilder::new(dir.path(), "1.2.3").unwrap();
    (dir, builder)
}

#[test]
fn the_markdown_field_is_written_before_the_plain_notes() {
    let (_dir, builder) = complete_dist();
    let json = builder
        .with_markdown_notes(ReleaseNotes::clean("## Fixes\n\n- **SSH:** x"))
        .build(None, ReleaseNotes::clean("Fixes\n\n- SSH: x"))
        .unwrap()
        .to_json()
        .unwrap();
    assert!(
        json.ends_with(
            "  \"release_notes_markdown\": \"## Fixes\\n\\n- **SSH:** x\",\n  \"release_notes\": \"Fixes\\n\\n- SSH: x\"\n}\n"
        ),
        "{json}"
    );
}

#[test]
fn a_markdown_notes_file_over_the_limit_fails() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("release-notes.app.md");

    assert!(ReleaseNotes::load_markdown(&file).is_err(), "missing");
    fs::write(&file, " \n").unwrap();
    assert!(ReleaseNotes::load_markdown(&file).is_err(), "empty");
    fs::write(&file, [0xff]).unwrap();
    assert!(ReleaseNotes::load_markdown(&file).is_err(), "not UTF-8");
    fs::write(&file, "a".repeat(MAX_RELEASE_NOTES_BYTES)).unwrap();
    assert!(ReleaseNotes::load_markdown(&file).is_ok(), "at the limit");
    fs::write(&file, "a".repeat(MAX_RELEASE_NOTES_BYTES + 1)).unwrap();
    let error = ReleaseNotes::load_markdown(&file).unwrap_err();
    assert!(error.to_string().contains("exceeds"), "{error}");
}

#[test]
fn without_the_flag_the_manifest_bytes_are_unchanged() {
    let (dir, builder) = complete_dist();
    let notes = || ReleaseNotes::clean("plain");
    let without = builder.build(None, notes()).unwrap().to_json().unwrap();
    assert!(!without.contains("release_notes_markdown"));

    let with = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
        .unwrap()
        .with_markdown_notes(ReleaseNotes::clean("md"))
        .build(None, notes())
        .unwrap()
        .to_json()
        .unwrap();
    assert_eq!(
        with.replace("  \"release_notes_markdown\": \"md\",\n", ""),
        without
    );
}
