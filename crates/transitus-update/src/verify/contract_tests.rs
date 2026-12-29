//! Contract with `xtask release-manifest`: the fixtures in `tests/fixtures/release-contract/` are
//! a manifest written by the real xtask builder (xtask has a test asserting its output equals them
//! byte for byte) and signed by the real `minisign` CLI. Everything here goes through the same
//! verify, parse, rollback and asset-check path an installed client uses, so a field, kind or
//! schema change on either side fails a test. Regenerate with
//! `scripts/release/regenerate-contract-fixtures.sh` (see the README next to the fixtures).

use std::path::PathBuf;

use semver::Version;

use super::*;
use crate::install::{InstallKind, MsiScope};
use crate::rollback::{RollbackError, RollbackGuard};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../tests/fixtures/release-contract/", $name)) as &[u8]
    };
}

const MANIFEST: &[u8] = fixture!("release-manifest-1.2.3.json");
const OLDER_MANIFEST: &[u8] = fixture!("release-manifest-1.2.2.json");
const PRIMARY_SIG: &[u8] = fixture!("release-manifest-1.2.3.json.primary.minisig");
const NEXT_SIG: &[u8] = fixture!("release-manifest-1.2.3.json.next.minisig");
const ROGUE_SIG: &[u8] = fixture!("release-manifest-1.2.3.json.rogue.minisig");
const LEGACY_SIG: &[u8] = fixture!("release-manifest-1.2.3.json.legacy.minisig");
const OLDER_SIG: &[u8] = fixture!("release-manifest-1.2.2.json.primary.minisig");
/// Built with `--notes-file` from the seeded notes (see the README and `NOTES_SEED` in xtask).
const NOTES_MANIFEST: &[u8] = fixture!("release-manifest-1.2.4.json");
const NOTES_SIG: &[u8] = fixture!("release-manifest-1.2.4.json.primary.minisig");
/// The seeded Markdown notes after the writer's cleaning.
const EXPECTED_MARKDOWN: &str =
    "## New features\n\n- **Transfers:** R\u{e9}sum\u{e9} downloads after a `dropped` connection";
/// The seeded notes after the writer's cleaning: LF only, the BEL gone, trimmed.
const EXPECTED_NOTES: &str = "## [1.2.4] - 2026-10-03\n\n### Features\n\n- R\u{e9}sum\u{e9} downloads after a dropped connection\n- Signed notes:\t\"quoted\" and \\backslash\\";

fn trusted() -> TrustedKeys {
    let pub_file = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).expect("utf-8 public key");
    TrustedKeys::for_tests(
        &pub_file(fixture!("test-primary.pub")),
        &pub_file(fixture!("test-next.pub")),
    )
}

fn verified() -> VerifiedManifest {
    trusted()
        .verify_manifest(MANIFEST, PRIMARY_SIG)
        .expect("the fixture manifest verifies")
}

#[test]
fn the_xtask_manifest_signed_with_minisign_is_accepted_with_every_field() {
    let verified = verified();

    assert_eq!(verified.key(), KeySlot::Primary);
    assert_eq!(verified.version(), &Version::new(1, 2, 3));
    assert_eq!(
        verified.trusted_comment(),
        "timestamp:1700000000 file:release-manifest.json tag:v1.2.3"
    );
    let manifest = verified.manifest();
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.name, "transitus");
    assert_eq!(manifest.tag, "v1.2.3");
    assert_eq!(
        manifest.commit.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(manifest.assets.len(), 6);
}

#[test]
fn the_next_key_also_verifies_the_xtask_manifest() {
    let verified = trusted()
        .verify_manifest(MANIFEST, NEXT_SIG)
        .expect("rotation key accepted");
    assert_eq!(verified.key(), KeySlot::Next);
}

#[test]
fn a_minisign_signature_from_a_rogue_key_is_refused() {
    assert_eq!(
        trusted().verify_manifest(MANIFEST, ROGUE_SIG),
        Err(VerifyError::UnknownKey)
    );
}

#[test]
fn a_legacy_minisign_signature_is_refused() {
    assert_eq!(
        trusted().verify_manifest(MANIFEST, LEGACY_SIG),
        Err(VerifyError::LegacySignature)
    );
}

#[test]
fn tampered_manifest_bytes_are_refused() {
    let mut tampered = MANIFEST.to_vec();
    let at = tampered
        .windows(2)
        .position(|w| w == b"37")
        .expect("the AppImage size");
    tampered[at] = b'9';

    assert_eq!(
        trusted().verify_manifest(&tampered, PRIMARY_SIG),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn a_genuine_signature_over_another_manifest_is_refused() {
    assert_eq!(
        trusted().verify_manifest(MANIFEST, OLDER_SIG),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        trusted().verify_manifest(OLDER_MANIFEST, PRIMARY_SIG),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn a_genuinely_signed_older_release_is_refused_by_the_rollback_guard() {
    let older = trusted()
        .verify_manifest(OLDER_MANIFEST, OLDER_SIG)
        .expect("the older manifest verifies on its own");
    assert_eq!(older.version(), &Version::new(1, 2, 2));

    let running = Version::new(1, 2, 3);
    assert_eq!(
        RollbackGuard::new(running.clone()).check(older.version()),
        Err(RollbackError::NotNewer {
            running,
            candidate: Version::new(1, 2, 2),
        })
    );
    assert_eq!(
        RollbackGuard::new(Version::new(1, 2, 2)).check(verified().version()),
        Ok(())
    );
}

fn install_kinds() -> Vec<(InstallKind, &'static str, &'static str)> {
    vec![
        (
            InstallKind::Msi {
                scope: MsiScope::PerUser,
            },
            "windows",
            "transitus-1.2.3-windows-x86_64.msi",
        ),
        (
            InstallKind::PortableZip,
            "windows",
            "transitus-1.2.3-windows-x86_64.zip",
        ),
        (
            InstallKind::Deb,
            "linux",
            "transitus-1.2.3-linux-x86_64.deb",
        ),
        (
            InstallKind::AppImage {
                image: PathBuf::from("Transitus.AppImage"),
            },
            "linux",
            "transitus-1.2.3-linux-x86_64.AppImage",
        ),
        (
            InstallKind::PortableTarball,
            "linux",
            "transitus-1.2.3-linux-x86_64.tar.gz",
        ),
    ]
}

#[test]
fn every_install_kind_selects_its_xtask_asset() {
    let verified = verified();
    for (kind, os, expected) in install_kinds() {
        let asset_kind = kind.asset_kind().expect("an updatable install kind");
        let asset = verified
            .select_asset(asset_kind, os, "x86_64")
            .unwrap_or_else(|| panic!("no `{asset_kind}` asset for {kind:?}"));
        assert_eq!(asset.name(), expected);
        assert_eq!(asset.kind(), asset_kind);
    }
}

/// Flatpak updates its own installs, so the asset is listed for people and no client takes it.
#[test]
fn the_flatpak_asset_is_signed_but_no_install_updates_from_it() {
    let asset = verified()
        .select_asset("flatpak", "linux", "x86_64")
        .expect("the flatpak asset");
    assert_eq!(asset.name(), "transitus-1.2.3-linux-x86_64.flatpak");

    assert_eq!(InstallKind::Flatpak.asset_kind(), None);
    assert!(
        install_kinds()
            .iter()
            .all(|(kind, _, _)| kind.asset_kind() != Some("flatpak"))
    );
}

#[test]
fn every_asset_matches_its_hash_and_size_and_a_one_bit_change_is_refused() {
    let verified = verified();
    let dir = tempfile::tempdir().expect("tempdir");
    for (kind, os, _) in install_kinds() {
        let asset = verified
            .select_asset(kind.asset_kind().unwrap(), os, "x86_64")
            .expect("asset");
        // The fixture assets are their own file name (see the README).
        let content = asset.name().as_bytes().to_vec();

        let good = dir.path().join(format!("good-{}", asset.name()));
        std::fs::write(&good, &content).expect("write");
        VerifiedAsset::open(&good, &asset).expect("the seeded asset matches the manifest");

        let mut flipped = content;
        flipped[0] ^= 1;
        let bad = dir.path().join(format!("bad-{}", asset.name()));
        std::fs::write(&bad, &flipped).expect("write");
        assert_eq!(
            VerifiedAsset::open(&bad, &asset).map(|_| ()),
            Err(AssetError::DigestMismatch),
            "{}",
            asset.name()
        );
    }
}

#[test]
fn the_xtask_manifest_with_notes_verifies_and_yields_exactly_the_seeded_notes() {
    let verified = trusted()
        .verify_manifest(NOTES_MANIFEST, NOTES_SIG)
        .expect("the notes fixture verifies");

    assert_eq!(verified.version(), &Version::new(1, 2, 4));
    assert_eq!(verified.manifest().schema_version, 1, "an additive field");
    assert_eq!(
        verified.manifest().release_notes.as_deref(),
        Some(EXPECTED_NOTES)
    );
    assert_eq!(verified.manifest().assets.len(), 6);
}

#[test]
fn markdown_notes_are_read_from_the_signed_manifest() {
    let verified = trusted()
        .verify_manifest(NOTES_MANIFEST, NOTES_SIG)
        .expect("the notes fixture verifies");
    assert_eq!(
        verified.manifest().release_notes_markdown.as_deref(),
        Some(EXPECTED_MARKDOWN)
    );
}

/// The manifest fields every release up to 1.8.0 reads, with the same leniency: unknown fields
/// are ignored there, so a new one must not change anything they see.
#[derive(serde::Deserialize)]
struct PublishedRawManifest {
    schema_version: u32,
    name: String,
    version: String,
    tag: String,
    #[serde(default)]
    commit: Option<String>,
    assets: Vec<serde_json::Value>,
    #[serde(default)]
    release_notes: Option<serde_json::Value>,
}

#[test]
fn published_releases_still_read_the_manifest_with_markdown_notes() {
    trusted()
        .verify_manifest(NOTES_MANIFEST, NOTES_SIG)
        .expect("the signature covers the whole file, new field included");
    assert!(String::from_utf8_lossy(NOTES_MANIFEST).contains("\"release_notes_markdown\""));

    let old: PublishedRawManifest = serde_json::from_slice(NOTES_MANIFEST).expect("parses");
    assert_eq!(
        old.schema_version, 1,
        "older clients refuse any other schema"
    );
    assert_eq!(
        (old.name.as_str(), old.version.as_str()),
        ("transitus", "1.2.4")
    );
    assert_eq!(old.tag, "v1.2.4");
    assert!(old.commit.is_some());
    assert_eq!(old.assets.len(), 6);
    assert_eq!(
        old.release_notes.as_ref().and_then(|notes| notes.as_str()),
        Some(EXPECTED_NOTES)
    );
}

#[test]
fn a_changed_byte_of_the_markdown_fails_the_signature() {
    let text = String::from_utf8(NOTES_MANIFEST.to_vec()).unwrap();
    let swapped = text.replace("**Transfers:**", "**Transfers!**");
    assert_ne!(swapped, text);
    assert_eq!(
        trusted().verify_manifest(swapped.as_bytes(), NOTES_SIG),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn a_manifest_without_notes_yields_none() {
    assert_eq!(verified().manifest().release_notes_markdown, None);
    assert_eq!(verified().manifest().release_notes, None);
    assert!(!String::from_utf8_lossy(MANIFEST).contains("release_notes"));
}

#[test]
fn one_changed_byte_in_the_signed_notes_fails_verification() {
    let at = NOTES_MANIFEST
        .windows(b"Features".len())
        .position(|w| w == b"Features")
        .expect("the notes text");
    for (offset, replacement) in [(0, b'f'), (3, b'X')] {
        let mut tampered = NOTES_MANIFEST.to_vec();
        tampered[at + offset] = replacement;
        assert_eq!(
            trusted().verify_manifest(&tampered, NOTES_SIG),
            Err(VerifyError::BadSignature)
        );
    }
    // Other notes of the same length do not verify either.
    let text = String::from_utf8(NOTES_MANIFEST.to_vec()).unwrap();
    let swapped = text.replace("dropped connection", "visit evil.example");
    assert_ne!(swapped, text);
    assert_eq!(
        trusted().verify_manifest(swapped.as_bytes(), NOTES_SIG),
        Err(VerifyError::BadSignature)
    );
}
