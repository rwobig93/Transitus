//! The release manifest as published next to each release.
//!
//! The shape is the one `xtask release-manifest` writes and `scripts/release/sign-manifest.sh`
//! signs (`release-manifest.json` plus `release-manifest.json.minisig`). Parsing here is
//! structural only: a [`Manifest`] is trusted once it comes out of
//! [`crate::TrustedKeys::verify_manifest`] as a [`crate::VerifiedManifest`], never on its own.
//!
//! The optional notes fields are written by `xtask release-manifest` and covered by the manifest
//! signature like every other field. They are cleaned and bounded here again (the same rules as
//! the writer) and never fail a manifest. `release_notes` is plain text: it must be shown as
//! such, never as markup or a link target. `release_notes_markdown` is Markdown and still
//! untrusted input, for a renderer that restricts what it draws.

use std::collections::HashSet;

use semver::Version;
use serde::Deserialize;
use serde_json::Value;

/// Name of the manifest asset in a release.
pub const MANIFEST_ASSET_NAME: &str = "release-manifest.json";
/// Name of the minisign signature asset next to the manifest.
pub const SIGNATURE_ASSET_NAME: &str = "release-manifest.json.minisig";

/// The only manifest schema this client understands; `xtask release-manifest` bumps it on any
/// breaking change so an old client refuses a format it cannot read.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;
/// Product name every manifest carries.
pub const PRODUCT_NAME: &str = "transitus";
/// Largest manifest accepted (a release lists a handful of assets; this is generous).
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Longest release notes kept, in UTF-8 bytes; longer notes are cut at a character boundary
/// and end with a [`RELEASE_NOTES_TRUNCATION_MARK`] line (`xtask release-manifest` mirrors this).
pub const MAX_RELEASE_NOTES_BYTES: usize = 16 * 1024;
/// What truncated release notes end with: a last line of `...`.
pub const RELEASE_NOTES_TRUNCATION_MARK: &str = "\n...";
const MAX_ASSETS: usize = 64;
const MAX_FIELD_LEN: usize = 64;

/// Why a manifest was rejected. Never carries manifest content beyond short field names.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("manifest is larger than {MAX_MANIFEST_BYTES} bytes")]
    TooLarge,
    #[error("manifest is not valid JSON of the expected shape: {0}")]
    Malformed(String),
    #[error("unsupported manifest schema version {0}")]
    UnsupportedSchema(u32),
    #[error("manifest is for product `{0}`, not `{PRODUCT_NAME}`")]
    WrongProduct(String),
    #[error("manifest version is not MAJOR.MINOR.PATCH: {0}")]
    InvalidVersion(String),
    #[error("manifest tag does not match its version")]
    TagMismatch,
    #[error("invalid manifest field `{0}`")]
    InvalidField(&'static str),
    #[error("manifest lists no assets")]
    NoAssets,
    #[error("manifest lists more than {MAX_ASSETS} assets")]
    TooManyAssets,
    #[error("manifest lists asset `{0}` twice")]
    DuplicateAsset(String),
}

/// One downloadable asset of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestAsset {
    pub name: String,
    /// Package kind (`msi`, `zip`, `deb`, `appimage`, `tarball`, `flatpak`).
    pub kind: String,
    pub os: String,
    pub arch: String,
    pub size: u64,
    /// Lowercase hex SHA-256 of the asset.
    pub sha256: String,
}

/// A structurally valid but unverified release manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub schema_version: u32,
    pub name: String,
    pub version: Version,
    pub tag: String,
    pub commit: Option<String>,
    pub assets: Vec<ManifestAsset>,
    /// Plain-text release notes: CRLF folded to LF, control characters other than newline and
    /// tab removed, trimmed and at most [`MAX_RELEASE_NOTES_BYTES`]. `None` when the manifest
    /// has none (releases before the field existed), they are empty, or not a string.
    pub release_notes: Option<String>,
    /// Markdown release notes, cleaned like `release_notes`. `None` when the manifest has none,
    /// they are empty, not a string or longer than [`MAX_RELEASE_NOTES_BYTES`] (a cut would
    /// break the Markdown). Untrusted input for a restricted renderer.
    pub release_notes_markdown: Option<String>,
}

#[derive(Deserialize)]
struct RawManifest {
    schema_version: u32,
    name: String,
    version: String,
    tag: String,
    #[serde(default)]
    commit: Option<String>,
    assets: Vec<RawAsset>,
    /// Read as any JSON value so a malformed notes field can only cost the notes, never the
    /// manifest.
    #[serde(default)]
    release_notes: Option<Value>,
    #[serde(default)]
    release_notes_markdown: Option<Value>,
}

#[derive(Deserialize)]
struct RawAsset {
    name: String,
    kind: String,
    os: String,
    arch: String,
    size: u64,
    sha256: String,
}

impl Manifest {
    /// Parses and structurally validates manifest bytes. Unknown extra fields are ignored (the
    /// schema version is the compatibility gate); everything the client reads is bounds-checked.
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge);
        }
        let raw: RawManifest = serde_json::from_slice(bytes)
            .map_err(|err| ManifestError::Malformed(err.to_string()))?;

        if raw.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedSchema(raw.schema_version));
        }
        if raw.name != PRODUCT_NAME {
            return Err(ManifestError::WrongProduct(truncate(&raw.name)));
        }
        let version = parse_release_version(&raw.version)
            .ok_or_else(|| ManifestError::InvalidVersion(truncate(&raw.version)))?;
        if raw.tag != format!("v{version}") {
            return Err(ManifestError::TagMismatch);
        }
        if let Some(commit) = &raw.commit
            && !(!commit.is_empty()
                && commit.len() <= MAX_FIELD_LEN
                && commit.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            return Err(ManifestError::InvalidField("commit"));
        }
        if raw.assets.is_empty() {
            return Err(ManifestError::NoAssets);
        }
        if raw.assets.len() > MAX_ASSETS {
            return Err(ManifestError::TooManyAssets);
        }

        let mut seen = HashSet::new();
        let mut assets = Vec::with_capacity(raw.assets.len());
        for asset in raw.assets {
            if !is_asset_name(&asset.name) {
                return Err(ManifestError::InvalidField("assets.name"));
            }
            if !is_label(&asset.kind) {
                return Err(ManifestError::InvalidField("assets.kind"));
            }
            if !is_label(&asset.os) {
                return Err(ManifestError::InvalidField("assets.os"));
            }
            if !is_label(&asset.arch) {
                return Err(ManifestError::InvalidField("assets.arch"));
            }
            if !is_sha256_hex(&asset.sha256) {
                return Err(ManifestError::InvalidField("assets.sha256"));
            }
            if !seen.insert(asset.name.clone()) {
                return Err(ManifestError::DuplicateAsset(truncate(&asset.name)));
            }
            assets.push(ManifestAsset {
                name: asset.name,
                kind: asset.kind,
                os: asset.os,
                arch: asset.arch,
                size: asset.size,
                sha256: asset.sha256,
            });
        }

        let release_notes = notes_text("release_notes", raw.release_notes)
            .and_then(|text| clean_release_notes(&text));
        let release_notes_markdown =
            notes_text("release_notes_markdown", raw.release_notes_markdown)
                .and_then(|text| clean_markdown_notes(&text));

        Ok(Self {
            schema_version: raw.schema_version,
            name: raw.name,
            version,
            tag: raw.tag,
            commit: raw.commit,
            assets,
            release_notes,
            release_notes_markdown,
        })
    }
}

/// The text of a notes field; any other JSON value costs only that field.
fn notes_text(field: &str, value: Option<Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text),
        Some(_) => {
            tracing::debug!("manifest {field} is not a string; ignoring the notes");
            None
        }
    }
}

/// CRLF to LF, control characters other than `\n` and `\t` removed, trimmed.
fn strip_notes(raw: &str) -> String {
    let kept: String = raw
        .replace("\r\n", "\n")
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect();
    kept.trim().to_string()
}

fn clean_markdown_notes(raw: &str) -> Option<String> {
    Some(strip_notes(raw)).filter(|text| !text.is_empty() && text.len() <= MAX_RELEASE_NOTES_BYTES)
}

/// The release-notes rules `xtask release-manifest` applies when writing (kept in step with
/// `ReleaseNotes::clean` there; the contract fixture with notes pins both): CRLF to LF,
/// control characters other than `\n` and `\t` removed, trimmed, and cut to
/// [`MAX_RELEASE_NOTES_BYTES`] at a character boundary ending with a `...` line. Idempotent, so
/// notes the writer already cleaned come back unchanged. `None` when nothing is left.
pub(crate) fn clean_release_notes(raw: &str) -> Option<String> {
    let text = strip_notes(raw);
    if text.is_empty() {
        return None;
    }
    if text.len() <= MAX_RELEASE_NOTES_BYTES {
        return Some(text);
    }
    let mut cut = MAX_RELEASE_NOTES_BYTES - RELEASE_NOTES_TRUNCATION_MARK.len();
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    Some(format!(
        "{}{RELEASE_NOTES_TRUNCATION_MARK}",
        text[..cut].trim_end()
    ))
}

/// Parses a plain `MAJOR.MINOR.PATCH` release version (what release tags and manifests carry):
/// no pre-release or build suffix.
pub(crate) fn parse_release_version(text: &str) -> Option<Version> {
    let version = Version::parse(text).ok()?;
    (version.pre.is_empty() && version.build.is_empty()).then_some(version)
}

/// Same character set `scripts/release/publish-release.sh` allows for asset names, and no
/// leading dot so a name can never be `.` or `..`.
fn is_asset_name(name: &str) -> bool {
    name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

fn is_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn truncate(value: &str) -> String {
    value.chars().take(MAX_FIELD_LEN).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const SHA_A: &str = "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447";

    /// The shape `xtask release-manifest` writes (see `ReleaseManifest` there).
    fn fixture() -> Value {
        json!({
            "schema_version": 1,
            "name": "transitus",
            "version": "1.2.3",
            "tag": "v1.2.3",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "assets": [
                {"name": "transitus-1.2.3-linux-x86_64.AppImage", "kind": "appimage",
                 "os": "linux", "arch": "x86_64", "size": 1234, "sha256": SHA_A},
                {"name": "transitus-1.2.3-windows-x86_64.msi", "kind": "msi",
                 "os": "windows", "arch": "x86_64", "size": 99, "sha256": SHA_A},
            ]
        })
    }

    fn parse(value: &Value) -> Result<Manifest, ManifestError> {
        Manifest::parse(value.to_string().as_bytes())
    }

    #[test]
    fn a_well_formed_manifest_parses_with_every_field() {
        let manifest = parse(&fixture()).expect("valid manifest");

        assert_eq!(manifest.version, Version::new(1, 2, 3));
        assert_eq!(manifest.tag, "v1.2.3");
        assert_eq!(manifest.commit.as_deref().map(str::len), Some(40));
        assert_eq!(manifest.assets.len(), 2);
        assert_eq!(
            manifest.assets[1].name,
            "transitus-1.2.3-windows-x86_64.msi"
        );
        assert_eq!(manifest.assets[1].size, 99);
        assert_eq!(manifest.assets[1].sha256, SHA_A);
    }

    #[test]
    fn the_commit_is_optional_as_in_the_producer() {
        let mut value = fixture();
        value.as_object_mut().unwrap().remove("commit");
        assert_eq!(parse(&value).expect("valid").commit, None);
    }

    #[test]
    fn unknown_extra_fields_are_ignored() {
        let mut value = fixture();
        value["future_field"] = json!({"a": 1});
        value["assets"][0]["signature_url"] = json!("x");
        assert!(parse(&value).is_ok());
    }

    #[test]
    fn structurally_invalid_manifests_are_rejected_without_panicking() {
        let broken = |edit: &dyn Fn(&mut Value)| {
            let mut value = fixture();
            edit(&mut value);
            parse(&value).expect_err("must be rejected")
        };

        assert!(matches!(
            broken(&|v| v["schema_version"] = json!(2)),
            ManifestError::UnsupportedSchema(2)
        ));
        assert!(matches!(
            broken(&|v| v["name"] = json!("other")),
            ManifestError::WrongProduct(_)
        ));
        assert!(matches!(
            broken(&|v| {
                v["version"] = json!("1.2.3-rc.1");
                v["tag"] = json!("v1.2.3-rc.1");
            }),
            ManifestError::InvalidVersion(_)
        ));
        assert_eq!(
            broken(&|v| v["tag"] = json!("v9.9.9")),
            ManifestError::TagMismatch
        );
        assert_eq!(
            broken(&|v| v["assets"] = json!([])),
            ManifestError::NoAssets
        );
        assert_eq!(
            broken(&|v| v["assets"][0]["sha256"] = json!("ABC")),
            ManifestError::InvalidField("assets.sha256")
        );
        assert_eq!(
            broken(&|v| v["assets"][0]["sha256"] = json!(SHA_A.to_uppercase())),
            ManifestError::InvalidField("assets.sha256")
        );
        assert_eq!(
            broken(&|v| v["assets"][0]["name"] = json!("../evil")),
            ManifestError::InvalidField("assets.name")
        );
        assert_eq!(
            broken(&|v| v["assets"][0]["name"] = json!("..")),
            ManifestError::InvalidField("assets.name")
        );
        assert_eq!(
            broken(&|v| v["commit"] = json!("not a hash!")),
            ManifestError::InvalidField("commit")
        );
        assert!(matches!(
            broken(&|v| v["assets"][1]["name"] = v["assets"][0]["name"].clone()),
            ManifestError::DuplicateAsset(_)
        ));
        assert!(matches!(
            broken(&|v| v["assets"][0]["size"] = json!(-1)),
            ManifestError::Malformed(_)
        ));
    }

    #[test]
    fn non_manifest_input_is_rejected_without_panicking() {
        for input in [
            &b""[..],
            b"{",
            b"[]",
            b"null",
            b"\xff\xfe",
            b"{\"assets\": 3}",
        ] {
            assert!(
                matches!(Manifest::parse(input), Err(ManifestError::Malformed(_))),
                "{input:?}"
            );
        }
        let huge = vec![b' '; MAX_MANIFEST_BYTES + 1];
        assert_eq!(Manifest::parse(&huge), Err(ManifestError::TooLarge));
    }

    fn notes_of(notes: Value) -> Option<String> {
        let mut value = fixture();
        value["release_notes"] = notes;
        parse(&value)
            .expect("notes never fail a manifest")
            .release_notes
    }

    #[test]
    fn release_notes_are_absent_by_default_and_read_when_present() {
        assert_eq!(parse(&fixture()).unwrap().release_notes, None);
        assert_eq!(
            notes_of(json!("## 1.2.3\n\n- Fixed\tthings")).as_deref(),
            Some("## 1.2.3\n\n- Fixed\tthings")
        );
    }

    #[test]
    fn release_notes_are_cleaned_like_the_writer_cleans_them() {
        assert_eq!(
            notes_of(json!(
                "  \r\n## 1.2.3\r\n\r\n- caf\u{e9}\u{7} \u{1b}[31mred\u{9b}\u{0}\r\n\t"
            ))
            .as_deref(),
            Some("## 1.2.3\n\n- caf\u{e9} [31mred"),
            "CRLF folded, control characters (C0, ESC, DEL range, C1) removed, trimmed"
        );
        assert_eq!(notes_of(json!("a\rb")).as_deref(), Some("ab"), "a lone CR");
        for empty in [json!(""), json!(" \r\n\t "), json!("\u{7}\u{0}")] {
            assert_eq!(notes_of(empty.clone()), None, "{empty}");
        }
    }

    #[test]
    fn malformed_release_notes_cost_the_notes_not_the_manifest() {
        for odd in [json!(null), json!(42), json!(["a"]), json!({"text": "a"})] {
            assert_eq!(notes_of(odd.clone()), None, "{odd}");
        }
    }

    #[test]
    fn oversized_or_non_string_markdown_is_dropped_and_the_plain_notes_stay() {
        let markdown_of = |markdown: Value| {
            let mut value = fixture();
            value["release_notes"] = json!("plain");
            value["release_notes_markdown"] = markdown;
            let manifest = parse(&value).expect("notes never fail a manifest");
            assert_eq!(manifest.release_notes.as_deref(), Some("plain"));
            manifest.release_notes_markdown
        };
        assert_eq!(
            markdown_of(json!(" ## A\r\n\u{7}- b\n")).as_deref(),
            Some("## A\n- b")
        );
        let exact = "a".repeat(MAX_RELEASE_NOTES_BYTES);
        assert_eq!(markdown_of(json!(exact)), Some(exact.clone()));
        for odd in [
            json!(format!("{exact}a")),
            json!(""),
            json!(null),
            json!(42),
            json!(["a"]),
        ] {
            assert_eq!(markdown_of(odd.clone()), None, "{odd}");
        }
    }

    #[test]
    fn long_release_notes_are_cut_at_a_char_boundary_with_a_marker_line() {
        let exact = "a".repeat(MAX_RELEASE_NOTES_BYTES);
        assert_eq!(notes_of(json!(exact)).as_deref(), Some(exact.as_str()));

        // Three-byte characters, so the cut point falls inside one.
        let long = "\u{20ac}".repeat(MAX_RELEASE_NOTES_BYTES);
        let notes = notes_of(json!(long)).expect("notes");
        assert!(notes.len() <= MAX_RELEASE_NOTES_BYTES, "{}", notes.len());
        assert!(notes.ends_with("\u{20ac}\n..."));
        let body = notes.strip_suffix(RELEASE_NOTES_TRUNCATION_MARK).unwrap();
        assert!(body.chars().all(|c| c == '\u{20ac}'));
        assert_eq!(
            clean_release_notes(&notes).as_deref(),
            Some(notes.as_str()),
            "cleaning is idempotent, so writer output comes back unchanged"
        );

        // Whitespace before the cut is not left dangling above the marker line.
        let spaced = format!(
            "{}   {}",
            "b".repeat(MAX_RELEASE_NOTES_BYTES - 6),
            "c".repeat(100)
        );
        let notes = clean_release_notes(&spaced).unwrap();
        assert_eq!(
            notes,
            format!("{}\n...", "b".repeat(MAX_RELEASE_NOTES_BYTES - 6))
        );
    }
}
