//! `xtask release-manifest`.
//!
//! Builds the two release-wide integrity files for one version from the
//! package artifacts gathered into a single dist directory (in CI: the
//! `merge-sha256sums` job in `ci/release.yml`, which downloads every
//! `package:*` job's artifacts):
//!
//! - `SHA256SUMS` - the canonical, merged `sha256sum -c` file covering every
//!   release asset, sorted by file name.
//! - `release-manifest.json` - the document the `sign-manifest` job signs with
//!   minisign and the update client (10-1/10-2) verifies. It carries the
//!   version (for rollback protection: the client refuses a manifest whose
//!   version is lower than or equal to the installed one) and every asset's
//!   name, kind, platform, size and SHA-256.
//!
//! ## Why hashes are recomputed rather than concatenated
//!
//! Each `package:*` job now publishes its own `SHA256SUMS.<kind>` fragment
//! (`xtask package <kind>`, via `package::sha256sums::write_kind_fragment`)
//! instead of every job sharing the single `SHA256SUMS` artifact path that
//! `merge-sha256sums` (`ci/release.yml`) used to see only the last of, once
//! it downloaded all five jobs' artifacts into one dist directory. A dist
//! directory can also carry files from other versions (a persistent Windows
//! runner directory or a restored cache). So the canonical file is
//! recomputed from the artifact files themselves, filtered to
//! `transitus-<version>-*`, and every line of every kind's fragment is
//! merged and cross-checked against it.
//!
//! ## Fail-closed rules
//!
//! - The version must be `MAJOR.MINOR.PATCH` (from `--version` or
//!   `CI_COMMIT_TAG`); the `0.0.0-dev` fallback of `package::naming` is
//!   rejected, so a development build can never be turned into a manifest.
//! - Every [`PackageKind`] must contribute at least one asset.
//! - Every [`PackageKind`]'s `SHA256SUMS.<kind>` fragment must be present in
//!   the dist directory.
//! - Two fragments naming the same file must agree on its hash.
//! - A fragment line for this version whose file is missing, or whose hash
//!   does not match the artifact on disk, fails the command.
//!
//! Building the manifest here, in a job that holds no secrets, keeps the
//! `sign-manifest` job down to decoding the key and running `minisign`, so the
//! signing key is never in scope while Rust dependency code (build scripts,
//! proc macros) is compiled or executed.
//!
//! ## Signed release notes
//!
//! `--notes-file` (the `release-notes` job's `release-notes.md`) is embedded
//! as `release_notes`, so the notes the update client shows are covered by
//! the manifest signature like the version and hashes. The text is cleaned
//! ([`ReleaseNotes::clean`]: CRLF to LF, control characters other than newline
//! and tab removed, trimmed, cut to 16 KiB with a `...` line) by the same
//! rules `transitus-update` applies when reading. In a tag pipeline
//! (`CI_COMMIT_TAG` set) missing or empty notes fail the command; elsewhere
//! they are optional, and without them the field is omitted, so the manifest
//! bytes are exactly those of a release before the field existed (schema
//! version 1 either way: the field is optional and additive).

use super::XtaskCommand;
use super::package::{naming, sha256sums};
use crate::cli::PackageKind;
use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Release versions are plain SemVer cores, matching the `v*` tag rule in
/// `ci/release.yml` and `xtask version next`'s output.
static VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+$").expect("valid regex"));

/// Manifest format version, bumped on any breaking change to the JSON shape
/// so the update client can refuse formats it does not understand.
const SCHEMA_VERSION: u32 = 1;

/// Product name recorded in the manifest and used as the artifact prefix.
const PRODUCT: &str = "transitus";

/// The signed release manifest.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub name: String,
    pub version: String,
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub assets: Vec<ManifestAsset>,
    /// Plain-text release notes, cleaned by [`ReleaseNotes::clean`]; last, so
    /// `scripts/release/publish-release.sh` can read it as the final line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
}

/// Longest release notes embedded, in UTF-8 bytes (`MAX_RELEASE_NOTES_BYTES`
/// in `transitus-update`'s `manifest.rs`).
pub const MAX_RELEASE_NOTES_BYTES: usize = 16 * 1024;
/// The last line of truncated notes.
const TRUNCATION_MARK: &str = "\n...";

/// Release notes cleaned for the manifest. Only [`ReleaseNotes::clean`]
/// makes one, so the builder can never embed raw text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseNotes {
    text: String,
    truncated: bool,
}

impl ReleaseNotes {
    /// CRLF to LF, control characters other than `\n` and `\t` removed,
    /// trimmed, and cut to [`MAX_RELEASE_NOTES_BYTES`] at a character
    /// boundary with a final `...` line. Mirrors `clean_release_notes` in
    /// `transitus-update` (pinned by the `release-manifest-1.2.4.json` contract
    /// fixture). `None` when nothing is left.
    pub fn clean(raw: &str) -> Option<Self> {
        let kept: String = raw
            .replace("\r\n", "\n")
            .chars()
            .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
            .collect();
        let text = kept.trim();
        if text.is_empty() {
            return None;
        }
        if text.len() <= MAX_RELEASE_NOTES_BYTES {
            return Some(Self {
                text: text.to_string(),
                truncated: false,
            });
        }
        let mut cut = MAX_RELEASE_NOTES_BYTES - TRUNCATION_MARK.len();
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        Some(Self {
            text: format!("{}{TRUNCATION_MARK}", text[..cut].trim_end()),
            truncated: true,
        })
    }

    /// Reads and cleans `--notes-file`. With `ci_commit_tag` set (a tag
    /// pipeline) the notes are required: no flag, a missing file or notes
    /// that clean to nothing fail. Otherwise each of those only warns and
    /// yields `None`. A file that is not UTF-8 always fails.
    pub fn load(path: Option<&Path>, ci_commit_tag: Option<&str>) -> Result<Option<Self>> {
        let tag = ci_commit_tag.map(str::trim).filter(|tag| !tag.is_empty());
        let missing = |why: String| -> Result<Option<Self>> {
            match tag {
                Some(tag) => bail!(
                    "{why}; a release ({tag}) must carry signed release notes \
                     (pass --notes-file target/release/release-notes.md)"
                ),
                None => {
                    eprintln!(
                        "release-manifest: warning: {why}; writing the manifest without release notes"
                    );
                    Ok(None)
                }
            }
        };
        let Some(path) = path else {
            return missing("no --notes-file given".to_string());
        };
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return missing(format!("`{}` does not exist", path.display()));
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to read `{}`", path.display()));
            }
        };
        let raw = String::from_utf8(bytes)
            .with_context(|| format!("`{}` is not UTF-8", path.display()))?;
        let Some(notes) = Self::clean(&raw) else {
            return missing(format!("`{}` holds no release notes", path.display()));
        };
        if notes.truncated {
            eprintln!(
                "release-manifest: warning: release notes from `{}` exceed {MAX_RELEASE_NOTES_BYTES} bytes; truncated with a `...` line",
                path.display()
            );
        }
        Ok(Some(notes))
    }
}

/// One release asset in the manifest.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ManifestAsset {
    pub name: String,
    pub kind: String,
    pub os: String,
    pub arch: String,
    pub size: u64,
    pub sha256: String,
}

/// File extension and target OS of each package kind, matching the
/// `naming::artifact_name` calls in each packager. Exhaustive on purpose: a
/// new [`PackageKind`] fails to compile until it is described here.
fn kind_spec(kind: PackageKind) -> (&'static str, &'static str) {
    match kind {
        PackageKind::Msi => ("msi", "windows"),
        PackageKind::Zip => ("zip", "windows"),
        PackageKind::Deb => ("deb", "linux"),
        PackageKind::AppImage => ("AppImage", "linux"),
        PackageKind::Tarball => ("tar.gz", "linux"),
    }
}

/// Validates a release version, rejecting anything but `MAJOR.MINOR.PATCH`.
fn validate_version(version: &str) -> Result<()> {
    if !VERSION_RE.is_match(version) {
        bail!(
            "`{version}` is not a release version (expected MAJOR.MINOR.PATCH); pass \
             `--version X.Y.Z` or run in a `vX.Y.Z` tag pipeline"
        );
    }
    Ok(())
}

/// Collects, validates and cross-checks the assets of one release version.
pub struct ReleaseManifestBuilder {
    dist: PathBuf,
    version: String,
}

impl ReleaseManifestBuilder {
    pub fn new(dist: impl Into<PathBuf>, version: impl Into<String>) -> Result<Self> {
        let version = version.into();
        validate_version(&version)?;
        Ok(Self {
            dist: dist.into(),
            version,
        })
    }

    fn prefix(&self) -> String {
        format!("{PRODUCT}-{}-", self.version)
    }

    /// Classifies `file_name` as an asset of this version, or `None` if it
    /// belongs to another version or is not a package artifact at all.
    fn classify(&self, file_name: &str) -> Option<(PackageKind, String, String)> {
        let rest = file_name.strip_prefix(&self.prefix())?;
        PackageKind::value_variants().iter().find_map(|&kind| {
            let (ext, os) = kind_spec(kind);
            let platform = rest.strip_suffix(&format!(".{ext}"))?;
            let (file_os, arch) = platform.split_once('-')?;
            (file_os == os && !arch.is_empty() && !arch.contains('.'))
                .then(|| (kind, file_os.to_string(), arch.to_string()))
        })
    }

    /// Hashes every asset of this version in the dist directory, sorted by
    /// file name.
    pub fn collect_assets(&self) -> Result<Vec<ManifestAsset>> {
        let entries = fs::read_dir(&self.dist)
            .with_context(|| format!("failed to read dist dir `{}`", self.dist.display()))?;
        let mut assets = Vec::new();
        for entry in entries {
            let entry = entry.context("failed to read a dist dir entry")?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Some(file_name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some((kind, os, arch)) = self.classify(&file_name) else {
                continue;
            };
            let path = entry.path();
            assets.push(ManifestAsset {
                sha256: sha256sums::hash_file(&path)?,
                size: entry.metadata()?.len(),
                name: file_name,
                kind: naming::kind_name(kind),
                os,
                arch,
            });
        }
        assets.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(assets)
    }

    /// Fails unless every package kind contributed at least one asset.
    fn require_all_kinds(&self, assets: &[ManifestAsset]) -> Result<()> {
        let missing: Vec<String> = PackageKind::value_variants()
            .iter()
            .map(|&kind| naming::kind_name(kind))
            .filter(|name| !assets.iter().any(|a| &a.kind == name))
            .collect();
        if !missing.is_empty() {
            bail!(
                "no `{}` asset for kind(s) {} in `{}`; a release must contain every package kind",
                self.prefix(),
                missing.join(", "),
                self.dist.display()
            );
        }
        Ok(())
    }

    /// Merges every [`PackageKind`]'s `SHA256SUMS.<kind>` fragment from the
    /// dist directory and cross-checks the merged entries against the
    /// recomputed hashes. Fails closed if a kind's fragment file is missing,
    /// if two fragments disagree on a shared file name's hash, if a
    /// fragment lists a file this version does not have, or if a fragment's
    /// hash does not match the artifact on disk. Lines for other versions
    /// are merged (for cross-fragment agreement) but not cross-checked
    /// against `assets`.
    fn merge_fragments(&self, assets: &[ManifestAsset]) -> Result<usize> {
        let computed: BTreeMap<&str, &str> = assets
            .iter()
            .map(|a| (a.name.as_str(), a.sha256.as_str()))
            .collect();

        // name -> (hash, path of the fragment that first recorded it).
        let mut merged: BTreeMap<String, (String, PathBuf)> = BTreeMap::new();
        for &kind in PackageKind::value_variants() {
            let kind = naming::kind_name(kind);
            let fragment_path = sha256sums::fragment_path(&self.dist, &kind);
            let fragment = fs::read_to_string(&fragment_path).with_context(|| {
                format!(
                    "missing `{}`; every package:{kind} CI job must publish its own \
                     SHA256SUMS.{kind} fragment",
                    fragment_path.display()
                )
            })?;
            for line in fragment.lines().filter(|l| !l.trim().is_empty()) {
                let Some((hash, name)) = line.split_once("  ").or_else(|| line.split_once(" *"))
                else {
                    bail!("malformed line in `{}`: `{line}`", fragment_path.display());
                };
                if let Some((existing_hash, existing_path)) = merged.get(name) {
                    if !existing_hash.eq_ignore_ascii_case(hash) {
                        bail!(
                            "`{name}` hashes differently in `{}` ({existing_hash}) and `{}` ({hash})",
                            existing_path.display(),
                            fragment_path.display()
                        );
                    }
                    continue;
                }
                merged.insert(name.to_string(), (hash.to_string(), fragment_path.clone()));
            }
        }

        let mut checked = 0;
        for (name, (hash, fragment_path)) in &merged {
            if self.classify(name).is_none() {
                continue;
            }
            match computed.get(name.as_str()) {
                None => bail!(
                    "`{}` lists `{name}` but that artifact is not in `{}`",
                    fragment_path.display(),
                    self.dist.display()
                ),
                Some(expected) if !expected.eq_ignore_ascii_case(hash) => bail!(
                    "SHA-256 mismatch for `{name}`: fragment has {hash}, artifact hashes to {expected}"
                ),
                Some(_) => checked += 1,
            }
        }
        Ok(checked)
    }

    /// Builds the manifest, failing closed on any missing kind, missing
    /// fragment, conflicting fragment or fragment/artifact mismatch. `notes`
    /// become `release_notes`; without them the field is left out.
    pub fn build(
        &self,
        commit: Option<String>,
        notes: Option<ReleaseNotes>,
    ) -> Result<ReleaseManifest> {
        let assets = self.collect_assets()?;
        self.require_all_kinds(&assets)?;
        let checked = self.merge_fragments(&assets)?;
        eprintln!(
            "release-manifest: {} asset(s) for {}, {checked} cross-checked against the merged SHA256SUMS.<kind> fragments",
            assets.len(),
            self.version
        );
        Ok(ReleaseManifest {
            schema_version: SCHEMA_VERSION,
            name: PRODUCT.to_string(),
            version: self.version.clone(),
            tag: format!("v{}", self.version),
            commit,
            assets,
            release_notes: notes.map(|notes| notes.text),
        })
    }
}

impl ReleaseManifest {
    /// `sha256sum -c`-compatible text: `<sha256>  <name>` per asset, LF, sorted.
    pub fn sha256sums(&self) -> String {
        self.assets
            .iter()
            .map(|a| format!("{}  {}\n", a.sha256, a.name))
            .collect()
    }

    /// Pretty-printed JSON with a trailing newline (the exact bytes signed).
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self).context("failed to serialize manifest")? + "\n")
    }

    /// Writes `SHA256SUMS` and `release-manifest.json` into `output_dir`.
    pub fn write(&self, output_dir: &Path) -> Result<(PathBuf, PathBuf)> {
        fs::create_dir_all(output_dir)
            .with_context(|| format!("failed to create `{}`", output_dir.display()))?;
        let sums = output_dir.join("SHA256SUMS");
        let manifest = output_dir.join("release-manifest.json");
        fs::write(&sums, self.sha256sums())
            .with_context(|| format!("failed to write `{}`", sums.display()))?;
        fs::write(&manifest, self.to_json()?)
            .with_context(|| format!("failed to write `{}`", manifest.display()))?;
        Ok((sums, manifest))
    }
}

/// Builds the canonical `SHA256SUMS` and `release-manifest.json`.
pub struct ReleaseManifestCommand {
    pub dist: PathBuf,
    pub version: Option<String>,
    pub commit: Option<String>,
    pub output_dir: PathBuf,
    pub notes_file: Option<PathBuf>,
}

impl XtaskCommand for ReleaseManifestCommand {
    fn name(&self) -> &'static str {
        "release-manifest"
    }

    fn run(&self) -> Result<()> {
        let version = naming::resolve_version(self.version.as_deref());
        let commit = self
            .commit
            .clone()
            .or_else(|| std::env::var("CI_COMMIT_SHA").ok())
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let ci_commit_tag = std::env::var("CI_COMMIT_TAG").ok();
        let notes = ReleaseNotes::load(self.notes_file.as_deref(), ci_commit_tag.as_deref())?;
        let manifest = ReleaseManifestBuilder::new(&self.dist, version)?.build(commit, notes)?;
        let (sums, manifest_path) = manifest.write(&self.output_dir)?;
        println!("wrote {}", sums.display());
        println!("wrote {}", manifest_path.display());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Command;
    use crate::commands::dispatch;

    const ALL_KINDS: [&str; 5] = [
        "transitus-1.2.3-windows-x86_64.msi",
        "transitus-1.2.3-windows-x86_64.zip",
        "transitus-1.2.3-linux-x86_64.deb",
        "transitus-1.2.3-linux-x86_64.AppImage",
        "transitus-1.2.3-linux-x86_64.tar.gz",
    ];

    // Parallel to ALL_KINDS: the CLI/fragment-suffix name of each entry's kind.
    const ALL_KIND_NAMES: [&str; 5] = ["msi", "zip", "deb", "appimage", "tarball"];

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
        // Every kind's own SHA256SUMS.<kind> fragment (as ci/package.yml's five
        // package:* jobs each publish) is present and merged without collision.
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
    fn fails_closed_when_a_package_kind_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), &ALL_KINDS[..4]);
        let error = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
            .unwrap()
            .build(None, None)
            .unwrap_err();
        assert!(error.to_string().contains("tarball"), "{error}");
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
        let dir = tempfile::tempdir().unwrap();
        seed(dir.path(), &ALL_KINDS);
        // Every asset is built (require_all_kinds passes), but the tarball
        // job never published its SHA256SUMS.tarball fragment.
        for (name, kind) in ALL_KINDS.iter().zip(ALL_KIND_NAMES.iter()).take(4) {
            let path = dir.path().join(name);
            sha256sums::write_kind_fragment(dir.path(), kind, std::slice::from_ref(&path)).unwrap();
        }

        let error = ReleaseManifestBuilder::new(dir.path(), "1.2.3")
            .unwrap()
            .build(None, None)
            .unwrap_err();
        assert!(error.to_string().contains("SHA256SUMS.tarball"), "{error}");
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
        assert_eq!(sums.lines().count(), 5);
        assert!(
            sums.lines()
                .all(|l| l.split("  ").next().unwrap().len() == 64)
        );

        let json = fs::read_to_string(json).unwrap();
        assert!(json.ends_with("}\n"));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["version"], "1.2.3");
        assert!(value.get("commit").is_none());
        assert_eq!(value["assets"].as_array().unwrap().len(), 5);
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
}

/// Contract with the update client: the committed fixtures under
/// `crates/transitus-update/tests/fixtures/release-contract/` are the output of this builder, and
/// `transitus-update` verifies and parses the very same bytes (signed by the real `minisign`).
/// Neither crate depends on the other, so these byte-for-byte checks plus the client's tests over
/// the fixtures are what stop the writer and the reader drifting apart. After an intended change
/// run `scripts/release/regenerate-contract-fixtures.sh`.
#[cfg(test)]
mod client_contract_tests {
    use super::*;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const KINDS: [(&str, &str); 5] = [
        ("msi", "windows-x86_64.msi"),
        ("zip", "windows-x86_64.zip"),
        ("deb", "linux-x86_64.deb"),
        ("appimage", "linux-x86_64.AppImage"),
        ("tarball", "linux-x86_64.tar.gz"),
    ];

    /// The release notes `scripts/release/regenerate-contract-fixtures.sh` seeds the 1.2.4
    /// fixture with (keep the two byte-identical): CRLF lines, surrounding blank space, a
    /// non-ASCII character, a BEL control character that cleaning drops, a tab, quotes and
    /// backslashes for the JSON escaping.
    const NOTES_SEED: &str = "  ## [1.2.4] - 2026-10-03\r\n\r\n### Features\r\n\r\n- R\u{e9}sum\u{e9} downloads\u{7} after a dropped connection\r\n- Signed notes:\t\"quoted\" and \\backslash\\\r\n\r\n";

    /// Builds the manifest the way `scripts/release/regenerate-contract-fixtures.sh` does: every
    /// asset's content is its own file name, with one `SHA256SUMS.<kind>` fragment per kind.
    fn build_json(version: &str, notes: Option<&str>) -> String {
        let dir = tempfile::tempdir().unwrap();
        for (kind, suffix) in KINDS {
            let name = format!("transitus-{version}-{suffix}");
            let path = dir.path().join(&name);
            fs::write(&path, name.as_bytes()).unwrap();
            sha256sums::write_kind_fragment(dir.path(), kind, std::slice::from_ref(&path)).unwrap();
        }
        let notes = notes.map(|text| {
            let file = dir.path().join("release-notes.md");
            fs::write(&file, text).unwrap();
            ReleaseNotes::load(Some(&file), None).unwrap().unwrap()
        });
        ReleaseManifestBuilder::new(dir.path(), version)
            .unwrap()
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
                "../../../crates/transitus-update/tests/fixtures/release-contract/release-manifest-1.2.3.json"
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
                "../../../crates/transitus-update/tests/fixtures/release-contract/release-manifest-1.2.2.json"
            ),
        );
    }

    #[test]
    fn builder_output_with_notes_equals_the_committed_client_fixture() {
        let json = build_json("1.2.4", Some(NOTES_SEED));
        assert_eq!(
            json,
            include_str!(
                "../../../crates/transitus-update/tests/fixtures/release-contract/release-manifest-1.2.4.json"
            ),
            "the manifest with release notes drifted from the update client's fixture"
        );
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value["release_notes"],
            "## [1.2.4] - 2026-10-03\n\n### Features\n\n- R\u{e9}sum\u{e9} downloads after a dropped connection\n- Signed notes:\t\"quoted\" and \\backslash\\"
        );
        assert!(
            json.trim_end().ends_with("\"\n}") && json.contains("\n  \"release_notes\": \""),
            "release_notes is the last top-level line (publish-release.sh reads it there)"
        );
    }
}
