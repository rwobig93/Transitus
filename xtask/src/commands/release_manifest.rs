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
//!   minisign and the update client verifies. It carries the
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
//! it downloaded every job's artifacts into one dist directory. A dist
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
//! `--notes-file` (the `release-notes` job's plain `release-notes.txt`) is embedded
//! as `release_notes` and `--markdown-notes-file` (its `release-notes.app.md`) as
//! `release_notes_markdown`, so the notes the update client shows are covered by
//! the manifest signature like the version and hashes. The plain text is cleaned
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

/// Manifest kind and os/arch label of the release SBOM, which is not a package.
const SBOM_KIND: &str = "sbom";
const SBOM_PLATFORM: &str = "any";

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
    /// Markdown release notes for clients that draw them, at most [`MAX_RELEASE_NOTES_BYTES`]
    /// and never cut. Declared before `release_notes`, which has to stay the last line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_notes_markdown: Option<String>,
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

    /// Reads and cleans `--markdown-notes-file`. The file was asked for, so it must exist, be
    /// UTF-8, hold text and fit the limit: a cut would break its Markdown.
    pub fn load_markdown(path: &Path) -> Result<Self> {
        let bytes =
            fs::read(path).with_context(|| format!("failed to read `{}`", path.display()))?;
        let raw = String::from_utf8(bytes)
            .with_context(|| format!("`{}` is not UTF-8", path.display()))?;
        let notes = Self::clean(&raw)
            .with_context(|| format!("`{}` holds no release notes", path.display()))?;
        if notes.truncated {
            bail!(
                "`{}` exceeds {MAX_RELEASE_NOTES_BYTES} bytes; Markdown notes are not cut here",
                path.display()
            );
        }
        Ok(notes)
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
                     (pass --notes-file target/release/release-notes.txt)"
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
        PackageKind::Flatpak => ("flatpak", "linux"),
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
    markdown_notes: Option<ReleaseNotes>,
}

impl ReleaseManifestBuilder {
    pub fn new(dist: impl Into<PathBuf>, version: impl Into<String>) -> Result<Self> {
        let version = version.into();
        validate_version(&version)?;
        Ok(Self {
            dist: dist.into(),
            version,
            markdown_notes: None,
        })
    }

    /// Notes that become `release_notes_markdown`; without them the field is left out.
    #[must_use]
    pub fn with_markdown_notes(mut self, notes: Option<ReleaseNotes>) -> Self {
        self.markdown_notes = notes;
        self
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

    /// File name of this version's CycloneDX SBOM, which `scripts/release/generate-sbom.sh`
    /// writes into the dist directory.
    fn sbom_name(&self) -> String {
        format!("{PRODUCT}-{}.cdx.json", self.version)
    }

    /// Hashes every asset of this version in the dist directory, sorted by
    /// file name. The SBOM, when present, is listed as kind `sbom` for platform `any`, so the
    /// merged `SHA256SUMS` and the signed manifest cover it; it has no `SHA256SUMS.<kind>`
    /// fragment and does not count as a package kind.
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
            let (kind, os, arch) = if file_name == self.sbom_name() {
                (
                    SBOM_KIND.to_string(),
                    SBOM_PLATFORM.to_string(),
                    SBOM_PLATFORM.to_string(),
                )
            } else if let Some((kind, os, arch)) = self.classify(&file_name) {
                (naming::kind_name(kind), os, arch)
            } else {
                continue;
            };
            let path = entry.path();
            assets.push(ManifestAsset {
                sha256: sha256sums::hash_file(&path)?,
                size: entry.metadata()?.len(),
                name: file_name,
                kind,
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
            release_notes_markdown: self.markdown_notes.as_ref().map(|n| n.text.clone()),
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
    pub markdown_notes_file: Option<PathBuf>,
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
        let markdown_notes = self
            .markdown_notes_file
            .as_deref()
            .map(ReleaseNotes::load_markdown)
            .transpose()?;
        let manifest = ReleaseManifestBuilder::new(&self.dist, version)?
            .with_markdown_notes(markdown_notes)
            .build(commit, notes)?;
        let (sums, manifest_path) = manifest.write(&self.output_dir)?;
        println!("wrote {}", sums.display());
        println!("wrote {}", manifest_path.display());
        Ok(())
    }
}

#[cfg(test)]
mod tests;

/// Contract with the update client: the committed fixtures under
/// `crates/transitus-update/tests/fixtures/release-contract/` are the output of this builder, and
/// `transitus-update` verifies and parses the very same bytes (signed by the real `minisign`).
/// Neither crate depends on the other, so these byte-for-byte checks plus the client's tests over
/// the fixtures are what stop the writer and the reader drifting apart. After an intended change
/// run `scripts/release/regenerate-contract-fixtures.sh`.
#[cfg(test)]
mod client_contract_tests;
