//! `SHA256SUMS` generation (1-7 step 8): one hash line per artifact produced
//! by a single `xtask package <kind>` invocation, in the standard
//! `sha256sum -c`-compatible format so 1-8's release manifest (and any
//! developer) can verify a downloaded artifact with the stock `sha256sum`
//! or `Get-FileHash` tooling rather than anything Transitus-specific.

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Computes the SHA-256 of `path` and returns it as a lowercase hex string.
pub fn hash_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)
        .with_context(|| format!("failed to open `{}` for hashing", path.display()))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)
        .with_context(|| format!("failed to read `{}` while hashing", path.display()))?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// The SHA-256 of each artifact of one packaging run keyed by file name,
/// computed once so every sums file written from it shares the same hashes.
pub struct ArtifactHashes {
    entries: BTreeMap<String, String>,
}

impl ArtifactHashes {
    /// Hashes every path in `artifacts` with [`hash_file`].
    pub fn new(artifacts: &[PathBuf]) -> Result<Self> {
        Self::with_hasher(artifacts, hash_file)
    }

    fn with_hasher(
        artifacts: &[PathBuf],
        mut hash: impl FnMut(&Path) -> Result<String>,
    ) -> Result<Self> {
        let mut entries = BTreeMap::new();
        for artifact in artifacts {
            let file_name = artifact
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| format!("`{}` has no valid UTF-8 file name", artifact.display()))?
                .to_string();
            entries.insert(file_name, hash(artifact)?);
        }
        Ok(Self { entries })
    }

    fn write_lines(entries: &BTreeMap<String, String>, sums_path: &Path) -> Result<()> {
        let mut out = fs::File::create(sums_path)
            .with_context(|| format!("failed to create `{}`", sums_path.display()))?;
        for (file_name, hash) in entries {
            writeln!(out, "{hash}  {file_name}")
                .with_context(|| format!("failed to write `{}`", sums_path.display()))?;
        }
        Ok(())
    }

    /// Upserts a `SHA256SUMS`-format file at `sums_path` with one
    /// `<sha256>  <filename>` line per artifact (all of which must already
    /// live directly inside `sums_path`'s parent directory): any pre-existing
    /// file at `sums_path` is read first, entries for these artifacts' file
    /// names are replaced (or added), every other pre-existing line is kept,
    /// and the result is rewritten sorted by file name for a deterministic
    /// diff. Two spaces between hash and name, LF line endings, no path
    /// components in the filename column - this is exactly what `sha256sum -c`
    /// and PowerShell's `Get-FileHash -Algorithm SHA256` comparisons expect.
    fn upsert_sums_file(&self, sums_path: &Path) -> Result<PathBuf> {
        let mut entries: BTreeMap<String, String> = BTreeMap::new();
        if let Ok(existing) = fs::read_to_string(sums_path) {
            for line in existing.lines() {
                if let Some((hash, name)) = line.split_once("  ") {
                    entries.insert(name.to_string(), hash.to_string());
                }
            }
        }
        entries.extend(self.entries.clone());
        Self::write_lines(&entries, sums_path)?;
        Ok(sums_path.to_path_buf())
    }

    /// Upserts the unified `SHA256SUMS` file in `dist_dir`, covering every kind
    /// built into that directory.
    ///
    /// This is deliberately not a blind overwrite: `xtask package msi` and
    /// `xtask package zip` share one `target/package/dist/` on the same Windows
    /// host (a developer running both locally), and a cache-restored `target/`
    /// can carry a prior run's `SHA256SUMS` into a fresh invocation for a
    /// different kind - either way, a later `xtask package <kind>` invocation
    /// must not erase an earlier one's line. This file is for local, single-host
    /// convenience only: CI jobs each publish their own [`fragment_path`]
    /// instead, because every `package:*` job in `ci/package.yml` uploads its
    /// artifacts under the same path, and GitLab keeps only the last upload for
    /// a colliding path when a later job downloads them all (see
    /// `release_manifest`'s module docs for how the fragments are merged back
    /// into one canonical `SHA256SUMS`).
    pub fn write_sha256sums(&self, dist_dir: &Path) -> Result<PathBuf> {
        self.upsert_sums_file(&dist_dir.join("SHA256SUMS"))
    }

    /// Writes (overwrites) `kind`'s `SHA256SUMS.<kind>` fragment in `dist_dir`,
    /// the file each `package:*` CI job uploads as its own artifact so a later
    /// job's identically-named fragment can no longer clobber it (unlike the
    /// unified `SHA256SUMS`, this file is specific to one kind, so there is
    /// nothing pre-existing to preserve).
    pub fn write_kind_fragment(&self, dist_dir: &Path, kind: &str) -> Result<PathBuf> {
        let sums_path = fragment_path(dist_dir, kind);
        Self::write_lines(&self.entries, &sums_path)?;
        Ok(sums_path)
    }
}

/// Hashes `artifacts` and upserts the unified `SHA256SUMS` file in `dist_dir`.
#[cfg(test)]
pub fn write_sha256sums(dist_dir: &Path, artifacts: &[PathBuf]) -> Result<PathBuf> {
    ArtifactHashes::new(artifacts)?.write_sha256sums(dist_dir)
}

/// The path of one package kind's `SHA256SUMS.<kind>` fragment in
/// `dist_dir`, e.g. `SHA256SUMS.msi`. `kind` is the CLI name from
/// [`super::naming::kind_name`].
pub fn fragment_path(dist_dir: &Path, kind: &str) -> PathBuf {
    dist_dir.join(format!("SHA256SUMS.{kind}"))
}

/// Hashes `artifacts` and writes `kind`'s `SHA256SUMS.<kind>` fragment in
/// `dist_dir`.
#[cfg(test)]
pub fn write_kind_fragment(dist_dir: &Path, kind: &str, artifacts: &[PathBuf]) -> Result<PathBuf> {
    ArtifactHashes::new(artifacts)?.write_kind_fragment(dist_dir, kind)
}

/// Writes the unified `SHA256SUMS` and `kind`'s `SHA256SUMS.<kind>` fragment
/// from one hash of each artifact, returning both paths in that order.
pub fn write_both(
    dist_dir: &Path,
    kind: &str,
    artifacts: &[PathBuf],
) -> Result<(PathBuf, PathBuf)> {
    let hashes = ArtifactHashes::new(artifacts)?;
    Ok((
        hashes.write_sha256sums(dist_dir)?,
        hashes.write_kind_fragment(dist_dir, kind)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn hash_file_matches_known_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hello.txt");
        fs::write(&path, b"hello world\n").unwrap();

        // Reference value: `printf 'hello world\n' | sha256sum`.
        let expected = "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447";
        assert_eq!(hash_file(&path).unwrap(), expected);
    }

    #[test]
    fn write_sha256sums_produces_sorted_two_space_separated_lines() {
        let dir = tempfile::tempdir().unwrap();
        let b_path = dir.path().join("b.zip");
        let a_path = dir.path().join("a.zip");
        fs::write(&b_path, b"b").unwrap();
        fs::write(&a_path, b"a").unwrap();

        let sums_path = write_sha256sums(dir.path(), &[b_path.clone(), a_path.clone()]).unwrap();
        let contents = fs::read_to_string(&sums_path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();

        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with("  a.zip"));
        assert!(lines[1].ends_with("  b.zip"));
        assert_eq!(lines[0].split("  ").next().unwrap().len(), 64);
    }

    #[test]
    fn write_sha256sums_upserts_rather_than_overwriting() {
        let dir = tempfile::tempdir().unwrap();
        let a_path = dir.path().join("a.zip");
        let b_path = dir.path().join("b.msi");
        fs::write(&a_path, b"a").unwrap();
        fs::write(&b_path, b"b").unwrap();

        // First run only produces a.zip.
        write_sha256sums(dir.path(), std::slice::from_ref(&a_path)).unwrap();
        // A later run producing b.msi must not drop a.zip's line.
        let sums_path = write_sha256sums(dir.path(), &[b_path]).unwrap();
        let contents = fs::read_to_string(&sums_path).unwrap();

        assert!(contents.contains("  a.zip\n"));
        assert!(contents.contains("  b.msi\n"));
        assert_eq!(contents.lines().count(), 2);
    }

    #[test]
    fn write_kind_fragment_writes_a_kind_suffixed_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transitus-1.0.0-windows-x86_64.msi");
        fs::write(&path, b"msi").unwrap();

        let fragment = write_kind_fragment(dir.path(), "msi", std::slice::from_ref(&path)).unwrap();

        assert_eq!(fragment, dir.path().join("SHA256SUMS.msi"));
        assert!(!dir.path().join("SHA256SUMS").exists());
        let contents = fs::read_to_string(&fragment).unwrap();
        assert!(contents.ends_with("  transitus-1.0.0-windows-x86_64.msi\n"));
    }

    #[test]
    fn write_kind_fragment_does_not_collide_across_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let msi_path = dir.path().join("transitus-1.0.0-windows-x86_64.msi");
        let zip_path = dir.path().join("transitus-1.0.0-windows-x86_64.zip");
        fs::write(&msi_path, b"msi").unwrap();
        fs::write(&zip_path, b"zip").unwrap();

        write_kind_fragment(dir.path(), "msi", std::slice::from_ref(&msi_path)).unwrap();
        write_kind_fragment(dir.path(), "zip", std::slice::from_ref(&zip_path)).unwrap();

        let msi_contents = fs::read_to_string(dir.path().join("SHA256SUMS.msi")).unwrap();
        let zip_contents = fs::read_to_string(dir.path().join("SHA256SUMS.zip")).unwrap();
        assert!(msi_contents.contains("transitus-1.0.0-windows-x86_64.msi"));
        assert!(!msi_contents.contains("zip"));
        assert!(zip_contents.contains("transitus-1.0.0-windows-x86_64.zip"));
    }

    #[test]
    fn write_both_writes_identical_lines_to_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let a_path = dir.path().join("a.zip");
        let b_path = dir.path().join("b.zip");
        fs::write(&a_path, b"a").unwrap();
        fs::write(&b_path, b"b").unwrap();

        let (sums, fragment) = write_both(dir.path(), "zip", &[b_path, a_path]).unwrap();

        assert_eq!(sums, dir.path().join("SHA256SUMS"));
        assert_eq!(fragment, dir.path().join("SHA256SUMS.zip"));
        let sums_contents = fs::read_to_string(&sums).unwrap();
        assert_eq!(sums_contents, fs::read_to_string(&fragment).unwrap());
        assert_eq!(sums_contents.lines().count(), 2);
        assert!(sums_contents.lines().next().unwrap().ends_with("  a.zip"));
    }

    #[test]
    fn writers_reuse_the_hashes_instead_of_hashing_again() {
        let dir = tempfile::tempdir().unwrap();
        let a_path = dir.path().join("a.zip");
        let b_path = dir.path().join("b.zip");
        fs::write(&a_path, b"a").unwrap();
        fs::write(&b_path, b"b").unwrap();

        let mut calls = 0;
        let hashes = ArtifactHashes::with_hasher(&[a_path, b_path], |path| {
            calls += 1;
            hash_file(path)
        })
        .unwrap();
        hashes.write_sha256sums(dir.path()).unwrap();
        hashes.write_kind_fragment(dir.path(), "zip").unwrap();

        assert_eq!(calls, 2);
    }
}
