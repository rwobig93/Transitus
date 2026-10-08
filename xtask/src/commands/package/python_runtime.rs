//! Fetches, checksum-verifies and stages the pinned python-build-standalone
//! interpreter consumed by 8-7's Python runner (1-7 step 7a).
//!
//! The interpreter is bundled into every package kind as its own
//! `python-runtime/` directory, separate from the `transitus`/`transitus-cli`
//! binaries' own files - see [`super::layout::PackageLayout`].

use super::sha256sums::hash_file;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Command as Process;

/// `packaging/python-runtime/manifest.toml`: which python-build-standalone
/// release, and which per-platform asset (with its sha256), to bundle.
#[derive(Debug, Deserialize)]
struct Manifest {
    /// The python-build-standalone GitHub release tag (a date, e.g.
    /// `20260924`), used to build the download URL.
    release: String,
    targets: Vec<ManifestTarget>,
}

#[derive(Debug, Deserialize)]
struct ManifestTarget {
    /// `"windows"` or `"linux"`, matching [`super::naming::host_arch`]'s
    /// companion OS label used elsewhere in this module.
    os: String,
    arch: String,
    /// The release asset's file name, e.g.
    /// `cpython-3.12.14+20260924-x86_64-pc-windows-msvc-install_only.tar.gz`.
    asset: String,
    /// Expected sha256 of the downloaded asset, copied from the release's
    /// own `SHA256SUMS` file - see the comment above each entry in
    /// `packaging/python-runtime/manifest.toml` for the exact source.
    sha256: String,
}

fn load_manifest(workspace_root: &Path) -> Result<Manifest> {
    let path = workspace_root
        .join("packaging")
        .join("python-runtime")
        .join("manifest.toml");
    let text = fs::read_to_string(&path)
        .with_context(|| format!("failed to read `{}`", path.display()))?;
    toml::from_str(&text).with_context(|| format!("failed to parse `{}`", path.display()))
}

/// Downloads (if not already cached under `target/package/downloads/`),
/// sha256-verifies, and extracts the pinned python-build-standalone
/// interpreter for `(os, arch)` into `staging_dir/python-runtime/`, fully
/// replacing any prior contents of that subdirectory.
///
/// Fails closed: a checksum mismatch removes the bad download and returns
/// an error rather than staging anything, per the security contract in
/// `temp/todo/1-7-packaging.md`.
pub fn stage(workspace_root: &Path, os: &str, arch: &str, staging_dir: &Path) -> Result<()> {
    let manifest = load_manifest(workspace_root)?;
    let target = manifest
        .targets
        .iter()
        .find(|t| t.os == os && t.arch == arch)
        .with_context(|| {
            format!("packaging/python-runtime/manifest.toml has no target for os={os} arch={arch}")
        })?;

    let downloads_dir = workspace_root
        .join("target")
        .join("package")
        .join("downloads");
    fs::create_dir_all(&downloads_dir)
        .with_context(|| format!("failed to create `{}`", downloads_dir.display()))?;
    let archive_path = downloads_dir.join(&target.asset);

    if !(archive_path.exists()
        && hash_file(&archive_path).ok().as_deref() == Some(target.sha256.as_str()))
    {
        download(&manifest.release, &target.asset, &archive_path)?;
        let actual = hash_file(&archive_path)?;
        if actual != target.sha256 {
            fs::remove_file(&archive_path).ok();
            bail!(
                "python-build-standalone asset `{}` sha256 mismatch: expected {}, got {actual} \
                 (downloaded file removed; re-run to retry, or re-verify the pin in \
                 packaging/python-runtime/manifest.toml against the release's SHA256SUMS)",
                target.asset,
                target.sha256
            );
        }
    }

    let dest = staging_dir.join("python-runtime");
    if dest.exists() {
        fs::remove_dir_all(&dest)
            .with_context(|| format!("failed to clear stale `{}`", dest.display()))?;
    }
    fs::create_dir_all(&dest).with_context(|| format!("failed to create `{}`", dest.display()))?;

    extract_stripping_top_level_dir(&archive_path, &dest)
}

/// Downloads `asset` from the python-build-standalone `release` tag via
/// `curl`, matching the checksum-verified prebuilt-binary pattern already
/// used in `ci/linux/Dockerfile` and `scripts/setup-windows-runner.ps1`,
/// rather than adding an HTTP client crate dependency just for this.
fn download(release: &str, asset: &str, dest: &Path) -> Result<()> {
    let url = format!(
        "https://github.com/astral-sh/python-build-standalone/releases/download/{release}/{asset}"
    );
    let status = Process::new("curl")
        .args(["-fL", "--retry", "3", "-o"])
        .arg(dest)
        .arg(&url)
        .status()
        .context("failed to spawn `curl`; is it on PATH? (bundled with Windows 10 1803+ and this workspace's Linux CI image)")?;
    if !status.success() {
        bail!(
            "`curl -fL -o {} {url}` exited with {status}",
            dest.display()
        );
    }
    Ok(())
}

/// Extracts a python-build-standalone `install_only` tarball, stripping its
/// single top-level `python/` directory so `dest` ends up containing
/// `bin/`/`DLLs/`/`lib/`/... directly.
///
/// `.pdb` debug symbols are skipped for every target: the Windows asset
/// carries about 150 MB of them. Linux symbols are dropped by pinning the
/// upstream `install_only_stripped` asset in the manifest instead.
fn extract_stripping_top_level_dir(archive_path: &Path, dest: &Path) -> Result<()> {
    let file = fs::File::open(archive_path)
        .with_context(|| format!("failed to open `{}`", archive_path.display()))?;
    extract_tar_gz(file, &archive_path.display().to_string(), dest)
}

/// Unpacks a gzip-compressed tarball read from `reader` (`label` names it in
/// errors); see [`extract_stripping_top_level_dir`].
fn extract_tar_gz(reader: impl Read, label: &str, dest: &Path) -> Result<()> {
    let decoder = flate2::read::GzDecoder::new(reader);
    let mut archive = tar::Archive::new(decoder);
    archive.set_preserve_permissions(true);

    for entry in archive
        .entries()
        .with_context(|| format!("failed to read entries of `{label}`"))?
    {
        let mut entry = entry.with_context(|| format!("failed to read an entry of `{label}`"))?;
        let entry_path = entry.path()?.into_owned();
        if entry_path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pdb"))
        {
            continue;
        }
        // The archive's only top-level entry is `python/`; strip it so the
        // staged directory's own root is python-build-standalone's `bin/`,
        // `lib/`, etc., not an extra `python/` layer.
        let Ok(relative) = entry_path.strip_prefix("python") else {
            continue;
        };
        if relative.as_os_str().is_empty() {
            continue;
        }
        let out_path = dest.join(relative);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create `{}`", parent.display()))?;
        }
        entry
            .unpack(&out_path)
            .with_context(|| format!("failed to extract `{}`", out_path.display()))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_gz(files: &[&str]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for name in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            builder.append_data(&mut header, name, &b"x"[..]).unwrap();
        }
        let tar = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut encoder, &tar).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn extraction_strips_the_top_level_dir_and_skips_pdb_files() {
        let archive = tar_gz(&[
            "python/python.exe",
            "python/python312.pdb",
            "python/DLLs/_ssl.pdb",
            "python/DLLs/_SSL.PDB",
            "python/lib/pdb.py",
        ]);
        let dest = tempfile::tempdir().unwrap();

        extract_tar_gz(&archive[..], "test.tar.gz", dest.path()).unwrap();

        assert!(dest.path().join("python.exe").is_file());
        assert!(dest.path().join("lib/pdb.py").is_file());
        assert!(!dest.path().join("python312.pdb").exists());
        assert!(!dest.path().join("DLLs/_ssl.pdb").exists());
        assert!(!dest.path().join("DLLs/_SSL.PDB").exists());
    }

    #[test]
    fn the_linux_runtime_is_the_stripped_asset() {
        let manifest = load_manifest(&crate::commands::workspace_root()).unwrap();
        let linux = manifest.targets.iter().find(|t| t.os == "linux").unwrap();

        assert!(
            linux.asset.ends_with("-install_only_stripped.tar.gz"),
            "the unstripped Linux asset carries 190 MB of debug info and breaks the artifact limit: {}",
            linux.asset
        );
    }

    #[test]
    fn parses_repo_manifest() {
        let workspace_root = crate::commands::workspace_root();
        let manifest = load_manifest(&workspace_root).expect("manifest.toml should parse");
        assert!(!manifest.release.is_empty());
        assert!(
            manifest.targets.iter().any(|t| t.os == "windows"),
            "manifest must pin a windows target"
        );
        assert!(
            manifest.targets.iter().any(|t| t.os == "linux"),
            "manifest must pin a linux target"
        );
        for target in &manifest.targets {
            assert_eq!(
                target.sha256.len(),
                64,
                "sha256 for {} must be 64 hex chars",
                target.asset
            );
        }
    }
}
