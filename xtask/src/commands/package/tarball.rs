//! `TarballPackager`: the portable Linux tarball (1-7 step 6).

use super::hooks_guard::BuildFlavor;
use super::layout::{PackageLayout, TargetOs};
use super::naming::{artifact_name, host_arch};
use anyhow::{Context, Result};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

pub struct TarballPackager;

impl TarballPackager {
    pub fn build(version: &str, flavor: BuildFlavor) -> Result<PathBuf> {
        let layout = PackageLayout::stage("tarball", version, TargetOs::Linux, flavor)?;
        layout.assert_binaries_present()?;

        layout.write_portable_marker()?;

        let readme_src = layout.workspace_root.join("packaging/tarball/README");
        fs::copy(&readme_src, layout.dir.join("README"))
            .with_context(|| format!("failed to copy `{}`", readme_src.display()))?;

        let dist_dir = layout
            .workspace_root
            .join("target")
            .join("package")
            .join("dist");
        fs::create_dir_all(&dist_dir)
            .with_context(|| format!("failed to create `{}`", dist_dir.display()))?;
        let out_path = dist_dir.join(artifact_name(version, "linux", host_arch(), "tar.gz"));

        Self::write_archive(&layout.dir, &out_path)?;

        Ok(out_path)
    }

    /// Writes `dir` into the gzip tarball `out_path`.
    ///
    /// `append_dir_all` faithfully preserves each staged file's own Unix permission bits
    /// (already correct: `cargo build` produces executable binaries, `PackageLayout` copies
    /// them with `std::fs::copy`, which preserves permissions, and `python_runtime::stage`
    /// extracts python-build-standalone's own tarball with `set_preserve_permissions(true)`),
    /// so no separate per-entry mode bookkeeping is needed here.
    ///
    /// Symlinks stay symlinks: archiving their targets would store `python3`, `python` and
    /// `libpython3.12.so` as full copies of the interpreter, which gzip's 32 KiB window cannot
    /// deduplicate.
    fn write_archive(dir: &Path, out_path: &Path) -> Result<()> {
        let file = File::create(out_path)
            .with_context(|| format!("failed to create `{}`", out_path.display()))?;
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        builder.follow_symlinks(false);
        builder
            .append_dir_all(".", dir)
            .with_context(|| format!("failed to write `{}`", out_path.display()))?;
        builder
            .into_inner()
            .and_then(|encoder| encoder.finish())
            .with_context(|| format!("failed to finalize `{}`", out_path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn symlinks_are_archived_as_symlinks() {
        let stage = tempfile::tempdir().unwrap();
        fs::create_dir_all(stage.path().join("python-runtime/bin")).unwrap();
        fs::write(
            stage.path().join("python-runtime/bin/python3.12"),
            vec![7u8; 4096],
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "python3.12",
            stage.path().join("python-runtime/bin/python3"),
        )
        .unwrap();
        let out = tempfile::tempdir().unwrap();
        let archive = out.path().join("t.tar.gz");

        TarballPackager::write_archive(stage.path(), &archive).unwrap();

        let decoder = flate2::read::GzDecoder::new(File::open(&archive).unwrap());
        let mut entries = std::collections::BTreeMap::new();
        for entry in tar::Archive::new(decoder).entries().unwrap() {
            let entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            let target = entry.link_name().unwrap().map(|t| t.into_owned());
            entries.insert(path, (entry.header().entry_type(), entry.size(), target));
        }
        let link = &entries[Path::new("python-runtime/bin/python3")];
        assert_eq!(link.0, tar::EntryType::Symlink);
        assert_eq!(link.1, 0);
        assert_eq!(link.2.as_deref(), Some(Path::new("python3.12")));
        let real = &entries[Path::new("python-runtime/bin/python3.12")];
        assert_eq!((real.0, real.1), (tar::EntryType::Regular, 4096));
    }

    #[test]
    fn regular_files_round_trip() {
        let stage = tempfile::tempdir().unwrap();
        fs::write(stage.path().join("portable"), b"").unwrap();
        fs::write(stage.path().join("README"), b"hello").unwrap();
        let out = tempfile::tempdir().unwrap();
        let archive = out.path().join("t.tar.gz");

        TarballPackager::write_archive(stage.path(), &archive).unwrap();

        let decoder = flate2::read::GzDecoder::new(File::open(&archive).unwrap());
        let mut names: Vec<_> = tar::Archive::new(decoder)
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().into_owned())
            .filter(|p| p != Path::new("."))
            .collect();
        names.sort();
        assert_eq!(names, [Path::new("README"), Path::new("portable")]);
    }
}
