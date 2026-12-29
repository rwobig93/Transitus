//! `TarballPackager`: the portable Linux tarball.

use super::hooks_guard::BuildFlavor;
use super::layout::{PORTABLE_MARKER_FILE_NAME, PackageLayout, TargetOs};
use super::link_free::LinkFreeTree;
use super::naming::{artifact_name, host_arch};
use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};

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

        LinkFreeTree::new(&layout.dir).flatten()?;
        Self::write_archive(&layout.dir, &out_path)?;
        UpdaterArchive::check(&out_path)?;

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
    /// The archive holds no links, because released updaters refuse them; [`LinkFreeTree`]
    /// removes them from the stage. Links are still archived as links, so one that was missed
    /// fails [`UpdaterArchive::check`] instead of being stored as a full copy.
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

/// What the updaters already released accept in a Linux tarball. Installs only ever update
/// with the updater they have, so these rules must not be loosened when `extract_tar_gz`
/// changes.
struct UpdaterArchive;

impl UpdaterArchive {
    fn check(path: &Path) -> Result<()> {
        let context = || format!("failed to read `{}`", path.display());
        let file = File::open(path).with_context(context)?;
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
        let mut files = HashSet::new();
        let mut refused = Vec::new();
        for entry in archive.entries().with_context(context)? {
            let entry = entry.with_context(context)?;
            let name = entry.path().with_context(context)?.into_owned();
            let kind = entry.header().entry_type();
            let mut plain = PathBuf::new();
            let mut escapes = false;
            for component in name.components() {
                match component {
                    Component::CurDir => {}
                    Component::Normal(part) => plain.push(part),
                    _ => escapes = true,
                }
            }
            let reserved = plain.components().next().is_some_and(|first| {
                let first = first.as_os_str();
                first.eq_ignore_ascii_case("data")
                    || first.eq_ignore_ascii_case(".transitus-update")
            });
            if !(kind.is_dir() || kind.is_file())
                || escapes
                || reserved
                || (kind.is_file() && !files.insert(plain))
            {
                refused.push(name.display().to_string());
            }
        }
        for required in ["transitus", PORTABLE_MARKER_FILE_NAME] {
            if !files.contains(Path::new(required)) {
                refused.push(format!("{required} (missing)"));
            }
        }
        if !refused.is_empty() {
            bail!(
                "released updaters refuse `{}`: {} bad or missing entries, such as {}",
                path.display(),
                refused.len(),
                refused[..refused.len().min(5)].join(", ")
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_link_left_in_the_stage_fails_the_check_and_is_named() {
        let stage = tempfile::tempdir().unwrap();
        fs::write(stage.path().join("transitus"), b"app").unwrap();
        fs::write(stage.path().join("portable"), b"").unwrap();
        std::os::unix::fs::symlink("transitus", stage.path().join("left-over")).unwrap();
        let out = tempfile::tempdir().unwrap();
        let archive = out.path().join("t.tar.gz");
        TarballPackager::write_archive(stage.path(), &archive).unwrap();

        let error = UpdaterArchive::check(&archive).unwrap_err().to_string();

        assert!(error.contains("1 bad or missing"), "{error}");
        assert!(error.contains("left-over"), "{error}");
    }

    /// An archive of `(path, type)` entries, written without the path checks of
    /// `tar::Builder::append_data`.
    fn archive_of(entries: &[(&str, tar::EntryType)]) -> tempfile::NamedTempFile {
        let out = tempfile::NamedTempFile::new().unwrap();
        let encoder =
            flate2::write::GzEncoder::new(out.reopen().unwrap(), flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        for (path, kind) in entries {
            let mut header = tar::Header::new_gnu();
            header.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
            header.set_entry_type(*kind);
            header.set_size(0);
            header.set_cksum();
            builder.append(&header, std::io::empty()).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap();
        out
    }

    #[test]
    fn the_check_refuses_what_released_updaters_refuse() {
        use tar::EntryType::{Directory, Link, Regular};
        let normal = [
            ("./", Directory),
            ("./lib/", Directory),
            ("./lib/data", Regular),
            ("./transitus", Regular),
            ("./portable", Regular),
        ];
        UpdaterArchive::check(archive_of(&normal).path()).unwrap();

        for bad in [
            ("hard", Link),
            ("../x", Regular),
            ("Data/x", Regular),
            (".transitus-update/x", Regular),
            ("transitus", Regular),
        ] {
            let mut entries = normal.to_vec();
            entries.push(bad);
            let error = UpdaterArchive::check(archive_of(&entries).path())
                .unwrap_err()
                .to_string();
            assert!(error.contains("1 bad or missing"), "{error}");
            assert!(error.contains(bad.0), "{error}");
        }

        for missing in ["./transitus", "./portable"] {
            let mut entries = normal.to_vec();
            entries.retain(|(path, _)| *path != missing);
            UpdaterArchive::check(archive_of(&entries).path()).unwrap_err();
        }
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
