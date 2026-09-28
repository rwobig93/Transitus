//! `ZipPackager`: the Windows portable zip (1-7 step 3).

use super::layout::{PackageLayout, TargetOs};
use super::naming::{artifact_name, host_arch};
use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;

/// The empty marker file convention this zip uses to signal "portable mode"
/// to the settings/policy code in `temp/todo/2-3-settings-and-policy.md`: a
/// zero-byte file literally named `portable` (no extension) at the archive
/// root, next to the two binaries. Chosen over `portable.txt` so the
/// marker cannot be mistaken for user-facing documentation.
const PORTABLE_MARKER_FILE_NAME: &str = "portable";

pub struct ZipPackager;

impl ZipPackager {
    pub fn build(version: &str) -> Result<PathBuf> {
        let layout = PackageLayout::stage("zip", TargetOs::Windows)?;
        layout.assert_binaries_present()?;

        fs::write(layout.dir.join(PORTABLE_MARKER_FILE_NAME), b"")
            .context("failed to write the portable marker file")?;

        let dist_dir = layout
            .workspace_root
            .join("target")
            .join("package")
            .join("dist");
        fs::create_dir_all(&dist_dir)
            .with_context(|| format!("failed to create `{}`", dist_dir.display()))?;
        let out_path = dist_dir.join(artifact_name(version, "windows", host_arch(), "zip"));

        write_zip(&layout.dir, &out_path)?;
        Ok(out_path)
    }
}

/// Zips every file directly and recursively under `staging_dir` into
/// `out_path`, with archive entry names relative to `staging_dir` (so the
/// zip's root *is* the staged files, not a wrapping folder).
fn write_zip(staging_dir: &Path, out_path: &Path) -> Result<()> {
    let file = File::create(out_path)
        .with_context(|| format!("failed to create `{}`", out_path.display()))?;
    let mut writer = zip::ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    for entry in WalkDir::new(staging_dir).sort_by_file_name() {
        let entry = entry.with_context(|| format!("failed to walk `{}`", staging_dir.display()))?;
        let relative = entry
            .path()
            .strip_prefix(staging_dir)
            .expect("WalkDir yields paths under its own root");
        if relative.as_os_str().is_empty() {
            continue;
        }
        let name = relative
            .to_str()
            .with_context(|| format!("`{}` is not valid UTF-8", relative.display()))?
            .replace('\\', "/");

        if entry.file_type().is_dir() {
            writer
                .add_directory(format!("{name}/"), options)
                .with_context(|| format!("failed to add directory `{name}` to the zip"))?;
        } else {
            writer
                .start_file(&name, options)
                .with_context(|| format!("failed to start `{name}` in the zip"))?;
            let mut contents = Vec::new();
            File::open(entry.path())
                .and_then(|mut f| f.read_to_end(&mut contents))
                .with_context(|| format!("failed to read `{}`", entry.path().display()))?;
            writer
                .write_all(&contents)
                .with_context(|| format!("failed to write `{name}` into the zip"))?;
        }
    }

    writer
        .finish()
        .with_context(|| format!("failed to finalize `{}`", out_path.display()))?;
    Ok(())
}
