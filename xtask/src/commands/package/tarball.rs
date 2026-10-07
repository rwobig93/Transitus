//! `TarballPackager`: the portable Linux tarball (1-7 step 6).

use super::hooks_guard::BuildFlavor;
use super::layout::{PackageLayout, TargetOs};
use super::naming::{artifact_name, host_arch};
use anyhow::{Context, Result};
use std::fs::{self, File};
use std::path::PathBuf;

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

        let file = File::create(&out_path)
            .with_context(|| format!("failed to create `{}`", out_path.display()))?;
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        // `append_dir_all` faithfully preserves each staged file's own Unix
        // permission bits (already correct: `cargo build` produces
        // executable binaries, `PackageLayout` copies them with
        // `std::fs::copy`, which preserves permissions, and
        // `python_runtime::stage` extracts python-build-standalone's own
        // tarball with `set_preserve_permissions(true)`), so no separate
        // per-entry mode bookkeeping is needed here.
        builder
            .append_dir_all(".", &layout.dir)
            .with_context(|| format!("failed to write `{}`", out_path.display()))?;
        builder
            .into_inner()
            .and_then(|encoder| encoder.finish())
            .with_context(|| format!("failed to finalize `{}`", out_path.display()))?;

        Ok(out_path)
    }
}
