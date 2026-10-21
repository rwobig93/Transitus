//! `AppImagePackager`: the Linux AppImage (1-7 step 5).
//!
//! Assembled with `linuxdeploy` (AppDir population + desktop/icon
//! validation) and `appimagetool` (final `.AppImage` squashfs), both run
//! with `APPIMAGE_EXTRACT_AND_RUN=1` since the Docker build environment has
//! no FUSE (per `docs/dev/design-notes.md`, Stack and packaging
//! decisions).

use super::hooks_guard::BuildFlavor;
use super::layout::{PackageLayout, TargetOs};
use super::naming::{artifact_name, host_arch};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command as Process;
use walkdir::WalkDir;

pub struct AppImagePackager;

impl AppImagePackager {
    pub fn build(version: &str, flavor: BuildFlavor) -> Result<PathBuf> {
        let layout = PackageLayout::stage("appimage", version, TargetOs::Linux, flavor)?;
        layout.assert_binaries_present()?;

        let appdir = layout
            .workspace_root
            .join("target")
            .join("package")
            .join("stage")
            .join("appimage-appdir");
        if appdir.exists() {
            fs::remove_dir_all(&appdir)
                .with_context(|| format!("failed to clear stale `{}`", appdir.display()))?;
        }

        let bin_dir = appdir.join("usr").join("bin");
        fs::create_dir_all(&bin_dir)
            .with_context(|| format!("failed to create `{}`", bin_dir.display()))?;
        let app_exe = bin_dir.join(PackageLayout::app_binary_name(TargetOs::Linux));
        let cli_exe = bin_dir.join(PackageLayout::cli_binary_name(TargetOs::Linux));
        fs::copy(
            layout
                .dir
                .join(PackageLayout::app_binary_name(TargetOs::Linux)),
            &app_exe,
        )
        .context("failed to copy the GUI binary into the AppDir")?;
        fs::copy(
            layout
                .dir
                .join(PackageLayout::cli_binary_name(TargetOs::Linux)),
            &cli_exe,
        )
        .context("failed to copy the CLI binary into the AppDir")?;

        // THIRD-PARTY-NOTICES, LICENSE, python-runtime/, python-client/ and
        // builtin-scripts/ are staged
        // directly into the AppDir rather than passed to `linuxdeploy`:
        // `linuxdeploy` only scans the paths given via `--executable`
        // (`ldd`-based shared-library bundling) and `--desktop-file`/
        // `--icon-file` (AppImage metadata); everything else placed
        // under `usr/` is carried through to the final AppImage verbatim.
        let doc_dir = appdir
            .join("usr")
            .join("share")
            .join("doc")
            .join("transitus");
        fs::create_dir_all(&doc_dir)
            .with_context(|| format!("failed to create `{}`", doc_dir.display()))?;
        fs::copy(layout.dir.join("LICENSE"), doc_dir.join("LICENSE"))
            .context("failed to copy LICENSE into the AppDir")?;
        fs::copy(
            layout.dir.join("THIRD-PARTY-NOTICES"),
            doc_dir.join("THIRD-PARTY-NOTICES"),
        )
        .context("failed to copy THIRD-PARTY-NOTICES into the AppDir")?;

        stage_lib(&layout, &appdir)?;

        let desktop_src = layout
            .workspace_root
            .join("packaging")
            .join("appimage")
            .join("transitus.desktop");
        let icon_src = layout
            .workspace_root
            .join("packaging")
            .join("appimage")
            .join("transitus.png");

        let status = Process::new("linuxdeploy")
            .current_dir(&layout.workspace_root)
            .env("APPIMAGE_EXTRACT_AND_RUN", "1")
            .arg("--appdir")
            .arg(&appdir)
            .arg("--executable")
            .arg(&app_exe)
            .arg("--executable")
            .arg(&cli_exe)
            .arg("--desktop-file")
            .arg(&desktop_src)
            .arg("--icon-file")
            .arg(&icon_src)
            .status()
            .context("failed to spawn `linuxdeploy`; is it installed and on PATH?")?;
        if !status.success() {
            bail!("`linuxdeploy` exited with {status}");
        }

        let dist_dir = layout
            .workspace_root
            .join("target")
            .join("package")
            .join("dist");
        fs::create_dir_all(&dist_dir)
            .with_context(|| format!("failed to create `{}`", dist_dir.display()))?;
        let out_path = dist_dir.join(artifact_name(version, "linux", host_arch(), "AppImage"));

        let status = Process::new("appimagetool")
            .current_dir(&layout.workspace_root)
            .env("APPIMAGE_EXTRACT_AND_RUN", "1")
            .arg(&appdir)
            .arg(&out_path)
            .status()
            .context("failed to spawn `appimagetool`; is it installed and on PATH?")?;
        if !status.success() {
            bail!("`appimagetool` exited with {status}");
        }

        Ok(out_path)
    }
}

/// Copies `python-runtime/`, `python-client/` and `builtin-scripts/` into the AppDir's
/// `usr/lib/transitus/`, side by side, where the Python runner and the built-in script library
/// look for them relative to `usr/bin/` (`PythonConfig::installed` and `BuiltinLibrary::installed`
/// in transitus-script).
fn stage_lib(layout: &PackageLayout, appdir: &Path) -> Result<()> {
    let lib = appdir.join("usr").join("lib").join("transitus");
    copy_dir_recursive(&layout.python_runtime_dir(), &lib.join("python-runtime"))
        .context("failed to copy python-runtime into the AppDir")?;
    copy_dir_recursive(&layout.python_client_dir(), &lib.join("python-client"))
        .context("failed to copy python-client into the AppDir")?;
    copy_dir_recursive(&layout.builtin_scripts_dir(), &lib.join("builtin-scripts"))
        .context("failed to copy builtin-scripts into the AppDir")
}

/// Recursively copies `src` into `dest`, preserving each file's own Unix
/// permission bits (`std::fs::copy` copies the source's permissions), which
/// matters for `python-runtime/bin/python3.12` and friends staying
/// executable inside the AppDir.
fn copy_dir_recursive(src: &Path, dest: &Path) -> Result<()> {
    for entry in WalkDir::new(src) {
        let entry = entry.with_context(|| format!("failed to walk `{}`", src.display()))?;
        let relative = entry
            .path()
            .strip_prefix(src)
            .expect("WalkDir yields paths under its own root");
        let target = dest.join(relative);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)
                .with_context(|| format!("failed to create `{}`", target.display()))?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create `{}`", parent.display()))?;
            }
            fs::copy(entry.path(), &target)
                .with_context(|| format!("failed to copy `{}`", entry.path().display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::package::layout::TargetOs;

    #[test]
    fn the_runtime_the_client_packages_and_the_scripts_land_side_by_side_under_usr_lib() {
        let stage_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(stage_dir.path().join("python-runtime/bin")).unwrap();
        fs::write(stage_dir.path().join("python-runtime/bin/python3"), "").unwrap();
        fs::create_dir_all(stage_dir.path().join("python-client/transitus")).unwrap();
        fs::create_dir_all(stage_dir.path().join("python-client/transitus_sysadmin")).unwrap();
        fs::write(
            stage_dir
                .path()
                .join("python-client/transitus_sysadmin/__init__.py"),
            "",
        )
        .unwrap();
        fs::create_dir_all(stage_dir.path().join("builtin-scripts/linux")).unwrap();
        fs::write(stage_dir.path().join("builtin-scripts/linux/a.py"), "").unwrap();
        fs::write(
            stage_dir.path().join("python-client/transitus/__init__.py"),
            "",
        )
        .unwrap();
        let layout = PackageLayout {
            dir: stage_dir.path().to_path_buf(),
            workspace_root: PathBuf::new(),
            os: TargetOs::Linux,
        };
        let appdir = tempfile::tempdir().unwrap();

        stage_lib(&layout, appdir.path()).unwrap();

        let lib = appdir.path().join("usr/lib/transitus");
        assert!(lib.join("python-runtime/bin/python3").is_file());
        assert!(lib.join("python-client/transitus/__init__.py").is_file());
        assert!(
            lib.join("python-client/transitus_sysadmin/__init__.py")
                .is_file()
        );
        assert!(lib.join("builtin-scripts/linux/a.py").is_file());
    }
}
