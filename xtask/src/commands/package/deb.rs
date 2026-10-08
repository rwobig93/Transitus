//! `DebPackager`: the Debian/Ubuntu `.deb` package (1-7 step 4).
//!
//! Metadata (control fields, assets) lives in
//! `crates/transitus-app/Cargo.toml`'s `[package.metadata.deb]` - `cargo-deb`
//! only reads asset lists from a crate manifest, so it cannot be factored
//! out into `packaging/deb/` the way the plan first suggested; see
//! `packaging/deb/README` for why. The Linux desktop entry is bundled only
//! by the AppImage packager, not here (see that README).

use super::hooks_guard::BuildFlavor;
use super::layout::{PackageLayout, TargetOs};
use super::naming::{artifact_name, host_arch};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::PathBuf;
use std::process::Command as Process;

pub struct DebPackager;

impl DebPackager {
    pub fn build(version: &str, flavor: BuildFlavor) -> Result<PathBuf> {
        // Staged into target/package/stage/deb/, the exact path
        // crates/transitus-app/Cargo.toml's `[package.metadata.deb].assets`
        // entries for THIRD-PARTY-NOTICES/python-runtime point at.
        // `cargo deb --no-build` below packages the binaries this staging step built (and
        // scanned for the e2e hook marker), so the flavor reaches the .deb as well.
        let layout = PackageLayout::stage("deb", version, TargetOs::Linux, flavor)?;
        layout.assert_binaries_present()?;

        let dist_dir = layout
            .workspace_root
            .join("target")
            .join("package")
            .join("dist");
        fs::create_dir_all(&dist_dir)
            .with_context(|| format!("failed to create `{}`", dist_dir.display()))?;
        let out_path = dist_dir.join(artifact_name(version, "linux", host_arch(), "deb"));

        let status = Process::new("cargo")
            .current_dir(&layout.workspace_root)
            .args([
                "deb",
                "-p",
                "transitus-app",
                "--no-build",
                "--deb-version",
                version,
                "-o",
            ])
            .arg(&out_path)
            .status()
            .context("failed to spawn `cargo deb`; is cargo-deb installed?")?;
        if !status.success() {
            bail!("`cargo deb` exited with {status}");
        }
        if !out_path.exists() {
            bail!(
                "`cargo deb` reported success but `{}` was not produced",
                out_path.display()
            );
        }

        Ok(out_path)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_deb_keeps_the_python_runtime_symlinks() {
        let manifest = crate::commands::workspace_root().join("crates/transitus-app/Cargo.toml");
        let text = std::fs::read_to_string(manifest).unwrap();
        let manifest: toml::Table = toml::from_str(&text).unwrap();

        let deb = &manifest["package"]["metadata"]["deb"];

        assert_eq!(
            deb.get("preserve-symlinks").and_then(toml::Value::as_bool),
            Some(true),
            "without it cargo-deb copies python3.12 and libpython3.12.so once per symlink"
        );
    }

    #[test]
    fn the_deb_declares_its_dlopened_and_optional_libraries() {
        let manifest = crate::commands::workspace_root().join("crates/transitus-app/Cargo.toml");
        let text = std::fs::read_to_string(manifest).unwrap();
        let manifest: toml::Table = toml::from_str(&text).unwrap();

        let deb = &manifest["package"]["metadata"]["deb"];
        let has = |key: &str, package: &str| {
            deb.get(key)
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .split(',')
                .any(|entry| entry.trim() == package)
        };

        assert!(
            has("depends", "$auto"),
            "cargo-deb finds the libraries the binary links"
        );
        assert!(has("depends", "libudev1"), "FIDO keys need libudev1");
        assert!(
            has("recommends", "libgssapi-krb5-2"),
            "Kerberos loads it with dlopen, which $auto cannot see"
        );
        assert!(
            has("recommends", "pcscd"),
            "smart cards need the pcsc-lite daemon"
        );
    }
}
