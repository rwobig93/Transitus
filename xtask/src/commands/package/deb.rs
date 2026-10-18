//! `DebPackager`: the Debian/Ubuntu `.deb` package (1-7 step 4).
//!
//! Metadata (control fields, assets) lives in
//! `crates/transitus-app/Cargo.toml`'s `[package.metadata.deb]` - `cargo-deb`
//! only reads asset lists from a crate manifest, so it cannot be factored
//! out into `packaging/deb/` the way the plan first suggested; see
//! `packaging/deb/README` for why. The launcher entry and icon are the
//! AppImage's own files, listed as assets, and [`DebContents`] fails the
//! build when the finished package lacks them.

use super::hooks_guard::BuildFlavor;
use super::layout::{PackageLayout, TargetOs};
use super::naming::{artifact_name, host_arch};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as Process;

pub struct DebPackager;

/// The files of a finished `.deb`, read from a `dpkg-deb -c` listing.
struct DebContents {
    paths: Vec<String>,
}

impl DebContents {
    /// What every `.deb` must install: the program, its launcher entry and the entry's icon.
    const REQUIRED: [&'static str; 3] = [
        "./usr/bin/transitus",
        "./usr/share/applications/transitus.desktop",
        "./usr/share/icons/hicolor/256x256/apps/transitus.png",
    ];

    fn parse(listing: &str) -> Self {
        let paths = listing
            .lines()
            .filter_map(|line| {
                let entry = line.split(" -> ").next().unwrap_or(line);
                entry.split_whitespace().last().map(str::to_owned)
            })
            .collect();
        Self { paths }
    }

    fn read(deb: &Path) -> Result<Self> {
        let output = Process::new("dpkg-deb")
            .arg("-c")
            .arg(deb)
            .output()
            .context("failed to spawn `dpkg-deb`; is dpkg installed?")?;
        if !output.status.success() {
            bail!("`dpkg-deb -c` exited with {}", output.status);
        }
        Ok(Self::parse(&String::from_utf8_lossy(&output.stdout)))
    }

    fn missing(&self) -> Vec<&'static str> {
        Self::REQUIRED
            .into_iter()
            .filter(|required| !self.paths.iter().any(|path| path == required))
            .collect()
    }

    fn assert_complete(&self) -> Result<()> {
        let missing = self.missing();
        if !missing.is_empty() {
            bail!("the .deb does not contain {}", missing.join(", "));
        }
        Ok(())
    }
}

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
        DebContents::read(&out_path)?.assert_complete()?;

        Ok(out_path)
    }
}

#[cfg(test)]
mod tests {
    use super::DebContents;

    const LISTING: &str = "\
drwxr-xr-x root/root         0 2026-10-10 10:00 ./
-rwxr-xr-x root/root  12345678 2026-10-10 10:00 ./usr/bin/transitus
-rw-r--r-- root/root       310 2026-10-10 10:00 ./usr/share/applications/transitus.desktop
-rw-r--r-- root/root     21000 2026-10-10 10:00 ./usr/share/icons/hicolor/256x256/apps/transitus.png
lrwxrwxrwx root/root         0 2026-10-10 10:00 ./usr/lib/transitus/python-runtime/bin/python3 -> python3.12
";

    #[test]
    fn a_complete_listing_passes_the_contents_check() {
        let contents = DebContents::parse(LISTING);

        assert!(contents.missing().is_empty());
        contents.assert_complete().unwrap();
        assert!(
            contents
                .paths
                .iter()
                .any(|path| path == "./usr/lib/transitus/python-runtime/bin/python3"),
            "a symlink entry yields its own path, not its target"
        );
    }

    #[test]
    fn a_listing_without_the_launcher_entry_or_icon_fails_the_contents_check() {
        let listing: String = LISTING
            .lines()
            .filter(|line| !line.contains("/usr/share/"))
            .map(|line| format!("{line}\n"))
            .collect();

        let contents = DebContents::parse(&listing);

        assert_eq!(
            contents.missing(),
            [
                "./usr/share/applications/transitus.desktop",
                "./usr/share/icons/hicolor/256x256/apps/transitus.png"
            ]
        );
        assert!(contents.assert_complete().is_err());
    }

    #[test]
    fn the_deb_installs_the_appimage_launcher_entry_and_icon() {
        let root = crate::commands::workspace_root();
        let text = std::fs::read_to_string(root.join("crates/transitus-app/Cargo.toml")).unwrap();
        let manifest: toml::Table = toml::from_str(&text).unwrap();
        let assets = manifest["package"]["metadata"]["deb"]["assets"]
            .as_array()
            .unwrap();
        let asset = |destination: &str| -> String {
            let entry = assets
                .iter()
                .filter_map(toml::Value::as_array)
                .find(|entry| entry[1].as_str() == Some(destination))
                .unwrap_or_else(|| panic!("no deb asset installs `{destination}`"));
            entry[0].as_str().unwrap().to_owned()
        };

        for required in DebContents::REQUIRED {
            if required == "./usr/bin/transitus" {
                continue;
            }
            let source = asset(required.trim_start_matches("./"));
            assert!(
                source.starts_with("../../packaging/appimage/"),
                "`{source}` should be the AppImage's file"
            );
            assert!(
                root.join("crates/transitus-app").join(&source).exists(),
                "`{source}` does not exist"
            );
        }
    }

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
            has("depends", "libcrypt1"),
            "the bundled Python runtime's _crypt module links libcrypt.so.1, which $auto cannot see"
        );
        assert!(
            has("recommends", "libgssapi-krb5-2"),
            "Kerberos loads it with dlopen, which $auto cannot see"
        );
        assert!(
            has("recommends", "pcscd"),
            "smart cards need the pcsc-lite daemon"
        );
        assert!(
            has("recommends", "xdg-desktop-portal | zenity"),
            "the file dialogs need a portal or zenity"
        );
    }
}
