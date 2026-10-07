//! `MsiPackager`: the Windows MSI installer (1-7 step 2, D13).
//!
//! Invokes `wix build` (WiX v5) directly against `packaging/wix/main.wxs`
//! rather than `cargo wix`; see the comment block at the top of that file
//! for why (cargo-wix's per-crate binary/license harvesting does not fit a
//! two-crate, extra-staged-content installer like this one - not a WiX v5
//! support gap in cargo-wix, which does support the modern toolset).

use super::hooks_guard::BuildFlavor;
use super::layout::{PackageLayout, TargetOs};
use super::naming::artifact_name;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::PathBuf;
use std::process::Command as Process;

pub struct MsiPackager;

impl MsiPackager {
    pub fn build(version: &str, flavor: BuildFlavor) -> Result<PathBuf> {
        let layout = PackageLayout::stage("msi", version, TargetOs::Windows, flavor)?;
        layout.assert_binaries_present()?;

        let dist_dir = layout
            .workspace_root
            .join("target")
            .join("package")
            .join("dist");
        fs::create_dir_all(&dist_dir)
            .with_context(|| format!("failed to create `{}`", dist_dir.display()))?;
        // Naming convention (1-7 step 9) uses "x86_64"; WiX's own `-arch`
        // flag uses its own "x64" spelling - the two are unrelated strings.
        let out_path = dist_dir.join(artifact_name(version, "windows", "x86_64", "msi"));

        let wxs_path = layout
            .workspace_root
            .join("packaging")
            .join("wix")
            .join("main.wxs");

        let status = Process::new("wix")
            .current_dir(&layout.workspace_root)
            .arg("build")
            .arg("-arch")
            .arg("x64")
            .arg("-d")
            .arg(format!("Version={version}"))
            .arg("-d")
            .arg(format!("StageDir={}", layout.dir.display()))
            .arg("-out")
            .arg(&out_path)
            .arg(&wxs_path)
            .status()
            .context("failed to spawn `wix`; is the WiX v5 dotnet tool installed and on PATH?")?;
        if !status.success() {
            bail!("`wix build` exited with {status}");
        }
        if !out_path.exists() {
            bail!(
                "`wix build` reported success but `{}` was not produced",
                out_path.display()
            );
        }

        Ok(out_path)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    const KEY: &str = r#"Key="Software\Transitus" Name="InstallFolder""#;

    fn wxs() -> String {
        fs::read_to_string(
            crate::commands::workspace_root()
                .join("packaging")
                .join("wix")
                .join("main.wxs"),
        )
        .unwrap()
    }

    /// A major upgrade resolves the default folder again, so the folder in use is written to the
    /// registry and searched back (per scope) unless the command line names one.
    #[test]
    fn the_package_remembers_a_custom_install_folder_across_upgrades() {
        let wxs = wxs();
        for hive in ["HKCU", "HKLM"] {
            assert!(
                wxs.contains(&format!(r#"Root="{hive}" {KEY} Type="directory""#)),
                "main.wxs searches {hive} for the remembered folder"
            );
        }
        assert!(
            wxs.contains(&format!(
                r#"<RegistryValue Root="HKMU" {KEY} Type="string" Value="[APPLICATIONFOLDER]""#
            )),
            "main.wxs writes the folder in use under HKMU"
        );
        for property in ["REMEMBEREDFOLDERUSER", "REMEMBEREDFOLDERMACHINE"] {
            let set = wxs
                .lines()
                .skip_while(|line| !line.contains(&format!(r#"Value="[{property}]""#)))
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                set.contains(r#"Id="APPLICATIONFOLDER""#)
                    && set.contains(r#"After="AppSearch""#)
                    && set.contains(&format!("NOT APPLICATIONFOLDER AND {property}")),
                "{property} fills APPLICATIONFOLDER after the search unless it was given: {set}"
            );
        }
    }
}
