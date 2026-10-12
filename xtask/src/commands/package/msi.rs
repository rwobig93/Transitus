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
    /// The MSI ProductVersion for a package version: `major.minor.build` without a SemVer
    /// pre-release or build metadata suffix (`0.0.0-dev` -> `0.0.0`). Windows Installer rejects
    /// labels, and allows major and minor up to 255 and build up to 65535.
    fn product_version(version: &str) -> Result<String> {
        let numeric = version.split(['-', '+']).next().unwrap_or_default();
        let parts = numeric.split('.').collect::<Vec<_>>();
        let [major, minor, build] = parts[..] else {
            bail!(
                "version `{version}` is not major.minor.build, which an MSI ProductVersion needs"
            );
        };
        let number = |part: &str, name: &str, max: u32| -> Result<u32> {
            let value = part
                .parse::<u32>()
                .ok()
                .filter(|_| part.bytes().all(|byte| byte.is_ascii_digit()))
                .with_context(|| {
                    format!("{name} `{part}` of version `{version}` is not a number")
                })?;
            if value > max {
                bail!("{name} {value} of version `{version}` exceeds the MSI limit of {max}");
            }
            Ok(value)
        };
        Ok(format!(
            "{}.{}.{}",
            number(major, "major", 255)?,
            number(minor, "minor", 255)?,
            number(build, "build", 65535)?
        ))
    }

    pub fn build(version: &str, flavor: BuildFlavor) -> Result<PathBuf> {
        let product_version = Self::product_version(version)?;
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

        let wix_dir = layout.workspace_root.join("packaging").join("wix");

        let mut build = Process::new("wix");
        build
            .current_dir(&layout.workspace_root)
            .arg("build")
            .arg("-arch")
            .arg("x64");
        for extension in EXTENSIONS {
            build.arg("-ext").arg(extension);
        }
        build
            .arg("-d")
            .arg(format!("Version={product_version}"))
            .arg("-d")
            .arg(format!("StageDir={}", layout.dir.display()))
            .arg("-out")
            .arg(&out_path)
            .args(SOURCES.iter().map(|source| wix_dir.join(source)));
        let status = build
            .status()
            .context("failed to spawn `wix`; is the WiX v5 dotnet tool installed and on PATH?")?;
        if !status.success() {
            bail!(
                "`wix build` exited with {status}; a missing extension is added with \
                 `wix extension add -g {}`",
                EXTENSIONS.join(" ")
            );
        }
        if !out_path.exists() {
            bail!(
                "`wix build` reported success but `{}` was not produced",
                out_path.display()
            );
        }

        // ICE validation; -wx makes any ICE warning fail the build too.
        let status = Process::new("wix")
            .current_dir(&layout.workspace_root)
            .args(["msi", "validate", "-wx"])
            .arg(&out_path)
            .status()
            .context("failed to spawn `wix msi validate`")?;
        if !status.success() {
            bail!("`wix msi validate` exited with {status}");
        }

        Ok(out_path)
    }
}

/// The WiX extensions `wix build` loads, pinned to the toolset version (the wizard in ui.wxs needs
/// WixUI, its console-free registry write the util quiet exec). `scripts/setup-windows-runner.ps1`
/// installs them for the CI runner.
const EXTENSIONS: [&str; 2] = ["WixToolset.UI.wixext/5.0.2", "WixToolset.Util.wixext/5.0.2"];

/// The sources built into the package, in `packaging/wix`.
const SOURCES: [&str; 2] = ["main.wxs", "ui.wxs"];

#[cfg(test)]
mod tests {
    use super::{EXTENSIONS, MsiPackager, SOURCES};
    use std::fs;

    #[test]
    fn the_product_version_drops_the_dev_suffix() {
        assert_eq!(MsiPackager::product_version("0.0.0-dev").unwrap(), "0.0.0");
        assert_eq!(MsiPackager::product_version("1.2.3-rc.1").unwrap(), "1.2.3");
    }

    #[test]
    fn the_product_version_of_a_release_is_unchanged() {
        assert_eq!(MsiPackager::product_version("1.2.3").unwrap(), "1.2.3");
        assert_eq!(
            MsiPackager::product_version("255.255.65535").unwrap(),
            "255.255.65535"
        );
    }

    #[test]
    fn the_product_version_drops_build_metadata() {
        assert_eq!(
            MsiPackager::product_version("1.2.3+abc.4").unwrap(),
            "1.2.3"
        );
        assert_eq!(
            MsiPackager::product_version("1.2.3-dev+abc").unwrap(),
            "1.2.3"
        );
    }

    #[test]
    fn a_version_beyond_the_msi_ranges_is_rejected() {
        for version in ["256.0.0", "0.256.0", "0.0.65536", "1.2.3.4", "1.2"] {
            assert!(MsiPackager::product_version(version).is_err(), "{version}");
        }
        assert!(
            MsiPackager::product_version("0.0.65536")
                .unwrap_err()
                .to_string()
                .contains("65535")
        );
    }

    #[test]
    fn a_non_numeric_version_is_rejected() {
        for version in ["a.b.c", "1.x.3", "1.2.", "", "1.-2.3", "1.+2.3", "v1.2.3"] {
            assert!(MsiPackager::product_version(version).is_err(), "{version}");
        }
    }

    const KEY: &str = r#"Key="Software\Transitus" Name="InstallFolder""#;

    /// Every installer choice: property, the `Software\Transitus` value that remembers it, the
    /// hives searched for it and its default.
    const CHOICES: [(&str, &str, &[&str], &str); 4] = [
        ("SC_STARTMENU", "StartMenuShortcut", &["HKCU", "HKLM"], "1"),
        ("SC_DESKTOP", "DesktopShortcut", &["HKCU", "HKLM"], "0"),
        ("START_AT_SIGNIN", "StartAtSignIn", &["HKCU", "HKLM"], "0"),
        // Written on the last page, which runs unelevated, so per user in both scopes.
        ("LAUNCH_AFTER_INSTALL", "LaunchAfterInstall", &["HKCU"], "1"),
    ];

    fn read(name: &str) -> String {
        fs::read_to_string(
            crate::commands::workspace_root()
                .join("packaging")
                .join("wix")
                .join(name),
        )
        .unwrap()
    }

    fn wxs() -> String {
        read("main.wxs")
    }

    /// Every source of the package, as one text.
    fn sources() -> String {
        SOURCES.iter().map(|source| read(source)).collect()
    }

    /// The element starting on the first line that contains `needle` (up to two lines).
    fn element(text: &str, needle: &str) -> String {
        text.lines()
            .skip_while(|line| !line.contains(needle))
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The `wix build` extensions match the WiX version the CI runner installs.
    #[test]
    fn the_extensions_are_pinned_to_the_runner_wix_version() {
        let setup = fs::read_to_string(
            crate::commands::workspace_root()
                .join("scripts")
                .join("setup-windows-runner.ps1"),
        )
        .unwrap();
        let version = setup
            .lines()
            .find_map(|line| line.trim().strip_prefix(r#"[string]$WixVersion = ""#))
            .and_then(|rest| rest.strip_suffix(r#"","#))
            .expect("setup-windows-runner.ps1 pins $WixVersion");
        for id in ["WixToolset.UI.wixext", "WixToolset.Util.wixext"] {
            assert!(EXTENSIONS.contains(&format!("{id}/{version}").as_str()));
        }
        for extension in EXTENSIONS {
            assert!(extension.ends_with(&format!("/{version}")), "{extension}");
        }
    }

    /// The wizard is the InstallDir copy with the options page, never WixUI_Advanced (its scope
    /// page and folder logic fight the remembered folder).
    #[test]
    fn the_wizard_shows_the_options_page_and_the_launch_box() {
        let wxs = sources();
        assert!(!wxs.contains(r#"Id="WixUI_Advanced"#));
        assert!(
            wxs.contains(r#"<ui:WixUI Id="TransitusUI" InstallDirectory="APPLICATIONFOLDER" />"#)
        );
        for (from, to) in [
            ("InstallDirDlg", "OptionsDlg"),
            ("OptionsDlg", "VerifyReadyDlg"),
        ] {
            assert!(
                wxs.lines().any(|line| line.contains(&format!(
                    r#"<Publish Dialog="{from}" Control="Next" Event="NewDialog" Value="{to}""#
                ))),
                "{from} Next opens {to}"
            );
        }
        for (property, checkbox) in [
            ("SC_STARTMENU", "UiStartMenu"),
            ("SC_DESKTOP", "UiDesktop"),
            ("START_AT_SIGNIN", "UiStartAtSignIn"),
        ] {
            assert!(wxs.contains(&format!(r#"Property="{checkbox}" CheckBoxValue="1""#)));
            for (value, condition) in [("1", checkbox.to_owned()), ("0", format!("NOT {checkbox}"))]
            {
                assert!(
                    wxs.contains(&format!(
                        r#"Control="Next" Property="{property}" Value="{value}" Order="1" Condition="{condition}""#
                    )),
                    "Next on the options page sets {property}={value} when {condition}"
                );
            }
            assert!(
                wxs.contains(&format!(
                    r#"Value="1" After="CostFinalize" Sequence="ui" Condition="{property} = &quot;1&quot;""#
                )),
                "the {checkbox} box is ticked only for {property}=1"
            );
        }
        assert!(wxs.contains(
            r#"<Property Id="WIXUI_EXITDIALOGOPTIONALCHECKBOXTEXT" Value="Launch Transitus" />"#
        ));
        assert!(wxs.contains(
            r#"Id="WIXUI_EXITDIALOGOPTIONALCHECKBOX" Value="1" After="CostFinalize" Sequence="ui" Condition="LAUNCH_AFTER_INSTALL = &quot;1&quot;""#
        ));
    }

    /// Shortcuts and the sign-in start are installed only for a choice of exactly "1".
    #[test]
    fn each_choice_installs_its_component_only_when_on() {
        let wxs = wxs();
        for (component, property) in [
            ("StartMenuShortcut", "SC_STARTMENU"),
            ("DesktopShortcut", "SC_DESKTOP"),
            ("StartAtSignIn", "START_AT_SIGNIN"),
        ] {
            assert!(
                wxs.contains(&format!(
                    r#"<Component Id="{component}" Guid="*" Condition="{property} = &quot;1&quot;">"#
                )),
                "{component} is conditioned on {property}"
            );
        }
        assert!(wxs.contains(r#"<StandardDirectory Id="ProgramMenuFolder">"#));
        assert!(wxs.contains(r#"<StandardDirectory Id="DesktopFolder">"#));
        assert!(
            wxs.contains(r#"Key="Software\Microsoft\Windows\CurrentVersion\Run" Name="Transitus""#)
        );
        assert!(wxs.contains(r#"<Property Id="ARPPRODUCTICON" Value="TransitusIcon" />"#));
    }

    /// /qn installs and the updater's /passive updates show no dialog, so every choice is written
    /// back and searched again (command line, then remembered for the scope, then default).
    #[test]
    fn every_choice_is_remembered_across_updates() {
        let wxs = wxs();
        for (property, name, hives, default) in CHOICES {
            let root = if hives.len() == 1 { "HKCU" } else { "HKMU" };
            assert!(
                wxs.contains(&format!(
                    r#"Root="{root}" Key="Software\Transitus" Name="{name}" Type="string" Value="[{property}]""#
                )),
                "{property} is written to {root} {name}"
            );
            for hive in hives {
                let scope = if *hive == "HKCU" { "USER" } else { "MACHINE" };
                let remembered = format!("REMEMBERED_{property}_{scope}");
                assert!(
                    element(&wxs, &format!(r#"<Property Id="{remembered}">"#)).contains(&format!(
                        r#"Root="{hive}" Key="Software\Transitus" Name="{name}" Type="raw""#
                    )),
                    "{remembered} searches {hive} {name}"
                );
                let set = element(&wxs, &format!(r#"Value="[{remembered}]""#));
                assert!(
                    set.contains(&format!(r#"Id="{property}""#))
                        && set.contains(r#"After="AppSearch""#)
                        && set.contains(&format!("NOT {property} AND {remembered}")),
                    "{remembered} fills {property} after the search unless it was given: {set}"
                );
            }
            let set = element(
                &wxs,
                &format!(r#"Id="{property}" Value="{default}" Before="CostInitialize""#),
            );
            assert!(
                set.contains(&format!(r#"Condition="NOT {property}""#)),
                "{property} defaults to {default}: {set}"
            );
        }
    }

    /// The app is started only from the wizard's last page; /qn and /passive installs never run
    /// it (the updater's relaunch helper restarts it after an update).
    #[test]
    fn only_the_last_page_launches_the_app() {
        let wxs = sources();
        let uses = wxs
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("LaunchApp"))
            .collect::<Vec<_>>();
        assert!(
            uses.iter()
                .any(|line| line.starts_with(r#"<CustomAction Id="LaunchApp""#))
        );
        for line in &uses {
            assert!(
                line.starts_with(r#"<CustomAction Id="LaunchApp""#)
                    || line.starts_with(r#"<Publish Dialog="ExitDialog" Control="Finish""#),
                "LaunchApp is only published from the last page: {line}"
            );
        }
        assert!(uses.iter().any(|line| line.contains(
            r#"Event="DoAction" Value="LaunchApp" Order="4" Condition="WIXUI_EXITDIALOGOPTIONALCHECKBOX = 1 AND NOT Installed""#
        )));
    }

    /// The launch choice is saved from the last page without a console window: the only process
    /// the installer starts for it is the util extension's quiet exec, never a custom action that
    /// launches `reg.exe` or a shell itself (those flash a window).
    #[test]
    fn the_launch_choice_is_saved_without_a_console_window() {
        let wxs = sources();
        let actions = wxs
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("<CustomAction"))
            .collect::<Vec<_>>();
        for action in &actions {
            assert!(
                !action.contains("ExeCommand=")
                    || ["reg.exe", "cmd", "powershell"]
                        .iter()
                        .all(|console| !action.contains(console)),
                "no custom action runs a console program directly: {action}"
            );
        }
        assert!(actions.iter().any(|action| action.contains(
            r#"Id="RememberLaunch" BinaryRef="Wix4UtilCA_$(sys.BUILDARCHSHORT)" DllEntry="WixQuietExec" Execute="immediate""#
        )));
        let finish = |event: &str| {
            let needle = format!(r#"<Publish Dialog="ExitDialog" Control="Finish" {event}"#);
            wxs.lines()
                .map(str::trim)
                .find(|line| line.starts_with(&needle))
                .unwrap_or_else(|| panic!("the last page publishes {event}"))
                .to_owned()
        };
        for value in ["1", "0"] {
            finish(&format!(
                r#"Property="LAUNCH_AFTER_INSTALL" Value="{value}" Order="1""#
            ));
        }
        let command = finish(r#"Property="WixQuietExecCmdLine""#);
        assert!(command.contains(r#"Order="2""#), "{command}");
        assert!(
            command.contains(
                r"add HKCU\Software\Transitus /v LaunchAfterInstall /t REG_SZ /d [LAUNCH_AFTER_INSTALL] /f"
            ),
            "{command}"
        );
        assert!(finish(r#"Event="DoAction" Value="RememberLaunch""#).contains(r#"Order="3""#));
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
