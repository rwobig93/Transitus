//! `xtask package <kind>`.
//!
//! `PackageCommand` only resolves the version and dispatches to the
//! `PackageKind`-specific packager; every packager stages through the same
//! [`layout::PackageLayout`] and finishes by writing `SHA256SUMS` next to
//! whatever it produced, so the per-format modules only need
//! to handle their own archive/installer assembly.
//!
//! Two checksum files come out of every run: the unified `SHA256SUMS` (local,
//! multi-kind convenience - see [`sha256sums::ArtifactHashes::write_sha256sums`]) and a
//! `SHA256SUMS.<kind>` fragment (what each `ci/package.yml` job actually
//! uploads as its artifact, so six same-path `SHA256SUMS` uploads no longer
//! collide - see [`sha256sums::ArtifactHashes::write_kind_fragment`] and `release_manifest`,
//! which merges the fragments back into one canonical file).

mod appimage;
mod artifact_size;
mod builtin_scripts;
mod deb;
mod flatpak;
mod hooks_guard;
mod layout;
mod link_free;
mod msi;
pub(super) mod naming;
mod python_client;
mod python_runtime;
pub(super) mod sha256sums;
mod stage_tree;
mod tarball;
mod zip;

use super::XtaskCommand;
use crate::cli::PackageKind;
use anyhow::Result;
use hooks_guard::BuildFlavor;
use std::path::PathBuf;

/// Builds a distributable package for the given [`PackageKind`].
pub struct PackageCommand {
    pub kind: PackageKind,
    pub version: Option<String>,
    /// `--e2e-update-hooks`: a TEST package for the e2e update test, refused on tag
    /// pipelines; see [`hooks_guard`].
    pub e2e_update_hooks: bool,
}

impl XtaskCommand for PackageCommand {
    fn name(&self) -> &'static str {
        "package"
    }

    fn run(&self) -> Result<()> {
        // First, so a refused hooks package builds nothing.
        let flavor = BuildFlavor::resolve(self.e2e_update_hooks)?;
        let version = naming::resolve_version(self.version.as_deref());

        let artifact: PathBuf = match self.kind {
            PackageKind::Msi => msi::MsiPackager::build(&version, flavor)?,
            PackageKind::Zip => zip::ZipPackager::build(&version, flavor)?,
            PackageKind::Deb => deb::DebPackager::build(&version, flavor)?,
            PackageKind::AppImage => appimage::AppImagePackager::build(&version, flavor)?,
            PackageKind::Tarball => tarball::TarballPackager::build(&version, flavor)?,
            PackageKind::Flatpak => flatpak::FlatpakPackager::build(&version, flavor)?,
        };

        let dist_dir = artifact
            .parent()
            .expect("every packager writes into target/package/dist/")
            .to_path_buf();
        let (sums_path, fragment_path) = sha256sums::write_both(
            &dist_dir,
            &naming::kind_name(self.kind),
            std::slice::from_ref(&artifact),
        )?;

        println!("built {}", artifact.display());
        let name = artifact.file_name().map_or_else(
            || artifact.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        println!(
            "{}",
            artifact_size::ArtifactSize::of(&artifact)?.report(&name)
        );
        println!("wrote {}", sums_path.display());
        println!("wrote {}", fragment_path.display());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::naming::{artifact_name, resolve_version};
    use crate::cli::{Command, PackageKind};
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_package_variant_to_package_command() {
        let command = dispatch(&Command::Package {
            kind: PackageKind::Deb,
            version: None,
            e2e_update_hooks: false,
        });
        assert_eq!(command.name(), "package");
    }

    #[test]
    fn the_hooks_flag_is_parsed_and_off_by_default() {
        use clap::Parser;

        let parse = |args: &[&str]| match crate::cli::Cli::try_parse_from(args).unwrap().command {
            Command::Package {
                e2e_update_hooks, ..
            } => e2e_update_hooks,
            other => panic!("{other:?}"),
        };
        assert!(!parse(&["xtask", "package", "zip"]));
        assert!(parse(&["xtask", "package", "zip", "--e2e-update-hooks"]));
    }

    #[test]
    fn naming_helpers_are_reachable_from_the_package_command_module() {
        // Exercises the re-exports used by every *Packager module, so a
        // future refactor that accidentally narrows their visibility fails
        // a test here instead of only at the call sites deep in msi.rs/
        // zip.rs/deb.rs/appimage.rs/tarball.rs/flatpak.rs.
        assert_eq!(resolve_version(Some("1.0.0")), "1.0.0");
        assert_eq!(
            artifact_name("1.0.0", "linux", "x86_64", "tar.gz"),
            "transitus-1.0.0-linux-x86_64.tar.gz"
        );
    }
}
