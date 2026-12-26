//! [`PackageLayout`]: the staging directory shared by every packager.
//!
//! Builds `transitus`/`transitus-cli`, then stages both binaries, the
//! license, `THIRD-PARTY-NOTICES`, the bundled Python runtime and the Python
//! client package into a working directory before any format-specific
//! assembly (zip/deb/msi/…) happens. Every packager consumes the same
//! [`PackageLayout`] rather than re-implementing this staging step (packaging
//! step 1).

use super::hooks_guard::{BuildFlavor, MarkerScan};
use super::{builtin_scripts, python_client, python_runtime, sha256sums::hash_file};
use crate::commands::ThirdPartyNoticesCommand;
use crate::commands::Tool;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

/// The variable transitus-core's `build.rs` reads the release version from.
const RELEASE_VERSION_ENV: &str = "TRANSITUS_RELEASE_VERSION";

/// The variable naming the Markdown release notes `transitus-app`'s `build.rs` embeds.
const RELEASE_NOTES_ENV: &str = "TRANSITUS_RELEASE_NOTES_FILE";

/// The release notes a package has to carry.
#[derive(Debug)]
struct EmbeddedNotes {
    bytes: Vec<u8>,
}

impl EmbeddedNotes {
    fn from_env() -> Result<Option<Self>> {
        Self::resolve(
            std::env::var("CI_COMMIT_TAG").ok().as_deref(),
            std::env::var_os(RELEASE_NOTES_ENV).map(PathBuf::from),
        )
    }

    /// The notes in `file`, `None` without one. A `vMAJOR.MINOR.PATCH` tag is a release, which
    /// cannot go without.
    fn resolve(ci_commit_tag: Option<&str>, file: Option<PathBuf>) -> Result<Option<Self>> {
        let release = ci_commit_tag.filter(|tag| is_release_tag(tag));
        let Some(file) = file else {
            if let Some(tag) = release {
                bail!("{RELEASE_NOTES_ENV} is not set: the packages of {tag} need release notes");
            }
            return Ok(None);
        };
        let bytes = fs::read(&file).with_context(|| {
            format!(
                "cannot read the file `{}` that {RELEASE_NOTES_ENV} names",
                file.display()
            )
        })?;
        if bytes.trim_ascii().is_empty() {
            bail!(
                "the file `{}` that {RELEASE_NOTES_ENV} names is empty",
                file.display()
            );
        }
        Ok(Some(Self { bytes }))
    }

    /// Fails unless `binary` holds the notes, so a build that did not pick them up is caught.
    fn check(&self, binary: &Path) -> Result<()> {
        if !MarkerScan::new(&self.bytes).file_contains(binary)? {
            bail!(
                "`{}` does not contain the release notes {RELEASE_NOTES_ENV} names",
                binary.display()
            );
        }
        Ok(())
    }
}

/// Whether `tag` is exactly `vMAJOR.MINOR.PATCH`, the tags that publish a release.
fn is_release_tag(tag: &str) -> bool {
    tag.strip_prefix('v').is_some_and(|version| {
        let parts: Vec<_> = version.split('.').collect();
        parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// The OS half of a package's `<os>-<arch>` naming component, and which
/// binary/interpreter assets to stage (step 9's naming convention;
/// `python-runtime`'s manifest keys on the same `windows`/`linux` labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Windows,
    Linux,
}

impl TargetOs {
    pub fn label(self) -> &'static str {
        match self {
            TargetOs::Windows => "windows",
            TargetOs::Linux => "linux",
        }
    }

    fn exe_suffix(self) -> &'static str {
        match self {
            TargetOs::Windows => ".exe",
            TargetOs::Linux => "",
        }
    }
}

/// The empty marker file convention every portable packager uses to signal
/// "portable mode" to the settings/policy code in
/// (settings and policy): a zero-byte file literally named
/// `portable` (no extension) at the archive root, next to the two binaries.
/// Chosen over `portable.txt` so the marker cannot be mistaken for
/// user-facing documentation. Written by both [`PackageLayout::write_portable_marker`]
/// callers - `ZipPackager` (the Windows portable zip) and `TarballPackager`
/// (the Linux portable tarball) - so the two portable-mode archives stay in
/// lockstep.
pub const PORTABLE_MARKER_FILE_NAME: &str = "portable";

/// A staged, format-agnostic package directory: both binaries, the license,
/// `THIRD-PARTY-NOTICES`, `python-runtime/`, `python-client/` and `builtin-scripts/` already
/// in place. Kind-specific packagers (`MsiPackager`, `ZipPackager`, …) read from
/// `dir` and assemble their own archive/installer format around it.
pub struct PackageLayout {
    pub dir: PathBuf,
    pub workspace_root: PathBuf,
    pub os: TargetOs,
}

impl PackageLayout {
    /// The GUI binary's staged file name for `os` (e.g. `transitus.exe`).
    pub fn app_binary_name(os: TargetOs) -> String {
        format!("transitus{}", os.exe_suffix())
    }

    /// The CLI binary's staged file name for `os` (e.g. `transitus-cli`).
    pub fn cli_binary_name(os: TargetOs) -> String {
        format!("transitus-cli{}", os.exe_suffix())
    }

    /// The release build of both binaries, stamped with `version` (the string used for artifact
    /// names, the WiX `Version` and the deb version) so the binaries report what they ship as.
    /// An e2e hooks package adds the hooks feature and nothing else.
    fn build_command(version: &str, flavor: BuildFlavor) -> Tool {
        let mut command = Tool::new("cargo")
            .args([
                "build",
                "--release",
                "--locked",
                "-p",
                "transitus-app",
                "-p",
                "transitus-cli",
            ])
            .env(RELEASE_VERSION_ENV, version);
        if let Some(features) = flavor.cargo_features() {
            command = command.args(["--features", features]);
        }
        command
    }

    /// Builds `transitus`/`transitus-cli` in release mode, then stages both
    /// binaries, `LICENSE`, a freshly generated `THIRD-PARTY-NOTICES`, and
    /// the pinned python-build-standalone runtime, the Python packages scripts import
    /// (`python-client/`, next to the runtime) and the built-in scripts (`builtin-scripts/`) into
    /// `target/package/stage/<kind_name>/`, replacing any prior contents of
    /// that directory. `kind_name` is a short, stable label (e.g. `"zip"`,
    /// `"deb"`) used only to keep concurrently-tested package kinds' staging
    /// directories from colliding with each other.
    ///
    /// The staged binaries then pass [`BuildFlavor::check_binaries`]: a release package fails
    /// when either carries the e2e update hook marker. With release notes named, the GUI binary
    /// must contain them.
    pub fn stage(
        kind_name: &str,
        version: &str,
        os: TargetOs,
        flavor: BuildFlavor,
    ) -> Result<Self> {
        // Before the build, so a release without notes fails at once.
        let notes = EmbeddedNotes::from_env()?;
        let workspace_root = crate::commands::workspace_root();
        let dir = workspace_root
            .join("target")
            .join("package")
            .join("stage")
            .join(kind_name);
        if dir.exists() {
            fs::remove_dir_all(&dir)
                .with_context(|| format!("failed to clear stale `{}`", dir.display()))?;
        }
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create `{}`", dir.display()))?;

        Self::build_command(version, flavor).stream()?;

        let target_release_dir = std::env::var("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| workspace_root.join("target"))
            .join("release");

        let app_name = Self::app_binary_name(os);
        let cli_name = Self::cli_binary_name(os);
        copy_built_binary(&target_release_dir, &app_name, &dir)?;
        copy_built_binary(&target_release_dir, &cli_name, &dir)?;
        flavor.check_binaries(&dir.join(&app_name), &dir.join(&cli_name))?;
        if let Some(notes) = &notes {
            notes.check(&dir.join(&app_name))?;
        }

        let license_src = workspace_root.join("LICENSE");
        fs::copy(&license_src, dir.join("LICENSE"))
            .with_context(|| format!("failed to copy `{}`", license_src.display()))?;

        let notices_path = dir.join("THIRD-PARTY-NOTICES");
        ThirdPartyNoticesCommand::generate(&workspace_root, &notices_path)
            .context("failed to generate THIRD-PARTY-NOTICES for packaging")?;

        python_runtime::stage(
            &workspace_root,
            os.label(),
            super::naming::host_arch(),
            &dir,
        )
        .context("failed to stage the bundled python-runtime")?;
        python_client::stage(&workspace_root, &dir)
            .context("failed to stage the Python client package")?;
        builtin_scripts::stage(&workspace_root, &dir)
            .context("failed to stage the built-in scripts")?;

        Ok(Self {
            dir,
            workspace_root,
            os,
        })
    }

    /// Verifies the two binaries staged in `dir` hash to non-empty content
    /// (a cheap sanity check that the build actually produced something,
    /// used by packagers before spending time on format-specific assembly).
    pub fn assert_binaries_present(&self) -> Result<()> {
        for name in [
            Self::app_binary_name(self.os),
            Self::cli_binary_name(self.os),
        ] {
            let path = self.dir.join(&name);
            let hash = hash_file(&path)
                .with_context(|| format!("staged binary `{}` is missing", path.display()))?;
            if hash.is_empty() {
                bail!(
                    "staged binary `{}` hashed to an empty digest",
                    path.display()
                );
            }
        }
        Ok(())
    }

    /// The staged `python-runtime/` directory, for packagers that need to
    /// enumerate its files (e.g. the MSI's `<Files Include="…">` harvest
    /// variable, or the AppImage's manual copy step).
    pub fn python_runtime_dir(&self) -> PathBuf {
        self.dir.join("python-runtime")
    }

    /// The staged `python-client/` directory (holding the `transitus` and `transitus_sysadmin`
    /// packages), for packagers that place it next to `python-runtime/` themselves.
    pub fn python_client_dir(&self) -> PathBuf {
        self.dir.join(python_client::DIR)
    }

    /// The staged `builtin-scripts/` directory, for packagers that place it next to
    /// `python-runtime/` themselves.
    pub fn builtin_scripts_dir(&self) -> PathBuf {
        self.dir.join(builtin_scripts::DIR)
    }

    /// Writes the zero-byte [`PORTABLE_MARKER_FILE_NAME`] file into `dir`,
    /// next to the staged binaries. Both portable-mode packagers
    /// (`ZipPackager` for Windows, `TarballPackager` for Linux) call this
    /// instead of writing the marker themselves, so the two archives can
    /// never drift on the marker's name or contents.
    pub fn write_portable_marker(&self) -> Result<()> {
        fs::write(self.dir.join(PORTABLE_MARKER_FILE_NAME), b"")
            .context("failed to write the portable marker file")
    }
}

fn copy_built_binary(target_release_dir: &Path, name: &str, staging_dir: &Path) -> Result<()> {
    let src = target_release_dir.join(name);
    if !src.exists() {
        bail!(
            "`{}` was not produced by `cargo build --release`; expected it next to other \
             release binaries in `{}`",
            name,
            target_release_dir.display()
        );
    }
    fs::copy(&src, staging_dir.join(name)).with_context(|| {
        format!(
            "failed to copy `{}` into the staging directory",
            src.display()
        )
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_release_build_is_stamped_with_the_package_version() {
        let tool = PackageLayout::build_command("0.42.0", BuildFlavor::Release);
        let command = tool.as_command();

        assert_eq!(command.get_program(), "cargo");
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(
            args,
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "transitus-app",
                "-p",
                "transitus-cli"
            ]
        );
        let stamped: Vec<_> = command
            .get_envs()
            .filter(|(key, _)| *key == RELEASE_VERSION_ENV)
            .collect();
        assert_eq!(stamped.len(), 1);
        assert_eq!(stamped[0].1, Some(std::ffi::OsStr::new("0.42.0")));
    }

    #[test]
    fn an_e2e_hooks_build_only_adds_the_hooks_feature() {
        let tool = PackageLayout::build_command("0.90.0", BuildFlavor::E2eUpdateHooks);
        let command = tool.as_command();

        let args: Vec<_> = command.get_args().collect();
        assert_eq!(
            args,
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "transitus-app",
                "-p",
                "transitus-cli",
                "--features",
                "transitus-app/e2e-update-hooks"
            ]
        );
        // The version stays plain (no suffix), so the manifest parser accepts it.
        let stamped: Vec<_> = command
            .get_envs()
            .filter(|(key, _)| *key == RELEASE_VERSION_ENV)
            .collect();
        assert_eq!(
            stamped,
            [(
                std::ffi::OsStr::new(RELEASE_VERSION_ENV),
                Some(std::ffi::OsStr::new("0.90.0"))
            )]
        );
    }

    fn notes_file(content: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("release-notes.app.md");
        fs::write(&file, content).unwrap();
        (dir, file)
    }

    #[test]
    fn a_tag_package_without_notes_fails() {
        let error = EmbeddedNotes::resolve(Some("v1.2.3"), None).unwrap_err();
        assert!(error.to_string().contains(RELEASE_NOTES_ENV), "{error}");
        let (dir, _) = notes_file("## Fixes");
        let missing = dir.path().join("missing.md");
        assert!(EmbeddedNotes::resolve(Some("v1.2.3"), Some(missing)).is_err());
    }

    #[test]
    fn a_tag_package_with_an_empty_notes_file_fails() {
        for content in ["", " \n\n"] {
            let (_dir, file) = notes_file(content);
            let error = EmbeddedNotes::resolve(Some("v1.2.3"), Some(file)).unwrap_err();
            assert!(error.to_string().contains(RELEASE_NOTES_ENV), "{error}");
        }
    }

    #[test]
    fn an_untagged_package_needs_no_notes() {
        for tag in [None, Some("")] {
            assert!(EmbeddedNotes::resolve(tag, None).unwrap().is_none());
        }
    }

    #[test]
    fn a_prerelease_tag_package_needs_no_notes() {
        for tag in ["v1.2.3-rc1", "v1.2", "v1.2.3.4", "1.2.3", "vx.y.z"] {
            assert!(
                EmbeddedNotes::resolve(Some(tag), None).unwrap().is_none(),
                "{tag}"
            );
        }
    }

    #[test]
    fn a_binary_without_the_notes_bytes_is_refused() {
        let (dir, file) = notes_file("## Fixes\n\n- one");
        let notes = EmbeddedNotes::resolve(Some("v1.2.3"), Some(file))
            .unwrap()
            .expect("notes");
        let binary = dir.path().join("transitus");
        fs::write(&binary, b"code ## Fixes\n\n- two code").unwrap();
        assert!(notes.check(&binary).is_err());
        fs::write(&binary, b"code ## Fixes\n\n- one code").unwrap();
        notes.check(&binary).unwrap();
    }

    #[test]
    fn write_portable_marker_writes_a_zero_byte_file_next_to_the_binaries() {
        let dir = tempfile::tempdir().unwrap();
        let layout = PackageLayout {
            dir: dir.path().to_path_buf(),
            workspace_root: PathBuf::new(),
            os: TargetOs::Linux,
        };

        layout.write_portable_marker().unwrap();

        let marker = dir.path().join(PORTABLE_MARKER_FILE_NAME);
        assert!(marker.is_file());
        assert_eq!(fs::metadata(&marker).unwrap().len(), 0);
    }
}
