//! Resolves config/data/backup/log directories, switching between OS
//! user-data paths and portable (relative-to-executable) paths depending on
//! whether the portable marker file is present.

use std::io;
use std::path::{Path, PathBuf};

/// The empty marker file convention fixed by the `ZipPackager`
/// (`xtask/src/commands/package/zip.rs`): a zero-byte file literally named
/// `portable` (no extension) sitting next to the executables. Both the
/// Windows portable zip and the Linux portable tarball write this marker
/// via the shared `PackageLayout::write_portable_marker`
/// (`xtask/src/commands/package/layout.rs`), so portable mode works
/// identically on both platforms.
const PORTABLE_MARKER_FILE_NAME: &str = "portable";

/// Product directory name under the OS user-data root in non-portable mode.
const APP_DIR_NAME: &str = "Transitus";

/// Folder name of the custom theme files, under the config directory.
pub const THEMES_DIR_NAME: &str = "themes";

/// Folder name of the script library, under the data directory.
pub const SCRIPTS_DIR_NAME: &str = "scripts";

/// Folder name of the session transcripts, under the data directory.
pub const SESSION_LOG_DIR_NAME: &str = "session-logs";

/// File name of the external credential source configuration, under the config directory.
pub const CREDENTIAL_SOURCES_FILE_NAME: &str = "credential-sources.toml";

/// The OS-convention config/data directory pair for non-portable mode. No
/// third-party crate is used here: `deny.toml`'s license allow-list (MIT,
/// Apache-2.0, BSD-2/3-Clause, ISC, Zlib, Unicode-3.0, plus an MPL-2.0
/// exception scoped to `serialport`) rejects both candidate crates checked
/// at implementation time - `notify`/`notify-debouncer-full` (CC0-1.0) and
/// `directories` (pulls in `option-ext`, MPL-2.0, via `dirs-sys` on
/// Linux/BSD) - so this resolves the two shipped targets'
/// (`xtask::commands::package::layout::TargetOs`: Windows, Linux)
/// conventions directly from environment variables instead.
struct OsDirs {
    config_dir: PathBuf,
    data_dir: PathBuf,
}

#[cfg(windows)]
fn os_dirs() -> Result<OsDirs, PathsError> {
    let roaming = std::env::var_os("APPDATA").ok_or(PathsError::NoUserDirectories)?;
    let local = std::env::var_os("LOCALAPPDATA").ok_or(PathsError::NoUserDirectories)?;
    Ok(OsDirs {
        config_dir: PathBuf::from(roaming).join(APP_DIR_NAME),
        data_dir: PathBuf::from(local).join(APP_DIR_NAME),
    })
}

/// XDG Base Directory convention. Also the fallback for any other unix-like
/// host; macOS is not a currently shipped target (see `TargetOs` above), so
/// its `~/Library/...` convention is intentionally not special-cased.
#[cfg(not(windows))]
fn os_dirs() -> Result<OsDirs, PathsError> {
    let home = PathBuf::from(std::env::var_os("HOME").ok_or(PathsError::NoUserDirectories)?);
    let config_base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    let data_base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local").join("share"));
    Ok(OsDirs {
        config_dir: config_base.join(APP_DIR_NAME),
        data_dir: data_base.join(APP_DIR_NAME),
    })
}

#[derive(Debug, thiserror::Error)]
pub enum PathsError {
    #[error("failed to resolve the current executable's path: {0}")]
    CurrentExe(#[source] io::Error),
    #[error("could not determine a per-user data directory for the current OS/user")]
    NoUserDirectories,
}

/// Config, data, backup and log directories for the app, resolved once at
/// startup. In portable mode every path lives under a `data` directory next
/// to the executable; otherwise they follow the OS convention for per-user
/// application directories (see [`os_dirs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    app_dir: PathBuf,
    config_dir: PathBuf,
    data_dir: PathBuf,
    backup_dir: PathBuf,
    log_dir: PathBuf,
    portable: bool,
}

impl AppPaths {
    /// Resolves paths using the real current executable's location.
    pub fn resolve() -> Result<Self, PathsError> {
        let exe = std::env::current_exe().map_err(PathsError::CurrentExe)?;
        let exe_dir = exe.parent().unwrap_or_else(|| Path::new("."));
        Self::resolve_from(exe_dir)
    }

    /// Resolves paths given an explicit executable directory, so tests can
    /// exercise portable-mode detection without touching the real
    /// executable on disk.
    pub fn resolve_from(exe_dir: &Path) -> Result<Self, PathsError> {
        if exe_dir.join(PORTABLE_MARKER_FILE_NAME).is_file() {
            let data_dir = exe_dir.join("data");
            return Ok(Self {
                app_dir: exe_dir.to_path_buf(),
                config_dir: data_dir.join("config"),
                backup_dir: data_dir.join("backups"),
                log_dir: data_dir.join("logs"),
                data_dir,
                portable: true,
            });
        }

        let dirs = os_dirs()?;
        Ok(Self {
            app_dir: exe_dir.to_path_buf(),
            config_dir: dirs.config_dir,
            backup_dir: dirs.data_dir.join("backups"),
            log_dir: dirs.data_dir.join("logs"),
            data_dir: dirs.data_dir,
            portable: false,
        })
    }

    /// `true` only when the portable marker file was found next to the
    /// executable at resolve time.
    pub fn is_portable(&self) -> bool {
        self.portable
    }

    /// The folder the program runs from; in portable mode it holds the `data` folder.
    pub fn app_dir(&self) -> &Path {
        &self.app_dir
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }

    /// The credential vault's folder, `{data_dir}/vault`. Not created by
    /// [`AppPaths::ensure_all`]: it exists once a vault was created there.
    pub fn vault_dir(&self) -> PathBuf {
        self.data_dir.join("vault")
    }

    /// The custom theme files folder, `{config_dir}/themes`. Created when a theme is saved.
    pub fn themes_dir(&self) -> PathBuf {
        self.config_dir.join(THEMES_DIR_NAME)
    }

    /// The script library folder, `{data_dir}/scripts`.
    pub fn scripts_dir(&self) -> PathBuf {
        self.data_dir.join(SCRIPTS_DIR_NAME)
    }

    /// Where session transcripts are written, `{data_dir}/session-logs`.
    pub fn session_log_dir(&self) -> PathBuf {
        self.data_dir.join(SESSION_LOG_DIR_NAME)
    }

    /// Creates every directory this `AppPaths` resolves to, with the
    /// current-user-only permission convention from
    /// [`crate::storage::ensure_private_dir`].
    pub fn ensure_all(&self) -> io::Result<()> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.backup_dir,
            &self.log_dir,
        ] {
            crate::storage::ensure_private_dir(dir)?;
        }
        Ok(())
    }

    /// The existing folders of this `AppPaths` (config, data, backups, logs, vault, scripts) that
    /// other accounts can change, see [`crate::storage::writable_by_others`]. [`Self::ensure_all`]
    /// leaves the permissions of an existing folder alone on Windows, so a portable `data` folder
    /// in a shared location such as a folder made under `C:\` is reported here instead, for a
    /// start-up warning.
    pub fn writable_by_others(&self) -> Vec<PathBuf> {
        [
            self.config_dir.clone(),
            self.data_dir.clone(),
            self.backup_dir.clone(),
            self.log_dir.clone(),
            self.vault_dir(),
            self.scripts_dir(),
        ]
        .into_iter()
        .filter(|dir| crate::storage::writable_by_others(dir))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_portable_only_when_marker_file_is_present() {
        let exe_dir = tempfile::tempdir().expect("tempdir");

        let without_marker = AppPaths::resolve_from(exe_dir.path()).expect("resolve");
        assert!(!without_marker.is_portable());

        std::fs::write(exe_dir.path().join(PORTABLE_MARKER_FILE_NAME), b"").expect("marker");
        let with_marker = AppPaths::resolve_from(exe_dir.path()).expect("resolve");
        assert!(with_marker.is_portable());
    }

    /// Acceptance criterion: path resolution differs measurably between
    /// portable and non-portable mode - portable paths are rooted under the
    /// executable directory, non-portable paths are rooted under the real
    /// OS user-data directories, which cannot also be the (temp) exe dir.
    #[test]
    fn portable_paths_are_rooted_under_the_executable_directory() {
        let exe_dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(exe_dir.path().join(PORTABLE_MARKER_FILE_NAME), b"").expect("marker");

        let portable = AppPaths::resolve_from(exe_dir.path()).expect("resolve");

        assert!(portable.data_dir().starts_with(exe_dir.path()));
        assert!(portable.config_dir().starts_with(exe_dir.path()));
        assert!(portable.backup_dir().starts_with(exe_dir.path()));
        assert!(portable.log_dir().starts_with(exe_dir.path()));
        assert_eq!(portable.vault_dir(), portable.data_dir().join("vault"));
        assert_eq!(portable.scripts_dir(), portable.data_dir().join("scripts"));
        assert_eq!(
            portable.session_log_dir(),
            portable.data_dir().join("session-logs")
        );
        assert_eq!(portable.themes_dir(), portable.config_dir().join("themes"));

        let non_portable_exe_dir = tempfile::tempdir().expect("tempdir");
        let non_portable = AppPaths::resolve_from(non_portable_exe_dir.path()).expect("resolve");
        assert!(!non_portable.data_dir().starts_with(exe_dir.path()));
        assert!(
            !non_portable
                .data_dir()
                .starts_with(non_portable_exe_dir.path())
        );
    }

    #[test]
    fn the_app_dir_is_the_executable_directory_in_both_modes() {
        let exe_dir = tempfile::tempdir().expect("tempdir");
        let standard = AppPaths::resolve_from(exe_dir.path()).expect("resolve");
        assert_eq!(standard.app_dir(), exe_dir.path());

        std::fs::write(exe_dir.path().join(PORTABLE_MARKER_FILE_NAME), b"").expect("marker");
        let portable = AppPaths::resolve_from(exe_dir.path()).expect("resolve");
        assert_eq!(portable.app_dir(), exe_dir.path());
        assert_eq!(portable.data_dir().parent(), Some(portable.app_dir()));
    }

    #[cfg(windows)]
    #[test]
    fn a_new_portable_root_is_owner_only_and_an_existing_shared_one_is_reported() {
        use crate::storage::windows_acl::{ProtectedDescriptor, current_user_sid};

        let me = current_user_sid().expect("sid");
        let shared = |dir: &Path| {
            ProtectedDescriptor::from_sddl(&format!("D:P(A;OICI;FA;;;{me})(A;OICI;0x1301bf;;;AU)"))
                .expect("descriptor")
                .apply(dir)
                .expect("apply");
        };
        let exe_dir = tempfile::tempdir().expect("tempdir");
        shared(exe_dir.path());
        std::fs::write(exe_dir.path().join(PORTABLE_MARKER_FILE_NAME), b"").expect("marker");
        let portable = AppPaths::resolve_from(exe_dir.path()).expect("resolve");

        portable.ensure_all().expect("create");
        assert_eq!(portable.writable_by_others(), Vec::<PathBuf>::new());

        shared(portable.data_dir());
        std::fs::create_dir(portable.scripts_dir()).expect("scripts");
        portable.ensure_all().expect("existing folders");
        assert_eq!(
            portable.writable_by_others(),
            [portable.data_dir().to_owned(), portable.scripts_dir()],
            "existing folders are reported, not rewritten"
        );
    }
}
