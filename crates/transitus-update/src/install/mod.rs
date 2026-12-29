//! Applying an update: the only place this crate changes anything on disk.
//!
//! [`UpdateInstaller`] runs one fixed pipeline over an [`AvailableUpdate`] from the check:
//!
//! 1. rollback guard on the release version - before any download;
//! 2. pre-flight: free space for the package and, for portable and AppImage installs, a
//!    writable install directory - before any request;
//! 3. download the `.minisig` and verify the manifest bytes against the embedded release keys
//!    (primary, then next), then the rollback guard again on the signed version;
//! 4. select the asset for the detected [`InstallKind`], OS and architecture from the signed
//!    manifest;
//! 5. download it (resuming an earlier `.part`, with progress and cancel through a
//!    [`DownloadObserver`]) and check size and SHA-256 of the whole file against the signed
//!    entry;
//! 6. apply it for the install type: swap-on-restart for portable zip/tarball and AppImage
//!    (previous version kept), `msiexec` for MSI (elevation only for per-machine scope, and only
//!    when the user started the install), notify plus download only for deb, nothing for Flatpak,
//!    which updates the app itself; then prune older
//!    downloads.
//!
//! Any failure leaves the installed version untouched and is logged (no secrets: messages carry
//! versions, asset names and local paths only). Platform side effects - `msiexec`, `self_replace`,
//! the `dpkg` and Windows Installer queries, the free-space and writability probes - sit behind
//! [`InstallPlatform`], so tests run the whole pipeline against a fake.

mod apply_guard;
mod deb;
mod durable;
mod msi;
mod preflight;
mod swap_recovery;
mod zip_appimage;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use semver::Version;
use transitus_core::paths::AppPaths;

use crate::check::{
    AvailableUpdate, DownloadError, DownloadObserver, UpdateCheckError, UpdateChecker,
};
use crate::health::SwapLayout;
use crate::rollback::{RollbackError, RollbackGuard};
use crate::verify::{
    AssetError, MAX_SIGNATURE_BYTES, TrustedAsset, TrustedKeys, VerifiedAsset, VerifiedManifest,
    VerifyError,
};

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) use zip_appimage::{extract_tar_gz, extract_zip, safe_relative_path};

pub(crate) use apply_guard::ApplyGuard;
pub use deb::DEB_EXECUTABLE;
use durable::Durability;
pub(crate) use msi::HeldFile;
pub use msi::{
    HELPER_HOLDS_FILE, HELPER_TAKEOVER_WAIT, INSTALL_DIR_NAME, MSI_PENDING_FILE, MsiExitStatus,
    MsiHandoff, MsiInstallRecord, MsiInstallResult, MsiLaunch, MsiRegistration, UPGRADE_CODE,
};
pub(crate) use swap_recovery::{SwapRecord, SwapRecovery};
pub use zip_appimage::{APP_EXECUTABLE_STEM, SwapOnRestart, UPDATE_DIR_NAME};
pub use zip_appimage::{
    ExeState, RestoreError, executable_name, prune_failed_copies, restore_appimage,
    restore_portable,
};

/// Every release asset name starts with this (`transitus-<version>-<os>-<arch>.<ext>`), and so
/// does every file [`UpdateInstaller`] writes into the download directory.
const DOWNLOAD_NAME_PREFIX: &str = "transitus-";

/// Present in the root of every Flatpak sandbox, and only there.
const FLATPAK_INFO: &str = "/.flatpak-info";

/// Install scope of an MSI install: per-user by default, per-machine on request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiScope {
    PerUser,
    PerMachine,
}

/// How the running copy of Transitus was installed, which decides the asset and the apply step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallKind {
    /// Windows portable zip: the `portable` marker next to the executable.
    PortableZip,
    /// Linux portable tarball: the same marker.
    PortableTarball,
    /// Linux AppImage; `image` is the `.AppImage` file (`$APPIMAGE`), not the mounted binary.
    AppImage { image: PathBuf },
    /// Windows Installer package registered under [`UPGRADE_CODE`].
    Msi { scope: MsiScope },
    /// The `transitus` Debian package (`/usr/bin/transitus`).
    Deb,
    /// Flatpak sandbox (`/.flatpak-info`, `FLATPAK_ID`): Flatpak updates the app, never Transitus.
    Flatpak,
    /// Anything else (a development build, a moved binary): updates are announced only.
    Unknown,
}

impl InstallKind {
    /// The manifest `kind` of the asset this install updates from.
    pub fn asset_kind(&self) -> Option<&'static str> {
        match self {
            Self::PortableZip => Some("zip"),
            Self::PortableTarball => Some("tarball"),
            Self::AppImage { .. } => Some("appimage"),
            Self::Msi { .. } => Some("msi"),
            Self::Deb => Some("deb"),
            Self::Flatpak | Self::Unknown => None,
        }
    }

    /// `false` where installing needs a person: deb (root, never self-escalated), per-machine MSI
    /// (an elevation prompt) and unknown installs.
    pub fn supports_automatic_install(&self) -> bool {
        match self {
            Self::PortableZip | Self::PortableTarball | Self::AppImage { .. } => true,
            Self::Msi { scope } => *scope == MsiScope::PerUser,
            Self::Deb | Self::Flatpak | Self::Unknown => false,
        }
    }
}

/// The platform side effects and probes the installer needs. [`SystemPlatform`] is the real one;
/// tests substitute a fake so they never run `msiexec` or replace the test binary.
pub trait InstallPlatform: Send + Sync {
    fn current_exe(&self) -> io::Result<PathBuf>;
    fn env_var(&self, name: &str) -> Option<OsString>;
    /// Windows Installer products registered under [`UPGRADE_CODE`] for this user or machine.
    fn msi_registrations(&self) -> Vec<MsiRegistration>;
    /// The folder the MSI installs into by default for `scope` (Known Folder API, never the
    /// environment); detection uses it for products registered without an install location.
    fn msi_default_folder(&self, scope: MsiScope) -> Option<PathBuf> {
        msi::system_default_folder(scope)
    }
    /// `true` when dpkg reports the `transitus` package as installed.
    fn deb_package_installed(&self) -> bool;
    /// `true` when `/.flatpak-info` exists, the file Flatpak puts in every sandbox.
    fn flatpak_info_present(&self) -> bool {
        Path::new(FLATPAK_INFO).is_file()
    }
    /// Puts a copy of `new_exe` in place of the running executable `current_exe`; the new
    /// binary runs from the next start.
    fn replace_running_exe(&self, current_exe: &Path, new_exe: &Path) -> io::Result<()>;
    /// Starts `msiexec` as `launch` describes and returns once it runs, without waiting for it.
    /// Returns msiexec's process id when it is known (best effort).
    fn launch_msiexec(&self, launch: &MsiLaunch) -> io::Result<Option<u32>>;
    /// Bytes the current user may still write on the volume holding the existing directory
    /// `dir` (pre-flight before a download).
    fn available_space(&self, dir: &Path) -> io::Result<u64> {
        preflight::available_space(dir)
    }
    /// Creates and deletes a probe file in `dir` (creating `dir` if needed and removing it again
    /// if this created it); an error means updates cannot be written there.
    fn probe_writable(&self, dir: &Path) -> io::Result<()> {
        preflight::probe_writable(dir)
    }
    /// Flushes every file of an extracted update below `root` to disk.
    fn flush_tree(&self, root: &Path) -> io::Result<()> {
        Durability::flush_tree(root)
    }
    /// Flushes a finished swap in `install_dir` with its new `executable` to disk.
    fn flush_swapped(&self, install_dir: &Path, executable: &Path) -> io::Result<()> {
        Durability::flush_swapped(install_dir, executable)
    }
}

/// The real platform: `self_replace`, `msiexec` (elevated through the UAC prompt for
/// per-machine), Windows Installer and dpkg queries.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemPlatform;

impl InstallPlatform for SystemPlatform {
    fn current_exe(&self) -> io::Result<PathBuf> {
        std::env::current_exe()
    }

    fn env_var(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }

    fn msi_registrations(&self) -> Vec<MsiRegistration> {
        msi::system_registrations()
    }

    fn deb_package_installed(&self) -> bool {
        deb::system_package_installed()
    }

    /// `self_replace` can only ever replace the running executable, so any other target is
    /// refused rather than silently swapping the wrong file.
    fn replace_running_exe(&self, current_exe: &Path, new_exe: &Path) -> io::Result<()> {
        let running = std::env::current_exe()?.canonicalize()?;
        if current_exe.canonicalize()? != running {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only the running executable can be swapped",
            ));
        }
        self_replace::self_replace(new_exe)
    }

    fn launch_msiexec(&self, launch: &MsiLaunch) -> io::Result<Option<u32>> {
        msi::system_launch(launch)
    }
}

/// The detected install of the running executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallTarget {
    kind: InstallKind,
    executable: PathBuf,
    os: &'static str,
    arch: &'static str,
}

impl InstallTarget {
    /// Detects the install type of the running executable:
    ///
    /// - AppImage (Linux): `$APPIMAGE` names an existing file and the executable runs from
    ///   inside `$APPDIR` (an inherited `APPIMAGE` alone does not count);
    /// - portable zip/tarball: the `portable` marker next to the executable, read through
    ///   transitus-core's own portable-mode detection;
    /// - MSI (Windows): exactly one product registered under [`UPGRADE_CODE`] whose folder holds
    ///   the executable directly - its recorded install location or, for a product registered
    ///   without one, the default folder for its scope ([`InstallPlatform::msi_default_folder`]);
    ///   a development build or a copy elsewhere is `Unknown`;
    /// - Flatpak (Linux): `FLATPAK_ID` is set or `/.flatpak-info` exists; checked first, because
    ///   Flatpak owns the files whatever else they look like;
    /// - deb (Linux): the executable is [`DEB_EXECUTABLE`] and dpkg lists the package installed.
    pub fn detect(platform: &dyn InstallPlatform) -> Self {
        Self::detect_for(platform, std::env::consts::OS, std::env::consts::ARCH)
    }

    pub(crate) fn detect_for(
        platform: &dyn InstallPlatform,
        os: &'static str,
        arch: &'static str,
    ) -> Self {
        let Ok(executable) = platform.current_exe() else {
            return Self {
                kind: InstallKind::Unknown,
                executable: PathBuf::new(),
                os,
                arch,
            };
        };
        let kind = detect_kind(platform, &executable, os);
        Self {
            kind,
            executable,
            os,
            arch,
        }
    }

    pub fn kind(&self) -> &InstallKind {
        &self.kind
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }

    pub fn os(&self) -> &'static str {
        self.os
    }

    pub fn arch(&self) -> &'static str {
        self.arch
    }
}

fn detect_kind(platform: &dyn InstallPlatform, executable: &Path, os: &str) -> InstallKind {
    let Some(exe_dir) = executable.parent() else {
        return InstallKind::Unknown;
    };
    if os == "linux" && in_flatpak_sandbox(platform) {
        return InstallKind::Flatpak;
    }
    if os == "linux"
        && let Some(image) = appimage_file(platform, executable)
    {
        return InstallKind::AppImage { image };
    }
    if AppPaths::resolve_from(exe_dir).is_ok_and(|paths| paths.is_portable()) {
        return match os {
            "windows" => InstallKind::PortableZip,
            _ => InstallKind::PortableTarball,
        };
    }
    if os == "windows"
        && let Some(scope) = msi_scope(platform, executable)
    {
        return InstallKind::Msi { scope };
    }
    if os == "linux" && executable == Path::new(DEB_EXECUTABLE) && platform.deb_package_installed()
    {
        return InstallKind::Deb;
    }
    InstallKind::Unknown
}

fn in_flatpak_sandbox(platform: &dyn InstallPlatform) -> bool {
    platform
        .env_var("FLATPAK_ID")
        .is_some_and(|id| !id.is_empty())
        || platform.flatpak_info_present()
}

fn appimage_file(platform: &dyn InstallPlatform, executable: &Path) -> Option<PathBuf> {
    let image = PathBuf::from(platform.env_var("APPIMAGE")?);
    let mount = PathBuf::from(platform.env_var("APPDIR")?);
    (image.is_absolute() && image.is_file() && executable.starts_with(&mount)).then_some(image)
}

/// The scope of the one MSI registration the executable belongs to. Detection decides whether
/// `msiexec` runs, so every doubt is `None` (updates are announced only): no registration holds
/// the executable, or more than one does. A registration with an install location holds it only
/// when it sits directly in that folder; one without (an older package) only when it sits
/// directly in the default folder for the registration's scope.
fn msi_scope(platform: &dyn InstallPlatform, executable: &Path) -> Option<MsiScope> {
    let registrations = platform.msi_registrations();
    let mut holding = registrations.iter().filter(|registration| {
        let folder = match &registration.install_location {
            Some(location) => Some(location.clone()),
            None => platform.msi_default_folder(registration.scope),
        };
        folder.is_some_and(|dir| msi::runs_from(executable, &dir))
    });
    match (holding.next(), holding.next()) {
        (Some(one), None) => Some(one.scope),
        (None, _) if !registrations.is_empty() => {
            tracing::info!(
                executable = %executable.display(),
                "Transitus is installed with Windows Installer, but this executable is not part of that install; updates are announced only"
            );
            None
        }
        (Some(_), Some(_)) => {
            tracing::warn!(
                executable = %executable.display(),
                "more than one Windows Installer registration matches this executable; updates are announced only"
            );
            None
        }
        _ => None,
    }
}

/// Who started an install. A per-machine MSI needs an elevation prompt, so it only ever comes
/// from [`ApplyTrigger::User`]; the scheduler uses [`ApplyTrigger::Automatic`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyTrigger {
    User,
    Automatic,
}

/// Why an update was not installed. In every case the running install is unchanged, except
/// [`InstallError::RollbackIncomplete`], which says where the previous files are.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InstallError {
    #[error("updates are turned off by policy")]
    Disabled,
    #[error(transparent)]
    Rollback(#[from] RollbackError),
    #[error("this installation cannot update itself: {0}")]
    NotInstallable(&'static str),
    #[error("could not download the update: {0}")]
    Download(#[from] UpdateCheckError),
    #[error("the update is not trusted: {0}")]
    Untrusted(#[from] VerifyError),
    #[error("the signed manifest is for {manifest}, but the release is {release}")]
    VersionMismatch { release: Version, manifest: Version },
    #[error("the release has no single {kind} package for {os}/{arch}")]
    NoMatchingAsset {
        kind: &'static str,
        os: &'static str,
        arch: &'static str,
    },
    #[error("the release has no download link for `{0}`")]
    MissingAssetLink(String),
    /// The download was cancelled through its [`DownloadObserver`]; the partial file is kept
    /// so the next attempt resumes it.
    #[error("the update download was cancelled")]
    Cancelled,
    /// Pre-flight: a directory the update has to write to cannot be written.
    #[error("cannot write to {}: {message}", path.display())]
    NotWritable { path: PathBuf, message: String },
    /// Pre-flight: not enough free disk space for the download (or for staging the install).
    #[error(
        "not enough free disk space in {}: {needed} bytes needed, {available} available",
        path.display()
    )]
    InsufficientSpace {
        path: PathBuf,
        needed: u64,
        available: u64,
    },
    #[error("the downloaded package is not the signed one: {0}")]
    Integrity(#[from] AssetError),
    #[error("the update package is unusable: {0}")]
    BadPackage(String),
    #[error("{context}: {message}")]
    Io {
        context: &'static str,
        message: String,
    },
    #[error(
        "a per-machine install needs an elevation prompt, so only a user-started install may run it"
    )]
    ElevationNeedsUser,
    #[error("the elevation prompt was declined")]
    ElevationDeclined,
    #[error("an update is already applied; restart Transitus to finish it")]
    RestartPending,
    /// Another process holds the lock of this install; trying again later can succeed.
    #[error("another Transitus window is installing an update")]
    ApplyInProgress,
    #[error("the update could not be applied and was undone: {0}")]
    ApplyFailed(String),
    #[error(
        "the update failed and could not be fully undone; the previous files are in {}: {message}",
        rollback.display()
    )]
    RollbackIncomplete { rollback: PathBuf, message: String },
}

impl InstallError {
    pub(crate) fn io(context: &'static str, err: &io::Error) -> Self {
        Self::Io {
            context,
            message: err.to_string(),
        }
    }
}

/// A verified update package, downloaded and checked, ready for [`UpdateInstaller::apply`].
#[derive(Debug)]
pub struct PreparedUpdate {
    version: Version,
    manifest: VerifiedManifest,
    asset: VerifiedAsset,
}

impl PreparedUpdate {
    pub fn version(&self) -> &Version {
        &self.version
    }

    pub fn manifest(&self) -> &VerifiedManifest {
        &self.manifest
    }

    pub fn package_path(&self) -> &Path {
        self.asset.path()
    }
}

/// What a successful apply left behind and what the app has to do next.
#[derive(Debug)]
pub enum ApplyOutcome {
    /// The new version is on disk and runs from the next start. `previous` holds the replaced
    /// files (a directory for portable installs, the old `.AppImage` file otherwise) for manual
    /// rollback.
    RestartToFinish { version: Version, previous: PathBuf },
    /// `msiexec` is running. The app should exit promptly so Windows Installer can replace its
    /// files, and keep `handoff` alive until then (it stops the package from being swapped
    /// between the hash check and `msiexec` reading it). `log` is msiexec's verbose log.
    /// `record` is the install record saved in the download directory
    /// ([`MsiInstallRecord::path_in`]): the detected install executable and msiexec's process id
    /// (when known) for the relaunch after the installer; the next start reads it back with
    /// [`MsiInstallRecord::take_result`].
    InstallerLaunched {
        version: Version,
        log: PathBuf,
        handoff: Box<MsiHandoff>,
        record: Box<MsiInstallRecord>,
    },
    /// The verified package is saved at `package`; installing it needs root, so the user does
    /// it (for example `sudo apt install ./<file>.deb`).
    ManualInstall { version: Version, package: PathBuf },
}

/// Verifies and applies updates for the detected install.
pub struct UpdateInstaller {
    checker: Arc<UpdateChecker>,
    keys: TrustedKeys,
    guard: RollbackGuard,
    target: InstallTarget,
    download_dir: PathBuf,
    platform: Arc<dyn InstallPlatform>,
    /// Set once an update is applied: the running version no longer matches the files on disk,
    /// so a second update before the restart would mislabel the rollback copy.
    restart_pending: AtomicBool,
}

impl UpdateInstaller {
    /// An installer for the running executable on the real platform. Downloads go to
    /// `download_dir` (the app's data directory is a good home: `<data>/updates`).
    pub fn new(checker: Arc<UpdateChecker>, download_dir: impl Into<PathBuf>) -> Self {
        Self::with_platform(checker, download_dir, Arc::new(SystemPlatform))
    }

    pub fn with_platform(
        checker: Arc<UpdateChecker>,
        download_dir: impl Into<PathBuf>,
        platform: Arc<dyn InstallPlatform>,
    ) -> Self {
        let target = InstallTarget::detect(platform.as_ref());
        Self::with_target(checker, download_dir, platform, target)
    }

    pub(crate) fn with_target(
        checker: Arc<UpdateChecker>,
        download_dir: impl Into<PathBuf>,
        platform: Arc<dyn InstallPlatform>,
        target: InstallTarget,
    ) -> Self {
        let guard = RollbackGuard::new(checker.current_version().clone());
        Self {
            checker,
            // The release keys, or the test key of an e2e hooks build.
            keys: TrustedKeys::for_build(),
            guard,
            target,
            download_dir: download_dir.into(),
            platform,
            restart_pending: AtomicBool::new(false),
        }
    }

    /// `true` after an update was applied in this run; the app should offer a restart and the
    /// installer refuses further updates until then.
    pub fn restart_pending(&self) -> bool {
        self.restart_pending.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn with_trusted_keys(mut self, keys: TrustedKeys) -> Self {
        self.keys = keys;
        self
    }

    pub fn target(&self) -> &InstallTarget {
        &self.target
    }

    /// [`Self::prepare`] then [`Self::apply`].
    pub fn install(
        &self,
        update: &AvailableUpdate,
        trigger: ApplyTrigger,
    ) -> Result<ApplyOutcome, InstallError> {
        let prepared = self.prepare(update)?;
        self.apply(prepared, trigger)
    }

    /// Verifies the update and downloads its package for this install, without touching the
    /// installed version. Blocks on the network; run it off the UI thread.
    pub fn prepare(&self, update: &AvailableUpdate) -> Result<PreparedUpdate, InstallError> {
        self.prepare_with(update, &DownloadObserver::new())
    }

    /// [`Self::prepare`] reporting download progress to `observer` and stopping with
    /// [`InstallError::Cancelled`] once it is cancelled (the partial download is kept and the
    /// next call resumes it).
    pub fn prepare_with(
        &self,
        update: &AvailableUpdate,
        observer: &DownloadObserver,
    ) -> Result<PreparedUpdate, InstallError> {
        self.prepare_inner(update, observer).inspect_err(|err| {
            tracing::warn!(
                error = %err,
                candidate = %update.version,
                running = %self.guard.running(),
                "update not installed; the current version is unchanged"
            );
        })
    }

    /// The pre-flight checks [`Self::prepare`] runs before any request: free space for the
    /// package on the download volume and, for portable and AppImage installs, a writable
    /// install directory with room to stage the update. Uses the package size from the
    /// manifest the check verified; the asset choice is the same as the download's.
    pub fn preflight(&self, update: &AvailableUpdate) -> Result<(), InstallError> {
        let kind = self.asset_kind()?;
        let asset = update
            .manifest
            .select_asset(kind, self.target.os, self.target.arch)
            .ok_or(InstallError::NoMatchingAsset {
                kind,
                os: self.target.os,
                arch: self.target.arch,
            })?;
        preflight::Preflight {
            platform: self.platform.as_ref(),
            target: &self.target,
            download_dir: &self.download_dir,
        }
        .check(asset.name(), asset.size())
    }

    /// Removes earlier downloads from the download directory: every file named like a release
    /// asset (`transitus-*`, including `.part` files and msiexec logs) except `keep` and its
    /// msiexec log `{keep}.log`. Other files there (update state the app keeps next to the
    /// downloads) and directories are never touched. Failures only cost disk space; returns how
    /// many files were removed.
    pub fn prune_downloads(&self, keep: &str) -> usize {
        let Ok(entries) = fs::read_dir(&self.download_dir) else {
            return 0;
        };
        let keep_log = format!("{keep}.log");
        let mut removed = 0;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let is_download = name.starts_with(DOWNLOAD_NAME_PREFIX);
            let is_file = entry.file_type().is_ok_and(|kind| kind.is_file());
            if !is_download || !is_file || name == keep || name == keep_log {
                continue;
            }
            match fs::remove_file(entry.path()) {
                Ok(()) => {
                    removed += 1;
                    tracing::info!(file = name, "removed an earlier update download");
                }
                Err(err) => {
                    tracing::warn!(error = %err, file = name, "could not remove an old download");
                }
            }
        }
        removed
    }

    fn asset_kind(&self) -> Result<&'static str, InstallError> {
        self.target
            .kind
            .asset_kind()
            .ok_or(InstallError::NotInstallable(
                "the install type is not recognised",
            ))
    }

    /// Applies a prepared update for the detected install type.
    pub fn apply(
        &self,
        prepared: PreparedUpdate,
        trigger: ApplyTrigger,
    ) -> Result<ApplyOutcome, InstallError> {
        let version = prepared.version.clone();
        let package = prepared.asset.asset().name().to_string();
        let result = self.apply_inner(prepared, trigger);
        match &result {
            Ok(outcome) => {
                if !matches!(outcome, ApplyOutcome::ManualInstall { .. }) {
                    self.restart_pending.store(true, Ordering::SeqCst);
                }
                tracing::info!(%version, ?outcome, "update applied");
                // The applied package stays (msiexec reads it, a deb is installed by hand).
                self.prune_downloads(&package);
            }
            Err(err @ InstallError::RollbackIncomplete { .. }) => {
                tracing::error!(error = %err, %version, "update failed and was not fully undone");
            }
            Err(err) => tracing::warn!(
                error = %err,
                %version,
                "update not applied; the current version is unchanged"
            ),
        }
        result
    }

    fn prepare_inner(
        &self,
        update: &AvailableUpdate,
        observer: &DownloadObserver,
    ) -> Result<PreparedUpdate, InstallError> {
        if !self.checker.settings().enabled {
            return Err(InstallError::Disabled);
        }
        if self.restart_pending() {
            return Err(InstallError::RestartPending);
        }
        self.guard.check(&update.version)?;
        let kind = self.asset_kind()?;
        self.preflight(update)?;

        // Verified again here, independently of the check (defense in depth): only this
        // verification decides what is downloaded.
        let signature = self
            .checker
            .fetch_small(&update.signature_url, MAX_SIGNATURE_BYTES)?;
        let manifest = self
            .keys
            .verify_manifest(&update.manifest_bytes, &signature)?;
        self.guard.check(manifest.version())?;
        if manifest.version() != &update.version {
            return Err(InstallError::VersionMismatch {
                release: update.version.clone(),
                manifest: manifest.version().clone(),
            });
        }

        let asset = manifest
            .select_asset(kind, self.target.os, self.target.arch)
            .ok_or(InstallError::NoMatchingAsset {
                kind,
                os: self.target.os,
                arch: self.target.arch,
            })?;
        let url = update
            .asset_url(asset.name())
            .ok_or_else(|| InstallError::MissingAssetLink(asset.name().to_string()))?;
        let verified = self.download(url, &asset, observer)?;

        Ok(PreparedUpdate {
            version: manifest.version().clone(),
            manifest,
            asset: verified,
        })
    }

    /// Downloads into `<download_dir>/<name>.part`, renames to `<name>` and checks it. A file
    /// already there that matches is reused; anything that does not match is deleted.
    ///
    /// An existing `.part` is resumed (see [`UpdateChecker::download_to`]); it is kept when the
    /// transfer is cancelled or breaks off, and removed when it cannot be the signed file (more
    /// bytes than signed) or could not be written. Resumed or not, the size and SHA-256 of the
    /// whole file against the signed entry stay the only trust decision.
    fn download(
        &self,
        url: &url::Url,
        asset: &TrustedAsset,
        observer: &DownloadObserver,
    ) -> Result<VerifiedAsset, InstallError> {
        fs::create_dir_all(&self.download_dir)
            .map_err(|err| InstallError::io("could not create the download directory", &err))?;
        let path = self.download_dir.join(asset.name());
        if path.is_file() {
            if let Ok(existing) = VerifiedAsset::open(&path, asset) {
                tracing::debug!(asset = asset.name(), "reusing an earlier verified download");
                return Ok(existing);
            }
            remove_file_if_present(&path)
                .map_err(|err| InstallError::io("could not remove a stale download", &err))?;
        }

        let partial = self.download_dir.join(format!("{}.part", asset.name()));
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&partial)
            .map_err(|err| InstallError::io("could not open the download file", &err))?;
        let transferred = self
            .checker
            .download_to(url, &mut file, asset.size(), observer);
        let synced = transferred.and_then(|()| {
            file.sync_all()
                .map_err(|err| DownloadError::Failed(UpdateCheckError::Storage(err.to_string())))
        });
        // Closed before any rename or removal (Windows refuses both on an open file).
        drop(file);
        match synced {
            Ok(()) => {}
            Err(DownloadError::Cancelled) => {
                tracing::info!(
                    asset = asset.name(),
                    "update download cancelled; kept for resume"
                );
                return Err(InstallError::Cancelled);
            }
            Err(DownloadError::Interrupted(err)) => return Err(InstallError::Download(err)),
            Err(DownloadError::Failed(err)) => {
                // Best effort: the download error is the one to report.
                let _ = remove_file_if_present(&partial);
                return Err(InstallError::Download(err));
            }
        }
        fs::rename(&partial, &path).map_err(|err| {
            // Best effort: the store error is the one to report.
            let _ = remove_file_if_present(&partial);
            InstallError::io("could not store the download", &err)
        })?;

        VerifiedAsset::open(&path, asset).map_err(|err| {
            // Best effort: the integrity error is the one to report.
            let _ = remove_file_if_present(&path);
            InstallError::Integrity(err)
        })
    }

    fn apply_inner(
        &self,
        prepared: PreparedUpdate,
        trigger: ApplyTrigger,
    ) -> Result<ApplyOutcome, InstallError> {
        if self.restart_pending() {
            return Err(InstallError::RestartPending);
        }
        self.guard.check(&prepared.version)?;
        if Some(prepared.asset.asset().kind()) != self.target.kind.asset_kind() {
            return Err(InstallError::BadPackage(
                "the package is for a different install type".into(),
            ));
        }
        let PreparedUpdate {
            version, mut asset, ..
        } = prepared;

        // Windows Installer serialises itself and a deb is installed by hand.
        let swap = SwapLayout::of_target(&self.target)
            .map(|layout| {
                let lock = ApplyGuard::acquire(&layout.apply_dir(&self.download_dir))?;
                lock.refuse_already_applied(self.guard.running(), &layout.executable())?;
                Ok::<_, InstallError>((lock, layout.executable()))
            })
            .transpose()?;

        let outcome = match &self.target.kind {
            InstallKind::PortableZip | InstallKind::PortableTarball => {
                let format = if self.target.kind == InstallKind::PortableZip {
                    zip_appimage::ArchiveFormat::Zip
                } else {
                    zip_appimage::ArchiveFormat::TarGz
                };
                let applier = zip_appimage::PortableApplier {
                    platform: self.platform.as_ref(),
                    executable: &self.target.executable,
                    format,
                };
                let previous = applier.apply(&mut asset, self.guard.running(), &version)?;
                Ok(ApplyOutcome::RestartToFinish { version, previous })
            }
            InstallKind::AppImage { image } => {
                let previous = zip_appimage::AppImageApplier { image }.apply(&mut asset)?;
                Ok(ApplyOutcome::RestartToFinish { version, previous })
            }
            InstallKind::Msi { scope } => {
                if *scope == MsiScope::PerMachine && trigger != ApplyTrigger::User {
                    return Err(InstallError::ElevationNeedsUser);
                }
                let install = msi::MsiInstall {
                    platform: self.platform.as_ref(),
                    scope: *scope,
                    from: self.guard.running(),
                    installed_exe: &self.target.executable,
                    download_dir: &self.download_dir,
                    record_path: &MsiInstallRecord::path_in(&self.download_dir),
                };
                let (record, handoff) = install.launch(&version, asset)?;
                Ok(ApplyOutcome::InstallerLaunched {
                    version,
                    log: record.log.clone(),
                    handoff: Box::new(handoff),
                    record: Box::new(record),
                })
            }
            InstallKind::Deb => Ok(ApplyOutcome::ManualInstall {
                version,
                package: deb::keep_for_manual_install(asset),
            }),
            InstallKind::Flatpak => Err(InstallError::NotInstallable(
                "Flatpak installs are updated through Flatpak",
            )),
            InstallKind::Unknown => Err(InstallError::NotInstallable(
                "the install type is not recognised",
            )),
        };
        if let (Some((lock, installed)), Ok(ApplyOutcome::RestartToFinish { version, .. })) =
            (&swap, &outcome)
        {
            lock.record_applied(version, installed);
        }
        outcome
    }
}

impl std::fmt::Debug for UpdateInstaller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateInstaller")
            .field("target", &self.target)
            .field("download_dir", &self.download_dir)
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

pub(crate) fn remove_file_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}
