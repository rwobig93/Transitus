//! Applying an update: the only place this crate changes anything on disk.
//!
//! [`UpdateInstaller`] runs one fixed pipeline over an [`AvailableUpdate`] from the check:
//!
//! 1. rollback guard on the release version - before any download;
//! 2. download the `.minisig` and verify the manifest bytes against the embedded release keys
//!    (primary, then next), then the rollback guard again on the signed version;
//! 3. select the asset for the detected [`InstallKind`], OS and architecture from the signed
//!    manifest;
//! 4. download it and check size and SHA-256 against the signed entry;
//! 5. apply it for the install type: swap-on-restart for portable zip/tarball and AppImage
//!    (previous version kept), `msiexec` for MSI (elevation only for per-machine scope, and only
//!    when the user started the install), notify plus download only for deb.
//!
//! Any failure leaves the installed version untouched and is logged (no secrets: messages carry
//! versions, asset names and local paths only). Platform side effects - `msiexec`, `self_replace`,
//! the `dpkg` and Windows Installer queries - sit behind [`InstallPlatform`], so tests run the
//! whole pipeline against a fake.

mod deb;
mod msi;
mod zip_appimage;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use semver::Version;
use transitus_core::paths::AppPaths;

use crate::check::{AvailableUpdate, UpdateCheckError, UpdateChecker};
use crate::rollback::{RollbackError, RollbackGuard};
use crate::verify::{
    AssetError, MAX_SIGNATURE_BYTES, TrustedAsset, TrustedKeys, VerifiedAsset, VerifiedManifest,
    VerifyError,
};

pub use deb::DEB_EXECUTABLE;
pub use msi::{MsiHandoff, MsiLaunch, MsiRegistration, UPGRADE_CODE};
pub use zip_appimage::{APP_EXECUTABLE_STEM, SwapOnRestart, UPDATE_DIR_NAME};

/// Install scope of an MSI install (D12/D13): per-user by default, per-machine on request.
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
            Self::Unknown => None,
        }
    }

    /// `false` where installing needs a person: deb (root, never self-escalated), per-machine MSI
    /// (an elevation prompt) and unknown installs.
    pub fn supports_automatic_install(&self) -> bool {
        match self {
            Self::PortableZip | Self::PortableTarball | Self::AppImage { .. } => true,
            Self::Msi { scope } => *scope == MsiScope::PerUser,
            Self::Deb | Self::Unknown => false,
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
    /// `true` when dpkg reports the `transitus` package as installed.
    fn deb_package_installed(&self) -> bool;
    /// Puts a copy of `new_exe` in place of the running executable `current_exe`; the new
    /// binary runs from the next start.
    fn replace_running_exe(&self, current_exe: &Path, new_exe: &Path) -> io::Result<()>;
    /// Starts `msiexec` as `launch` describes and returns once it runs, without waiting for it.
    fn launch_msiexec(&self, launch: &MsiLaunch) -> io::Result<()>;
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

    fn launch_msiexec(&self, launch: &MsiLaunch) -> io::Result<()> {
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
    /// - MSI (Windows): a product registered under [`UPGRADE_CODE`]; when it records an install
    ///   location the executable must be inside it, and two registrations without one are
    ///   ambiguous;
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
        && let Some(scope) = msi_scope(&platform.msi_registrations(), executable)
    {
        return InstallKind::Msi { scope };
    }
    if os == "linux" && executable == Path::new(DEB_EXECUTABLE) && platform.deb_package_installed()
    {
        return InstallKind::Deb;
    }
    InstallKind::Unknown
}

fn appimage_file(platform: &dyn InstallPlatform, executable: &Path) -> Option<PathBuf> {
    let image = PathBuf::from(platform.env_var("APPIMAGE")?);
    let mount = PathBuf::from(platform.env_var("APPDIR")?);
    (image.is_absolute() && image.is_file() && executable.starts_with(&mount)).then_some(image)
}

fn msi_scope(registrations: &[MsiRegistration], executable: &Path) -> Option<MsiScope> {
    let located: Vec<_> = registrations
        .iter()
        .filter(|r| {
            r.install_location
                .as_deref()
                .is_some_and(|dir| executable.starts_with(dir))
        })
        .collect();
    match (located.as_slice(), registrations) {
        ([one], _) => Some(one.scope),
        ([], [only]) if only.install_location.is_none() => Some(only.scope),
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
    InstallerLaunched {
        version: Version,
        log: PathBuf,
        handoff: MsiHandoff,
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
            keys: TrustedKeys::embedded(),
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
        self.prepare_inner(update).inspect_err(|err| {
            tracing::warn!(
                error = %err,
                candidate = %update.version,
                running = %self.guard.running(),
                "update not installed; the current version is unchanged"
            );
        })
    }

    /// Applies a prepared update for the detected install type.
    pub fn apply(
        &self,
        prepared: PreparedUpdate,
        trigger: ApplyTrigger,
    ) -> Result<ApplyOutcome, InstallError> {
        let version = prepared.version.clone();
        let result = self.apply_inner(prepared, trigger);
        match &result {
            Ok(outcome) => {
                if !matches!(outcome, ApplyOutcome::ManualInstall { .. }) {
                    self.restart_pending.store(true, Ordering::SeqCst);
                }
                tracing::info!(%version, ?outcome, "update applied");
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

    fn prepare_inner(&self, update: &AvailableUpdate) -> Result<PreparedUpdate, InstallError> {
        if !self.checker.settings().enabled {
            return Err(InstallError::Disabled);
        }
        if self.restart_pending() {
            return Err(InstallError::RestartPending);
        }
        self.guard.check(&update.version)?;
        let kind = self
            .target
            .kind
            .asset_kind()
            .ok_or(InstallError::NotInstallable(
                "the install type is not recognised",
            ))?;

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
        let verified = self.download(url, &asset)?;

        Ok(PreparedUpdate {
            version: manifest.version().clone(),
            manifest,
            asset: verified,
        })
    }

    /// Downloads into `<download_dir>/<name>.part`, renames to `<name>` and checks it. A file
    /// already there that matches is reused; anything that does not match is deleted.
    fn download(
        &self,
        url: &url::Url,
        asset: &TrustedAsset,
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
        let downloaded = File::create(&partial)
            .map_err(|err| InstallError::io("could not create the download file", &err))
            .and_then(|mut file| {
                self.checker.download_to(url, asset.size(), &mut file)?;
                file.sync_all()
                    .map_err(|err| InstallError::io("could not write the download", &err))
            })
            .and_then(|()| {
                fs::rename(&partial, &path)
                    .map_err(|err| InstallError::io("could not store the download", &err))
            });
        if let Err(err) = downloaded {
            let _ = remove_file_if_present(&partial);
            return Err(err);
        }

        VerifiedAsset::open(&path, asset).map_err(|err| {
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

        match &self.target.kind {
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
                let (log, handoff) =
                    msi::launch(self.platform.as_ref(), *scope, asset, &self.download_dir)?;
                Ok(ApplyOutcome::InstallerLaunched {
                    version,
                    log,
                    handoff,
                })
            }
            InstallKind::Deb => Ok(ApplyOutcome::ManualInstall {
                version,
                package: deb::keep_for_manual_install(asset),
            }),
            InstallKind::Unknown => Err(InstallError::NotInstallable(
                "the install type is not recognised",
            )),
        }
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
