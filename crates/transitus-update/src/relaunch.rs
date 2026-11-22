//! Bringing Transitus back after an update, never with more rights than the user's own.
//!
//! Every relaunch - into the new version, into the restored one after a rollback, after an MSI
//! install - goes through [`Relauncher::spawn_unelevated`]:
//!
//! - not elevated: the program starts detached (Windows: `CreateProcessW` with
//!   `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` and no inherited handles; Unix: its own session
//!   through `setsid`, null stdio) and inherits this process's unelevated token or user;
//! - elevated on Windows (the user ran Transitus as administrator): the start is handed to the
//!   running Explorer shell through `IShellDispatch2::ShellExecute`, taken from the desktop's
//!   `IShellFolderViewDual` (Microsoft's ExecInExplorer sample; Raymond Chen, "How can I launch
//!   an unelevated process from my elevated process", 2013). The shell runs unelevated, so the
//!   program does. If there is no shell, the shell itself is elevated, or any COM step fails,
//!   nothing is started;
//! - root on Unix: nothing is started (never through sudo, pkexec or su).
//!
//! There is no elevated fallback anywhere. Spawning and the elevation query sit behind
//! [`Spawner`] and [`ElevationProbe`], so the decision is tested without real elevation.
//!
//! [`SupervisedRestart`] is "Restart now" after a swap-on-restart update: it starts the new
//! version, watches it for [`HEALTHY_WAIT`], retries once after an early failure and then asks
//! the rollback question itself (this process is the previous, working version). After an MSI
//! install, [`after_installer`] copies the executable out of the install folder and starts it as
//! a helper ([`INSTALLER_HELPER_FLAG`]) that holds msiexec's package and log open, waits for
//! msiexec and then relaunches the installed program.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use semver::Version;
use transitus_core::paths::AppPaths;

use crate::health::{Resolution, SwapLayout, UpdateHealth};
use crate::install::{
    ExeState, HELPER_HOLDS_FILE, HeldFile, InstallKind, InstallPlatform, InstallTarget,
    MSI_PENDING_FILE, MsiExitStatus, MsiInstallRecord, MsiLaunch, MsiRegistration, MsiScope,
    SystemPlatform, executable_name,
};
use crate::rollback_prompt::{NativePrompt, RollbackPrompt};

/// The internal flag of the MSI relaunch helper (first argument), followed by the install
/// record path and the installed executable.
pub const INSTALLER_HELPER_FLAG: &str = "--relaunch-after-installer";
/// The internal flag of a restart after a graphics device loss, `--after-gpu-reset=<attempt>`.
/// It describes one start only, so a relaunch never carries it along.
pub const AFTER_GPU_RESET_FLAG: &str = "--after-gpu-reset";
/// Directory under `{data}/updates` holding the helper copies, one per launch.
pub const HELPER_DIR_NAME: &str = "relaunch";
/// How long the helper waits for msiexec before giving up without a relaunch.
pub const INSTALLER_WAIT: Duration = Duration::from_secs(20 * 60);
/// How often the helper reads the msiexec log when it cannot wait on the process.
pub const INSTALLER_POLL: Duration = Duration::from_secs(2);
/// How long a supervised restart watches the new version for a healthy start.
pub const HEALTHY_WAIT: Duration = Duration::from_secs(60);
const SUPERVISE_POLL: Duration = Duration::from_millis(250);

mod command;
mod spawn;
#[cfg(any(windows, test))]
mod windows_cmdline;

pub use command::{LaunchSpec, original_args, without_internal_flags};
pub use spawn::{
    ChildExit, ElevationProbe, Launched, LaunchedProcess, RelaunchError, Relauncher, Spawner,
    SystemElevation, SystemSpawner, WhenElevated, spawn_unelevated,
};
#[cfg(any(windows, test))]
pub(crate) use windows_cmdline::{windows_arguments, windows_command_line};

/// How a supervised restart ended. In every case this process should exit now.
#[derive(Debug)]
pub enum RestartOutcome {
    /// The new version is running: it reported a healthy start, was still starting when the
    /// watch ended, or was closed normally. `supervised` is `false` when it could not be watched
    /// (handed to the shell, or no update marker).
    Started { supervised: bool },
    /// The new version failed and the user chose to go back: the previous version was restored
    /// and, when `relaunched`, started.
    RolledBack { relaunched: bool },
    /// The new version failed and no answer could be had, or the revert failed: everything is
    /// left as it is and the log names `transitus --rollback-update`.
    LeftAsIs,
    /// Nothing was started.
    NotStarted(RelaunchError),
}

/// "Restart now" after a swap-on-restart update, run by the previous version.
pub struct SupervisedRestart {
    health: UpdateHealth,
    running: Version,
    relauncher: Relauncher,
    args: Vec<OsString>,
    wait: Duration,
    poll: Duration,
}

enum Watch {
    /// The marker is gone: healthy (or the new version dealt with it itself).
    Healthy,
    /// Still running when the watch ended, or its state cannot be read.
    StillRunning,
    /// Exited with code 0 before a healthy mark: the user closed it.
    ClosedNormally,
    /// Exited with a failure before a healthy mark.
    Failed,
}

impl SupervisedRestart {
    /// Restarts the install of `health` into the new version; `running` is this (the previous)
    /// version.
    pub fn new(health: UpdateHealth, running: Version) -> Self {
        Self {
            health,
            running,
            relauncher: Relauncher::system(),
            args: original_args(),
            wait: HEALTHY_WAIT,
            poll: SUPERVISE_POLL,
        }
    }

    pub fn with_relauncher(mut self, relauncher: Relauncher) -> Self {
        self.relauncher = relauncher;
        self
    }

    pub fn with_args(mut self, args: Vec<OsString>) -> Self {
        self.args = args;
        self
    }

    /// How long each start is watched and how often it is looked at (tests).
    pub fn with_timing(mut self, wait: Duration, poll: Duration) -> Self {
        self.wait = wait;
        self.poll = poll;
        self
    }

    /// Starts the new version and watches it; see [`RestartOutcome`]. Blocks for up to
    /// [`HEALTHY_WAIT`] per start (and while the question is open): call it after the windows
    /// are closed, then exit.
    pub fn run(&self, prompt: &dyn RollbackPrompt) -> RestartOutcome {
        let spec = self.health.layout().launch_spec(self.args.clone());
        let new_version = match self.health.pending() {
            Ok(Some(pending)) if pending.from == self.running => pending.to,
            _ => {
                tracing::info!("no update marker of this version; restarting without supervision");
                return match self.relauncher.spawn_unelevated(&spec) {
                    Ok(_) => RestartOutcome::Started { supervised: false },
                    Err(err) => RestartOutcome::NotStarted(err),
                };
            }
        };

        let mut failed_starts = 0u32;
        let mut failures_since_answer = 0u32;
        loop {
            let mut child = match self.relauncher.spawn_unelevated(&spec) {
                Ok(Launched::Process(child)) => child,
                Ok(Launched::ThroughShell) => return RestartOutcome::Started { supervised: false },
                Err(err) => return RestartOutcome::NotStarted(err),
            };
            match self.watch(child.as_mut()) {
                Watch::Healthy | Watch::StillRunning | Watch::ClosedNormally => {
                    return RestartOutcome::Started { supervised: true };
                }
                Watch::Failed => {}
            }
            failed_starts += 1;
            failures_since_answer += 1;
            if failures_since_answer < 2 {
                tracing::warn!(version = %new_version, "the new version exited early; starting it once more");
                continue;
            }
            let pending = match self.health.pending() {
                Ok(Some(pending)) if pending.to == new_version => pending,
                _ => return RestartOutcome::Started { supervised: true },
            };
            let failed = failed_starts.max(pending.attempts);
            match self
                .health
                .resolve(pending, failed, ExeState::Stopped, prompt)
            {
                Resolution::RolledBack => {
                    let relaunched = self.relauncher.spawn_unelevated(&spec).is_ok();
                    return RestartOutcome::RolledBack { relaunched };
                }
                // One more start, then the question again after another failure.
                Resolution::KeepTrying => failures_since_answer = 1,
                Resolution::Unanswered | Resolution::RevertFailed(_) => {
                    return RestartOutcome::LeftAsIs;
                }
            }
        }
    }

    fn watch(&self, child: &mut dyn LaunchedProcess) -> Watch {
        let marker = self.health.marker_path();
        let deadline = Instant::now() + self.wait;
        loop {
            if !marker.exists() {
                return Watch::Healthy;
            }
            match child.try_exit() {
                Ok(None) => {}
                Ok(Some(exit)) => {
                    if !marker.exists() {
                        return Watch::Healthy;
                    }
                    return match exit {
                        ChildExit::Success => Watch::ClosedNormally,
                        ChildExit::Failure(code) => {
                            tracing::warn!(
                                ?code,
                                pid = child.id(),
                                "the new version exited before a healthy start"
                            );
                            Watch::Failed
                        }
                    };
                }
                Err(err) => {
                    tracing::warn!(error = %err, "cannot watch the new version");
                    return Watch::StillRunning;
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Watch::StillRunning;
            }
            thread::sleep(self.poll.min(deadline - now));
        }
    }
}

static LAYOUT_AT_START: OnceLock<Option<SwapLayout>> = OnceLock::new();

/// Remembers the install layout as detected at start (by [`crate::health::on_startup`]): once
/// the update has swapped the executable, the running image may no longer be at its path.
pub(crate) fn remember_layout(layout: Option<SwapLayout>) {
    let _ = LAYOUT_AT_START.set(layout);
}

/// "Restart now" for the running process after `RestartRequired`: the real platform,
/// [`NativePrompt`] and this process's arguments. Blocks (see [`SupervisedRestart::run`]); call
/// it after the windows are closed, then exit.
pub fn restart_into_new(paths: &AppPaths) -> RestartOutcome {
    let layout = LAYOUT_AT_START
        .get()
        .cloned()
        .flatten()
        .or_else(|| SwapLayout::detect(&SystemPlatform));
    let Some(layout) = layout else {
        return RestartOutcome::NotStarted(RelaunchError::NotSwapInstall);
    };
    let health =
        UpdateHealth::new(layout, paths.data_dir().join("updates")).with_log_dir(paths.log_dir());
    SupervisedRestart::new(health, transitus_core::build_info::release_version()).run(&NativePrompt)
}

/// Removes the helper directories earlier MSI relaunches left in `download_dir`
/// (`{data}/updates/relaunch/*`); a helper still running keeps its directory until a later
/// start. Returns how many were removed.
pub fn prune_helpers(download_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(download_dir.join(HELPER_DIR_NAME)) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if is_dir && fs::remove_dir_all(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Starts the helper that relaunches Transitus once msiexec is done. Call it right before the
/// app exits after `InstallerLaunched`, with the record from the handoff and `{data}/updates`.
/// Returns the helper's directory.
pub fn after_installer(
    record: &MsiInstallRecord,
    download_dir: &Path,
) -> Result<PathBuf, RelaunchError> {
    let current = std::env::current_exe().map_err(|err| RelaunchError::Helper(err.to_string()))?;
    InstallerRelaunch::new(download_dir).start(record, &current)
}

/// Starts the MSI relaunch helper from a copy outside the install folder (msiexec replaces it).
pub struct InstallerRelaunch {
    download_dir: PathBuf,
    relauncher: Relauncher,
}

impl InstallerRelaunch {
    pub fn new(download_dir: impl Into<PathBuf>) -> Self {
        Self {
            download_dir: download_dir.into(),
            relauncher: Relauncher::system(),
        }
    }

    pub fn with_relauncher(mut self, relauncher: Relauncher) -> Self {
        self.relauncher = relauncher;
        self
    }

    /// Copies `current_exe` to `{download_dir}/relaunch/{unique}/` and starts the copy detached
    /// and unelevated with [`INSTALLER_HELPER_FLAG`]. Returns the helper directory.
    pub fn start(
        &self,
        record: &MsiInstallRecord,
        current_exe: &Path,
    ) -> Result<PathBuf, RelaunchError> {
        let helper_err = |err: io::Error| RelaunchError::Helper(err.to_string());
        prune_helpers(&self.download_dir);
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let dir = self
            .download_dir
            .join(HELPER_DIR_NAME)
            .join(format!("{}-{unique}", std::process::id()));
        fs::create_dir_all(&dir).map_err(helper_err)?;
        let helper = dir.join(executable_name());
        let spec = LaunchSpec::new(&helper)
            .with_args(vec![
                OsString::from(INSTALLER_HELPER_FLAG),
                MsiInstallRecord::path_in(&self.download_dir).into_os_string(),
                record.installed_exe.clone().into_os_string(),
            ])
            .in_dir(&self.download_dir);
        let started = fs::copy(current_exe, &helper)
            .map_err(helper_err)
            .and_then(|_| self.relauncher.spawn_unelevated(&spec));
        match started {
            Ok(_) => {
                tracing::info!(helper = %helper.display(), version = %record.to, "started the relaunch helper for the MSI install");
                Ok(dir)
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&dir);
                Err(err)
            }
        }
    }
}

/// Waits for an msiexec process. [`SystemInstallerWaiter`] is the real one.
pub trait InstallerWaiter: Send + Sync {
    /// Waits up to `timeout` for msiexec with process id `pid` to exit: `Some(true)` exited,
    /// `Some(false)` timed out, `None` when it cannot be waited on (no access, gone, the id now
    /// belongs to another program) - the caller then reads the log instead.
    fn wait_for_exit(&self, pid: u32, timeout: Duration) -> Option<bool>;
}

/// The real waiter: opens the process with `SYNCHRONIZE` (Windows) and checks it is msiexec.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemInstallerWaiter;

impl InstallerWaiter for SystemInstallerWaiter {
    fn wait_for_exit(&self, pid: u32, timeout: Duration) -> Option<bool> {
        platform::wait_for_msiexec(pid, timeout)
    }
}

/// How the helper ended; [`Self::exit_code`] is its exit code (nobody waits for it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperOutcome {
    Relaunched,
    /// msiexec did not finish within [`INSTALLER_WAIT`]; nothing was started.
    TimedOut,
    /// The command line or the record is not one this updater made; nothing was started.
    Refused(String),
    /// msiexec finished but the installed program could not or must not be started.
    NotRelaunched(String),
}

impl HelperOutcome {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Relaunched => 0,
            Self::NotRelaunched(_) => 1,
            Self::Refused(_) => 2,
            Self::TimedOut => 4,
        }
    }
}

/// The helper run by [`INSTALLER_HELPER_FLAG`]: waits for msiexec, then starts the installed
/// program unelevated. It has no window and never deletes the record (the relaunched app reads
/// the install result from it).
pub struct InstallerHelper {
    record_path: PathBuf,
    installed_exe: PathBuf,
    platform: Arc<dyn InstallPlatform>,
    relauncher: Relauncher,
    waiter: Arc<dyn InstallerWaiter>,
    wait: Duration,
    poll: Duration,
}

impl InstallerHelper {
    pub fn new(record_path: impl Into<PathBuf>, installed_exe: impl Into<PathBuf>) -> Self {
        Self {
            record_path: record_path.into(),
            installed_exe: installed_exe.into(),
            platform: Arc::new(SystemPlatform),
            relauncher: Relauncher::system(),
            waiter: Arc::new(SystemInstallerWaiter),
            wait: INSTALLER_WAIT,
            poll: INSTALLER_POLL,
        }
    }

    /// The helper a command line asks for: `None` unless the first argument is
    /// [`INSTALLER_HELPER_FLAG`]; an error when its two values are not exactly there.
    pub fn from_args(args: impl IntoIterator<Item = OsString>) -> Option<Result<Self, String>> {
        let mut args = args.into_iter().skip(1);
        if args.next()? != INSTALLER_HELPER_FLAG {
            return None;
        }
        Some(match (args.next(), args.next(), args.next()) {
            (Some(record), Some(exe), None) => Ok(Self::new(record, exe)),
            _ => Err(format!(
                "usage: {INSTALLER_HELPER_FLAG} <install record> <installed program>"
            )),
        })
    }

    /// The platform that confirms the installed program is the registered MSI install (tests).
    pub fn with_platform(mut self, platform: Arc<dyn InstallPlatform>) -> Self {
        self.platform = platform;
        self
    }

    pub fn with_relauncher(mut self, relauncher: Relauncher) -> Self {
        self.relauncher = relauncher;
        self
    }

    pub fn with_waiter(mut self, waiter: Arc<dyn InstallerWaiter>) -> Self {
        self.waiter = waiter;
        self
    }

    pub fn with_timing(mut self, wait: Duration, poll: Duration) -> Self {
        self.wait = wait;
        self.poll = poll;
        self
    }

    /// Runs the helper copied to `helper_exe` (`{data}/updates/relaunch/{unique}/transitus`).
    pub fn run(&self, helper_exe: &Path) -> HelperOutcome {
        // The record must be the one in the download directory this helper was copied into.
        let download_dir = helper_exe
            .parent()
            .and_then(Path::parent)
            .filter(|dir| dir.file_name() == Some(OsStr::new(HELPER_DIR_NAME)))
            .and_then(Path::parent);
        let Some(download_dir) = download_dir else {
            return HelperOutcome::Refused("the helper does not run from its directory".into());
        };
        let expected = fs::canonicalize(download_dir).map(|dir| dir.join(MSI_PENDING_FILE));
        let given = fs::canonicalize(&self.record_path);
        if !matches!((&expected, &given), (Ok(expected), Ok(given)) if expected == given) {
            return HelperOutcome::Refused("the install record is not the updater's".into());
        }
        let record = match MsiInstallRecord::load(&self.record_path) {
            Ok(Some(record)) => record,
            Ok(None) => return HelperOutcome::Refused("there is no install record".into()),
            Err(err) => return HelperOutcome::Refused(err.to_string()),
        };
        if record.installed_exe != self.installed_exe {
            return HelperOutcome::Refused(
                "the installed program does not match the install record".into(),
            );
        }

        let held = Self::hold_installer_files(&record, helper_exe);
        let finished = self.wait_for_installer(&record);
        drop(held);
        if !finished {
            tracing::error!(version = %record.to, "msiexec did not finish in time; Transitus is not started again");
            return HelperOutcome::TimedOut;
        }
        // A major upgrade of a non-default folder lands in the default one: only start the
        // program if it is there and Windows Installer lists it as the install.
        if !record.installed_exe.is_file() {
            return HelperOutcome::NotRelaunched(format!(
                "{} is gone after the install",
                record.installed_exe.display()
            ));
        }
        let detected = InstallTarget::detect_for(
            &InstalledExe {
                exe: record.installed_exe.clone(),
                inner: Arc::clone(&self.platform),
            },
            "windows",
            std::env::consts::ARCH,
        );
        if !matches!(detected.kind(), InstallKind::Msi { .. }) {
            return HelperOutcome::NotRelaunched(
                "the program is not the registered Windows Installer install".into(),
            );
        }
        match self
            .relauncher
            .spawn_unelevated(&LaunchSpec::new(&record.installed_exe))
        {
            Ok(_) => HelperOutcome::Relaunched,
            Err(err) => HelperOutcome::NotRelaunched(err.to_string()),
        }
    }

    /// Opens the package and the log the way the exiting app holds them, so neither can be
    /// swapped while msiexec runs, then creates [`HELPER_HOLDS_FILE`] next to `helper_exe` to let
    /// the app go. Best effort: what cannot be held is logged and the helper carries on.
    fn hold_installer_files(record: &MsiInstallRecord, helper_exe: &Path) -> Vec<HeldFile> {
        let (Some(package), Some(log)) = (record.package.as_deref(), record.held_log()) else {
            tracing::warn!("the install record names no package; msiexec's files are not held");
            return Vec::new();
        };
        let held = match (HeldFile::package(package), HeldFile::log(&log)) {
            (Ok(package), Ok(log)) => vec![package, log],
            (package, log) => {
                let error = package.err().or(log.err()).map(|err| err.to_string());
                tracing::warn!(?error, "could not hold msiexec's package and log");
                return Vec::new();
            }
        };
        let marker = helper_exe.with_file_name(HELPER_HOLDS_FILE);
        if let Err(err) = fs::write(&marker, b"") {
            tracing::warn!(error = %err, "could not tell the app that msiexec's files are held");
        }
        held
    }

    /// `true` once msiexec has ended: by its process when that can be waited on, otherwise by
    /// the result line in its log, read every [`INSTALLER_POLL`].
    fn wait_for_installer(&self, record: &MsiInstallRecord) -> bool {
        let deadline = Instant::now() + self.wait;
        if let Some(pid) = record.msiexec_pid {
            match self.waiter.wait_for_exit(pid, self.wait) {
                Some(exited) => return exited,
                None => tracing::info!(pid, "cannot wait on msiexec; reading its log instead"),
            }
        }
        loop {
            if record.installer_status() != MsiExitStatus::Unknown {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            thread::sleep(self.poll.min(deadline - now));
        }
    }
}

/// The real platform seen from the installed program instead of the helper copy, so detection
/// checks that program against the Windows Installer registration.
struct InstalledExe {
    exe: PathBuf,
    inner: Arc<dyn InstallPlatform>,
}

impl InstallPlatform for InstalledExe {
    fn current_exe(&self) -> io::Result<PathBuf> {
        Ok(self.exe.clone())
    }

    fn env_var(&self, name: &str) -> Option<OsString> {
        self.inner.env_var(name)
    }

    fn msi_registrations(&self) -> Vec<MsiRegistration> {
        self.inner.msi_registrations()
    }

    fn msi_default_folder(&self, scope: MsiScope) -> Option<PathBuf> {
        self.inner.msi_default_folder(scope)
    }

    fn deb_package_installed(&self) -> bool {
        self.inner.deb_package_installed()
    }

    fn replace_running_exe(&self, _current_exe: &Path, _new_exe: &Path) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "detection only"))
    }

    fn launch_msiexec(&self, _launch: &MsiLaunch) -> io::Result<Option<u32>> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "detection only"))
    }
}

/// `transitus --relaunch-after-installer <record> <program>` (first argument): runs the helper
/// and returns its exit code; `None` for any other command line. Logs to the app's log
/// directory; opens no window.
pub fn installer_helper_requested() -> Option<u8> {
    let helper = InstallerHelper::from_args(std::env::args_os())?;
    let _log = AppPaths::resolve().ok().and_then(|paths| {
        transitus_core::logging::init(
            paths.log_dir(),
            transitus_core::settings::LogLevel::default().to_tracing_level(),
        )
        .ok()
        .map(|(guard, _)| guard)
    });
    let outcome = match helper {
        Ok(helper) => match std::env::current_exe() {
            Ok(exe) => helper.run(&exe),
            Err(err) => HelperOutcome::Refused(err.to_string()),
        },
        Err(usage) => HelperOutcome::Refused(usage),
    };
    match &outcome {
        HelperOutcome::Relaunched => tracing::info!("relaunched Transitus after the installer"),
        other => tracing::warn!(outcome = ?other, "did not relaunch Transitus after the installer"),
    }
    Some(outcome.exit_code())
}

#[cfg(windows)]
mod win;
#[cfg(windows)]
use win as platform;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;

#[cfg(test)]
pub(crate) mod fakes;
#[cfg(test)]
mod tests;
