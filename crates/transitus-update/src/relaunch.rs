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
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use semver::Version;
use transitus_core::paths::AppPaths;

use crate::health::{ROLLBACK_FLAG, Resolution, SwapLayout, UpdateHealth};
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

// ---- what to start -----------------------------------------------------------------------------

/// A program to start: absolute path, arguments, working directory and variables to drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// The working directory; the program's own folder by default (as Explorer starts it).
    pub dir: PathBuf,
    /// Environment variables the program must not inherit (Unix only).
    pub remove_env: Vec<String>,
}

impl LaunchSpec {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        let program = program.into();
        let dir = program.parent().map(Path::to_path_buf).unwrap_or_default();
        Self {
            program,
            args: Vec::new(),
            dir,
            remove_env: Vec::new(),
        }
    }

    pub fn with_args(mut self, args: Vec<OsString>) -> Self {
        self.args = args;
        self
    }

    pub fn in_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dir = dir.into();
        self
    }

    pub fn without_env(mut self, names: &[&str]) -> Self {
        self.remove_env = names.iter().map(|name| name.to_string()).collect();
        self
    }
}

/// The arguments of this process for a relaunch: without the program name and without the
/// internal flags ([`ROLLBACK_FLAG`], [`INSTALLER_HELPER_FLAG`] and its two values,
/// [`AFTER_GPU_RESET_FLAG`] with or without a `=value`).
pub fn original_args() -> Vec<OsString> {
    without_internal_flags(std::env::args_os())
}

/// `args` (a full command line, program name first) for a relaunch; see [`original_args`].
pub fn without_internal_flags(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let mut kept = Vec::new();
    let mut args = args.into_iter().skip(1);
    while let Some(arg) = args.next() {
        if arg == ROLLBACK_FLAG {
            continue;
        }
        if arg == INSTALLER_HELPER_FLAG {
            args.next();
            args.next();
            continue;
        }
        if is_after_gpu_reset(&arg) {
            continue;
        }
        kept.push(arg);
    }
    kept
}

fn is_after_gpu_reset(arg: &OsStr) -> bool {
    let Some(arg) = arg.to_str() else {
        return false;
    };
    arg == AFTER_GPU_RESET_FLAG
        || arg
            .strip_prefix(AFTER_GPU_RESET_FLAG)
            .is_some_and(|rest| rest.starts_with('='))
}

// ---- spawning ----------------------------------------------------------------------------------

/// How a started program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildExit {
    /// Exit code 0: closed normally.
    Success,
    /// Any other end; the code when there is one (none for a Unix signal).
    Failure(Option<i64>),
}

/// A program started detached; dropping it does not stop it.
pub trait LaunchedProcess: Send {
    fn id(&self) -> u32;
    /// How the program ended, `None` while it runs.
    fn try_exit(&mut self) -> io::Result<Option<ChildExit>>;
}

/// What [`Relauncher::spawn_unelevated`] started.
pub enum Launched {
    /// Started directly; the process can be watched.
    Process(Box<dyn LaunchedProcess>),
    /// Handed to the desktop shell, which starts it on its own; nothing to watch.
    ThroughShell,
}

impl fmt::Debug for Launched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process(process) => write!(f, "Process({})", process.id()),
            Self::ThroughShell => f.write_str("ThroughShell"),
        }
    }
}

/// Starts programs. [`SystemSpawner`] is the real one.
pub trait Spawner: Send + Sync {
    /// Starts `spec` detached with this process's own token or user.
    fn spawn_detached(&self, spec: &LaunchSpec) -> io::Result<Box<dyn LaunchedProcess>>;
    /// Has the desktop shell start `spec` (Windows: unelevated through Explorer). Fails where
    /// there is no such shell.
    fn spawn_through_shell(&self, spec: &LaunchSpec) -> io::Result<()>;
}

/// Whether this process runs with raised rights. [`SystemElevation`] is the real one.
pub trait ElevationProbe: Send + Sync {
    /// Windows: the token is elevated (`TokenElevation`); Unix: the effective uid is 0.
    fn is_elevated(&self) -> io::Result<bool>;
}

/// What an elevated process does about a relaunch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhenElevated {
    /// Hand it to the unelevated desktop shell (Windows).
    HandToShell,
    /// Start nothing (Unix root: there is no unprivileged shell to hand it to).
    DoNotRelaunch,
}

impl WhenElevated {
    /// The policy of this platform.
    pub fn for_this_platform() -> Self {
        if cfg!(windows) {
            Self::HandToShell
        } else {
            Self::DoNotRelaunch
        }
    }
}

/// Why nothing was started.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelaunchError {
    #[error("cannot tell whether this process is elevated, so nothing is started: {0}")]
    ElevationUnknown(String),
    #[error("this process runs with administrator rights; Transitus is not started with them")]
    Elevated,
    #[error(
        "this process is elevated and the desktop shell could not start Transitus unelevated: {0}"
    )]
    ShellUnavailable(String),
    #[error("could not start Transitus: {0}")]
    Spawn(String),
    #[error("this install is not updated by replacing its files; there is nothing to restart into")]
    NotSwapInstall,
    #[error("could not prepare the relaunch after the installer: {0}")]
    Helper(String),
}

/// The real spawner.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemSpawner;

impl Spawner for SystemSpawner {
    fn spawn_detached(&self, spec: &LaunchSpec) -> io::Result<Box<dyn LaunchedProcess>> {
        platform::spawn_detached(spec)
    }

    fn spawn_through_shell(&self, spec: &LaunchSpec) -> io::Result<()> {
        platform::spawn_through_shell(spec)
    }
}

/// The real elevation query.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemElevation;

impl ElevationProbe for SystemElevation {
    fn is_elevated(&self) -> io::Result<bool> {
        platform::is_elevated()
    }
}

/// The one way this crate starts Transitus again.
#[derive(Clone)]
pub struct Relauncher {
    spawner: Arc<dyn Spawner>,
    elevation: Arc<dyn ElevationProbe>,
    when_elevated: WhenElevated,
}

impl fmt::Debug for Relauncher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relauncher")
            .field("when_elevated", &self.when_elevated)
            .finish_non_exhaustive()
    }
}

impl Relauncher {
    /// The real spawner and elevation query with this platform's policy.
    pub fn system() -> Self {
        Self::new(Arc::new(SystemSpawner), Arc::new(SystemElevation))
    }

    pub fn new(spawner: Arc<dyn Spawner>, elevation: Arc<dyn ElevationProbe>) -> Self {
        Self {
            spawner,
            elevation,
            when_elevated: WhenElevated::for_this_platform(),
        }
    }

    /// Replaces the platform policy (tests of the other platform's decision).
    pub fn when_elevated(mut self, policy: WhenElevated) -> Self {
        self.when_elevated = policy;
        self
    }

    /// Starts `spec` without raised rights, or not at all (see the module docs). An unknown
    /// elevation state counts as elevated-and-refused: nothing starts.
    pub fn spawn_unelevated(&self, spec: &LaunchSpec) -> Result<Launched, RelaunchError> {
        if !spec.program.is_absolute() {
            return Err(RelaunchError::Spawn(
                "the program path is not absolute".into(),
            ));
        }
        let elevated = self
            .elevation
            .is_elevated()
            .map_err(|err| RelaunchError::ElevationUnknown(err.to_string()))?;
        let result = if !elevated {
            self.spawner
                .spawn_detached(spec)
                .map(Launched::Process)
                .map_err(|err| RelaunchError::Spawn(err.to_string()))
        } else {
            match self.when_elevated {
                WhenElevated::HandToShell => self
                    .spawner
                    .spawn_through_shell(spec)
                    .map(|()| Launched::ThroughShell)
                    .map_err(|err| RelaunchError::ShellUnavailable(err.to_string())),
                WhenElevated::DoNotRelaunch => Err(RelaunchError::Elevated),
            }
        };
        match &result {
            Ok(launched) => tracing::info!(
                program = %spec.program.display(),
                elevated,
                ?launched,
                "relaunched Transitus unelevated"
            ),
            Err(err) => tracing::warn!(
                program = %spec.program.display(),
                elevated,
                error = %err,
                "did not relaunch Transitus"
            ),
        }
        result
    }
}

/// [`Relauncher::spawn_unelevated`] on the real platform.
pub fn spawn_unelevated(spec: &LaunchSpec) -> Result<Launched, RelaunchError> {
    Relauncher::system().spawn_unelevated(spec)
}

// ---- Windows command lines ---------------------------------------------------------------------

#[cfg(any(windows, test))]
const QUOTE: u16 = b'"' as u16;
#[cfg(any(windows, test))]
const BACKSLASH: u16 = b'\\' as u16;
#[cfg(any(windows, test))]
const SPACE: u16 = b' ' as u16;

/// Appends `arg` to a Windows command line so `CommandLineToArgvW` and the MSVC runtime read it
/// back unchanged: quoted when empty or holding whitespace or quotes, backslashes doubled before
/// a quote.
#[cfg(any(windows, test))]
pub(crate) fn push_windows_arg(line: &mut Vec<u16>, arg: &[u16]) {
    let plain = !arg.is_empty()
        && !arg
            .iter()
            .any(|&unit| matches!(unit, 0x20 | 0x09 | 0x0A | 0x0B | 0x22));
    if plain {
        line.extend_from_slice(arg);
        return;
    }
    line.push(QUOTE);
    let mut backslashes = 0usize;
    for &unit in arg {
        if unit == BACKSLASH {
            backslashes += 1;
            continue;
        }
        let repeat = if unit == QUOTE {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        line.extend(std::iter::repeat_n(BACKSLASH, repeat));
        line.push(unit);
        backslashes = 0;
    }
    line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    line.push(QUOTE);
}

/// The arguments as one Windows parameter string (no program name).
#[cfg(any(windows, test))]
pub(crate) fn windows_arguments(args: &[Vec<u16>]) -> io::Result<Vec<u16>> {
    let mut line = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if arg.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an argument contains a NUL character",
            ));
        }
        if index > 0 {
            line.push(SPACE);
        }
        push_windows_arg(&mut line, arg);
    }
    Ok(line)
}

/// A full Windows command line: the quoted program, then the arguments.
#[cfg(any(windows, test))]
pub(crate) fn windows_command_line(program: &[u16], args: &[Vec<u16>]) -> io::Result<Vec<u16>> {
    if program.contains(&QUOTE) || program.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program path contains a quote or NUL character",
        ));
    }
    let mut line = vec![QUOTE];
    line.extend_from_slice(program);
    line.push(QUOTE);
    let arguments = windows_arguments(args)?;
    if !arguments.is_empty() {
        line.push(SPACE);
        line.extend(arguments);
    }
    Ok(line)
}

// ---- supervised restart ------------------------------------------------------------------------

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

// ---- after an MSI install ----------------------------------------------------------------------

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

// ---- platform ----------------------------------------------------------------------------------

#[cfg(windows)]
use win as platform;

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::ffi::OsString;
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::time::Duration;

    use windows_com::Win32::System::Com::{
        CLSCTX_LOCAL_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
        CoInitializeEx, CoUninitialize, IDispatch, IServiceProvider,
    };
    use windows_com::Win32::System::Variant::VARIANT;
    use windows_com::Win32::UI::Shell::{
        CSIDL_DESKTOP, IShellBrowser, IShellDispatch2, IShellFolderViewDual, IShellView,
        IShellWindows, SID_STopLevelBrowser, SVGIO_BACKGROUND, SWC_DESKTOP, SWFO_NEEDDISPATCH,
        ShellWindows,
    };
    use windows_com::core::{BSTR, Interface};
    use windows_sys::Win32::Foundation::{HANDLE, HWND, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS, GetCurrentProcess,
        GetExitCodeProcess, OpenProcess, OpenProcessToken, PROCESS_INFORMATION, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
        STARTUPINFOW, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, SW_SHOWNORMAL};

    use super::{ChildExit, LaunchSpec, LaunchedProcess, windows_arguments, windows_command_line};

    fn units(text: &std::ffi::OsStr) -> Vec<u16> {
        text.encode_wide().collect()
    }

    fn nul_terminated(text: &std::ffi::OsStr) -> io::Result<Vec<u16>> {
        let mut wide = units(text);
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a path contains a NUL character",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    /// Whether the token of `process` (opened with query rights) is elevated.
    fn token_elevated(process: HANDLE) -> io::Result<bool> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `process` is a valid process handle with query rights for this call; on
        // success `token` receives a new handle this function owns.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `token` is a fresh, valid handle owned here; `OwnedHandle` closes it once.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut written = 0u32;
        // SAFETY: the token has TOKEN_QUERY; `elevation` is writable for the size passed and
        // `written` is a valid u32.
        let read = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevation).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut written,
            )
        };
        if read == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(elevation.TokenIsElevated != 0)
    }

    pub(super) fn is_elevated() -> io::Result<bool> {
        // SAFETY: the current-process pseudo handle is always valid and needs no closing.
        token_elevated(unsafe { GetCurrentProcess() })
    }

    struct Child {
        process: OwnedHandle,
        id: u32,
    }

    impl LaunchedProcess for Child {
        fn id(&self) -> u32 {
            self.id
        }

        fn try_exit(&mut self) -> io::Result<Option<ChildExit>> {
            // SAFETY: `process` is a valid process handle owned by this value.
            let state = unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) };
            if state == WAIT_TIMEOUT {
                return Ok(None);
            }
            if state != WAIT_OBJECT_0 {
                return Err(io::Error::last_os_error());
            }
            let mut code = 0u32;
            // SAFETY: the handle is valid and the process has ended; `code` is writable.
            if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(if code == 0 {
                ChildExit::Success
            } else {
                ChildExit::Failure(Some(i64::from(code)))
            }))
        }
    }

    pub(super) fn spawn_detached(spec: &LaunchSpec) -> io::Result<Box<dyn LaunchedProcess>> {
        let program = nul_terminated(spec.program.as_os_str())?;
        let args: Vec<Vec<u16>> = spec.args.iter().map(|arg| units(arg)).collect();
        let mut command_line = windows_command_line(&units(spec.program.as_os_str()), &args)?;
        command_line.push(0);
        let dir = nul_terminated(spec.dir.as_os_str())?;
        // SAFETY: an all-zero STARTUPINFOW / PROCESS_INFORMATION is the documented "no options"
        // value of these plain C structs.
        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        // SAFETY: as above.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `program`, `dir` are NUL-terminated UTF-16 strings and `command_line` a
        // writable NUL-terminated buffer, all outliving the call; no security attributes, no
        // inherited handles (FALSE), the caller's environment (null), `startup` initialised with
        // its size and `info` writable.
        let created = unsafe {
            CreateProcessW(
                program.as_ptr(),
                command_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
                std::ptr::null(),
                dir.as_ptr(),
                &startup,
                &mut info,
            )
        };
        if created == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: on success both handles are new and owned by this function; each
        // `OwnedHandle` closes its handle exactly once.
        let (process, _thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(info.hProcess),
                OwnedHandle::from_raw_handle(info.hThread),
            )
        };
        Ok(Box::new(Child {
            process,
            id: info.dwProcessId,
        }))
    }

    /// Balances a successful `CoInitializeEx` on this thread.
    struct Apartment;

    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: only constructed after `CoInitializeEx` succeeded on this same thread.
            unsafe { CoUninitialize() };
        }
    }

    fn com(step: &'static str) -> impl Fn(windows_com::core::Error) -> io::Error {
        move |err| io::Error::other(format!("{step}: {err}"))
    }

    pub(super) fn spawn_through_shell(spec: &LaunchSpec) -> io::Result<()> {
        let program = units(spec.program.as_os_str());
        let args: Vec<Vec<u16>> = spec.args.iter().map(|arg| units(arg)).collect();
        let parameters = windows_arguments(&args)?;
        let dir = units(spec.dir.as_os_str());
        // A thread of its own: COM is initialised there as a single-threaded apartment,
        // whatever the calling thread (iced/winit) set up.
        std::thread::Builder::new()
            .name("shell-relaunch".into())
            .spawn(move || {
                // SAFETY: first COM call on this new thread; a success is balanced by
                // `Apartment` (dropped last, after every interface below is released).
                let initialised = unsafe {
                    CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)
                };
                if initialised.is_err() {
                    return Err(io::Error::other(format!(
                        "COM could not be initialised: {}",
                        windows_com::core::Error::from(initialised)
                    )));
                }
                let _apartment = Apartment;
                desktop_shell_execute(&program, &parameters, &dir)
            })?
            .join()
            .map_err(|_| io::Error::other("the shell relaunch thread panicked"))?
    }

    /// The ExecInExplorer method: the desktop's shell view -> its `Application`
    /// (`IShellDispatch2`) -> `ShellExecute`, after checking the shell is not elevated.
    fn desktop_shell_execute(program: &[u16], parameters: &[u16], dir: &[u16]) -> io::Result<()> {
        // SAFETY: COM is initialised on this thread (see `spawn_through_shell`). Every call goes
        // through the windows crate's typed wrappers: out pointers are checked and wrapped, and
        // each interface is released when dropped at the end of this block, before
        // `CoUninitialize`. `desktop` and `root` are valid VARIANTs and `hwnd` a writable i32
        // for `FindWindowSW`.
        unsafe {
            let windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)
                .map_err(com("the shell window list"))?;
            let desktop = VARIANT::from(CSIDL_DESKTOP as i32);
            let root = VARIANT::default();
            let mut hwnd = 0i32;
            let found = windows
                .FindWindowSW(&desktop, &root, SWC_DESKTOP, &mut hwnd, SWFO_NEEDDISPATCH)
                .map_err(com("the desktop window"))?;
            shell_is_unelevated(hwnd)?;
            let provider: IServiceProvider = found.cast().map_err(com("the desktop services"))?;
            let browser: IShellBrowser = provider
                .QueryService(&SID_STopLevelBrowser)
                .map_err(com("the desktop browser"))?;
            let view: IShellView = browser
                .QueryActiveShellView()
                .map_err(com("the desktop view"))?;
            let background: IDispatch = view
                .GetItemObject(SVGIO_BACKGROUND)
                .map_err(com("the desktop background"))?;
            let folder_view: IShellFolderViewDual =
                background.cast().map_err(com("the desktop folder view"))?;
            let application = folder_view
                .Application()
                .map_err(com("the shell application"))?;
            let shell: IShellDispatch2 = application.cast().map_err(com("the shell dispatch"))?;
            shell
                .ShellExecute(
                    &BSTR::from_wide(program),
                    &VARIANT::from(BSTR::from_wide(parameters)),
                    &VARIANT::from(BSTR::from_wide(dir)),
                    &VARIANT::from("open"),
                    &VARIANT::from(SW_SHOWNORMAL),
                )
                .map_err(com("ShellExecute"))?;
        }
        Ok(())
    }

    /// Refuses a shell that itself runs elevated (UAC off, or the built-in Administrator): its
    /// children would be elevated too.
    fn shell_is_unelevated(hwnd: i32) -> io::Result<()> {
        if hwnd == 0 {
            return Err(io::Error::other("the desktop shell has no window"));
        }
        let mut pid = 0u32;
        // Window handles are 32-bit values sign-extended to pointer size.
        let window = hwnd as isize as HWND;
        // SAFETY: `GetWindowThreadProcessId` accepts any handle value (0 for an invalid one);
        // `pid` is a writable u32.
        let thread = unsafe { GetWindowThreadProcessId(window, &mut pid) };
        if thread == 0 || pid == 0 {
            return Err(io::Error::other("the desktop shell process is unknown"));
        }
        // SAFETY: plain call; a null result is handled below.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a new, valid handle owned here and closed once by `OwnedHandle`.
        let process = unsafe { OwnedHandle::from_raw_handle(raw) };
        if token_elevated(process.as_raw_handle())? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the desktop shell itself runs elevated",
            ));
        }
        Ok(())
    }

    /// Whether `process` runs `msiexec.exe` (a process id can be reused once msiexec ended).
    fn is_msiexec(process: &OwnedHandle) -> bool {
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        // SAFETY: the handle has PROCESS_QUERY_LIMITED_INFORMATION; `buffer` is writable for
        // `size` units and `size` is a writable u32.
        let read = unsafe {
            QueryFullProcessImageNameW(
                process.as_raw_handle(),
                PROCESS_NAME_WIN32,
                buffer.as_mut_ptr(),
                &mut size,
            )
        };
        if read == 0 {
            return false;
        }
        let image = OsString::from_wide(&buffer[..size as usize]);
        Path::new(&image)
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case("msiexec.exe"))
    }

    pub(super) fn wait_for_msiexec(pid: u32, timeout: Duration) -> Option<bool> {
        // SAFETY: plain call; a null result is handled below.
        let raw = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is a new, valid handle owned here and closed once by `OwnedHandle`.
        let process = unsafe { OwnedHandle::from_raw_handle(raw) };
        if !is_msiexec(&process) {
            return None;
        }
        let millis = u32::try_from(timeout.as_millis())
            .unwrap_or(u32::MAX - 1)
            .min(u32::MAX - 1);
        // SAFETY: the handle has SYNCHRONIZE and stays valid for the wait.
        match unsafe { WaitForSingleObject(process.as_raw_handle(), millis) } {
            WAIT_OBJECT_0 => Some(true),
            WAIT_TIMEOUT => Some(false),
            _ => None,
        }
    }
}

#[cfg(unix)]
use unix as platform;

#[cfg(unix)]
#[allow(unsafe_code)]
mod unix {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::{Child as StdChild, Command, Stdio};
    use std::time::Duration;

    use super::{ChildExit, LaunchSpec, LaunchedProcess};

    pub(super) fn is_elevated() -> io::Result<bool> {
        Ok(rustix::process::geteuid().is_root())
    }

    struct Child(StdChild);

    impl LaunchedProcess for Child {
        fn id(&self) -> u32 {
            self.0.id()
        }

        fn try_exit(&mut self) -> io::Result<Option<ChildExit>> {
            Ok(self.0.try_wait()?.map(|status| {
                if status.success() {
                    ChildExit::Success
                } else {
                    ChildExit::Failure(status.code().map(i64::from))
                }
            }))
        }
    }

    pub(super) fn spawn_detached(spec: &LaunchSpec) -> io::Result<Box<dyn LaunchedProcess>> {
        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .current_dir(&spec.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for name in &spec.remove_env {
            command.env_remove(name);
        }
        // SAFETY: the closure runs in the forked child before exec and only calls setsid(2),
        // which is async-signal-safe; it allocates nothing and takes no locks.
        unsafe {
            command.pre_exec(|| rustix::process::setsid().map(drop).map_err(io::Error::from));
        }
        Ok(Box::new(Child(command.spawn()?)))
    }

    pub(super) fn spawn_through_shell(_spec: &LaunchSpec) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "there is no unprivileged desktop shell to hand the start to",
        ))
    }

    pub(super) fn wait_for_msiexec(_pid: u32, _timeout: Duration) -> Option<bool> {
        None
    }
}

#[cfg(test)]
pub(crate) mod fakes;
#[cfg(test)]
mod tests;
