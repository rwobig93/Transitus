use std::fmt;
use std::io;
use std::sync::Arc;

use super::{LaunchSpec, platform};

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
