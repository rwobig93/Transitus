//! The update lifecycle in one place, independent of any GUI: [`UpdateService`].
//!
//! The app starts one service and from then on only renders [`UpdateStatus`]es and forwards the
//! user's actions as commands. The service composes the engine - [`UpdateChecker`],
//! [`UpdateInstaller`], [`AutoInstallGate`] and the [`UpdateScheduler`] - and keeps
//! [`UpdateState`] in `{data}/updates/state.toml`.
//!
//! # Threads and ordering
//!
//! One worker thread runs every check, download and install in turn, so a manual check never
//! races a background one. A command answers at once: [`CommandOutcome::Busy`] while an
//! operation (a check, a download, an install) is running, except [`UpdateService::cancel`],
//! [`UpdateService::sessions_changed`], [`UpdateService::settings_changed`] and
//! [`UpdateService::shutdown`], which are always taken. Cancel and a policy switch-off take
//! effect at once: the status changes immediately and the cancelled operation's result is ignored
//! when it arrives (a blocked connection only notices the cancel at its next read), while a new
//! operation queues behind it on the worker. An install that is already applying is not
//! cancelled. Events reach the observer in order on their own thread, so the observer may call
//! the service.
//!
//! # Decisions
//!
//! - Admin policy (`UpdateSettings.enabled = false`) wins over everything: no request, no
//!   install, intents cleared, status [`UpdateStatus::Disabled`].
//! - Automatic installs are decided by the [`AutoInstallGate`] alone, after the service rules out
//!   development builds, versions that failed to start before (15-5) and versions the user skipped
//!   or postponed; the gate already refuses install types that need a person.
//! - A user install with sessions open asks first ([`CommandOutcome::NeedsConfirmation`]);
//!   declining keeps it for the next start ([`UpdateService::install_on_next_start`]), which then
//!   installs whatever the update mode says, but only for install types that can install
//!   themselves.
//! - Once an update is applied the status stays [`UpdateStatus::RestartRequired`] (or
//!   [`UpdateStatus::InstallerLaunched`]); later checks only record their result.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime};

use semver::Version;
use transitus_core::settings::UpdateMode;
use url::Url;

use crate::check::{
    AvailableUpdate, DownloadObserver, UpdateCheckError, UpdateCheckResult, UpdateChecker,
    UpdateSettings,
};
use crate::health::{SwapLayout, UpdateHealth};
use crate::install::{
    ApplyOutcome, ApplyTrigger, InstallError, InstallKind, InstallPlatform, InstallTarget,
    MsiExitStatus, MsiHandoff, MsiInstallRecord, MsiInstallResult, SystemPlatform, UpdateInstaller,
};
use crate::proxy::ProxyAuthSource;
use crate::schedule::{
    AutoInstallGate, InstallDecision, InstallTrigger, LocalClock, SessionActivity,
    SystemLocalClock, UpdateScheduler, WallClock,
};
use crate::state::{CheckSummary, Reminder, UpdateState, UpdateStateStore};

/// The first background check waits at least this long after start, and so does the next try of
/// a scheduled check that could not run.
pub const STARTUP_CHECK_DELAY: Duration = Duration::from_secs(10);
/// The longest "remind me later".
pub const MAX_REMIND_DELAY: Duration = Duration::from_secs(30 * 24 * 3600);
/// Background check failures in a row before the status reports one (earlier ones stay quiet).
pub const QUIET_CHECK_FAILURES: u32 = 3;
/// An MSI install record without a result yet is left for a later start while it is younger
/// than this: msiexec may still be running (the relaunch helper of 15-5 waits as long).
const MSI_RESULT_GRACE: Duration = Duration::from_secs(20 * 60);
/// How long [`UpdateService::shutdown`] waits for the worker before returning anyway.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

// ---- time --------------------------------------------------------------------------------------

/// Wall-clock time for the persisted state and local time of day for the install window.
pub trait ServiceClock: Send + Sync {
    fn now(&self) -> SystemTime;
    fn local_time(&self) -> WallClock;
}

/// The system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemServiceClock;

impl ServiceClock for SystemServiceClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn local_time(&self) -> WallClock {
        SystemLocalClock.now()
    }
}

/// The service clock as the gate's [`LocalClock`].
struct GateClock(Arc<dyn ServiceClock>);

impl LocalClock for GateClock {
    fn now(&self) -> WallClock {
        self.0.local_time()
    }
}

// ---- session activity --------------------------------------------------------------------------

/// The protocols whose sessions count as active while connected or connecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionProtocol {
    Ssh,
    Telnet,
    Serial,
    LocalShell,
    Rdp,
    Vnc,
}

/// Where a session's connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Connecting,
    Connected,
    Disconnected,
}

/// One thing open in the app, as the update service sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    /// A session tab and its connection.
    Session {
        protocol: SessionProtocol,
        link: LinkState,
    },
    /// A tab without a session (or with none any more).
    IdleTab,
    /// A script that is running.
    RunningScript,
    /// An SFTP transfer in progress.
    TransferInProgress,
}

impl Activity {
    /// The 15-4 definition: a connected or connecting session, a running script or a transfer in
    /// progress is active; an idle or disconnected tab is not.
    pub fn is_active(&self) -> bool {
        match self {
            Self::Session { link, .. } => *link != LinkState::Disconnected,
            Self::IdleTab => false,
            Self::RunningScript | Self::TransferInProgress => true,
        }
    }
}

/// How a [`ActivitySnapshot::refresh`] changed the count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivityChange {
    pub before: usize,
    pub after: usize,
}

impl ActivityChange {
    /// The last active session just ended: time for [`UpdateService::sessions_changed`].
    pub fn became_idle(&self) -> bool {
        self.before > 0 && self.after == 0
    }
}

/// A shared count of active sessions the app refreshes from what is open, read by the service.
/// Clones share the count.
#[derive(Clone, Debug, Default)]
pub struct ActivitySnapshot {
    active: Arc<AtomicUsize>,
}

impl ActivitySnapshot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Recounts from everything open now ([`Activity::is_active`]).
    pub fn refresh(&self, open: impl IntoIterator<Item = Activity>) -> ActivityChange {
        let after = open.into_iter().filter(Activity::is_active).count();
        let before = self.active.swap(after, Ordering::SeqCst);
        ActivityChange { before, after }
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

impl SessionActivity for ActivitySnapshot {
    fn any_session_active(&self) -> bool {
        self.active() > 0
    }

    fn active_sessions(&self) -> usize {
        self.active()
    }
}

// ---- public types ------------------------------------------------------------------------------

/// What the user is told about an available update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: Version,
    pub running: Version,
    /// The signed size of the package for this install, when the install type has one.
    pub download_size: Option<u64>,
    /// Plain text from the signed manifest; never render it as markup or links.
    pub release_notes: Option<String>,
    /// The release's web page (https, on the release server). Unsigned display data.
    pub release_page: Option<Url>,
    /// Announced from an earlier run's check before this run's check answered: only the versions
    /// are filled in, and installing is refused until that check returns.
    pub remembered: bool,
}

impl UpdateInfo {
    /// An update an earlier check found, announced before this run's check answers: only the
    /// versions are known, and installing waits for that check ([`Refusal::NoUpdate`] until then).
    fn remembered(version: Version, running: Version) -> Self {
        Self {
            version,
            running,
            download_size: None,
            release_notes: None,
            release_page: None,
            remembered: true,
        }
    }
}

/// What a deferred install waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredUntil {
    /// No session is active any more (D23); the next start also installs it.
    SessionsClose,
    /// The next start of the app (the user chose not to close sessions now).
    NextStart,
}

/// Why a check or an install failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpdateFailure {
    #[error(transparent)]
    Check(UpdateCheckError),
    #[error(transparent)]
    Install(InstallError),
}

impl UpdateFailure {
    /// `true` when trying again can succeed without anything else changing (network, server
    /// pushback, disk space, a cancelled download, a declined elevation prompt); `false` for
    /// trust, integrity, package and policy failures.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Check(error) | Self::Install(InstallError::Download(error)) => matches!(
                error,
                UpdateCheckError::Network(_)
                    | UpdateCheckError::HttpStatus(_)
                    | UpdateCheckError::RateLimited { .. }
                    | UpdateCheckError::Storage(_)
                    | UpdateCheckError::Incomplete { .. }
            ),
            Self::Install(error) => matches!(
                error,
                InstallError::Cancelled
                    | InstallError::NotWritable { .. }
                    | InstallError::InsufficientSpace { .. }
                    | InstallError::Io { .. }
                    | InstallError::ElevationDeclined
                    | InstallError::ApplyFailed(_)
            ),
        }
    }
}

/// Where the update lifecycle is; the app renders it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStatus {
    /// The admin policy turned updates off.
    Disabled,
    /// Nothing to show; `last_check` is when the last check finished.
    Idle {
        last_check: Option<SystemTime>,
    },
    /// A check the user started is running (background checks are silent).
    Checking,
    UpToDate,
    /// A newer version exists; `decision` is what happens without the user.
    Available {
        info: Box<UpdateInfo>,
        decision: InstallDecision,
    },
    Downloading {
        done: u64,
        total: u64,
    },
    /// Downloaded and verified, about to be applied.
    Ready,
    Applying,
    /// The new version runs from the next start.
    RestartRequired {
        version: Version,
    },
    /// msiexec is installing; the app should exit promptly
    /// ([`UpdateService::take_installer_handoff`]).
    InstallerLaunched {
        version: Version,
    },
    /// The verified package is at `package`; installing it needs root (deb).
    ManualInstall {
        version: Version,
        package: PathBuf,
    },
    /// An install that waits, see [`DeferredUntil`].
    Deferred {
        version: Version,
        until: DeferredUntil,
    },
    Failed {
        error: UpdateFailure,
        retryable: bool,
    },
}

/// What the observer receives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateEvent {
    StateChanged(UpdateStatus),
    /// Once per start: how the MSI install launched by an earlier run ended (15-3).
    MsiInstallResult(MsiInstallResult),
}

/// The answer to a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandOutcome {
    /// Taken; the result arrives as [`UpdateEvent`]s.
    Accepted,
    /// Another operation is running; try again when it is done.
    Busy,
    /// Sessions are open: ask "Install and close N sessions?", then call
    /// [`UpdateService::confirm_install`] or [`UpdateService::install_on_next_start`]. Nothing
    /// was started.
    NeedsConfirmation {
        sessions: usize,
    },
    Refused(Refusal),
}

/// Why a command was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The admin policy turned updates off.
    Disabled,
    /// No update is on offer (or the version given is not one that could be).
    NoUpdate,
    /// An update was already applied; restart first.
    RestartPending,
    /// This install cannot install without a person present (deb, per-machine MSI, an unknown
    /// install or a development build), so it cannot wait for the next start.
    NotAutomatic,
    /// Nothing cancellable is running (an install that is applying cannot be stopped).
    NothingToCancel,
    ShutDown,
}

/// The last finished check, for the settings screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastCheck {
    pub at: SystemTime,
    pub result: Option<CheckSummary>,
}

/// An MSI install handed to msiexec: `record` is what the relaunch helper (15-5) needs, and
/// `handoff` must stay alive until the app exits (it keeps the verified package from changing
/// before msiexec reads it).
#[derive(Debug)]
pub struct InstallerHandoff {
    pub record: MsiInstallRecord,
    pub handoff: MsiHandoff,
}

/// Everything [`UpdateService::start`] needs.
#[derive(Clone)]
pub struct UpdateServiceConfig {
    /// From [`UpdateSettings::from_effective`] (policy `enabled`, interval, proxy, user
    /// background checks).
    pub settings: UpdateSettings,
    pub mode: UpdateMode,
    /// The running version (`transitus_core::build_info::release_version()`); `0.0.0-dev` and
    /// other pre-releases never install by themselves.
    pub running: Version,
    /// `{data}/updates`: downloads, the state file and the MSI install record.
    pub download_dir: PathBuf,
    pub platform: Arc<dyn InstallPlatform>,
    pub clock: Arc<dyn ServiceClock>,
    /// Resolves a custom proxy's credential; `None` uses such a proxy unauthenticated.
    pub proxy_auth: Option<Arc<dyn ProxyAuthSource>>,
    startup_delay: Duration,
    #[cfg(test)]
    test_engine: Option<TestEngine>,
}

impl UpdateServiceConfig {
    /// The real platform and clock.
    pub fn new(
        settings: UpdateSettings,
        mode: UpdateMode,
        running: Version,
        download_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            settings,
            mode,
            running,
            download_dir: download_dir.into(),
            platform: Arc::new(SystemPlatform),
            clock: Arc::new(SystemServiceClock),
            proxy_auth: None,
            startup_delay: STARTUP_CHECK_DELAY,
            #[cfg(test)]
            test_engine: None,
        }
    }

    pub fn with_platform(mut self, platform: Arc<dyn InstallPlatform>) -> Self {
        self.platform = platform;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn ServiceClock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_proxy_auth(mut self, source: Option<Arc<dyn ProxyAuthSource>>) -> Self {
        self.proxy_auth = source;
        self
    }

    /// Test seam: a short startup delay, the mock release server, throwaway keys and the OS the
    /// install is detected for.
    #[cfg(test)]
    pub(crate) fn for_tests(mut self, startup_delay: Duration, engine: TestEngine) -> Self {
        self.startup_delay = startup_delay;
        self.test_engine = Some(engine);
        self
    }

    fn detect_target(&self) -> InstallTarget {
        #[cfg(test)]
        if let Some(engine) = &self.test_engine {
            return InstallTarget::detect_for(self.platform.as_ref(), engine.os, "x86_64");
        }
        InstallTarget::detect(self.platform.as_ref())
    }
}

impl fmt::Debug for UpdateServiceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No proxy details: they may name a host the user keeps private.
        f.debug_struct("UpdateServiceConfig")
            .field("enabled", &self.settings.enabled)
            .field("background_checks", &self.settings.background_checks)
            .field("interval", &self.settings.interval)
            .field("mode", &self.mode)
            .field("running", &self.running)
            .field("download_dir", &self.download_dir)
            .field("proxy_auth", &self.proxy_auth.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct TestEngine {
    pub source: crate::check::ReleaseSource,
    pub keys: crate::verify::TrustedKeys,
    pub os: &'static str,
}

// ---- shared state ------------------------------------------------------------------------------

/// What a running operation is doing; only an install that is applying cannot be cancelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Checking,
    Installing,
    Applying,
}

/// The one operation that may run at a time.
struct Operation {
    id: u64,
    phase: Phase,
    cancel: Arc<AtomicBool>,
    /// The status before a check started, shown again when the check is cancelled.
    before: UpdateStatus,
}

/// The worker's handle on a claimed operation.
#[derive(Clone, Debug)]
struct Ticket {
    id: u64,
    cancel: Arc<AtomicBool>,
}

impl Ticket {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

/// State the commands read and the worker changes, behind one lock.
struct Core {
    status: UpdateStatus,
    enabled: bool,
    background: bool,
    /// The update mode is automatic; switched synchronously so an automatic install already
    /// downloading stops before it applies when the user picks notify.
    auto_mode: bool,
    shut_down: bool,
    offered: Option<Arc<AvailableUpdate>>,
    /// The offered version may install without the user present (see
    /// `Worker::may_install_unattended`), so it may wait for the next start.
    offered_unattended: bool,
    operation: Option<Operation>,
    /// Set once an update is applied (`RestartRequired` or `InstallerLaunched`); kept for the
    /// rest of the run.
    applied: Option<UpdateStatus>,
    handoff: Option<InstallerHandoff>,
    last_check: Option<LastCheck>,
    events: Option<Sender<UpdateEvent>>,
    next_id: u64,
}

impl Core {
    /// Sets the status and tells the observer, unless nothing changed.
    fn emit(&mut self, status: UpdateStatus) {
        if self.status != status {
            self.status = status;
            self.announce();
        }
    }

    /// Tells the observer the current status.
    fn announce(&self) {
        self.send(UpdateEvent::StateChanged(self.status.clone()));
    }

    fn send(&self, event: UpdateEvent) {
        if let Some(events) = &self.events {
            let _ = events.send(event);
        }
    }

    fn refusal(&self) -> Option<Refusal> {
        if self.shut_down {
            Some(Refusal::ShutDown)
        } else if !self.enabled {
            Some(Refusal::Disabled)
        } else {
            None
        }
    }

    fn busy(&self) -> bool {
        self.operation.is_some()
    }

    fn claim(&mut self, phase: Phase) -> Option<Ticket> {
        if self.busy() {
            return None;
        }
        self.next_id += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        self.operation = Some(Operation {
            id: self.next_id,
            phase,
            cancel: Arc::clone(&cancel),
            before: self.status.clone(),
        });
        Some(Ticket {
            id: self.next_id,
            cancel,
        })
    }

    fn is_current(&self, ticket: &Ticket) -> bool {
        self.operation.as_ref().is_some_and(|op| op.id == ticket.id)
    }

    fn set_phase(&mut self, ticket: &Ticket, phase: Phase) {
        if let Some(op) = self.operation.as_mut().filter(|op| op.id == ticket.id) {
            op.phase = phase;
        }
    }

    fn release(&mut self, ticket: &Ticket) {
        if self.is_current(ticket) {
            self.operation = None;
        }
    }

    /// Stops the running operation unless it is applying; `None` when nothing was stopped.
    fn stop_operation(&mut self) -> Option<Operation> {
        if self
            .operation
            .as_ref()
            .is_none_or(|op| op.phase == Phase::Applying)
        {
            return None;
        }
        let op = self.operation.take()?;
        op.cancel.store(true, Ordering::SeqCst);
        Some(op)
    }

    fn idle(&self) -> UpdateStatus {
        UpdateStatus::Idle {
            last_check: self.last_check.as_ref().map(|last| last.at),
        }
    }
}

enum Job {
    Check {
        ticket: Ticket,
        origin: CheckOrigin,
    },
    Install {
        ticket: Ticket,
        update: Arc<AvailableUpdate>,
    },
    InstallOnNextStart {
        version: Version,
    },
    RemindLater {
        version: Version,
        delay: Duration,
    },
    Skip {
        version: Version,
    },
    SessionsChanged,
    Settings {
        settings: UpdateSettings,
        mode: UpdateMode,
    },
    Shutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckOrigin {
    /// The user asked: always reported, skip and reminder do not hide the result.
    Manual,
    Scheduled,
    /// Right after start, for an install deferred or postponed by the previous run.
    Startup,
}

/// Why an install runs without the user starting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unattended {
    /// The gate said `InstallNow`.
    Gate,
    /// The user asked for it at this start.
    NextStart,
}

struct InstallPlan {
    update: Arc<AvailableUpdate>,
    trigger: ApplyTrigger,
    unattended: Option<Unattended>,
}

struct Shared {
    core: Mutex<Core>,
    jobs: Sender<Job>,
    sessions: Arc<dyn SessionActivity>,
    kind: InstallKind,
    running: Version,
    /// Signalled by the worker when it has stopped.
    stopped: Mutex<Option<Receiver<()>>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn send(&self, job: Job) {
        let _ = self.jobs.send(job);
    }

    /// A scheduled check is due: start one unless anything else runs or checks are off.
    fn scheduled_tick(&self) {
        let mut core = self.lock();
        if core.refusal().is_some() || !core.background {
            return;
        }
        match core.claim(Phase::Checking) {
            Some(ticket) => self.send(Job::Check {
                ticket,
                origin: CheckOrigin::Scheduled,
            }),
            None => tracing::debug!("a scheduled update check waits for a running operation"),
        }
    }

    fn last_check_at(&self) -> Option<SystemTime> {
        self.lock().last_check.as_ref().map(|last| last.at)
    }

    /// Stops the service; `wait` bounds how long to wait for the worker.
    fn shut_down(&self, wait: Duration) {
        {
            let mut core = self.lock();
            if !core.shut_down {
                core.shut_down = true;
                if core.stop_operation().is_some() {
                    tracing::info!("update operation cancelled for shutdown");
                }
                core.events = None;
                self.send(Job::Shutdown);
            }
        }
        let stopped = self
            .stopped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(stopped) = stopped
            && !wait.is_zero()
            && stopped.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout)
        {
            tracing::warn!("the update worker is still busy; not waiting for it");
        }
    }
}

// ---- the service -------------------------------------------------------------------------------

/// The update lifecycle as a state machine on its own threads; see the module docs.
pub struct UpdateService {
    shared: Arc<Shared>,
}

impl UpdateService {
    /// Starts the service: loads the state, reports the result of an MSI install launched by the
    /// previous run, resumes an install deferred or postponed by it, and starts the background
    /// schedule. `observer` receives every [`UpdateEvent`] in order on a thread of its own,
    /// starting with the current status.
    pub fn start(
        config: UpdateServiceConfig,
        sessions: impl SessionActivity + 'static,
        observer: impl Fn(UpdateEvent) + Send + 'static,
    ) -> Self {
        let target = config.detect_target();
        let store = UpdateStateStore::open(&config.download_dir)
            .inspect_err(|err| {
                tracing::warn!(error = %err, "cannot open the update state; it is kept in memory only");
            })
            .ok();
        let mut state = store
            .as_ref()
            .map(UpdateStateStore::load)
            .unwrap_or_default();
        let launched_at = config.clock.now();
        state.normalize(&config.running, launched_at, MAX_REMIND_DELAY);

        let last_check = state.last_check_at.map(|at| LastCheck {
            at,
            result: state.last_result.clone(),
        });
        let status = if config.settings.enabled {
            match state.announceable_offer(launched_at) {
                Some(version) => UpdateStatus::Available {
                    info: Box::new(UpdateInfo::remembered(
                        version.clone(),
                        config.running.clone(),
                    )),
                    decision: InstallDecision::NotifyOnly,
                },
                None => UpdateStatus::Idle {
                    last_check: last_check.as_ref().map(|last| last.at),
                },
            }
        } else {
            UpdateStatus::Disabled
        };
        let (events, event_queue) = mpsc::channel();
        let (jobs, job_queue) = mpsc::channel();
        let (stopped_signal, stopped) = mpsc::channel();
        let sessions: Arc<dyn SessionActivity> = Arc::new(sessions);
        let shared = Arc::new(Shared {
            core: Mutex::new(Core {
                status,
                enabled: config.settings.enabled,
                background: config.settings.background_checks,
                auto_mode: matches!(config.mode, UpdateMode::Auto { .. }),
                shut_down: false,
                offered: None,
                offered_unattended: false,
                operation: None,
                applied: None,
                handoff: None,
                last_check,
                events: Some(events),
                next_id: 0,
            }),
            jobs,
            sessions: Arc::clone(&sessions),
            kind: target.kind().clone(),
            running: config.running.clone(),
            stopped: Mutex::new(Some(stopped)),
        });
        tracing::info!(
            kind = ?target.kind(),
            running = %config.running,
            enabled = config.settings.enabled,
            background_checks = config.settings.background_checks,
            interval = ?config.settings.interval,
            mode = ?config.mode,
            "update service starting"
        );

        thread::Builder::new()
            .name("update-events".into())
            .spawn(move || {
                for event in event_queue {
                    observer(event);
                }
            })
            .expect("spawning the update event thread");

        let factory = EngineFactory {
            running: config.running.clone(),
            download_dir: config.download_dir.clone(),
            platform: Arc::clone(&config.platform),
            target,
            proxy_auth: config.proxy_auth.clone(),
            #[cfg(test)]
            test: config.test_engine.clone(),
        };
        let engine = factory.build(&config.settings);
        let gate = new_gate(&config.mode, &config.clock, &sessions);
        let worker = Worker {
            shared: Arc::clone(&shared),
            store,
            state,
            settings: config.settings,
            factory,
            engine,
            gate,
            clock: config.clock,
            scheduler: None,
            startup_delay: config.startup_delay,
            launched_at,
            quiet_failures: 0,
            at_start: true,
        };
        thread::Builder::new()
            .name("update-service".into())
            .spawn(move || {
                worker.run(job_queue);
                let _ = stopped_signal.send(());
            })
            .expect("spawning the update service thread");
        Self { shared }
    }

    pub fn status(&self) -> UpdateStatus {
        self.shared.lock().status.clone()
    }

    /// The detected install type (for the dialog wording and the settings screen).
    pub fn install_kind(&self) -> &InstallKind {
        &self.shared.kind
    }

    pub fn running_version(&self) -> &Version {
        &self.shared.running
    }

    /// When the last check finished and what it found (persisted across runs).
    pub fn last_check(&self) -> Option<LastCheck> {
        self.shared.lock().last_check.clone()
    }

    /// Checks now. Works with background checks off; refused only when policy disables updates.
    pub fn check_now(&self) -> CommandOutcome {
        let mut core = self.shared.lock();
        if let Some(refusal) = core.refusal() {
            return CommandOutcome::Refused(refusal);
        }
        let Some(ticket) = core.claim(Phase::Checking) else {
            return CommandOutcome::Busy;
        };
        self.shared.send(Job::Check {
            ticket,
            origin: CheckOrigin::Manual,
        });
        CommandOutcome::Accepted
    }

    /// Installs the offered update now, started by the user ([`ApplyTrigger::User`]). With
    /// sessions open it only answers [`CommandOutcome::NeedsConfirmation`].
    pub fn install(&self) -> CommandOutcome {
        self.start_user_install(false)
    }

    /// Installs the offered update now although sessions are open (the user accepted closing
    /// them).
    pub fn confirm_install(&self) -> CommandOutcome {
        self.start_user_install(true)
    }

    /// Installs the offered update automatically at the next start instead of now (the user
    /// declined closing sessions), whatever the update mode. Refused with
    /// [`Refusal::NotAutomatic`] where nothing may install without a person: install types that
    /// need one, development builds and versions that failed to start before.
    pub fn install_on_next_start(&self) -> CommandOutcome {
        let core = self.shared.lock();
        let version = match self.offered_version(&core) {
            Ok(version) => version,
            Err(refusal) => return CommandOutcome::Refused(refusal),
        };
        if !core.offered_unattended {
            return CommandOutcome::Refused(Refusal::NotAutomatic);
        }
        if core.busy() {
            return CommandOutcome::Busy;
        }
        self.shared.send(Job::InstallOnNextStart { version });
        CommandOutcome::Accepted
    }

    /// Stops a running check (back to the status before it) or download (kept for a resume,
    /// status [`UpdateStatus::Failed`] with [`InstallError::Cancelled`]). The result of the
    /// stopped operation is ignored when it arrives.
    pub fn cancel(&self) -> CommandOutcome {
        let mut core = self.shared.lock();
        let Some(op) = core.stop_operation() else {
            return CommandOutcome::Refused(Refusal::NothingToCancel);
        };
        tracing::info!(phase = ?op.phase, "update operation cancelled");
        let status = match op.phase {
            Phase::Checking => op.before,
            Phase::Installing | Phase::Applying => UpdateStatus::Failed {
                error: UpdateFailure::Install(InstallError::Cancelled),
                retryable: true,
            },
        };
        core.emit(status);
        CommandOutcome::Accepted
    }

    /// Hides the offered version for `delay` (at most [`MAX_REMIND_DELAY`]): background checks do
    /// not announce or install it before then.
    pub fn remind_later(&self, delay: Duration) -> CommandOutcome {
        let core = self.shared.lock();
        let version = match self.offered_version(&core) {
            Ok(version) => version,
            Err(refusal) => return CommandOutcome::Refused(refusal),
        };
        if core.busy() {
            return CommandOutcome::Busy;
        }
        self.shared.send(Job::RemindLater { version, delay });
        CommandOutcome::Accepted
    }

    /// Never announces `version` again in background checks; a newer version clears it.
    pub fn skip_version(&self, version: &Version) -> CommandOutcome {
        let core = self.shared.lock();
        if let Some(refusal) = core.refusal() {
            return CommandOutcome::Refused(refusal);
        }
        if !is_release(version) || version <= &self.shared.running {
            return CommandOutcome::Refused(Refusal::NoUpdate);
        }
        if core.busy() {
            return CommandOutcome::Busy;
        }
        self.shared.send(Job::Skip {
            version: version.clone(),
        });
        CommandOutcome::Accepted
    }

    /// Sessions opened or closed: an install waiting for them to close is asked about again.
    pub fn sessions_changed(&self) -> CommandOutcome {
        if self.shared.lock().shut_down {
            return CommandOutcome::Refused(Refusal::ShutDown);
        }
        self.shared.send(Job::SessionsChanged);
        CommandOutcome::Accepted
    }

    /// New effective settings: the schedule restarts with them. When the policy now disables
    /// updates, everything stops at once (a running download is cancelled, the status is
    /// [`UpdateStatus::Disabled`]) and install intents are cleared.
    pub fn settings_changed(&self, settings: UpdateSettings, mode: UpdateMode) -> CommandOutcome {
        let mut core = self.shared.lock();
        if core.shut_down {
            return CommandOutcome::Refused(Refusal::ShutDown);
        }
        core.enabled = settings.enabled;
        core.background = settings.background_checks;
        core.auto_mode = matches!(mode, UpdateMode::Auto { .. });
        if !settings.enabled {
            if core.stop_operation().is_some() {
                tracing::info!("update operation cancelled: updates are turned off by policy");
            }
            core.offered = None;
            core.emit(UpdateStatus::Disabled);
        }
        self.shared.send(Job::Settings { settings, mode });
        CommandOutcome::Accepted
    }

    /// The MSI handoff after [`UpdateStatus::InstallerLaunched`], once. Until it is taken the
    /// service keeps it alive itself.
    pub fn take_installer_handoff(&self) -> Option<InstallerHandoff> {
        self.shared.lock().handoff.take()
    }

    /// Stops the schedule and cancels a running check or download (its partial file stays for a
    /// resume). Waits a few seconds at most for the worker; an install that is applying finishes
    /// first. Later commands are refused.
    pub fn shutdown(&self) {
        self.shared.shut_down(SHUTDOWN_WAIT);
    }

    fn start_user_install(&self, confirmed: bool) -> CommandOutcome {
        let mut core = self.shared.lock();
        if let Err(refusal) = self.offered_version(&core) {
            return CommandOutcome::Refused(refusal);
        }
        if core.busy() {
            return CommandOutcome::Busy;
        }
        if !confirmed {
            let sessions = self.shared.sessions.active_sessions();
            if sessions > 0 {
                tracing::info!(
                    sessions,
                    "an update install waits for the user to confirm closing sessions"
                );
                return CommandOutcome::NeedsConfirmation { sessions };
            }
        }
        let Some(update) = core.offered.clone() else {
            return CommandOutcome::Refused(Refusal::NoUpdate);
        };
        let Some(ticket) = core.claim(Phase::Installing) else {
            return CommandOutcome::Busy;
        };
        self.shared.send(Job::Install { ticket, update });
        CommandOutcome::Accepted
    }

    /// The version an install command would act on, or why there is none.
    fn offered_version(&self, core: &Core) -> Result<Version, Refusal> {
        if let Some(refusal) = core.refusal() {
            return Err(refusal);
        }
        if core.applied.is_some() {
            return Err(Refusal::RestartPending);
        }
        core.offered
            .as_ref()
            .map(|update| update.version.clone())
            .ok_or(Refusal::NoUpdate)
    }
}

impl Drop for UpdateService {
    /// Signals the worker to stop without waiting for it.
    fn drop(&mut self) {
        self.shared.shut_down(Duration::ZERO);
    }
}

impl fmt::Debug for UpdateService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateService")
            .field("kind", &self.shared.kind)
            .field("running", &self.shared.running)
            .field("status", &self.status())
            .finish()
    }
}

// ---- the worker --------------------------------------------------------------------------------

/// Builds the checker and installer for the current settings.
struct EngineFactory {
    running: Version,
    download_dir: PathBuf,
    platform: Arc<dyn InstallPlatform>,
    target: InstallTarget,
    proxy_auth: Option<Arc<dyn ProxyAuthSource>>,
    #[cfg(test)]
    test: Option<TestEngine>,
}

struct Engine {
    checker: Arc<UpdateChecker>,
    installer: UpdateInstaller,
}

impl EngineFactory {
    fn build(&self, settings: &UpdateSettings) -> Engine {
        let checker = UpdateChecker::new(self.running.clone(), settings.clone())
            .with_proxy_auth(self.proxy_auth.clone());
        #[cfg(test)]
        let checker = match &self.test {
            Some(test) => checker
                .with_source(test.source.clone())
                .with_trusted_keys(test.keys.clone())
                .with_retry_policy(crate::check::RetryPolicy {
                    max_attempts: 1,
                    base_delay: Duration::from_millis(1),
                    max_delay: Duration::from_millis(1),
                }),
            None => checker,
        };
        let checker = Arc::new(checker);
        let installer = UpdateInstaller::with_target(
            Arc::clone(&checker),
            &self.download_dir,
            Arc::clone(&self.platform),
            self.target.clone(),
        );
        #[cfg(test)]
        let installer = match &self.test {
            Some(test) => installer.with_trusted_keys(test.keys.clone()),
            None => installer,
        };
        Engine { checker, installer }
    }

    /// The signed package size for this install.
    fn download_size(&self, update: &AvailableUpdate) -> Option<u64> {
        let kind = self.target.kind().asset_kind()?;
        update
            .manifest
            .select_asset(kind, self.target.os(), self.target.arch())
            .map(|asset| asset.size())
    }
}

fn new_gate(
    mode: &UpdateMode,
    clock: &Arc<dyn ServiceClock>,
    sessions: &Arc<dyn SessionActivity>,
) -> AutoInstallGate {
    let sessions = Arc::clone(sessions);
    AutoInstallGate::new(mode.clone(), GateClock(Arc::clone(clock)), move || {
        sessions.any_session_active()
    })
}

/// `true` for a release build; `0.0.0-dev` and other pre-releases are development builds.
fn is_release(version: &Version) -> bool {
    version.pre.is_empty()
}

struct Worker {
    shared: Arc<Shared>,
    store: Option<UpdateStateStore>,
    state: UpdateState,
    settings: UpdateSettings,
    factory: EngineFactory,
    engine: Engine,
    gate: AutoInstallGate,
    clock: Arc<dyn ServiceClock>,
    scheduler: Option<UpdateScheduler>,
    startup_delay: Duration,
    /// When this run started; a check before it does not postpone the first background check.
    launched_at: SystemTime,
    /// Background check failures in a row.
    quiet_failures: u32,
    /// No check has found an offer or "up to date" in this run yet: the install the user planned
    /// for this start ([`UpdateState::install_on_next_start`]) runs on that first answer.
    at_start: bool,
}

impl Worker {
    fn run(mut self, jobs: Receiver<Job>) {
        self.startup();
        for job in jobs {
            match job {
                Job::Check { ticket, origin } => self.check(ticket, origin),
                Job::Install { ticket, update } => self.install(
                    ticket,
                    InstallPlan {
                        update,
                        trigger: ApplyTrigger::User,
                        unattended: None,
                    },
                ),
                Job::InstallOnNextStart { version } => self.install_on_next_start(version),
                Job::RemindLater { version, delay } => self.remind_later(version, delay),
                Job::Skip { version } => self.skip(version),
                Job::SessionsChanged => self.sessions_changed(),
                Job::Settings { settings, mode } => self.settings_changed(settings, mode),
                Job::Shutdown => break,
            }
        }
        if let Some(scheduler) = self.scheduler.take() {
            scheduler.stop();
        }
        self.save();
        tracing::info!("update service stopped");
    }

    fn startup(&mut self) {
        self.shared.lock().announce();
        self.report_msi_result();

        if !self.settings.enabled {
            if self.clear_intents() {
                tracing::info!("updates are turned off by policy; pending installs cleared");
            }
            self.save();
            return;
        }
        if !self.may_install_unattended(None) && self.clear_intents() {
            tracing::info!(
                kind = ?self.shared.kind,
                running = %self.shared.running,
                "this build cannot install by itself; the install left by the previous run is cleared"
            );
        }
        self.save();
        if self.state.deferred_install || self.state.install_on_next_start.is_some() {
            let ticket = self.shared.lock().claim(Phase::Checking);
            if let Some(ticket) = ticket {
                tracing::info!(
                    deferred = self.state.deferred_install,
                    next_start = ?self.state.install_on_next_start,
                    "checking at start for an install left by the previous run"
                );
                self.check(ticket, CheckOrigin::Startup);
            }
        }
        self.start_schedule();
    }

    /// Reports the outcome of an MSI install an earlier run launched (15-3), once. A record
    /// without a result that is younger than [`MSI_RESULT_GRACE`] is left alone: the app may have
    /// been started while msiexec still runs.
    fn report_msi_result(&self) {
        let path = MsiInstallRecord::path_in(&self.factory.download_dir);
        if let Ok(Some(record)) = MsiInstallRecord::load(&path) {
            let recent = self
                .clock
                .now()
                .duration_since(record.started_at)
                .is_ok_and(|age| age < MSI_RESULT_GRACE);
            if record.to > self.shared.running
                && recent
                && record.installer_status() == MsiExitStatus::Unknown
            {
                tracing::info!(version = %record.to, "the MSI install may still be running; its result is read at a later start");
                return;
            }
        }
        if let Some(result) = MsiInstallRecord::take_result(&path, &self.shared.running) {
            self.shared
                .lock()
                .send(UpdateEvent::MsiInstallResult(result));
        }
    }

    fn start_schedule(&mut self) {
        if let Some(scheduler) = self.scheduler.take() {
            scheduler.stop();
        }
        if !self.settings.enabled || !self.settings.background_checks {
            return;
        }
        let interval = self.settings.interval;
        let launched = self.launched_at;
        let due = Arc::clone(&self.shared);
        let clock = Arc::clone(&self.clock);
        let tick = Arc::clone(&self.shared);
        self.scheduler = Some(UpdateScheduler::start_due(
            self.startup_delay,
            move || {
                UpdateScheduler::until_due_this_run(
                    due.last_check_at(),
                    launched,
                    clock.now(),
                    interval,
                )
            },
            move || tick.scheduled_tick(),
        ));
    }

    fn save(&self) {
        if let Some(store) = &self.store
            && let Err(err) = store.save(&self.state)
        {
            tracing::warn!(error = %err, "could not save the update state");
        }
    }

    /// Clears every install intent; `true` when there was one.
    fn clear_intents(&mut self) -> bool {
        let had = self.state.deferred_install || self.state.install_on_next_start.is_some();
        self.state.deferred_install = false;
        self.state.install_on_next_start = None;
        had
    }

    /// Whether an install may run without the user starting it now: never for a development
    /// build, an install type that needs a person, or a version that failed to start before.
    fn may_install_unattended(&self, version: Option<&Version>) -> bool {
        self.settings.enabled
            && is_release(&self.shared.running)
            && self.shared.kind.supports_automatic_install()
            && version.is_none_or(|version| !self.state.is_failed(version))
    }

    /// What the gate is asked with: a deferral that is still pending carries over to a new gate
    /// (after a restart or a settings change) the way [`InstallTrigger::Startup`] defines it.
    fn gate_trigger(&self) -> InstallTrigger {
        if self.state.deferred_install {
            InstallTrigger::Startup {
                deferred_before_restart: true,
            }
        } else {
            InstallTrigger::Scheduled
        }
    }

    fn info(&self, update: &AvailableUpdate) -> UpdateInfo {
        UpdateInfo {
            version: update.version.clone(),
            running: self.shared.running.clone(),
            download_size: self.factory.download_size(update),
            release_notes: update.release_notes().map(str::to_string),
            release_page: update.release_page.clone(),
            remembered: false,
        }
    }

    fn check(&mut self, ticket: Ticket, origin: CheckOrigin) {
        if ticket.cancelled() {
            return;
        }
        if origin == CheckOrigin::Manual {
            let shared = Arc::clone(&self.shared);
            let mut core = shared.lock();
            if !core.is_current(&ticket) {
                return;
            }
            core.emit(UpdateStatus::Checking);
        }
        let result = self.engine.checker.check_now();
        let now = self.clock.now();

        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        if !core.is_current(&ticket) {
            tracing::debug!("ignoring the result of a cancelled update check");
            return;
        }
        let plan = self.on_check_result(&mut core, origin, result, now);
        match plan {
            Some(plan) => {
                core.set_phase(&ticket, Phase::Installing);
                drop(core);
                self.save();
                self.install(ticket, plan);
            }
            None => {
                core.release(&ticket);
                drop(core);
                self.save();
            }
        }
    }

    /// Records a check result and moves the status; an install to start right away is returned.
    fn on_check_result(
        &mut self,
        core: &mut Core,
        origin: CheckOrigin,
        result: UpdateCheckResult,
        now: SystemTime,
    ) -> Option<InstallPlan> {
        if result == UpdateCheckResult::Disabled {
            core.emit(UpdateStatus::Disabled);
            return None;
        }
        let summary = CheckSummary::of(&result);
        self.state.last_check_at = Some(now);
        self.state.last_result.clone_from(&summary);
        core.last_check = Some(LastCheck {
            at: now,
            result: summary,
        });

        let update = match result {
            UpdateCheckResult::Error(error) => {
                self.on_check_failed(core, origin, error);
                return None;
            }
            UpdateCheckResult::UpToDate { .. } | UpdateCheckResult::NoRelease => {
                self.quiet_failures = 0;
                self.at_start = false;
                core.offered = None;
                if self.clear_intents() {
                    tracing::info!("no newer version is offered any more; pending install cleared");
                }
                core.emit(core.applied.clone().unwrap_or(UpdateStatus::UpToDate));
                return None;
            }
            UpdateCheckResult::Available(update) => Arc::new(*update),
            UpdateCheckResult::Disabled => unreachable!("handled above"),
        };
        self.quiet_failures = 0;
        if let Some(applied) = core.applied.clone() {
            tracing::info!(version = %update.version, "update available; a restart is pending, so it is only recorded");
            core.emit(applied);
            return None;
        }
        self.on_available(core, origin, update, now)
    }

    fn on_check_failed(&mut self, core: &mut Core, origin: CheckOrigin, error: UpdateCheckError) {
        if let Some(applied) = core.applied.clone() {
            core.emit(applied);
            return;
        }
        let failure = UpdateFailure::Check(error);
        let retryable = failure.is_retryable();
        if origin == CheckOrigin::Manual {
            core.emit(UpdateStatus::Failed {
                error: failure,
                retryable,
            });
            return;
        }
        self.quiet_failures += 1;
        if self.quiet_failures >= QUIET_CHECK_FAILURES {
            core.emit(UpdateStatus::Failed {
                error: failure,
                retryable,
            });
        } else {
            tracing::info!(
                failures = self.quiet_failures,
                "background update check failed; not reported yet"
            );
        }
    }

    fn on_available(
        &mut self,
        core: &mut Core,
        origin: CheckOrigin,
        update: Arc<AvailableUpdate>,
        now: SystemTime,
    ) -> Option<InstallPlan> {
        let version = update.version.clone();
        if self
            .state
            .skipped_version
            .take_if(|skipped| version > *skipped)
            .is_some()
        {
            tracing::info!(%version, "a newer version than the skipped one is available");
        }
        if self
            .state
            .install_on_next_start
            .take_if(|planned| *planned != version)
            .is_some()
        {
            tracing::info!(%version, "the version planned for this start is no longer offered");
        }
        self.state
            .remind
            .take_if(|remind| remind.version != version || now >= remind.until);
        core.offered = Some(Arc::clone(&update));
        core.offered_unattended = self.may_install_unattended(Some(&version));
        let info = Box::new(self.info(&update));
        let at_start = std::mem::replace(&mut self.at_start, false);

        // Skipped or postponed: hidden from background checks, and never installed without the
        // user even when a manual check shows it.
        let skipped = self.state.skipped_version.as_ref() == Some(&version);
        let hidden = skipped || self.state.reminds_later(&version, now);
        if hidden {
            self.state.deferred_install = false;
            if origin != CheckOrigin::Manual {
                tracing::info!(%version, skipped, "update available but hidden by the user's choice");
                core.emit(core.idle());
                return None;
            }
        }

        if self.state.install_on_next_start.as_ref() == Some(&version) {
            if !at_start {
                // Planned for the next start; nothing changes before then.
                core.emit(UpdateStatus::Deferred {
                    version,
                    until: DeferredUntil::NextStart,
                });
                return None;
            }
            if !self.may_install_unattended(Some(&version)) {
                tracing::info!(%version, "the install planned for this start is not allowed; cleared");
                self.state.install_on_next_start = None;
                core.emit(UpdateStatus::Available {
                    info,
                    decision: InstallDecision::NotifyOnly,
                });
                return None;
            }
            if self.shared.sessions.any_session_active() {
                tracing::info!(%version, "the install planned for this start waits for sessions to close");
                core.emit(UpdateStatus::Deferred {
                    version,
                    until: DeferredUntil::SessionsClose,
                });
                return None;
            }
            tracing::info!(%version, "installing the update the user planned for this start");
            core.emit(UpdateStatus::Available {
                info,
                decision: InstallDecision::InstallNow,
            });
            return Some(InstallPlan {
                update,
                trigger: ApplyTrigger::Automatic,
                unattended: Some(Unattended::NextStart),
            });
        }

        let decision = if !hidden && self.may_install_unattended(Some(&version)) {
            self.gate.decide(&self.shared.kind, self.gate_trigger())
        } else {
            InstallDecision::NotifyOnly
        };
        self.state.deferred_install = decision == InstallDecision::Deferred;
        tracing::info!(%version, ?decision, ?origin, "update available");
        match decision {
            InstallDecision::Deferred => {
                core.emit(UpdateStatus::Deferred {
                    version,
                    until: DeferredUntil::SessionsClose,
                });
                None
            }
            InstallDecision::InstallNow => {
                core.emit(UpdateStatus::Available { info, decision });
                Some(InstallPlan {
                    update,
                    trigger: ApplyTrigger::Automatic,
                    unattended: Some(Unattended::Gate),
                })
            }
            InstallDecision::NotifyOnly | InstallDecision::OutsideWindow => {
                core.emit(UpdateStatus::Available { info, decision });
                None
            }
        }
    }

    /// Downloads, verifies and applies `plan` under `ticket`, which is released at the end.
    fn install(&mut self, ticket: Ticket, plan: InstallPlan) {
        if ticket.cancelled() {
            return;
        }
        // The gate is the only door to an automatic apply; this only guards against a slip.
        if plan.trigger == ApplyTrigger::Automatic && !self.may_install_unattended(None) {
            let shared = Arc::clone(&self.shared);
            let mut core = shared.lock();
            self.failed(
                &mut core,
                &plan,
                InstallError::NotInstallable(
                    "an automatic install needs an install type that can install itself",
                ),
            );
            core.release(&ticket);
            return;
        }
        let version = plan.update.version.clone();
        let total = self.factory.download_size(&plan.update).unwrap_or(0);
        {
            let shared = Arc::clone(&self.shared);
            let mut core = shared.lock();
            if !core.is_current(&ticket) {
                return;
            }
            tracing::info!(%version, trigger = ?plan.trigger, "installing update");
            core.emit(UpdateStatus::Downloading { done: 0, total });
        }
        let progress = Arc::clone(&self.shared);
        let progress_ticket = ticket.clone();
        let observer = DownloadObserver::new()
            .with_cancel_flag(Arc::clone(&ticket.cancel))
            .on_progress(move |report| {
                let mut core = progress.lock();
                if core.is_current(&progress_ticket) {
                    core.emit(UpdateStatus::Downloading {
                        done: report.done,
                        total: report.total,
                    });
                }
            });
        let prepared = self.engine.installer.prepare_with(&plan.update, &observer);

        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        if !core.is_current(&ticket) {
            tracing::debug!(%version, "ignoring the result of a cancelled update download");
            return;
        }
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                self.failed(&mut core, &plan, error);
                core.release(&ticket);
                drop(core);
                self.save();
                return;
            }
        };
        core.emit(UpdateStatus::Ready);
        if plan.unattended == Some(Unattended::Gate) && !core.auto_mode {
            // The user switched to notify mode during the download.
            tracing::info!(%version, "automatic install stopped: the update mode is now notify");
            self.state.deferred_install = false;
            let info = Box::new(self.info(&plan.update));
            core.emit(UpdateStatus::Available {
                info,
                decision: InstallDecision::NotifyOnly,
            });
            core.release(&ticket);
            drop(core);
            self.save();
            return;
        }
        if plan.unattended.is_some() && self.shared.sessions.any_session_active() {
            // A session opened during the download: wait again (D23).
            tracing::info!(%version, "a session opened during the update download; the install waits");
            if plan.unattended == Some(Unattended::Gate) {
                self.state.deferred_install = true;
            }
            core.emit(UpdateStatus::Deferred {
                version,
                until: DeferredUntil::SessionsClose,
            });
            core.release(&ticket);
            drop(core);
            self.save();
            return;
        }
        core.set_phase(&ticket, Phase::Applying);
        core.emit(UpdateStatus::Applying);
        drop(core);

        let outcome = self.engine.installer.apply(prepared, plan.trigger);

        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        match outcome {
            Ok(ApplyOutcome::RestartToFinish { version, previous }) => {
                self.clear_intents();
                // 15-5: the new version counts its starts against this marker until it reports
                // a healthy start, and offers the rollback after the third failed one.
                if let Some(layout) = SwapLayout::of_target(&self.factory.target) {
                    let health = UpdateHealth::new(layout, &self.factory.download_dir);
                    if let Err(err) =
                        health.record_applied(&self.shared.running, &version, &previous)
                    {
                        tracing::warn!(error = %err, %version, "could not write the update marker; a failing start will not offer a rollback");
                    }
                }
                let status = UpdateStatus::RestartRequired { version };
                core.applied = Some(status.clone());
                core.offered = None;
                core.emit(status);
            }
            Ok(ApplyOutcome::InstallerLaunched {
                version,
                handoff,
                record,
                ..
            }) => {
                self.clear_intents();
                let status = UpdateStatus::InstallerLaunched { version };
                core.handoff = Some(InstallerHandoff {
                    record: *record,
                    handoff,
                });
                core.applied = Some(status.clone());
                core.offered = None;
                core.emit(status);
            }
            Ok(ApplyOutcome::ManualInstall { version, package }) => {
                self.clear_intents();
                core.emit(UpdateStatus::ManualInstall { version, package });
            }
            Err(error) => self.failed(&mut core, &plan, error),
        }
        core.release(&ticket);
        drop(core);
        self.save();
    }

    /// An install failed: report it; an unattended intent that cannot succeed by retrying is
    /// dropped.
    fn failed(&mut self, core: &mut Core, plan: &InstallPlan, error: InstallError) {
        let failure = UpdateFailure::Install(error);
        let retryable = failure.is_retryable();
        match plan.unattended {
            Some(Unattended::Gate) => self.state.deferred_install = false,
            Some(Unattended::NextStart) if !retryable => self.state.install_on_next_start = None,
            _ => {}
        }
        core.emit(UpdateStatus::Failed {
            error: failure,
            retryable,
        });
    }

    fn install_on_next_start(&mut self, version: Version) {
        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        if core.offered.as_ref().map(|update| &update.version) != Some(&version) {
            return;
        }
        if !self.may_install_unattended(Some(&version)) {
            tracing::info!(%version, "this version is not installed automatically; not planned for the next start");
            return;
        }
        tracing::info!(%version, "the update installs at the next start");
        self.state.install_on_next_start = Some(version.clone());
        self.state.deferred_install = false;
        core.emit(UpdateStatus::Deferred {
            version,
            until: DeferredUntil::NextStart,
        });
        drop(core);
        self.save();
    }

    fn remind_later(&mut self, version: Version, delay: Duration) {
        let delay = delay.min(MAX_REMIND_DELAY);
        let until = self.clock.now() + delay;
        tracing::info!(%version, ?delay, "update postponed by the user");
        self.forget_intents_for(&version);
        self.state.remind = Some(Reminder { version, until });
        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        let idle = core.idle();
        core.emit(idle);
        drop(core);
        self.save();
    }

    fn skip(&mut self, version: Version) {
        tracing::info!(%version, "update version skipped by the user");
        self.forget_intents_for(&version);
        self.state
            .remind
            .take_if(|remind| remind.version == version);
        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        if core.offered.as_ref().map(|update| &update.version) == Some(&version) {
            let idle = core.idle();
            core.emit(idle);
        }
        self.state.skipped_version = Some(version);
        drop(core);
        self.save();
    }

    /// The user said "not now" to `version`: no install of it waits any more.
    fn forget_intents_for(&mut self, version: &Version) {
        self.state.deferred_install = false;
        self.state
            .install_on_next_start
            .take_if(|planned| planned == version);
    }

    fn sessions_changed(&mut self) {
        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        let UpdateStatus::Deferred {
            until: DeferredUntil::SessionsClose,
            ..
        } = core.status
        else {
            return;
        };
        let Some(update) = core.offered.clone() else {
            return;
        };
        if core.refusal().is_some() || self.shared.sessions.any_session_active() {
            return;
        }
        let unattended = if self.state.install_on_next_start.as_ref() == Some(&update.version) {
            Unattended::NextStart
        } else if self.state.deferred_install {
            let decision = self.gate.decide(&self.shared.kind, self.gate_trigger());
            tracing::info!(version = %update.version, ?decision, "sessions closed; asked again");
            if decision != InstallDecision::InstallNow {
                self.state.deferred_install = decision == InstallDecision::Deferred;
                if decision != InstallDecision::Deferred {
                    let info = Box::new(self.info(&update));
                    core.emit(UpdateStatus::Available { info, decision });
                }
                drop(core);
                self.save();
                return;
            }
            Unattended::Gate
        } else {
            return;
        };
        let Some(ticket) = core.claim(Phase::Installing) else {
            return;
        };
        drop(core);
        self.install(
            ticket,
            InstallPlan {
                update,
                trigger: ApplyTrigger::Automatic,
                unattended: Some(unattended),
            },
        );
    }

    fn settings_changed(&mut self, settings: UpdateSettings, mode: UpdateMode) {
        tracing::info!(
            enabled = settings.enabled,
            background_checks = settings.background_checks,
            interval = ?settings.interval,
            ?mode,
            "update settings changed"
        );
        self.engine = self.factory.build(&settings);
        let sessions = Arc::clone(&self.shared.sessions);
        self.gate = new_gate(&mode, &self.clock, &sessions);
        if mode == UpdateMode::Notify {
            self.state.deferred_install = false;
        }
        self.settings = settings;
        {
            let shared = Arc::clone(&self.shared);
            let mut core = shared.lock();
            if !self.settings.enabled {
                if self.clear_intents() {
                    tracing::info!("updates are turned off by policy; pending installs cleared");
                }
                core.offered = None;
                core.emit(UpdateStatus::Disabled);
            } else if core.status == UpdateStatus::Disabled {
                let idle = core.idle();
                core.emit(idle);
            }
        }
        self.save();
        self.start_schedule();
    }
}

#[cfg(test)]
mod tests;
