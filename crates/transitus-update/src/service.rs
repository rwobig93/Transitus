//! The update lifecycle in one place, independent of any GUI: [`UpdateService`].
//!
//! The app starts one service and from then on only renders [`UpdateStatus`]es and forwards the
//! user's actions as commands. The service composes the engine - [`UpdateChecker`],
//! [`UpdateInstaller`], [`AutoInstallGate`] and the [`UpdateScheduler`] - and keeps
//! [`UpdateState`] in `{data}/updates/state.toml`. The version that last started is kept in
//! `{data}/updates/installed.toml`, and the first start of a newer one reports
//! [`UpdateEvent::VersionChanged`], also with updates turned off.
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
//!   development builds, versions that failed to start before and versions the user skipped
//!   or postponed; the gate already refuses install types that need a person.
//! - A user install with sessions open asks first ([`CommandOutcome::NeedsConfirmation`]);
//!   declining keeps it for the next start ([`UpdateService::install_on_next_start`]), which then
//!   installs whatever the update mode says, but only for install types that can install
//!   themselves.
//! - Once an update is applied the status stays [`UpdateStatus::RestartRequired`] (or
//!   [`UpdateStatus::InstallerLaunched`]); later checks only record their result.

mod activity;
mod clock;
mod core;
mod types;
mod worker;

use std::fmt;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use semver::Version;
use transitus_core::settings::UpdateMode;

pub use self::activity::{Activity, ActivityChange, ActivitySnapshot, LinkState, SessionProtocol};
pub use self::clock::{ServiceClock, SystemServiceClock};
use self::core::{CheckOrigin, Core, Job, Phase, Shared};
pub use self::types::{
    CommandOutcome, DeferredUntil, InstallerHandoff, LastCheck, Refusal, UpdateEvent,
    UpdateFailure, UpdateInfo, UpdateServiceConfig, UpdateStatus,
};
#[cfg(test)]
use self::worker::TestEngine;
use self::worker::{EngineFactory, Worker, is_release, new_gate};
use crate::check::UpdateSettings;
use crate::install::{InstallError, InstallKind};
use crate::installed::PreviousStart;
use crate::schedule::InstallDecision;
use crate::schedule::SessionActivity;
use crate::state::UpdateStateStore;

/// The first background check waits at least this long after start, and so does the next try of
/// a scheduled check that could not run.
pub const STARTUP_CHECK_DELAY: Duration = Duration::from_secs(10);
/// The longest "remind me later".
pub const MAX_REMIND_DELAY: Duration = Duration::from_secs(30 * 24 * 3600);
/// Background check failures in a row before the status reports one (earlier ones stay quiet).
pub const QUIET_CHECK_FAILURES: u32 = 3;
/// An MSI install record without a result yet is left for a later start while it is younger
/// than this: msiexec may still be running (the relaunch helper waits as long).
const MSI_RESULT_GRACE: Duration = Duration::from_secs(20 * 60);
/// How long [`UpdateService::shutdown`] waits for the worker before returning anyway.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// The update lifecycle as a state machine on its own threads; see the module docs.
pub struct UpdateService {
    shared: Arc<Shared>,
}

impl UpdateService {
    /// Starts the service: loads the state, reports the result of an MSI install launched by the
    /// previous run, resumes an install deferred or postponed by it, and starts the background
    /// schedule. `observer` receives every [`UpdateEvent`] in order on a thread of its own,
    /// starting with the current status.
    #[expect(
        clippy::expect_used,
        reason = "a failed thread spawn means the OS is out of resources and the service cannot run"
    )]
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
        // Read before anything is saved: both say what ran here before this version.
        let previous = PreviousStart {
            written_by: state.written_by.clone(),
            state_existed: UpdateStateStore::path_in(&config.download_dir).exists(),
        };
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
            previous,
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

#[cfg(test)]
mod tests;
