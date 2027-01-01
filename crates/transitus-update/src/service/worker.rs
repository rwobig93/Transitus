use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use std::time::{Duration, SystemTime};

use semver::Version;
use transitus_core::settings::UpdateMode;

use super::clock::{GateClock, ServiceClock};
use super::core::{CheckOrigin, Core, InstallPlan, Job, Phase, Shared, Ticket, Unattended};
use super::types::{
    DeferredUntil, InstallerHandoff, LastCheck, UpdateEvent, UpdateFailure, UpdateInfo,
    UpdateStatus,
};
use super::{MAX_REMIND_DELAY, MSI_RESULT_GRACE, QUIET_CHECK_FAILURES};
use crate::check::{
    AvailableUpdate, DownloadObserver, UpdateCheckError, UpdateCheckResult, UpdateChecker,
    UpdateSettings,
};
use crate::health::{SwapLayout, UpdateHealth};
use crate::install::{
    ApplyOutcome, ApplyTrigger, InstallError, InstallPlatform, InstallTarget, MsiExitStatus,
    MsiInstallRecord, MsiInstallResult, PreparedUpdate, UpdateInstaller,
};
use crate::installed::{PreviousStart, VersionHistory};
use crate::proxy::ProxyAuthSource;
use crate::schedule::{
    AutoInstallGate, InstallDecision, InstallTrigger, SessionActivity, UpdateScheduler,
};
use crate::state::{CheckSummary, Reminder, UpdateState, UpdateStateStore};

/// What the tests swap in: the mock release server, throwaway keys and the OS the install is
/// detected for.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct TestEngine {
    pub source: crate::check::ReleaseSource,
    pub keys: crate::verify::TrustedKeys,
    pub os: &'static str,
}

/// Builds the checker and installer for the current settings.
pub(super) struct EngineFactory {
    pub(super) running: Version,
    pub(super) download_dir: PathBuf,
    pub(super) platform: Arc<dyn InstallPlatform>,
    pub(super) target: InstallTarget,
    pub(super) proxy_auth: Option<Arc<dyn ProxyAuthSource>>,
    #[cfg(test)]
    pub(super) test: Option<TestEngine>,
}

pub(super) struct Engine {
    checker: Arc<UpdateChecker>,
    installer: UpdateInstaller,
}

impl EngineFactory {
    pub(super) fn build(&self, settings: &UpdateSettings) -> Engine {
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
    pub(super) fn download_size(&self, update: &AvailableUpdate) -> Option<u64> {
        let kind = self.target.kind().asset_kind()?;
        update
            .manifest
            .select_asset(kind, self.target.os(), self.target.arch())
            .map(|asset| asset.size())
    }
}

pub(super) fn new_gate(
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
pub(super) fn is_release(version: &Version) -> bool {
    version.pre.is_empty()
}

pub(super) struct Worker {
    pub(super) shared: Arc<Shared>,
    pub(super) store: Option<UpdateStateStore>,
    pub(super) state: UpdateState,
    /// What the start before this one left behind.
    pub(super) previous: PreviousStart,
    pub(super) settings: UpdateSettings,
    pub(super) factory: EngineFactory,
    pub(super) engine: Engine,
    pub(super) gate: AutoInstallGate,
    pub(super) clock: Arc<dyn ServiceClock>,
    pub(super) scheduler: Option<UpdateScheduler>,
    pub(super) startup_delay: Duration,
    /// When this run started; a check before it does not postpone the first background check.
    pub(super) launched_at: SystemTime,
    /// Background check failures in a row.
    pub(super) quiet_failures: u32,
    /// No check has found an offer or "up to date" in this run yet: the install the user planned
    /// for this start ([`UpdateState::install_on_next_start`]) runs on that first answer.
    pub(super) at_start: bool,
}

impl Worker {
    pub(super) fn run(mut self, jobs: Receiver<Job>) {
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
        let msi_from = self.report_msi_result();
        self.record_version(msi_from);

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

    /// Reports the outcome of an MSI install an earlier run launched, once. A record
    /// without a result that is younger than [`MSI_RESULT_GRACE`] is left alone: the app may have
    /// been started while msiexec still runs. Returns the version the install started from when it
    /// succeeded.
    fn report_msi_result(&self) -> Option<Version> {
        let path = MsiInstallRecord::path_in(&self.factory.download_dir);
        let record = MsiInstallRecord::load(&path).ok().flatten();
        if let Some(record) = &record {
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
                return None;
            }
        }
        let result = MsiInstallRecord::take_result(&path, &self.shared.running)?;
        let from = record
            .filter(|_| matches!(result, MsiInstallResult::Succeeded { .. }))
            .map(|record| record.from);
        self.shared
            .lock()
            .send(UpdateEvent::MsiInstallResult(result));
        from
    }

    /// Records the running version and reports the update that led to it, once.
    fn record_version(&self, msi_from: Option<Version>) {
        let history = VersionHistory::open(&self.factory.download_dir)
            .inspect_err(|err| tracing::warn!(error = %err, "cannot open the version record"))
            .ok();
        let running = &self.shared.running;
        if let Some(from) =
            VersionHistory::record_start(history.as_ref(), running, msi_from, &self.previous)
        {
            self.shared.lock().send(UpdateEvent::VersionChanged {
                from,
                to: running.clone(),
            });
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

    fn save(&mut self) {
        if let Some(store) = &self.store
            && let Err(err) = store.save_merging(&mut self.state)
        {
            tracing::warn!(error = %err, "could not save the update state");
        }
    }

    /// Takes over the versions another process recorded as failed since the state was read.
    fn refresh_failed_versions(&mut self) {
        if let Some(store) = &self.store {
            for version in store.load().failed_versions {
                self.state.add_failed_version(version);
            }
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
            release_notes_markdown: update.release_notes_markdown().map(str::to_string),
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
        self.refresh_failed_versions();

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
        let summary = CheckSummary::of(&result, now);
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
        let Some(prepared) = self.download(&ticket, &plan) else {
            return;
        };

        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        if !core.is_current(&ticket) {
            tracing::debug!(version = %plan.update.version, "ignoring the result of a cancelled update download");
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
        if self.holds_back(&mut core, &plan) {
            core.release(&ticket);
            drop(core);
            self.save();
            return;
        }
        core.set_phase(&ticket, Phase::Applying);
        core.emit(UpdateStatus::Applying);
        drop(core);
        self.hand_off(&ticket, &plan, prepared);
    }

    /// Downloads and verifies the package, reporting progress; `None` when `ticket` is no longer
    /// the running operation.
    fn download(
        &self,
        ticket: &Ticket,
        plan: &InstallPlan,
    ) -> Option<Result<PreparedUpdate, InstallError>> {
        let total = self.factory.download_size(&plan.update).unwrap_or(0);
        {
            let mut core = self.shared.lock();
            if !core.is_current(ticket) {
                return None;
            }
            tracing::info!(version = %plan.update.version, trigger = ?plan.trigger, "installing update");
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
        Some(self.engine.installer.prepare_with(&plan.update, &observer))
    }

    /// Marks the package ready; `true` when an unattended install must not go on after all (the
    /// user switched to notify mode, or a session opened during the download) and the status
    /// already says what happens instead.
    fn holds_back(&mut self, core: &mut Core, plan: &InstallPlan) -> bool {
        let version = plan.update.version.clone();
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
            return true;
        }
        if plan.unattended.is_some() && self.shared.sessions.any_session_active() {
            // A session opened during the download: wait again.
            tracing::info!(%version, "a session opened during the update download; the install waits");
            if plan.unattended == Some(Unattended::Gate) {
                self.state.deferred_install = true;
            }
            core.emit(UpdateStatus::Deferred {
                version,
                until: DeferredUntil::SessionsClose,
            });
            return true;
        }
        false
    }

    /// Applies the verified package and records how the install ended; the operation is released.
    fn hand_off(&mut self, ticket: &Ticket, plan: &InstallPlan, prepared: PreparedUpdate) {
        let outcome = self.engine.installer.apply(prepared, plan.trigger);

        let shared = Arc::clone(&self.shared);
        let mut core = shared.lock();
        match outcome {
            Ok(ApplyOutcome::RestartToFinish { version, previous }) => {
                self.clear_intents();
                // The new version counts its starts against this marker until it reports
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
                    handoff: *handoff,
                });
                core.applied = Some(status.clone());
                core.offered = None;
                core.emit(status);
            }
            Ok(ApplyOutcome::ManualInstall { version, package }) => {
                self.clear_intents();
                core.emit(UpdateStatus::ManualInstall { version, package });
            }
            Err(error) => self.failed(&mut core, plan, error),
        }
        core.release(ticket);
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
        self.refresh_failed_versions();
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
        if !self.may_install_unattended(Some(&update.version)) {
            tracing::info!(version = %update.version, "the waiting install is no longer allowed; cleared");
            self.forget_intents_for(&update.version);
            core.offered_unattended = false;
            let info = Box::new(self.info(&update));
            core.emit(UpdateStatus::Available {
                info,
                decision: InstallDecision::NotifyOnly,
            });
            drop(core);
            self.save();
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
