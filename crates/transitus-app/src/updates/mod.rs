//! The app side of self-update: starts the [`UpdateService`], feeds it, and acts on its outcomes.
//!
//! The service (`transitus-update`) owns the whole lifecycle - checks, downloads, installs,
//! policy. This module only wires it into the iced app; it renders nothing (the update window and the update settings add
//! the notification, dialogs and settings rows on top of the seams below).
//!
//! # Wiring (the "How to add a feature" pattern of `app.rs`)
//!
//! - `Message::Updates(updates::Message)` is routed to [`Updates::update`].
//! - `App::boot` calls [`Updates::start`] with the effective settings; the returned task delivers
//!   the service's [`UpdateEvent`]s as [`Message::Event`] and fires [`Message::HealthTimer`].
//! - After every message `App::update` calls [`Updates::refresh_activity`] with what is open
//!   ([`OpenWork`]); the last active session ending calls `sessions_changed` on the service.
//! - After a settings message `App::route` calls [`Updates::settings_changed`], which forwards
//!   only a real change of the update settings.
//! - `app::run` calls [`finish_exit`] when the GUI loop ends: it shuts the service down and
//!   carries out a requested restart.
//!
//! # After an update
//!
//! [`UpdateEvent::VersionChanged`], at the first start of a newer version, puts up a notice with
//! the changelog of that version (`installed_notes`) until the user dismisses it. A failed MSI
//! install comes before it, the service status after it.
//!
//! # Outcomes that end the process
//!
//! - `InstallerLaunched` (an MSI is installing): the relaunch helper is started
//!   (`relaunch::after_installer`, which relaunches Transitus unelevated once msiexec exits),
//!   the package handoff is kept alive until the process ends, and every window is closed. The
//!   existing main-window close path then tears the sessions down and exits.
//! - `RestartRequired` and [`Message::RestartNow`] (the "Restart now"): every window is closed
//!   and, once the loop is over, [`finish_exit`] starts the new version
//!   (`relaunch::restart_into_new`, never elevated). The message is ignored unless the service
//!   really is in `RestartRequired`.
//!
//! # Seams for the other items
//!
//! - UI, done: `view.rs` turns the status into the status line indicator, `dialog.rs` is
//!   the content of the update window (details, confirmations, progress, errors, restart) whose
//!   buttons are the user-action [`Message`] variants; `App::view` draws
//!   [`Updates::status_line`] and, in the `WindowRole::Update` window, [`Updates::window_view`].
//!   The app opens that window on [`Message::Open`] while [`Updates::window_open`] says so and
//!   closes it when it turns false; the window is not modal. The one-time
//!   [`Updates::take_msi_result`] notice is shown and dismissed there, and "Restart now" sends
//!   [`Message::RestartNow`].
//! - settings: `Check now`, the running version, install kind, last check and the version
//!   on offer (shown with Update now, which sends [`Message::Open`]) come from
//!   [`Updates::control`]; a saved setting reaches the service through the `Message::Settings`
//!   route arm, which already calls [`Updates::settings_changed`].
//! - e2e hooks: the headless entry point uses [`UpdateControl`] and `UpdateService`
//!   directly, without iced.
//!
//! # Security
//!
//! Policy is enforced in the service (`UpdateSettings.enabled`, `LockedFields`), never by hiding
//! UI. The app never builds its own installer path around the service.

mod activity;
pub mod check_cli;
mod control;
mod dialog;
mod exit;
#[cfg(feature = "e2e-update-hooks")]
pub mod headless;
mod proxy_auth;
mod view;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::advanced::widget::Id;
use iced::{Task, window};
use semver::Version;
use tokio::sync::mpsc;
use transitus_core::paths::AppPaths;
use transitus_core::settings::{EffectiveSettings, LockedFields, UpdateMode};
use transitus_update::install::MsiInstallResult;
use transitus_update::{
    Activity, ActivitySnapshot, CommandOutcome, InstallerHandoff, ProxyAuthSource, UpdateEvent,
    UpdateService, UpdateServiceConfig, UpdateSettings, UpdateStatus, health, relaunch,
};

pub use activity::OpenWork;
pub use control::UpdateControl;
use dialog::{Notes, UpdateUi};
pub use exit::{ExitSlot, finish_exit};
#[cfg(test)]
pub use view::INDICATOR_ID;
pub use view::{GlowPulse, Offer};

use crate::dialogs::ScrollKey;
use crate::session_lock::VaultSlot;
use crate::window_modes::WindowModes;

/// The Markdown changelog of this version as `build.rs` embedded it, empty in a build without.
const RELEASE_NOTES: &str = include_str!(concat!(env!("OUT_DIR"), "/release-notes.app.md"));

/// How long the main window must have been up before the start counts as healthy.
const HEALTHY_AFTER: Duration = Duration::from_secs(30);

/// The least time between two manual update checks, counted from the start of the previous one.
pub const CHECK_COOLDOWN: Duration = Duration::from_secs(30);

/// What became of a manual check request ([`Updates::request_check`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckRequest {
    /// The service took the check.
    Started,
    /// The previous manual check began less than [`CHECK_COOLDOWN`] ago; nothing was sent.
    Cooldown,
    /// The service answered something other than Accepted (busy, refused by policy).
    Declined(CommandOutcome),
    /// There is no update service in this process.
    Unavailable,
}

/// Every event the update wiring reacts to. See the module docs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// The service reported something (delivered in order, starting with its current status).
    Event(UpdateEvent),
    /// The app has been up for [`HEALTHY_AFTER`]: confirm a freshly updated version started well.
    HealthTimer,
    /// The user chose "Restart now" after an update that takes effect on restart.
    RestartNow,

    /// The status line indicator or Settings' Update now was pressed: open the update window.
    Open,
    /// Answer of `FocusRestore::capture` when the window opened.
    Remembered(Id),
    /// Close the window (Close, Later, Escape).
    Close,
    /// Leave a confirmation for the details (Cancel, Escape).
    Back,
    /// Install now, Download now, Resume: ask the service to install.
    Install,
    /// The confirmation's primary button: close sessions or Transitus and install.
    Proceed,
    /// Install when Transitus next starts instead of closing sessions now.
    InstallNextStart,
    RemindTomorrow,
    Skip,
    CancelDownload,
    /// Try the failed check or install again.
    Retry,
    /// Check again for an update remembered from the previous run, so it can be installed.
    CheckNow,
    ReleasePage,
    /// A link button in the formatted release notes.
    NotesLink(String),
    /// PageUp, PageDown, Home or End in the update window.
    NotesScroll(ScrollKey),
    OpenLogFolder,
    /// Copy the `sudo apt install` command of a downloaded deb.
    CopyCommand,
    /// Dismiss the one-time installer result.
    DismissNotice,
    /// A right click on the status pill: hides it until the update state changes.
    DismissPill,
}

impl From<UpdateEvent> for Message {
    fn from(event: UpdateEvent) -> Self {
        Self::Event(event)
    }
}

/// Confirms a healthy start to the relaunch helper once, however often the timer message arrives.
struct HealthGate {
    mark: Box<dyn FnMut() -> bool>,
    done: bool,
}

impl HealthGate {
    fn new(mark: impl FnMut() -> bool + 'static) -> Self {
        Self {
            mark: Box::new(mark),
            done: false,
        }
    }

    fn mark_once(&mut self) {
        if !std::mem::replace(&mut self.done, true) {
            (self.mark)();
        }
    }
}

/// The update that led to this start.
struct Updated {
    /// `None` when nothing tells which version ran before.
    from: Option<Version>,
    to: Version,
    /// The changelog of `to`.
    notes: Option<Notes>,
}

/// What a dismissed status pill was about: the kind of state and its text. A download's progress
/// is left out so it does not bring the pill back at every percent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PillKey {
    state: std::mem::Discriminant<UpdateStatus>,
    text: Option<String>,
}

/// The update state of the app. See the module docs.
pub struct Updates {
    /// `None` until [`Updates::start`] (and in tests of other modules): every method is then a
    /// no-op.
    control: Option<Arc<dyn UpdateControl>>,
    /// The count of active sessions the service reads, refreshed by [`Updates::refresh_activity`].
    activity: ActivitySnapshot,
    /// The latest status the service reported.
    status: UpdateStatus,
    /// How the MSI install of the previous run failed, until the user dismisses the notice.
    msi_result: Option<MsiInstallResult>,
    /// The update this start follows, until the user dismisses the notice.
    updated: Option<Updated>,
    /// The Markdown changelog of the running version, empty when there is none.
    installed_notes: String,
    /// The state the user dismissed the status pill in; the pill returns when the state changes.
    dismissed: Option<PillKey>,
    /// The settings the service was last given, to forward only changes.
    sent: Option<(UpdateSettings, UpdateMode)>,
    paths: Option<AppPaths>,
    exit: ExitSlot,
    health: HealthGate,
    /// The app is closing for an update; no second exit is started.
    leaving: bool,
    /// What the update dialog remembers.
    ui: UpdateUi,
    /// When the service last took a manual check.
    last_manual_check: Option<Instant>,
}

impl Default for Updates {
    fn default() -> Self {
        Self {
            control: None,
            activity: ActivitySnapshot::new(),
            status: UpdateStatus::Idle { last_check: None },
            msi_result: None,
            updated: None,
            installed_notes: RELEASE_NOTES.to_owned(),
            dismissed: None,
            sent: None,
            paths: None,
            exit: ExitSlot::default(),
            health: HealthGate::new(health::mark_healthy),
            leaving: false,
            ui: UpdateUi::default(),
            last_manual_check: None,
        }
    }
}

impl Updates {
    /// The key of the status pill now, `None` when the status says nothing.
    fn pill_key(&self) -> Option<PillKey> {
        let indicator = view::Indicator::of_status(&self.status)?;
        Some(PillKey {
            state: std::mem::discriminant(&self.status),
            text: (!matches!(self.status, UpdateStatus::Downloading { .. }))
                .then_some(indicator.text),
        })
    }

    /// Starts the service with the effective settings and returns the task that delivers its
    /// events and the healthy-start timer. `vault` supplies a custom proxy's credential, looked
    /// up on each read.
    pub fn start(
        &mut self,
        paths: &AppPaths,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        vault: VaultSlot,
    ) -> Task<Message> {
        let settings = UpdateSettings::from_effective(effective, locked);
        let mode = effective.update_mode.clone();
        tracing::info!(
            enabled = settings.enabled,
            background_checks = settings.background_checks,
            interval_hours = settings.interval.as_secs() / 3600,
            mode = ?mode,
            proxy_source = ?settings.proxy.source(),
            "update checks configured"
        );
        let config = UpdateServiceConfig::new(
            settings.clone(),
            mode.clone(),
            transitus_core::build_info::release_version(),
            download_dir(paths),
        )
        .with_proxy_auth(Some(
            Arc::new(proxy_auth::VaultProxyAuth::new(vault)) as Arc<dyn ProxyAuthSource>
        ));
        let (service, events) = launch(config, self.activity.clone());
        self.attach(service, paths.clone(), ExitSlot::process());
        self.sent = Some((settings, mode));
        Task::batch([
            Task::run(receiver_stream(events), Message::from),
            Task::perform(healthy_wait(), |()| Message::HealthTimer),
        ])
    }

    /// Uses `control` in place of the service and never checks: the screenshot run's fixture.
    #[cfg(feature = "screenshots")]
    pub fn attach_fixture(&mut self, control: Arc<dyn UpdateControl>, paths: &AppPaths) {
        self.attach(control, paths.clone(), ExitSlot::default());
    }

    /// Updates on a fake service that reports `status`, for the tests of other modules.
    #[cfg(test)]
    pub fn faked(status: UpdateStatus, paths: AppPaths) -> Self {
        let mut updates = Self::default();
        let control = Arc::new(tests::FakeControl::reporting(status));
        updates.attach(control, paths, ExitSlot::default());
        updates
    }

    /// Uses `control` as the service; `exit` is where the end of the GUI loop finds it.
    fn attach(&mut self, control: Arc<dyn UpdateControl>, paths: AppPaths, exit: ExitSlot) {
        self.status = control.status();
        self.ui.observe(&self.status);
        exit.attach(Arc::clone(&control));
        self.control = Some(control);
        self.paths = Some(paths);
        self.exit = exit;
    }

    /// Applies a message; returns the task that closes the windows when the update asks the app
    /// to end.
    pub fn update(&mut self, message: Message, windows: &WindowModes) -> Task<Message> {
        match message {
            Message::Event(UpdateEvent::StateChanged(status)) => {
                self.status_changed(status, windows)
            }
            Message::Event(UpdateEvent::MsiInstallResult(result)) => {
                // A success is reported as a version change, for every install type.
                if matches!(result, MsiInstallResult::Failed { .. }) {
                    self.msi_result = Some(result);
                }
                Task::none()
            }
            Message::Event(UpdateEvent::VersionChanged { from, to }) => {
                self.version_changed(from, to)
            }
            Message::HealthTimer => {
                self.health.mark_once();
                Task::none()
            }
            Message::RestartNow => self.restart_now(windows),
            // The update dialog's buttons (`dialog`).
            ui @ (Message::Open
            | Message::Remembered(_)
            | Message::Close
            | Message::Back
            | Message::Install
            | Message::Proceed
            | Message::InstallNextStart
            | Message::RemindTomorrow
            | Message::Skip
            | Message::CancelDownload
            | Message::Retry
            | Message::CheckNow
            | Message::ReleasePage
            | Message::NotesLink(_)
            | Message::NotesScroll(_)
            | Message::OpenLogFolder
            | Message::CopyCommand
            | Message::DismissNotice
            | Message::DismissPill) => self.ui_update(ui),
        }
    }

    /// The service, for commands (`install`, `check_now`, `cancel`, ...) and queries (install
    /// type, last check). `None` before [`Updates::start`].
    pub fn control(&self) -> Option<&dyn UpdateControl> {
        self.control.as_deref()
    }

    /// The latest status the service reported.
    #[cfg(test)]
    pub fn status(&self) -> &UpdateStatus {
        &self.status
    }

    /// Whether the last check found nothing newer.
    pub fn is_up_to_date(&self) -> bool {
        matches!(self.status, UpdateStatus::UpToDate)
    }

    /// Whether a manual check at `now` would be turned away for coming too soon after the last.
    pub fn is_cooling_down(&self, now: Instant) -> bool {
        self.last_manual_check
            .is_some_and(|started| now.saturating_duration_since(started) < CHECK_COOLDOWN)
    }

    /// A manual check from Settings or the title bar. The cooldown starts when the service takes
    /// the check, so a busy or refusing service does not hold off the next try.
    pub fn request_check(&mut self, now: Instant) -> CheckRequest {
        if self.is_cooling_down(now) {
            return CheckRequest::Cooldown;
        }
        let Some(control) = &self.control else {
            return CheckRequest::Unavailable;
        };
        match control.check_now() {
            CommandOutcome::Accepted => {
                self.last_manual_check = Some(now);
                CheckRequest::Started
            }
            other => CheckRequest::Declined(other),
        }
    }

    /// The update that waits for the user, when there is one.
    pub fn offer(&self) -> Option<Offer> {
        Offer::of_status(&self.status)
    }

    /// Uses `notes` as the changelog of the running version, for a capture of the notice.
    #[cfg(feature = "screenshots")]
    pub fn set_installed_notes(&mut self, notes: &str) {
        self.installed_notes = notes.to_owned();
    }

    /// How the MSI install started by the previous run failed; handed out once.
    pub fn take_msi_result(&mut self) -> Option<MsiInstallResult> {
        self.msi_result.take()
    }

    /// Recounts what is open (`open` is only called when there is a service) and tells the
    /// service when the last active session just ended.
    pub fn refresh_activity(&mut self, open: impl FnOnce() -> Vec<Activity>) {
        let Some(control) = &self.control else {
            return;
        };
        if self.activity.refresh(open()).became_idle() {
            control.sessions_changed();
        }
    }

    /// New effective settings: forwarded to the service when the update settings changed.
    pub fn settings_changed(&mut self, effective: &EffectiveSettings, locked: &LockedFields) {
        let Some(control) = &self.control else {
            return;
        };
        let next = (
            UpdateSettings::from_effective(effective, locked),
            effective.update_mode.clone(),
        );
        if self.sent.as_ref() == Some(&next) {
            return;
        }
        control.settings_changed(next.0.clone(), next.1.clone());
        self.sent = Some(next);
    }

    fn status_changed(&mut self, status: UpdateStatus, windows: &WindowModes) -> Task<Message> {
        let launched = matches!(status, UpdateStatus::InstallerLaunched { .. });
        let focus = self.focus_target();
        self.status = status;
        if self.pill_key() != self.dismissed {
            self.dismissed = None;
        }
        let ui = self.ui_status_changed(focus);
        if launched {
            Task::batch([ui, self.leave_for_installer(windows)])
        } else {
            ui
        }
    }

    /// msiexec is installing: start the helper that relaunches Transitus afterwards, keep the
    /// package open until the process ends and close every window.
    fn leave_for_installer(&mut self, windows: &WindowModes) -> Task<Message> {
        if std::mem::replace(&mut self.leaving, true) {
            return Task::none();
        }
        let handoff = self
            .control
            .as_ref()
            .and_then(|control| control.take_installer_handoff());
        match (handoff, &self.paths) {
            (Some(InstallerHandoff { record, handoff }), Some(paths)) => {
                let handoff = match relaunch::after_installer(&record, &download_dir(paths)) {
                    Ok(helper) => {
                        tracing::info!(?helper, "Transitus relaunches after the installer");
                        handoff.with_helper(helper)
                    }
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            "Transitus will not start again by itself after the installer"
                        );
                        handoff
                    }
                };
                self.exit.keep_installer(handoff);
            }
            _ => tracing::warn!("the installer started but its handoff is gone; closing anyway"),
        }
        tracing::info!("closing Transitus for the installer");
        close_all(windows)
    }

    /// "Restart now": close the windows; [`finish_exit`] starts the new version afterwards.
    fn restart_now(&mut self, windows: &WindowModes) -> Task<Message> {
        if self.leaving || !matches!(self.status, UpdateStatus::RestartRequired { .. }) {
            tracing::debug!("restart ignored: no update is waiting for one");
            return Task::none();
        }
        let Some(paths) = self.paths.clone() else {
            return Task::none();
        };
        self.leaving = true;
        self.exit.request_restart(paths);
        tracing::info!("closing Transitus to restart into the update");
        close_all(windows)
    }
}

/// Completes [`HEALTHY_AFTER`] after it is first polled (an `async fn` creates nothing until then,
/// so building the task needs no runtime).
async fn healthy_wait() {
    tokio::time::sleep(HEALTHY_AFTER).await;
}

/// `{data}/updates`: downloads, the state file and the MSI install record.
fn download_dir(paths: &AppPaths) -> PathBuf {
    paths.data_dir().join("updates")
}

/// Closes every window; closing the main one ends the app through its normal path.
fn close_all(windows: &WindowModes) -> Task<Message> {
    Task::batch(windows.registry().ids().map(window::close))
}

/// Starts the service; its events arrive on the returned receiver, in order.
fn launch(
    config: UpdateServiceConfig,
    activity: ActivitySnapshot,
) -> (Arc<UpdateService>, mpsc::UnboundedReceiver<UpdateEvent>) {
    let (events, receiver) = mpsc::unbounded_channel();
    let service = UpdateService::start(config, activity, move |event| {
        let _ = events.send(event);
    });
    (Arc::new(service), receiver)
}

/// A tokio receiver as a stream (iced tasks run streams).
fn receiver_stream(
    rx: mpsc::UnboundedReceiver<UpdateEvent>,
) -> impl iced::futures::Stream<Item = UpdateEvent> + Send + 'static {
    iced::futures::stream::unfold(rx, |mut rx| async move {
        let event = rx.recv().await?;
        Some((event, rx))
    })
}

#[cfg(test)]
mod tests;
