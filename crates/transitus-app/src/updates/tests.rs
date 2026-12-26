//! Tests of the update wiring against a recording fake of the service: event handling, session
//! activity, settings forwarding, the exit and restart decisions and the healthy-start mark.
//! Nothing here touches the network.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use semver::Version;
use transitus_core::settings::{TimeWindow, WindowMode};
use transitus_update::install::{MsiExitStatus, MsiInstallResult};
use transitus_update::{
    CommandOutcome, InstallKind, InstallerHandoff, LastCheck, LinkState, SessionProtocol,
};

use super::*;
use crate::session::test_support::policy;

/// Records what the app asks of the service.
#[derive(Default)]
pub(super) struct FakeControl {
    status: Mutex<Option<UpdateStatus>>,
    sessions_changed: AtomicUsize,
    shutdowns: AtomicUsize,
    handoff_requests: AtomicUsize,
    settings: Mutex<Vec<(UpdateSettings, UpdateMode)>>,
    checks: AtomicUsize,
    /// What `check_now` answers; Accepted when `None`.
    check_answer: Mutex<Option<CommandOutcome>>,
}

impl FakeControl {
    /// A fake whose `status` is `status`.
    pub(super) fn reporting(status: UpdateStatus) -> Self {
        Self {
            status: Mutex::new(Some(status)),
            ..Self::default()
        }
    }

    pub(super) fn shutdowns(&self) -> usize {
        self.shutdowns.load(Ordering::SeqCst)
    }

    fn sessions_changed_calls(&self) -> usize {
        self.sessions_changed.load(Ordering::SeqCst)
    }

    fn handoff_requests(&self) -> usize {
        self.handoff_requests.load(Ordering::SeqCst)
    }

    fn settings_calls(&self) -> Vec<(UpdateSettings, UpdateMode)> {
        self.settings.lock().expect("lock").clone()
    }
}

impl UpdateControl for FakeControl {
    fn status(&self) -> UpdateStatus {
        self.status
            .lock()
            .expect("lock")
            .clone()
            .unwrap_or(UpdateStatus::Idle { last_check: None })
    }

    fn install_kind(&self) -> InstallKind {
        InstallKind::Unknown
    }

    fn running_version(&self) -> Version {
        Version::new(1, 0, 0)
    }

    fn last_check(&self) -> Option<LastCheck> {
        None
    }

    fn check_now(&self) -> CommandOutcome {
        self.checks.fetch_add(1, Ordering::SeqCst);
        self.check_answer
            .lock()
            .expect("lock")
            .clone()
            .unwrap_or(CommandOutcome::Accepted)
    }

    fn install(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn confirm_install(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn install_on_next_start(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn cancel(&self) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn remind_later(&self, _delay: Duration) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn skip_version(&self, _version: &Version) -> CommandOutcome {
        CommandOutcome::Accepted
    }

    fn sessions_changed(&self) -> CommandOutcome {
        self.sessions_changed.fetch_add(1, Ordering::SeqCst);
        CommandOutcome::Accepted
    }

    fn settings_changed(&self, settings: UpdateSettings, mode: UpdateMode) -> CommandOutcome {
        self.settings.lock().expect("lock").push((settings, mode));
        CommandOutcome::Accepted
    }

    fn take_installer_handoff(&self) -> Option<InstallerHandoff> {
        self.handoff_requests.fetch_add(1, Ordering::SeqCst);
        None
    }

    fn shutdown(&self) {
        self.shutdowns.fetch_add(1, Ordering::SeqCst);
    }
}

/// Portable paths under `dir`, so nothing outside it is touched.
fn paths(dir: &tempfile::TempDir) -> AppPaths {
    crate::test_support::PortableDir::paths_in(dir.path())
}

/// An `Updates` attached to a fake service and a private exit slot.
struct Rig {
    updates: Updates,
    control: Arc<FakeControl>,
    exit: ExitSlot,
    windows: WindowModes,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = Arc::new(FakeControl::default());
        let exit = ExitSlot::default();
        let mut updates = Updates::default();
        updates.attach(control.clone(), paths(&dir), exit.clone());
        let (windows, _open) = WindowModes::new(WindowMode::Central, policy());
        Self {
            updates,
            control,
            exit,
            windows,
            _dir: dir,
        }
    }

    fn event(&mut self, status: UpdateStatus) -> Task<Message> {
        self.updates.update(
            Message::Event(UpdateEvent::StateChanged(status)),
            &self.windows,
        )
    }

    fn message(&mut self, message: Message) -> Task<Message> {
        self.updates.update(message, &self.windows)
    }
}

fn restart_required() -> UpdateStatus {
    UpdateStatus::RestartRequired {
        version: Version::new(1, 1, 0),
    }
}

fn installer_launched() -> UpdateStatus {
    UpdateStatus::InstallerLaunched {
        version: Version::new(1, 1, 0),
    }
}

fn session(link: LinkState) -> Activity {
    Activity::Session {
        protocol: SessionProtocol::Ssh,
        link,
    }
}

#[test]
fn a_manual_check_is_turned_away_for_thirty_seconds_after_the_service_took_one() {
    let mut rig = Rig::new();
    let start = Instant::now();
    assert!(!rig.updates.is_cooling_down(start));

    assert_eq!(rig.updates.request_check(start), CheckRequest::Started);
    assert!(rig.updates.is_cooling_down(start));
    let inside = start + CHECK_COOLDOWN - Duration::from_millis(1);
    assert_eq!(rig.updates.request_check(inside), CheckRequest::Cooldown);
    assert_eq!(rig.control.checks.load(Ordering::SeqCst), 1, "nothing sent");

    let after = start + CHECK_COOLDOWN;
    assert!(!rig.updates.is_cooling_down(after));
    assert_eq!(rig.updates.request_check(after), CheckRequest::Started);
    assert_eq!(rig.control.checks.load(Ordering::SeqCst), 2);
    assert_eq!(
        rig.updates.request_check(after + Duration::from_secs(1)),
        CheckRequest::Cooldown,
        "counted from the start of the latest check"
    );
}

#[test]
fn a_busy_or_refusing_service_does_not_start_the_cooldown() {
    let mut rig = Rig::new();
    let now = Instant::now();
    *rig.control.check_answer.lock().expect("lock") = Some(CommandOutcome::Busy);
    assert_eq!(
        rig.updates.request_check(now),
        CheckRequest::Declined(CommandOutcome::Busy)
    );
    assert!(!rig.updates.is_cooling_down(now));

    *rig.control.check_answer.lock().expect("lock") = None;
    assert_eq!(rig.updates.request_check(now), CheckRequest::Started);
    assert!(rig.updates.is_cooling_down(now));
}

#[test]
fn without_a_service_a_check_request_is_unavailable() {
    let mut updates = Updates::default();
    let now = Instant::now();
    assert_eq!(updates.request_check(now), CheckRequest::Unavailable);
    assert!(!updates.is_cooling_down(now));
}

#[test]
fn only_the_up_to_date_status_reports_up_to_date() {
    let mut rig = Rig::new();
    assert!(!rig.updates.is_up_to_date());
    let _ = rig.event(UpdateStatus::UpToDate);
    assert!(rig.updates.is_up_to_date());
    let _ = rig.event(UpdateStatus::Checking);
    assert!(!rig.updates.is_up_to_date());
}

#[test]
fn a_service_event_becomes_a_message_and_the_status_follows_it() {
    let message = Message::from(UpdateEvent::StateChanged(UpdateStatus::Checking));
    assert!(matches!(
        message,
        Message::Event(UpdateEvent::StateChanged(UpdateStatus::Checking))
    ));

    let mut rig = Rig::new();
    assert_eq!(
        rig.updates.status(),
        &UpdateStatus::Idle { last_check: None }
    );
    let _ = rig.message(message);
    assert_eq!(rig.updates.status(), &UpdateStatus::Checking);

    let downloading = UpdateStatus::Downloading { done: 5, total: 10 };
    let _ = rig.event(downloading.clone());
    assert_eq!(rig.updates.status(), &downloading);
}

#[test]
fn the_status_the_service_has_when_attached_is_the_first_one_shown() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control = Arc::new(FakeControl::default());
    *control.status.lock().expect("lock") = Some(UpdateStatus::Disabled);
    let mut updates = Updates::default();

    updates.attach(control, paths(&dir), ExitSlot::default());

    assert_eq!(updates.status(), &UpdateStatus::Disabled);
}

#[test]
fn the_install_result_of_the_previous_run_is_kept_until_it_is_taken_once() {
    let mut rig = Rig::new();
    let result = MsiInstallResult::Failed {
        version: Version::new(1, 1, 0),
        status: MsiExitStatus::Failure,
        log: PathBuf::from("install.log"),
    };

    let task = rig.message(Message::Event(UpdateEvent::MsiInstallResult(
        result.clone(),
    )));

    assert_eq!(task.units(), 0);
    assert_eq!(rig.updates.take_msi_result(), Some(result));
    assert_eq!(rig.updates.take_msi_result(), None);
}

#[test]
fn the_service_hears_about_the_last_active_session_ending_and_only_then() {
    let mut rig = Rig::new();

    rig.updates.refresh_activity(|| {
        vec![
            session(LinkState::Connected),
            session(LinkState::Connecting),
        ]
    });
    assert_eq!(rig.control.sessions_changed_calls(), 0, "sessions opened");

    rig.updates
        .refresh_activity(|| vec![session(LinkState::Connected)]);
    assert_eq!(rig.control.sessions_changed_calls(), 0, "one is still open");

    // A disconnected tab and an idle tab are not activity.
    rig.updates
        .refresh_activity(|| vec![session(LinkState::Disconnected), Activity::IdleTab]);
    assert_eq!(
        rig.control.sessions_changed_calls(),
        1,
        "the last one ended"
    );

    rig.updates.refresh_activity(Vec::new);
    assert_eq!(
        rig.control.sessions_changed_calls(),
        1,
        "still idle is not a change"
    );
}

#[test]
fn scripts_and_transfers_keep_the_snapshot_active_for_the_service() {
    let mut rig = Rig::new();

    rig.updates
        .refresh_activity(|| vec![Activity::RunningScript, Activity::TransferInProgress]);
    assert_eq!(rig.updates.activity.active(), 2);

    rig.updates.refresh_activity(Vec::new);
    assert_eq!(rig.updates.activity.active(), 0);
    assert_eq!(rig.control.sessions_changed_calls(), 1);
}

#[test]
fn the_service_reads_the_same_snapshot_the_app_refreshes() {
    let mut rig = Rig::new();
    let seen_by_service = rig.updates.activity.clone();

    rig.updates
        .refresh_activity(|| vec![session(LinkState::Connected)]);

    use transitus_update::SessionActivity;
    assert!(seen_by_service.any_session_active());
    assert_eq!(seen_by_service.active_sessions(), 1);
}

#[test]
fn without_a_service_nothing_is_gathered_or_sent() {
    let mut updates = Updates::default();
    let gathered = Cell::new(false);

    updates.refresh_activity(|| {
        gathered.set(true);
        Vec::new()
    });

    assert!(
        !gathered.get(),
        "no work is done for a service that is not running"
    );
}

#[test]
fn a_changed_update_setting_reaches_the_service_and_an_unchanged_one_does_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut effective, locked, _) =
        transitus_core::settings::load_effective(dir.path()).expect("default settings");
    let mut rig = Rig::new();
    rig.updates.sent = Some((
        UpdateSettings::from_effective(&effective, &locked),
        effective.update_mode.clone(),
    ));

    rig.updates.settings_changed(&effective, &locked);
    assert!(rig.control.settings_calls().is_empty(), "nothing changed");

    effective.update_mode = UpdateMode::Auto {
        install_window: TimeWindow::try_new(2, 0, 4, 0).expect("window"),
    };
    rig.updates.settings_changed(&effective, &locked);
    rig.updates.settings_changed(&effective, &locked);
    let calls = rig.control.settings_calls();
    assert_eq!(calls.len(), 1, "forwarded once, not on every message");
    assert_eq!(calls[0].1, effective.update_mode);

    effective.updates_enabled = false;
    rig.updates.settings_changed(&effective, &locked);
    let calls = rig.control.settings_calls();
    assert_eq!(calls.len(), 2);
    assert!(!calls[1].0.enabled, "a policy switch-off is forwarded");
}

#[test]
fn most_statuses_do_not_end_the_app() {
    let mut rig = Rig::new();
    for status in [
        UpdateStatus::Disabled,
        UpdateStatus::Checking,
        UpdateStatus::UpToDate,
        UpdateStatus::Downloading { done: 1, total: 2 },
        UpdateStatus::Ready,
        UpdateStatus::Applying,
        restart_required(),
        UpdateStatus::ManualInstall {
            version: Version::new(1, 1, 0),
            package: "transitus.deb".into(),
        },
    ] {
        let task = rig.event(status.clone());
        assert_eq!(task.units(), 0, "{status:?} closes nothing");
    }
    assert_eq!(rig.control.handoff_requests(), 0);
    assert!(!rig.exit.restart_requested());
}

#[test]
fn an_installer_that_started_closes_every_window_once() {
    let mut rig = Rig::new();
    assert!(rig.windows.registry().ids().count() >= 1);

    let task = rig.event(installer_launched());

    assert_eq!(
        task.units(),
        rig.windows.registry().ids().count(),
        "one close per window"
    );
    assert_eq!(
        rig.control.handoff_requests(),
        1,
        "the handoff was asked for"
    );
    assert!(
        !rig.exit.restart_requested(),
        "the installer relaunches, not us"
    );

    let again = rig.event(installer_launched());
    assert_eq!(
        again.units(),
        0,
        "a repeated status does not start a second exit"
    );
    assert_eq!(rig.control.handoff_requests(), 1);
}

#[test]
fn restart_now_closes_the_windows_and_asks_for_the_new_version_to_start() {
    let mut rig = Rig::new();
    let _ = rig.event(restart_required());

    let task = rig.message(Message::RestartNow);

    assert_eq!(task.units(), rig.windows.registry().ids().count());
    assert!(rig.exit.restart_requested());
    assert_eq!(
        rig.message(Message::RestartNow).units(),
        0,
        "a second click does nothing"
    );
}

#[test]
fn restart_now_is_ignored_unless_an_update_is_waiting_for_one() {
    let mut rig = Rig::new();
    for status in [
        UpdateStatus::Idle { last_check: None },
        UpdateStatus::Ready,
        UpdateStatus::Applying,
        UpdateStatus::Failed {
            error: transitus_update::UpdateFailure::Install(
                transitus_update::InstallError::Cancelled,
            ),
            retryable: true,
        },
    ] {
        let _ = rig.event(status.clone());
        let task = rig.message(Message::RestartNow);
        assert_eq!(task.units(), 0, "{status:?}");
        assert!(!rig.exit.restart_requested(), "{status:?}");
    }
}

#[test]
fn a_restart_request_is_carried_out_after_the_service_stopped() {
    let mut rig = Rig::new();
    let _ = rig.event(restart_required());
    let _ = rig.message(Message::RestartNow);
    let started = Rc::new(Cell::new(0));
    let counted = Rc::clone(&started);

    rig.exit.finish(
        move |_| {
            counted.set(counted.get() + 1);
            relaunch::RestartOutcome::Started { supervised: true }
        },
        || panic!("no graphics device loss"),
    );

    assert_eq!(started.get(), 1);
    assert_eq!(rig.control.shutdowns(), 1);
}

#[test]
fn closing_the_app_normally_stops_the_service_without_a_restart() {
    let rig = Rig::new();

    rig.exit.finish(
        |_| panic!("closing the main window must not restart"),
        || panic!("no graphics device loss"),
    );

    assert_eq!(rig.control.shutdowns(), 1);
}

#[test]
fn the_healthy_mark_is_given_once_however_often_the_timer_fires() {
    let marks = Rc::new(Cell::new(0));
    let counted = Rc::clone(&marks);
    let mut rig = Rig::new();
    rig.updates.health = HealthGate::new(move || {
        counted.set(counted.get() + 1);
        true
    });

    for _ in 0..3 {
        assert_eq!(rig.message(Message::HealthTimer).units(), 0);
    }

    assert_eq!(marks.get(), 1);
}

#[test]
fn no_healthy_mark_is_given_before_the_timer_fires() {
    let marks = Rc::new(Cell::new(0));
    let counted = Rc::clone(&marks);
    let mut rig = Rig::new();
    rig.updates.health = HealthGate::new(move || {
        counted.set(counted.get() + 1);
        true
    });

    let _ = rig.event(UpdateStatus::UpToDate);
    rig.updates.refresh_activity(Vec::new);

    assert_eq!(marks.get(), 0);
}

#[test]
fn a_service_started_with_updates_off_reports_disabled_and_stops_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut effective, locked, _) =
        transitus_core::settings::load_effective(dir.path()).expect("default settings");
    effective.updates_enabled = false;
    let config = UpdateServiceConfig::new(
        UpdateSettings::from_effective(&effective, &locked),
        UpdateMode::Notify,
        Version::new(1, 0, 0),
        dir.path().join("updates"),
    );

    let (service, mut events) = launch(config, ActivitySnapshot::new());

    let first = events.blocking_recv().expect("the current status first");
    assert_eq!(first, UpdateEvent::StateChanged(UpdateStatus::Disabled));
    assert_eq!(UpdateControl::status(&*service), UpdateStatus::Disabled);
    UpdateControl::shutdown(&*service);
}
