//! Background checks on the configured interval, and when an update may install itself.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use jiff::tz::TimeZone;
use jiff::{Timestamp, ZonedDateTime};
use transitus_core::settings::{TimeWindow, UpdateMode, Weekday};

use crate::check::{UpdateCheckResult, UpdateChecker};
use crate::install::InstallKind;

/// Stop flag a sleeping scheduler thread can be woken from.
#[derive(Default)]
struct StopSignal {
    stopped: Mutex<bool>,
    wake: Condvar,
}

impl StopSignal {
    fn stop(&self) {
        *self.stopped.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.wake.notify_all();
    }

    /// Sleeps for `duration`; `true` if the signal was stopped instead (or before).
    fn sleep_or_stopped(&self, duration: Duration) -> bool {
        let guard = self.stopped.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = self
            .wake
            .wait_timeout_while(guard, duration, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
        *guard
    }
}

/// Runs [`UpdateChecker::check_now`] on a worker thread: once after `initial_delay`, then every
/// `settings().interval`, handing each result to a callback. A failed check waits for the next
/// interval like any other. When updates are disabled by policy the callback receives
/// [`UpdateCheckResult::Disabled`] once and the thread ends.
///
/// [`UpdateScheduler::start_due`] is the variant `crate::UpdateService` uses: it only says when
/// a check is due, counted from the persisted last check, and leaves running it to the caller.
///
/// Dropping the scheduler asks the thread to stop; [`UpdateScheduler::stop`] also waits for it
/// (which can take as long as a check in flight).
pub struct UpdateScheduler {
    signal: Arc<StopSignal>,
    thread: Option<JoinHandle<()>>,
}

impl UpdateScheduler {
    #[expect(
        clippy::expect_used,
        reason = "a failed thread spawn means the OS is out of resources and the check cannot run"
    )]
    pub fn start<F>(checker: Arc<UpdateChecker>, initial_delay: Duration, on_result: F) -> Self
    where
        F: Fn(UpdateCheckResult) + Send + 'static,
    {
        let signal = Arc::new(StopSignal::default());
        let thread_signal = Arc::clone(&signal);
        let thread = thread::Builder::new()
            .name("update-check".into())
            .spawn(move || {
                if thread_signal.sleep_or_stopped(initial_delay) {
                    return;
                }
                loop {
                    let result = checker.check_now();
                    let disabled = result == UpdateCheckResult::Disabled;
                    on_result(result);
                    if disabled || thread_signal.sleep_or_stopped(checker.settings().interval) {
                        return;
                    }
                }
            })
            .expect("spawning the update check thread");
        Self {
            signal,
            thread: Some(thread),
        }
    }

    /// A schedule that keeps background checks `interval` apart counting from the last check,
    /// wherever it ran: `until_due` reports how long until the next check is due (see
    /// [`Self::until_due`], usually over the persisted last check, which a manual check also
    /// moves), and `on_due` runs on this thread whenever one is. The first one waits at least
    /// `min_delay` after start, and so does the next attempt after `on_due` when the check did
    /// not happen (the last check did not move). `on_due` only starts a check elsewhere; keep it
    /// short.
    ///
    /// The due time is read again after every wait, so a check made meanwhile pushes the next one
    /// out instead of adding one.
    #[expect(
        clippy::expect_used,
        reason = "a failed thread spawn means the OS is out of resources and the schedule cannot run"
    )]
    pub fn start_due<D, F>(min_delay: Duration, until_due: D, on_due: F) -> Self
    where
        D: Fn() -> Duration + Send + 'static,
        F: Fn() + Send + 'static,
    {
        let signal = Arc::new(StopSignal::default());
        let thread_signal = Arc::clone(&signal);
        let thread = thread::Builder::new()
            .name("update-schedule".into())
            .spawn(move || {
                let mut floor = min_delay;
                loop {
                    if thread_signal.sleep_or_stopped(floor.max(until_due())) {
                        return;
                    }
                    if !until_due().is_zero() {
                        floor = Duration::ZERO;
                        continue;
                    }
                    on_due();
                    floor = min_delay;
                }
            })
            .expect("spawning the update schedule thread");
        Self {
            signal,
            thread: Some(thread),
        }
    }

    /// How long until a background check is due when the last one ran at `last_check`: none
    /// yet, or longer than `interval` ago, is due now. A last check in the future (the clock went
    /// back, or the persisted state says so) waits one `interval` at most, so the persisted time
    /// can delay a check but never stop them.
    pub fn until_due(
        last_check: Option<SystemTime>,
        now: SystemTime,
        interval: Duration,
    ) -> Duration {
        let Some(last) = last_check else {
            return Duration::ZERO;
        };
        match now.duration_since(last) {
            Ok(elapsed) => interval.saturating_sub(elapsed),
            Err(_) => interval,
        }
    }

    /// Like [`Self::until_due`], but only a check from `launched` on counts, not one an earlier
    /// run made (or the state dates in the future): the first check of each run is due at once, so
    /// every launch looks for an update.
    pub fn until_due_this_run(
        last_check: Option<SystemTime>,
        launched: SystemTime,
        now: SystemTime,
        interval: Duration,
    ) -> Duration {
        Self::until_due(
            last_check.filter(|at| (launched..=now).contains(at)),
            now,
            interval,
        )
    }

    /// Stops the schedule and waits for the worker to finish.
    pub fn stop(mut self) {
        self.signal.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for UpdateScheduler {
    fn drop(&mut self) {
        self.signal.stop();
    }
}

// When an available update may be installed without asking.
//
// `UpdateMode::Notify` (the default) never installs on its own. `UpdateMode::Auto` installs only
// when the local time is inside its install window on a chosen weekday, the install type can install without a person
// (see `InstallKind::supports_automatic_install`) and no session is open. An install that came
// due inside the window while sessions were open is deferred: it runs as soon as no
// session is active - even if the window has closed by then - or at the next app start.

/// Whether any session is open. The app implements it; a `Fn() -> bool` closure does.
///
/// Active: any connected or connecting SSH, Telnet, serial, RDP or VNC session, a running
/// script, or an SFTP transfer in progress; an idle or disconnected tab is not.
/// [`crate::ActivitySnapshot`] counts by that definition.
pub trait SessionActivity: Send + Sync {
    fn any_session_active(&self) -> bool;

    /// How many are active, for "Install and close N sessions"; at least 1 whenever
    /// [`Self::any_session_active`] is `true`.
    fn active_sessions(&self) -> usize {
        usize::from(self.any_session_active())
    }
}

impl<F: Fn() -> bool + Send + Sync> SessionActivity for F {
    fn any_session_active(&self) -> bool {
        self()
    }
}

/// A local wall-clock time: the weekday and the time of day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WallClock {
    weekday: Weekday,
    hour: u8,
    minute: u8,
}

impl WallClock {
    pub fn at(weekday: Weekday, hour: u8, minute: u8) -> Option<Self> {
        (hour <= 23 && minute <= 59).then_some(Self {
            weekday,
            hour,
            minute,
        })
    }

    /// `true` when this time lies in `window` (start inclusive, end exclusive) on one of its
    /// days. A window that ends before it starts runs over midnight and belongs to the day it
    /// starts on, so its part after midnight needs the day before; `start == end` is the whole
    /// day.
    pub fn is_within(self, window: &TimeWindow) -> bool {
        let at = |hour: u8, minute: u8| u16::from(hour) * 60 + u16::from(minute);
        let start = at(window.start_hour, window.start_minute);
        let end = at(window.end_hour, window.end_minute);
        let now = at(self.hour, self.minute);
        let today = window.days.contains(self.weekday);
        let yesterday = window.days.contains(self.weekday.previous());
        match start.cmp(&end) {
            std::cmp::Ordering::Equal => today,
            std::cmp::Ordering::Less => today && start <= now && now < end,
            std::cmp::Ordering::Greater => (today && now >= start) || (yesterday && now < end),
        }
    }
}

/// The local weekday and time of day, for the install window.
pub trait LocalClock: Send + Sync {
    fn now(&self) -> WallClock;
}

/// The system clock in the machine's local time zone.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemLocalClock;

impl SystemLocalClock {
    /// The time zone of this machine; UTC when it cannot be found.
    pub fn zone() -> TimeZone {
        #[cfg(windows)]
        let zone = {
            // jiff reads the `TZ` variable on every system, but a Windows program goes by the time
            // zone setting. `None` leaves the variable out.
            let named = TimeZone::try_system_with_tz_env(None).ok();
            windows_zone::WindowsZone::read().zone(named)
        };
        #[cfg(not(windows))]
        let zone = TimeZone::system();
        zone
    }

    /// The current time in [`Self::zone`].
    pub fn zoned_now() -> ZonedDateTime {
        Timestamp::now().to_zoned_datetime(Self::zone())
    }
}

impl LocalClock for SystemLocalClock {
    fn now(&self) -> WallClock {
        let now = Self::zoned_now();
        WallClock {
            weekday: Weekday::ALL[now.weekday().to_monday_zero_offset() as usize],
            hour: now.hour() as u8,
            minute: now.minute() as u8,
        }
    }
}

/// What jiff leaves out of the Windows time zone setting: it maps only the zone's name, so it
/// applies daylight saving the user turned off and has nothing for a zone without an IANA name.
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_zone {
    use jiff::tz::{Offset, TimeZone};
    use windows_sys::Win32::System::Time::{
        DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation, TIME_ZONE_ID_INVALID,
    };

    // windows-sys has these in `Win32_System_SystemServices`, a large feature for two numbers.
    pub(super) const TIME_ZONE_ID_STANDARD: u32 = 1;
    pub(super) const TIME_ZONE_ID_DAYLIGHT: u32 = 2;

    /// What one `GetDynamicTimeZoneInformation` call returned.
    pub(super) struct WindowsZone {
        pub(super) code: u32,
        pub(super) info: DYNAMIC_TIME_ZONE_INFORMATION,
    }

    impl WindowsZone {
        pub(super) fn read() -> Self {
            let mut info = DYNAMIC_TIME_ZONE_INFORMATION::default();
            // SAFETY: `info` is a valid, writable struct of the type the call fills.
            let code = unsafe { GetDynamicTimeZoneInformation(&mut info) };
            Self { code, info }
        }

        /// The zone to use, given the one jiff found by name.
        pub(super) fn zone(&self, named: Option<TimeZone>) -> TimeZone {
            if self.code == TIME_ZONE_ID_INVALID {
                return named.unwrap_or_else(TimeZone::unknown);
            }
            // Turning daylight saving off sets the flag and clears the dates. The flag alone only
            // means that the dates do not follow yearly rule changes.
            if self.info.DynamicDaylightTimeDisabled && self.info.DaylightDate.wMonth == 0 {
                return self.fixed(0);
            }
            named.unwrap_or_else(|| {
                self.fixed(match self.code {
                    TIME_ZONE_ID_STANDARD => self.info.StandardBias,
                    TIME_ZONE_ID_DAYLIGHT => self.info.DaylightBias,
                    _ => 0,
                })
            })
        }

        /// The zone that is always `Bias + extra` minutes behind UTC.
        fn fixed(&self, extra: i32) -> TimeZone {
            // Windows counts `UTC = local + bias` in minutes, jiff `local = UTC + offset`.
            let seconds = self.info.Bias.saturating_add(extra).saturating_mul(-60);
            Offset::from_seconds(seconds).map_or_else(|_| TimeZone::unknown(), TimeZone::fixed)
        }
    }
}

/// When the gate is asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallTrigger {
    /// A periodic or session-change re-check while the app runs.
    Scheduled,
    /// App start, before any session opens. `deferred_before_restart` is what
    /// [`AutoInstallGate::has_deferred_install`] said when the app last ran (the app persists it).
    Startup { deferred_before_restart: bool },
}

/// What the app should do with an available update right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallDecision {
    /// Tell the user; installing waits for them (notify mode, or an install type that needs a
    /// person).
    NotifyOnly,
    /// Auto mode, but outside the install window: ask again later.
    OutsideWindow,
    /// Due, but a session is open: ask again when sessions close, or at the next start.
    Deferred,
    /// Install now with [`crate::ApplyTrigger::Automatic`].
    InstallNow,
}

/// Decides between notify-only and automatic install, holding back while sessions are active.
pub struct AutoInstallGate {
    mode: UpdateMode,
    clock: Box<dyn LocalClock>,
    sessions: Box<dyn SessionActivity>,
    deferred: AtomicBool,
}

impl AutoInstallGate {
    pub fn new(
        mode: UpdateMode,
        clock: impl LocalClock + 'static,
        sessions: impl SessionActivity + 'static,
    ) -> Self {
        Self {
            mode,
            clock: Box::new(clock),
            sessions: Box::new(sessions),
            deferred: AtomicBool::new(false),
        }
    }

    pub fn decide(&self, kind: &InstallKind, trigger: InstallTrigger) -> InstallDecision {
        let UpdateMode::Auto { install_window } = &self.mode else {
            return InstallDecision::NotifyOnly;
        };
        if !kind.supports_automatic_install() {
            return InstallDecision::NotifyOnly;
        }
        let carried_over = self.deferred.load(Ordering::SeqCst)
            || trigger
                == (InstallTrigger::Startup {
                    deferred_before_restart: true,
                });
        if !carried_over && !self.clock.now().is_within(install_window) {
            return InstallDecision::OutsideWindow;
        }
        if self.sessions.any_session_active() {
            self.deferred.store(true, Ordering::SeqCst);
            return InstallDecision::Deferred;
        }
        self.deferred.store(false, Ordering::SeqCst);
        InstallDecision::InstallNow
    }

    /// `true` while an install is held back by open sessions; persist it so the next start can
    /// pass it as [`InstallTrigger::Startup`].
    pub fn has_deferred_install(&self) -> bool {
        self.deferred.load(Ordering::SeqCst)
    }
}

impl std::fmt::Debug for AutoInstallGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutoInstallGate")
            .field("mode", &self.mode)
            .field("deferred", &self.has_deferred_install())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod gate_tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use transitus_core::settings::Weekdays;

    use super::*;
    use crate::install::MsiScope;

    /// A clock the test can move.
    #[derive(Clone)]
    struct TestClock(Arc<Mutex<WallClock>>);

    impl TestClock {
        fn set(&self, time: WallClock) {
            *self.0.lock().unwrap() = time;
        }
    }

    impl LocalClock for TestClock {
        fn now(&self) -> WallClock {
            *self.0.lock().unwrap()
        }
    }

    /// A time on a Wednesday, for windows that apply to every day.
    fn at(hour: u8, minute: u8) -> WallClock {
        on(Weekday::Wednesday, hour, minute)
    }

    fn on(weekday: Weekday, hour: u8, minute: u8) -> WallClock {
        WallClock::at(weekday, hour, minute).expect("valid time")
    }

    fn only(days: &[Weekday]) -> Weekdays {
        Weekdays::try_from_days(days.iter().copied()).expect("a day")
    }

    fn window(start: (u32, u32), end: (u32, u32)) -> TimeWindow {
        TimeWindow::try_new(start.0, start.1, end.0, end.1).expect("valid window")
    }

    fn auto(start: (u32, u32), end: (u32, u32)) -> UpdateMode {
        UpdateMode::Auto {
            install_window: window(start, end),
        }
    }

    /// A gate reading `now` from a movable clock, with a session flag the test can flip.
    fn gate(mode: UpdateMode, now: WallClock) -> (AutoInstallGate, TestClock, Arc<AtomicBool>) {
        let clock = TestClock(Arc::new(Mutex::new(now)));
        let active = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&active);
        let gate = AutoInstallGate::new(mode, clock.clone(), move || flag.load(Ordering::SeqCst));
        (gate, clock, active)
    }

    const PORTABLE: InstallKind = InstallKind::PortableZip;
    const STARTUP_AFTER_DEFERRAL: InstallTrigger = InstallTrigger::Startup {
        deferred_before_restart: true,
    };
    const PLAIN_STARTUP: InstallTrigger = InstallTrigger::Startup {
        deferred_before_restart: false,
    };

    #[test]
    fn windows_include_their_start_exclude_their_end_and_may_cross_midnight() {
        let day = window((2, 0), (4, 30));
        assert!(at(2, 0).is_within(&day));
        assert!(at(4, 29).is_within(&day));
        assert!(!at(4, 30).is_within(&day));
        assert!(!at(1, 59).is_within(&day));

        let night = window((22, 0), (6, 0));
        assert!(at(23, 30).is_within(&night));
        assert!(at(0, 0).is_within(&night));
        assert!(at(5, 59).is_within(&night));
        assert!(!at(6, 0).is_within(&night));
        assert!(!at(12, 0).is_within(&night));

        assert!(at(13, 37).is_within(&window((0, 0), (0, 0))));
    }

    #[test]
    fn notify_mode_never_installs_by_itself() {
        let (gate, _, _) = gate(UpdateMode::Notify, at(3, 0));
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::NotifyOnly
        );
        assert_eq!(
            gate.decide(&PORTABLE, STARTUP_AFTER_DEFERRAL),
            InstallDecision::NotifyOnly
        );
    }

    #[test]
    fn auto_mode_installs_only_inside_the_window() {
        let (gate, clock, _) = gate(auto((2, 0), (4, 0)), at(3, 0));
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::InstallNow
        );
        clock.set(at(14, 0));
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::OutsideWindow
        );
        assert_eq!(
            gate.decide(&PORTABLE, PLAIN_STARTUP),
            InstallDecision::OutsideWindow
        );
    }

    #[test]
    fn an_active_session_defers_auto_install_even_inside_the_window() {
        let (gate, _, active) = gate(auto((2, 0), (4, 0)), at(3, 0));
        active.store(true, Ordering::SeqCst);

        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::Deferred
        );
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::Deferred
        );
        assert!(gate.has_deferred_install());

        active.store(false, Ordering::SeqCst);
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::InstallNow
        );
        assert!(!gate.has_deferred_install());
    }

    #[test]
    fn a_deferred_install_runs_once_sessions_end_even_after_the_window() {
        let (gate, clock, active) = gate(auto((2, 0), (4, 0)), at(3, 0));
        active.store(true, Ordering::SeqCst);
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::Deferred
        );

        clock.set(at(9, 0));
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::Deferred,
            "still deferred while the session stays open"
        );
        active.store(false, Ordering::SeqCst);
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::InstallNow
        );
    }

    #[test]
    fn a_deferral_carries_over_to_the_next_start_outside_the_window() {
        let (gate, _, _) = gate(auto((2, 0), (4, 0)), at(9, 0));
        assert_eq!(
            gate.decide(&PORTABLE, PLAIN_STARTUP),
            InstallDecision::OutsideWindow
        );
        assert_eq!(
            gate.decide(&PORTABLE, STARTUP_AFTER_DEFERRAL),
            InstallDecision::InstallNow
        );
    }

    #[test]
    fn install_types_that_need_a_person_are_notify_only_in_auto_mode() {
        let needs_person = [
            InstallKind::Deb,
            InstallKind::Unknown,
            InstallKind::Msi {
                scope: MsiScope::PerMachine,
            },
        ];
        for kind in needs_person {
            let (gate, _, _) = gate(auto((0, 0), (0, 0)), at(3, 0));
            assert_eq!(
                gate.decide(&kind, InstallTrigger::Scheduled),
                InstallDecision::NotifyOnly,
                "{kind:?}"
            );
        }
        let unattended = [
            InstallKind::PortableZip,
            InstallKind::PortableTarball,
            InstallKind::AppImage {
                image: PathBuf::from("/opt/transitus.AppImage"),
            },
            InstallKind::Msi {
                scope: MsiScope::PerUser,
            },
        ];
        for kind in unattended {
            let (gate, _, _) = gate(auto((0, 0), (0, 0)), at(3, 0));
            assert_eq!(
                gate.decide(&kind, InstallTrigger::Scheduled),
                InstallDecision::InstallNow,
                "{kind:?}"
            );
        }
    }

    #[test]
    fn the_system_clock_reads_a_valid_time_of_day() {
        let now = SystemLocalClock.now();
        assert!(WallClock::at(now.weekday, now.hour, now.minute).is_some());
    }

    #[test]
    fn the_system_clock_reports_the_local_weekday() {
        let weekday = || {
            SystemLocalClock::zoned_now()
                .weekday()
                .to_monday_zero_offset()
        };
        let before = weekday();
        let now = SystemLocalClock.now();
        let after = weekday();
        let reported = now.weekday as i8;
        assert!(reported == before || reported == after, "{now:?}");
    }

    /// Needs the time zone database in the program, and fails when `TZ` holds a rule.
    #[cfg(windows)]
    #[test]
    fn the_zone_on_windows_is_the_named_zone_of_the_system_setting() {
        assert!(SystemLocalClock::zone().iana_name().is_some());
    }

    #[test]
    fn a_window_applies_only_on_its_days() {
        let weekdays = window((2, 0), (4, 0)).with_days(only(&[Weekday::Monday, Weekday::Friday]));
        assert!(on(Weekday::Monday, 3, 0).is_within(&weekdays));
        assert!(on(Weekday::Friday, 2, 0).is_within(&weekdays));
        assert!(!on(Weekday::Tuesday, 3, 0).is_within(&weekdays));
        assert!(!on(Weekday::Sunday, 3, 0).is_within(&weekdays));
        assert!(
            !on(Weekday::Monday, 4, 0).is_within(&weekdays),
            "the time still counts"
        );

        let all_day = window((0, 0), (0, 0)).with_days(only(&[Weekday::Saturday]));
        assert!(on(Weekday::Saturday, 13, 37).is_within(&all_day));
        assert!(!on(Weekday::Sunday, 13, 37).is_within(&all_day));
    }

    #[test]
    fn a_window_over_midnight_belongs_to_the_day_it_starts_on() {
        let saturday_night = window((23, 0), (2, 0)).with_days(only(&[Weekday::Saturday]));
        assert!(on(Weekday::Saturday, 23, 0).is_within(&saturday_night));
        assert!(on(Weekday::Saturday, 23, 59).is_within(&saturday_night));
        assert!(
            on(Weekday::Sunday, 0, 0).is_within(&saturday_night),
            "the end of Saturday's window, though Sunday is not chosen"
        );
        assert!(on(Weekday::Sunday, 1, 59).is_within(&saturday_night));
        assert!(!on(Weekday::Sunday, 2, 0).is_within(&saturday_night));
        assert!(!on(Weekday::Sunday, 23, 30).is_within(&saturday_night));
        assert!(
            !on(Weekday::Monday, 1, 0).is_within(&saturday_night),
            "Sunday's night was not chosen"
        );
        assert!(
            !on(Weekday::Saturday, 1, 0).is_within(&saturday_night),
            "Friday's night was not chosen"
        );

        let sunday_night = window((23, 0), (2, 0)).with_days(only(&[Weekday::Sunday]));
        assert!(
            on(Weekday::Monday, 1, 0).is_within(&sunday_night),
            "Sunday wraps to Monday and the week wraps around"
        );
        let monday_night = window((23, 0), (2, 0)).with_days(only(&[Weekday::Monday]));
        assert!(on(Weekday::Tuesday, 1, 0).is_within(&monday_night));
        let wrap = window((23, 0), (2, 0)).with_days(only(&[Weekday::Sunday]));
        assert!(!on(Weekday::Sunday, 1, 0).is_within(&wrap));
    }

    #[test]
    fn the_gate_installs_only_on_the_chosen_days() {
        let mode = UpdateMode::Auto {
            install_window: window((2, 0), (4, 0))
                .with_days(only(&[Weekday::Tuesday, Weekday::Thursday])),
        };
        let (gate, clock, _) = gate(mode, on(Weekday::Tuesday, 3, 0));
        for (weekday, expected) in [
            (Weekday::Monday, InstallDecision::OutsideWindow),
            (Weekday::Tuesday, InstallDecision::InstallNow),
            (Weekday::Wednesday, InstallDecision::OutsideWindow),
            (Weekday::Thursday, InstallDecision::InstallNow),
            (Weekday::Friday, InstallDecision::OutsideWindow),
            (Weekday::Saturday, InstallDecision::OutsideWindow),
            (Weekday::Sunday, InstallDecision::OutsideWindow),
        ] {
            clock.set(on(weekday, 3, 0));
            assert_eq!(
                gate.decide(&PORTABLE, InstallTrigger::Scheduled),
                expected,
                "{weekday:?}"
            );
        }
    }

    #[test]
    fn a_deferral_still_installs_on_a_day_outside_the_window() {
        let mode = UpdateMode::Auto {
            install_window: window((2, 0), (4, 0)).with_days(only(&[Weekday::Tuesday])),
        };
        let (gate, clock, active) = gate(mode, on(Weekday::Tuesday, 3, 0));
        active.store(true, Ordering::SeqCst);
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::Deferred
        );
        clock.set(on(Weekday::Wednesday, 9, 0));
        active.store(false, Ordering::SeqCst);
        assert_eq!(
            gate.decide(&PORTABLE, InstallTrigger::Scheduled),
            InstallDecision::InstallNow
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Instant;

    use semver::Version;
    use serde_json::json;

    use super::*;
    use crate::check::{ReleaseSource, UpdateSettings};
    use crate::proxy::ProxyPlan;
    use crate::test_server::{MockResponse, MockServer};

    fn checker(server: &MockServer, enabled: bool, interval: Duration) -> Arc<UpdateChecker> {
        let settings = UpdateSettings {
            enabled,
            interval,
            proxy: ProxyPlan::default(),
            background_checks: true,
        };
        Arc::new(
            UpdateChecker::new(Version::new(1, 0, 0), settings).with_source(
                ReleaseSource::insecure_for_tests(&format!("{}/latest", server.base_url())),
            ),
        )
    }

    fn up_to_date_server() -> MockServer {
        MockServer::start(|_| MockResponse::json(&json!({"tag_name": "v1.0.0"})))
    }

    #[test]
    fn checks_repeat_on_the_interval_until_stopped() {
        let server = up_to_date_server();
        let (sender, receiver) = mpsc::channel();
        let scheduler = UpdateScheduler::start(
            checker(&server, true, Duration::from_millis(20)),
            Duration::ZERO,
            move |result| {
                let _ = sender.send(result);
            },
        );

        for _ in 0..3 {
            let result = receiver
                .recv_timeout(Duration::from_secs(10))
                .expect("a scheduled result");
            assert!(
                matches!(result, UpdateCheckResult::UpToDate { .. }),
                "{result:?}"
            );
        }
        scheduler.stop();

        let after_stop = server.request_count();
        assert!(after_stop >= 3);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(server.request_count(), after_stop, "no checks after stop");
    }

    #[test]
    fn a_disabled_schedule_reports_once_and_makes_no_request() {
        let server = up_to_date_server();
        let (sender, receiver) = mpsc::channel();
        let scheduler = UpdateScheduler::start(
            checker(&server, false, Duration::from_millis(10)),
            Duration::ZERO,
            move |result| {
                let _ = sender.send(result);
            },
        );

        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(10)),
            Ok(UpdateCheckResult::Disabled)
        );
        scheduler.stop();
        assert!(receiver.try_recv().is_err(), "reported only once");
        assert_eq!(server.request_count(), 0);
    }

    #[test]
    fn until_due_counts_from_the_last_check_and_caps_a_future_one() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let hour = Duration::from_secs(3600);
        let day = 24 * hour;

        assert_eq!(UpdateScheduler::until_due(None, now, day), Duration::ZERO);
        assert_eq!(
            UpdateScheduler::until_due(Some(now - hour), now, day),
            23 * hour
        );
        assert_eq!(
            UpdateScheduler::until_due(Some(now - day - hour), now, day),
            Duration::ZERO
        );
        assert_eq!(
            UpdateScheduler::until_due(Some(now + 30 * day), now, day),
            day,
            "a last check in the future delays by one interval at most"
        );
    }

    #[test]
    fn the_first_check_of_a_run_is_due_whatever_an_earlier_run_checked() {
        let launched = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let hour = Duration::from_secs(3600);
        let day = 24 * hour;
        let due = |last, now| UpdateScheduler::until_due_this_run(last, launched, now, day);

        assert_eq!(due(Some(launched - hour), launched), Duration::ZERO);
        assert_eq!(
            due(Some(launched + 30 * day), launched),
            Duration::ZERO,
            "dated in the future"
        );
        assert_eq!(due(None, launched), Duration::ZERO);
        assert_eq!(
            due(Some(launched), launched + hour),
            23 * hour,
            "a check in this run counts as usual"
        );
    }

    /// A schedule over a shared "last check" the test moves, reporting when each tick ran.
    fn due_schedule(
        min_delay: Duration,
        interval: Duration,
        last: Option<Instant>,
    ) -> (
        UpdateScheduler,
        Arc<Mutex<Option<Instant>>>,
        mpsc::Receiver<Instant>,
    ) {
        let last = Arc::new(Mutex::new(last));
        let (sender, receiver) = mpsc::channel();
        let read = Arc::clone(&last);
        let write = Arc::clone(&last);
        let scheduler = UpdateScheduler::start_due(
            min_delay,
            move || {
                read.lock()
                    .unwrap()
                    .map_or(Duration::ZERO, |at| interval.saturating_sub(at.elapsed()))
            },
            move || {
                // The "check" ran: it moves the last check, as the service does.
                let now = Instant::now();
                *write.lock().unwrap() = Some(now);
                let _ = sender.send(now);
            },
        );
        (scheduler, last, receiver)
    }

    #[test]
    fn a_due_schedule_waits_the_minimum_delay_then_keeps_the_interval() {
        let started = Instant::now();
        let (scheduler, _, ticks) =
            due_schedule(Duration::from_millis(50), Duration::from_millis(150), None);

        let first = ticks
            .recv_timeout(Duration::from_secs(10))
            .expect("first tick");
        assert!(first - started >= Duration::from_millis(45));
        let second = ticks
            .recv_timeout(Duration::from_secs(10))
            .expect("second tick");
        assert!(second - first >= Duration::from_millis(140));
        scheduler.stop();
    }

    #[test]
    fn a_check_within_the_interval_is_not_due_and_a_check_meanwhile_moves_the_next() {
        // The interval dwarfs the wait, so a stalled test thread cannot cross it, and a scheduler
        // that ignored the manual check would tick about one wait before `moved + interval`.
        let interval = Duration::from_secs(2);
        let (scheduler, last, ticks) =
            due_schedule(Duration::from_millis(10), interval, Some(Instant::now()));
        assert!(
            ticks.recv_timeout(Duration::from_millis(300)).is_err(),
            "not due within the interval"
        );
        // A manual check now: the next scheduled one counts from it. `moved` is sampled first so
        // the tick can only come at or after `moved + interval`.
        let moved = Instant::now();
        *last.lock().unwrap() = Some(Instant::now());
        let tick = ticks.recv_timeout(Duration::from_secs(10)).expect("tick");
        assert!(tick - moved >= interval);
        scheduler.stop();
    }

    #[test]
    fn stopping_a_due_schedule_returns_promptly_without_a_tick() {
        let (scheduler, _, ticks) =
            due_schedule(Duration::from_secs(3600), Duration::from_secs(3600), None);
        let started = Instant::now();
        scheduler.stop();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(ticks.try_recv().is_err());
    }

    #[test]
    fn stopping_during_the_initial_delay_returns_promptly_without_a_check() {
        let server = up_to_date_server();
        let scheduler = UpdateScheduler::start(
            checker(&server, true, Duration::from_secs(3600)),
            Duration::from_secs(3600),
            |_| panic!("no check may run"),
        );

        let started = Instant::now();
        scheduler.stop();

        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(server.request_count(), 0);
    }
}

#[cfg(test)]
#[cfg(windows)]
mod windows_zone_tests {
    use windows_sys::Win32::System::Time::{DYNAMIC_TIME_ZONE_INFORMATION, TIME_ZONE_ID_INVALID};

    use super::windows_zone::{TIME_ZONE_ID_DAYLIGHT, TIME_ZONE_ID_STANDARD, WindowsZone};
    use super::*;

    const TIME_ZONE_ID_UNKNOWN: u32 = 0;

    fn setting(code: u32, bias: i32, standard: i32, daylight: i32) -> WindowsZone {
        let mut info = DYNAMIC_TIME_ZONE_INFORMATION {
            Bias: bias,
            StandardBias: standard,
            DaylightBias: daylight,
            ..Default::default()
        };
        info.StandardDate.wMonth = 11;
        info.DaylightDate.wMonth = 3;
        WindowsZone { code, info }
    }

    fn chicago() -> Option<TimeZone> {
        Some(TimeZone::get("America/Chicago").expect("bundled zone"))
    }

    /// The offsets in seconds in the middle of January and of July 2026.
    fn offsets(zone: &TimeZone) -> (i32, i32) {
        let at = |text: &str| {
            let time: Timestamp = text.parse().expect("timestamp");
            zone.to_offset(time).seconds()
        };
        (at("2026-01-15T12:00:00Z"), at("2026-07-15T12:00:00Z"))
    }

    #[test]
    fn daylight_saving_turned_off_keeps_the_standard_offset() {
        let mut central = setting(TIME_ZONE_ID_UNKNOWN, 360, 0, -60);
        central.info.DynamicDaylightTimeDisabled = true;
        central.info.StandardDate.wMonth = 0;
        central.info.DaylightDate.wMonth = 0;
        assert_eq!(offsets(&central.zone(chicago())), (-21_600, -21_600));
    }

    #[test]
    fn the_flag_alone_keeps_daylight_saving() {
        let mut central = setting(TIME_ZONE_ID_STANDARD, 360, 0, -60);
        central.info.DynamicDaylightTimeDisabled = true;
        assert_eq!(offsets(&central.zone(chicago())), (-21_600, -18_000));
    }

    #[test]
    fn daylight_saving_turned_on_uses_the_named_zone() {
        let central = setting(TIME_ZONE_ID_STANDARD, 360, 0, -60);
        assert_eq!(offsets(&central.zone(chicago())), (-21_600, -18_000));
    }

    #[test]
    fn a_zone_without_a_name_takes_the_bias_in_force() {
        let offset = |code| offsets(&setting(code, 360, 15, -60).zone(None)).0;
        assert_eq!(offset(TIME_ZONE_ID_UNKNOWN), -21_600);
        assert_eq!(offset(TIME_ZONE_ID_STANDARD), -22_500);
        assert_eq!(offset(TIME_ZONE_ID_DAYLIGHT), -18_000);
    }

    #[test]
    fn a_half_hour_zone_east_of_utc_has_a_positive_offset() {
        let india = setting(TIME_ZONE_ID_UNKNOWN, -330, 0, -60);
        assert_eq!(offsets(&india.zone(None)), (19_800, 19_800));
    }

    #[test]
    fn a_failed_call_leaves_the_named_zone_or_utc() {
        let failed = setting(TIME_ZONE_ID_INVALID, 360, 0, -60);
        assert_eq!(offsets(&failed.zone(chicago())), (-21_600, -18_000));
        assert_eq!(offsets(&failed.zone(None)), (0, 0));
    }

    #[test]
    fn the_system_zone_has_the_offset_windows_reports_now() {
        let read = WindowsZone::read();
        let extra = match read.code {
            TIME_ZONE_ID_STANDARD => read.info.StandardBias,
            TIME_ZONE_ID_DAYLIGHT => read.info.DaylightBias,
            TIME_ZONE_ID_UNKNOWN => 0,
            code => panic!("GetDynamicTimeZoneInformation returned {code}"),
        };
        assert_eq!(
            SystemLocalClock::zone()
                .to_offset(Timestamp::now())
                .seconds(),
            (read.info.Bias + extra) * -60
        );
    }
}
