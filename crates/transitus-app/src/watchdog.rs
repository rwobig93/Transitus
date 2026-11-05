//! A watchdog for a UI thread that stopped running.
//!
//! A driver reset can leave the UI thread blocked inside a graphics or driver call. Nothing that
//! runs on that thread can help then, so a thread of its own notices the silence and offers a
//! restart from a native prompt.
//!
//! - [`Heartbeat`] is the time of the last message the app handled. `App::update` beats on every
//!   message and a once-a-second subscription guarantees one message per second.
//! - [`StallJudge`] decides from the times alone whether the silence is a stall. It ignores the
//!   time the OS reports a suspend or lock, a grace period after it, and a gap in the watchdog's
//!   own schedule (the machine slept).
//! - [`UiWatchdog`] polls the judge; [`StallPrompt`] is what the user is asked and what a
//!   restart does.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// How often the watchdog looks.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(2);
/// Silence longer than this is a stall.
pub const STALL_AFTER: Duration = Duration::from_secs(20);
/// Stalls are ignored this long after a pause ended or the machine slept.
pub const RESUME_GRACE: Duration = Duration::from_secs(30);
/// After the user keeps waiting, the watchdog looks again this much later.
pub const REARM_AFTER: Duration = Duration::from_secs(60);
/// A check that comes this much later than scheduled means the machine slept or froze as a whole.
const SCHEDULE_GAP: Duration = Duration::from_secs(10);

/// When the UI thread last ran, and when the OS last reported a suspend or lock.
///
/// Times are milliseconds since the heartbeat was created; 0 means "never". Clones share the
/// state.
#[derive(Clone)]
pub struct Heartbeat {
    origin: Instant,
    last_beat: Arc<AtomicU64>,
    paused_at: Arc<AtomicU64>,
}

impl Heartbeat {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_beat: Arc::new(AtomicU64::new(0)),
            paused_at: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The heartbeat of this process.
    pub fn process() -> Self {
        static BEAT: OnceLock<Heartbeat> = OnceLock::new();
        BEAT.get_or_init(Heartbeat::new).clone()
    }

    fn now_ms(&self) -> u64 {
        // Never 0, which stands for "never".
        u64::try_from(self.origin.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    /// The UI thread handled a message.
    pub fn beat(&self) {
        self.last_beat.store(self.now_ms(), Ordering::Relaxed);
    }

    /// The OS reported a suspend or a screen lock. The pause ends with the next beat.
    pub fn pause(&self) {
        self.paused_at.store(self.now_ms(), Ordering::Relaxed);
    }

    /// The time of the last beat; `None` before the first.
    pub fn last_beat(&self) -> Option<Duration> {
        match self.last_beat.load(Ordering::Relaxed) {
            0 => None,
            ms => Some(Duration::from_millis(ms)),
        }
    }

    /// The time since the heartbeat was created.
    pub fn now(&self) -> Duration {
        Duration::from_millis(self.now_ms())
    }

    /// Whether a reported suspend or lock is still unanswered by a beat.
    pub fn is_paused(&self) -> bool {
        let paused_at = self.paused_at.load(Ordering::Relaxed);
        paused_at != 0 && self.last_beat.load(Ordering::Relaxed) <= paused_at
    }
}

impl Default for Heartbeat {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`StallJudge::observe`] concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing to do: running, paused, in a grace period, disarmed or already reported.
    Fine,
    /// The UI thread has been silent this long. Reported once per beat.
    Stalled(Duration),
}

/// The rules that tell a stalled UI thread from a sleeping machine, on plain durations.
#[derive(Debug, Default)]
pub struct StallJudge {
    last_check: Option<Duration>,
    was_paused: bool,
    quiet_until: Option<Duration>,
    reported_beat: Option<Duration>,
}

impl StallJudge {
    pub fn new() -> Self {
        Self::default()
    }

    /// Judges the silence at `now` given the time of the UI thread's `last_beat` (`None` before
    /// its first). `paused` is true while the OS reports a suspend or lock.
    pub fn observe(&mut self, now: Duration, last_beat: Option<Duration>, paused: bool) -> Verdict {
        if self
            .last_check
            .is_some_and(|before| now.saturating_sub(before) > SCHEDULE_GAP)
        {
            self.quiet_until(now + RESUME_GRACE);
        }
        self.last_check = Some(now);

        if paused {
            self.was_paused = true;
            return Verdict::Fine;
        }
        if std::mem::take(&mut self.was_paused) {
            self.quiet_until(now + RESUME_GRACE);
        }
        let Some(last_beat) = last_beat else {
            return Verdict::Fine;
        };
        if self.quiet_until.is_some_and(|until| now < until) {
            return Verdict::Fine;
        }
        let silent = now.saturating_sub(last_beat);
        if silent <= STALL_AFTER || self.reported_beat == Some(last_beat) {
            return Verdict::Fine;
        }
        self.reported_beat = Some(last_beat);
        Verdict::Stalled(silent)
    }

    /// Ignores silence until `until`; used after the user chose to keep waiting.
    pub fn quiet_until(&mut self, until: Duration) {
        self.quiet_until = Some(self.quiet_until.map_or(until, |current| current.max(until)));
    }

    /// Forgets the reported stall, so the same silence is reported again.
    pub fn rearm(&mut self) {
        self.reported_beat = None;
    }
}

/// Where the watchdog reads time and the heartbeat from.
pub trait WatchSource {
    fn now(&self) -> Duration;
    fn last_beat(&self) -> Option<Duration>;
    fn paused(&self) -> bool;
}

impl WatchSource for Heartbeat {
    fn now(&self) -> Duration {
        Heartbeat::now(self)
    }

    fn last_beat(&self) -> Option<Duration> {
        Heartbeat::last_beat(self)
    }

    /// A breakpoint stalls the thread on purpose.
    fn paused(&self) -> bool {
        self.is_paused() || DebuggerCheck::attached()
    }
}

/// The user's answer to the stall prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Restart,
    KeepWaiting,
}

/// What the watchdog asks and does.
pub trait StallPrompt {
    /// Asks whether to restart; blocks until answered.
    fn ask(&mut self, silent: Duration) -> Answer;
    /// Starts Transitus again and ends this process.
    fn restart(&mut self);
}

/// Polls a [`WatchSource`] and prompts on a stall.
pub struct UiWatchdog<S, P> {
    source: S,
    prompt: P,
    judge: StallJudge,
}

impl<S: WatchSource, P: StallPrompt> UiWatchdog<S, P> {
    pub fn new(source: S, prompt: P) -> Self {
        Self {
            source,
            prompt,
            judge: StallJudge::new(),
        }
    }

    /// One look. On a stall: logs, asks, and restarts when the user says so and the UI thread
    /// is still silent; otherwise looks again after [`REARM_AFTER`].
    pub fn check(&mut self) {
        let now = self.source.now();
        let verdict = self
            .judge
            .observe(now, self.source.last_beat(), self.source.paused());
        let Verdict::Stalled(silent) = verdict else {
            return;
        };
        tracing::error!(
            target: "transitus::graphics",
            "UI thread has not run for {} s",
            silent.as_secs()
        );
        let answer = self.prompt.ask(silent);
        let still_stalled = self
            .source
            .last_beat()
            .is_none_or(|beat| self.source.now().saturating_sub(beat) > STALL_AFTER);
        if answer == Answer::Restart && still_stalled {
            self.prompt.restart();
        }
        self.judge.rearm();
        self.judge.quiet_until(self.source.now() + REARM_AFTER);
    }

    /// Checks every [`CHECK_INTERVAL`] while `sleep` returns true.
    pub fn run(&mut self, mut sleep: impl FnMut(Duration) -> bool) {
        while sleep(CHECK_INTERVAL) {
            self.check();
        }
    }
}

/// Whether a debugger is attached to this process.
struct DebuggerCheck;

impl DebuggerCheck {
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn attached() -> bool {
        // SAFETY: takes no arguments and reads a flag of the process.
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::IsDebuggerPresent() != 0 }
    }

    #[cfg(not(windows))]
    fn attached() -> bool {
        false
    }
}

/// The prompt of the real process: a native Yes/No box on Windows, a log line elsewhere.
pub struct SystemPrompt;

impl StallPrompt for SystemPrompt {
    fn ask(&mut self, _silent: Duration) -> Answer {
        if crate::console::ask_yes_no(crate::strings::UI_STALLED_PROMPT) {
            Answer::Restart
        } else {
            Answer::KeepWaiting
        }
    }

    fn restart(&mut self) {
        match crate::gpu_relaunch::GpuRelaunch::relaunch_this_process() {
            Ok(()) => {
                tracing::info!(target: "transitus::graphics", "restarting after the UI thread stalled");
                std::process::exit(i32::from(crate::console::EXIT_UI_STALLED));
            }
            Err(reason) => {
                tracing::error!(target: "transitus::graphics", "not restarting after the UI thread stalled: {reason}");
            }
        }
    }
}

impl UiWatchdog<Heartbeat, SystemPrompt> {
    /// Starts the watchdog of this process on a thread of its own.
    pub fn spawn() {
        let spawned = std::thread::Builder::new()
            .name("ui-watchdog".to_owned())
            .spawn(|| {
                UiWatchdog::new(Heartbeat::process(), SystemPrompt).run(|interval| {
                    std::thread::sleep(interval);
                    true
                });
            });
        if let Err(err) = spawned {
            tracing::warn!(error = %err, "the UI watchdog did not start");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use super::*;

    const fn s(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn judge_at(judge: &mut StallJudge, now: u64, beat: Option<u64>, paused: bool) -> Verdict {
        judge.observe(s(now), beat.map(s), paused)
    }

    #[test]
    fn nineteen_seconds_of_silence_is_fine_and_twenty_one_is_a_stall() {
        let mut judge = StallJudge::new();
        assert_eq!(judge_at(&mut judge, 119, Some(100), false), Verdict::Fine);
        assert_eq!(
            judge_at(&mut judge, 121, Some(100), false),
            Verdict::Stalled(s(21))
        );
    }

    #[test]
    fn no_beat_yet_is_never_a_stall() {
        let mut judge = StallJudge::new();
        assert_eq!(judge_at(&mut judge, 500, None, false), Verdict::Fine);
    }

    #[test]
    fn silence_while_paused_is_ignored() {
        let mut judge = StallJudge::new();
        assert_eq!(judge_at(&mut judge, 100, Some(10), true), Verdict::Fine);
        assert_eq!(judge_at(&mut judge, 102, Some(10), true), Verdict::Fine);
    }

    #[test]
    fn after_a_pause_the_grace_period_hides_the_silence_then_a_stall_counts() {
        let mut judge = StallJudge::new();
        judge_at(&mut judge, 100, Some(10), true);
        judge_at(&mut judge, 102, Some(10), true);
        assert_eq!(judge_at(&mut judge, 104, Some(10), false), Verdict::Fine);
        for now in [114, 124, 133] {
            assert_eq!(judge_at(&mut judge, now, Some(10), false), Verdict::Fine);
        }
        assert_eq!(
            judge_at(&mut judge, 136, Some(10), false),
            Verdict::Stalled(s(126))
        );
    }

    #[test]
    fn a_missed_schedule_counts_as_a_resume() {
        let mut judge = StallJudge::new();
        judge_at(&mut judge, 100, Some(99), false);
        // The machine slept: the next check is a minute late and the UI has not beaten yet.
        assert_eq!(judge_at(&mut judge, 160, Some(99), false), Verdict::Fine);
        for now in (162..=188).step_by(2) {
            assert_eq!(judge_at(&mut judge, now, Some(99), false), Verdict::Fine);
        }
        assert!(matches!(
            judge_at(&mut judge, 192, Some(99), false),
            Verdict::Stalled(_)
        ));
    }

    #[test]
    fn a_beat_resets_the_stall_and_the_next_one_is_reported_again() {
        let mut judge = StallJudge::new();
        assert!(matches!(
            judge_at(&mut judge, 121, Some(100), false),
            Verdict::Stalled(_)
        ));
        assert_eq!(judge_at(&mut judge, 123, Some(100), false), Verdict::Fine);
        for now in (125..=143).step_by(2) {
            assert_eq!(judge_at(&mut judge, now, Some(124), false), Verdict::Fine);
        }
        assert!(matches!(
            judge_at(&mut judge, 145, Some(124), false),
            Verdict::Stalled(_)
        ));
    }

    #[test]
    fn heartbeat_pause_ends_with_the_next_beat() {
        let beat = Heartbeat::new();
        assert!(!beat.is_paused());
        beat.beat();
        std::thread::sleep(Duration::from_millis(3));
        beat.pause();
        assert!(beat.is_paused());
        std::thread::sleep(Duration::from_millis(3));
        beat.beat();
        assert!(!beat.is_paused());
    }

    #[test]
    fn heartbeat_has_no_beat_until_the_first() {
        let beat = Heartbeat::new();
        assert_eq!(beat.last_beat(), None);
        beat.beat();
        assert!(beat.last_beat().is_some());
    }

    /// A clock the test moves and a beat it sets.
    #[derive(Clone, Default)]
    struct FakeSource {
        now: Rc<Cell<u64>>,
        beat: Rc<Cell<Option<u64>>>,
    }

    impl WatchSource for FakeSource {
        fn now(&self) -> Duration {
            s(self.now.get())
        }

        fn last_beat(&self) -> Option<Duration> {
            self.beat.get().map(s)
        }

        fn paused(&self) -> bool {
            false
        }
    }

    struct FakePrompt {
        answers: RefCell<Vec<Answer>>,
        asked: Rc<Cell<u32>>,
        restarted: Rc<Cell<u32>>,
    }

    impl StallPrompt for FakePrompt {
        fn ask(&mut self, _silent: Duration) -> Answer {
            self.asked.set(self.asked.get() + 1);
            self.answers.borrow_mut().remove(0)
        }

        fn restart(&mut self) {
            self.restarted.set(self.restarted.get() + 1);
        }
    }

    struct Harness {
        source: FakeSource,
        asked: Rc<Cell<u32>>,
        restarted: Rc<Cell<u32>>,
        watchdog: UiWatchdog<FakeSource, FakePrompt>,
    }

    impl Harness {
        fn new(answers: Vec<Answer>) -> Self {
            let source = FakeSource::default();
            let asked = Rc::new(Cell::new(0));
            let restarted = Rc::new(Cell::new(0));
            let prompt = FakePrompt {
                answers: RefCell::new(answers),
                asked: asked.clone(),
                restarted: restarted.clone(),
            };
            Self {
                watchdog: UiWatchdog::new(source.clone(), prompt),
                source,
                asked,
                restarted,
            }
        }

        fn at(&self, now: u64) {
            self.source.now.set(now);
        }
    }

    #[test]
    fn the_prompt_is_shown_once_per_stall_and_again_only_after_the_rearm() {
        let mut harness = Harness::new(vec![Answer::KeepWaiting, Answer::KeepWaiting]);
        harness.source.beat.set(Some(100));
        harness.at(121);
        harness.watchdog.check();
        assert_eq!(harness.asked.get(), 1);

        for now in (123..=180).step_by(5) {
            harness.at(now);
            harness.watchdog.check();
            assert_eq!(harness.asked.get(), 1, "silent during the rearm period");
        }

        harness.at(182);
        harness.watchdog.check();
        assert_eq!(harness.asked.get(), 2, "asked again once re-armed");
        assert_eq!(harness.restarted.get(), 0);
    }

    #[test]
    fn yes_restarts_while_the_ui_is_still_silent() {
        let mut harness = Harness::new(vec![Answer::Restart]);
        harness.source.beat.set(Some(100));
        harness.at(121);
        harness.watchdog.check();
        assert_eq!(harness.restarted.get(), 1);
    }

    #[test]
    fn yes_after_the_ui_thread_ran_again_does_not_restart() {
        struct RecoversWhileAsking {
            source: FakeSource,
            restarted: Rc<Cell<u32>>,
        }
        impl StallPrompt for RecoversWhileAsking {
            fn ask(&mut self, _silent: Duration) -> Answer {
                self.source.now.set(130);
                self.source.beat.set(Some(129));
                Answer::Restart
            }
            fn restart(&mut self) {
                self.restarted.set(self.restarted.get() + 1);
            }
        }
        let source = FakeSource::default();
        source.beat.set(Some(100));
        source.now.set(121);
        let restarted = Rc::new(Cell::new(0));
        let mut watchdog = UiWatchdog::new(
            source.clone(),
            RecoversWhileAsking {
                source,
                restarted: restarted.clone(),
            },
        );
        watchdog.check();
        assert_eq!(restarted.get(), 0);
    }

    #[test]
    fn run_checks_until_the_sleep_says_stop() {
        let mut harness = Harness::new(vec![Answer::KeepWaiting]);
        harness.source.beat.set(Some(100));
        harness.at(121);
        let mut sleeps = 0;
        harness.watchdog.run(|interval| {
            assert_eq!(interval, CHECK_INTERVAL);
            sleeps += 1;
            sleeps <= 3
        });
        assert_eq!(sleeps, 4);
        assert_eq!(harness.asked.get(), 1);
    }
}
