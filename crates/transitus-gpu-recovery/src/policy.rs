//! When to recover a window surface, rebuild the renderer, retry a rebuild, or give up.
//!
//! - A window surface is recovered at most once per [`SURFACE_RECOVERY_INTERVAL`] (upstream
//!   iced#3478); a surface that keeps failing then waits instead of spinning the event loop.
//! - `Timeout` only redraws and never escalates.
//! - [`SURFACE_RECOVERIES_BEFORE_REBUILD`] recoveries of one window without a successful present
//!   escalate to a rebuild, and so does a new loss generation, at once.
//! - A failed or software-only rebuild is retried after [`RETRY_DELAYS`] (the last one repeats).
//!   Retries do not count towards the storm limit, so waiting for a disabled adapter never gives
//!   up on its own.
//! - A rebuild that ended on a software adapter ([`RebuildResult::Software`]) probes the hardware
//!   every [`PROBE_INTERVAL`]; a failed probe is reported as `Software` again, so the interval
//!   stays. Probes are retries and never count towards the storm limit.
//! - More than [`STORM_REBUILDS`] triggered rebuilds within [`STORM_WINDOW`] give up for good.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::{Duration, Instant};

use crate::{Clock, SystemClock};

pub const SURFACE_RECOVERY_INTERVAL: Duration = Duration::from_secs(1);
pub const SURFACE_RECOVERIES_BEFORE_REBUILD: u32 = 3;
pub const RETRY_DELAYS: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(30),
];
/// How often a software renderer tries to return to the hardware.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(60);
pub const STORM_WINDOW: Duration = Duration::from_secs(120);
pub const STORM_REBUILDS: usize = 5;

/// Why presenting a window failed, as iced's `SurfaceError` minus `OutOfMemory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceFailure {
    Lost,
    Outdated,
    Timeout,
    Other,
}

/// How a rebuild ended, as far as the policy cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebuildResult {
    /// A GPU renderer is drawing.
    Rebuilt,
    /// Only the software renderer could be created.
    Degraded,
    /// A software adapter (WARP, llvmpipe) is drawing; the hardware is probed on a fixed interval.
    Software,
    /// No renderer could be created.
    Failed,
}

/// What the event loop should do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<W> {
    None,
    /// Recreate or reconfigure this window's surface and redraw it.
    RecoverSurface(W),
    /// Rebuild the renderer for every window now.
    Rebuild,
    /// Wake the loop after this long and ask [`RebuildPolicy::retry_due`].
    ScheduleRetry(Duration),
    /// Stop rebuilding; the renderer stays stopped.
    GiveUp,
}

#[derive(Debug, Default)]
struct WindowHealth {
    last_recovery: Option<Instant>,
    failed_recoveries: u32,
}

/// The rebuild rules, fed by the event loop. Pure apart from the [`Clock`].
#[derive(Debug)]
pub struct RebuildPolicy<W, C = SystemClock> {
    clock: C,
    windows: HashMap<W, WindowHealth>,
    seen_generation: u64,
    /// Start times of triggered rebuilds inside the storm window.
    rebuilds: VecDeque<Instant>,
    failed_rebuilds: usize,
    retry_at: Option<Instant>,
    gave_up: bool,
}

impl<W: Copy + Eq + Hash> RebuildPolicy<W, SystemClock> {
    /// A policy that treats losses up to `generation` as already handled.
    pub fn new(generation: u64) -> Self {
        Self::with_clock(SystemClock, generation)
    }
}

impl<W: Copy + Eq + Hash, C: Clock> RebuildPolicy<W, C> {
    pub fn with_clock(clock: C, generation: u64) -> Self {
        Self {
            clock,
            windows: HashMap::new(),
            seen_generation: generation,
            rebuilds: VecDeque::new(),
            failed_rebuilds: 0,
            retry_at: None,
            gave_up: false,
        }
    }

    pub fn has_given_up(&self) -> bool {
        self.gave_up
    }

    /// The process-wide loss generation; a new one rebuilds at once.
    pub fn device_lost(&mut self, generation: u64) -> Action<W> {
        if generation <= self.seen_generation {
            return Action::None;
        }
        self.seen_generation = generation;
        self.start_rebuild()
    }

    /// Someone outside the event loop asked for a rebuild.
    pub fn rebuild_requested(&mut self) -> Action<W> {
        self.start_rebuild()
    }

    pub fn surface_failed(&mut self, window: W, failure: SurfaceFailure) -> Action<W> {
        if self.gave_up || failure == SurfaceFailure::Timeout {
            return Action::None;
        }
        let now = self.clock.now();
        let health = self.windows.entry(window).or_default();
        if health
            .last_recovery
            .is_some_and(|at| now.saturating_duration_since(at) < SURFACE_RECOVERY_INTERVAL)
        {
            return Action::None;
        }
        health.last_recovery = Some(now);
        if health.failed_recoveries >= SURFACE_RECOVERIES_BEFORE_REBUILD {
            health.failed_recoveries = 0;
            return self.start_rebuild();
        }
        health.failed_recoveries += 1;
        Action::RecoverSurface(window)
    }

    pub fn presented(&mut self, window: W) {
        if let Some(health) = self.windows.get_mut(&window) {
            health.failed_recoveries = 0;
        }
    }

    pub fn rebuild_done(&mut self, result: RebuildResult) -> Action<W> {
        self.windows.clear();
        if result == RebuildResult::Rebuilt {
            self.failed_rebuilds = 0;
            self.retry_at = None;
            return Action::None;
        }
        if self.gave_up {
            return Action::None;
        }
        if result == RebuildResult::Software {
            self.failed_rebuilds = 0;
            self.retry_at = Some(self.clock.now() + PROBE_INTERVAL);
            return Action::ScheduleRetry(PROBE_INTERVAL);
        }
        let delay = RETRY_DELAYS[self.failed_rebuilds.min(RETRY_DELAYS.len() - 1)];
        self.failed_rebuilds += 1;
        self.retry_at = Some(self.clock.now() + delay);
        Action::ScheduleRetry(delay)
    }

    /// `Rebuild` once a scheduled retry is due; every earlier or repeated wake-up gets `None`.
    pub fn retry_due(&mut self) -> Action<W> {
        match self.retry_at {
            Some(at) if !self.gave_up && self.clock.now() >= at => {
                self.retry_at = None;
                Action::Rebuild
            }
            _ => Action::None,
        }
    }

    fn start_rebuild(&mut self) -> Action<W> {
        if self.gave_up {
            return Action::None;
        }
        let now = self.clock.now();
        while self
            .rebuilds
            .front()
            .is_some_and(|start| now.saturating_duration_since(*start) >= STORM_WINDOW)
        {
            let _ = self.rebuilds.pop_front();
        }
        self.retry_at = None;
        if self.rebuilds.len() >= STORM_REBUILDS {
            self.gave_up = true;
            return Action::GiveUp;
        }
        self.rebuilds.push_back(now);
        Action::Rebuild
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;

    #[derive(Clone)]
    struct FakeClock(Rc<Cell<Instant>>);

    impl FakeClock {
        fn advance(&self, by: Duration) {
            self.0.set(self.0.get() + by);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.0.get()
        }
    }

    const WINDOW: u32 = 1;
    const OTHER_WINDOW: u32 = 2;
    const AFTER_INTERVAL: Duration = Duration::from_millis(1100);

    fn policy() -> (RebuildPolicy<u32, FakeClock>, FakeClock) {
        let clock = FakeClock(Rc::new(Cell::new(Instant::now())));
        (RebuildPolicy::with_clock(clock.clone(), 0), clock)
    }

    #[test]
    fn a_surface_is_recovered_once_per_second() {
        let (mut policy, clock) = policy();

        assert_eq!(
            policy.surface_failed(WINDOW, SurfaceFailure::Other),
            Action::RecoverSurface(WINDOW)
        );
        clock.advance(Duration::from_millis(500));
        assert_eq!(
            policy.surface_failed(WINDOW, SurfaceFailure::Other),
            Action::None
        );
        assert_eq!(
            policy.surface_failed(OTHER_WINDOW, SurfaceFailure::Lost),
            Action::RecoverSurface(OTHER_WINDOW),
            "the limit is per window"
        );
        clock.advance(Duration::from_millis(600));
        assert_eq!(
            policy.surface_failed(WINDOW, SurfaceFailure::Outdated),
            Action::RecoverSurface(WINDOW)
        );
    }

    #[test]
    fn three_failed_recoveries_rebuild() {
        let (mut policy, clock) = policy();

        for _ in 0..SURFACE_RECOVERIES_BEFORE_REBUILD {
            assert_eq!(
                policy.surface_failed(WINDOW, SurfaceFailure::Other),
                Action::RecoverSurface(WINDOW)
            );
            clock.advance(AFTER_INTERVAL);
        }
        assert_eq!(
            policy.surface_failed(WINDOW, SurfaceFailure::Other),
            Action::Rebuild
        );
    }

    #[test]
    fn a_successful_present_resets_the_count() {
        let (mut policy, clock) = policy();

        for _ in 0..SURFACE_RECOVERIES_BEFORE_REBUILD {
            let _ = policy.surface_failed(WINDOW, SurfaceFailure::Lost);
            clock.advance(AFTER_INTERVAL);
        }
        policy.presented(WINDOW);
        for _ in 0..SURFACE_RECOVERIES_BEFORE_REBUILD {
            assert_eq!(
                policy.surface_failed(WINDOW, SurfaceFailure::Lost),
                Action::RecoverSurface(WINDOW)
            );
            clock.advance(AFTER_INTERVAL);
        }
        assert_eq!(
            policy.surface_failed(WINDOW, SurfaceFailure::Lost),
            Action::Rebuild
        );
    }

    #[test]
    fn a_new_loss_generation_rebuilds_at_once() {
        let (mut policy, _clock) = policy();

        assert_eq!(policy.device_lost(0), Action::None);
        assert_eq!(policy.device_lost(1), Action::Rebuild);
        assert_eq!(policy.device_lost(1), Action::None, "seen already");
        assert_eq!(policy.device_lost(3), Action::Rebuild);
    }

    #[test]
    fn losses_before_the_policy_existed_are_ignored() {
        let clock = FakeClock(Rc::new(Cell::new(Instant::now())));
        let mut policy = RebuildPolicy::<u32, _>::with_clock(clock, 4);

        assert_eq!(policy.device_lost(4), Action::None);
        assert_eq!(policy.device_lost(5), Action::Rebuild);
    }

    #[test]
    fn failed_rebuilds_back_off() {
        let (mut policy, clock) = policy();
        assert_eq!(policy.device_lost(1), Action::Rebuild);

        let expected = [1, 2, 4, 8, 16, 30, 30, 30];
        for (attempt, seconds) in expected.into_iter().enumerate() {
            let result = if attempt % 2 == 0 {
                RebuildResult::Failed
            } else {
                RebuildResult::Degraded
            };
            let delay = Duration::from_secs(seconds);
            assert_eq!(
                policy.rebuild_done(result),
                Action::ScheduleRetry(delay),
                "attempt {attempt}"
            );
            clock.advance(delay - Duration::from_millis(1));
            assert_eq!(policy.retry_due(), Action::None, "not due yet");
            clock.advance(Duration::from_millis(1));
            assert_eq!(policy.retry_due(), Action::Rebuild, "due");
            assert_eq!(policy.retry_due(), Action::None, "taken once");
        }
        assert!(!policy.has_given_up(), "retries are not a storm");
    }

    #[test]
    fn a_rebuilt_renderer_resets_the_backoff() {
        let (mut policy, clock) = policy();
        let _ = policy.device_lost(1);
        assert_eq!(
            policy.rebuild_done(RebuildResult::Failed),
            Action::ScheduleRetry(Duration::from_secs(1))
        );
        clock.advance(Duration::from_secs(1));
        assert_eq!(policy.retry_due(), Action::Rebuild);
        assert_eq!(
            policy.rebuild_done(RebuildResult::Failed),
            Action::ScheduleRetry(Duration::from_secs(2))
        );
        clock.advance(Duration::from_secs(2));
        assert_eq!(policy.retry_due(), Action::Rebuild);

        assert_eq!(policy.rebuild_done(RebuildResult::Rebuilt), Action::None);
        assert_eq!(policy.retry_due(), Action::None);
        let _ = policy.device_lost(2);
        assert_eq!(
            policy.rebuild_done(RebuildResult::Failed),
            Action::ScheduleRetry(Duration::from_secs(1))
        );
    }

    #[test]
    fn a_software_renderer_probes_the_hardware_every_minute_without_a_storm() {
        let (mut policy, clock) = policy();
        let _ = policy.device_lost(1);

        for _ in 0..(STORM_REBUILDS * 3) {
            assert_eq!(
                policy.rebuild_done(RebuildResult::Software),
                Action::ScheduleRetry(PROBE_INTERVAL)
            );
            clock.advance(PROBE_INTERVAL - Duration::from_millis(1));
            assert_eq!(policy.retry_due(), Action::None, "not due yet");
            clock.advance(Duration::from_millis(1));
            assert_eq!(policy.retry_due(), Action::Rebuild, "probe due");
        }
        assert!(!policy.has_given_up(), "probes are not a storm");
        assert_eq!(
            policy.rebuild_done(RebuildResult::Failed),
            Action::ScheduleRetry(Duration::from_secs(1)),
            "the backoff of failures starts over"
        );
        assert_eq!(policy.rebuild_done(RebuildResult::Rebuilt), Action::None);
        clock.advance(PROBE_INTERVAL);
        assert_eq!(policy.retry_due(), Action::None, "the hardware is back");
    }

    #[test]
    fn a_new_loss_replaces_a_scheduled_retry() {
        let (mut policy, clock) = policy();
        let _ = policy.device_lost(1);
        let _ = policy.rebuild_done(RebuildResult::Degraded);

        assert_eq!(policy.device_lost(2), Action::Rebuild);
        clock.advance(Duration::from_secs(5));
        assert_eq!(policy.retry_due(), Action::None);
    }

    #[test]
    fn the_sixth_rebuild_inside_two_minutes_gives_up() {
        let (mut policy, clock) = policy();

        for generation in 1..=STORM_REBUILDS as u64 {
            assert_eq!(policy.device_lost(generation), Action::Rebuild);
            assert_eq!(policy.rebuild_done(RebuildResult::Rebuilt), Action::None);
            clock.advance(Duration::from_secs(20));
        }
        assert_eq!(policy.device_lost(6), Action::GiveUp);
        assert!(policy.has_given_up());

        clock.advance(STORM_WINDOW);
        assert_eq!(policy.device_lost(7), Action::None, "giving up is final");
        assert_eq!(policy.rebuild_requested(), Action::None);
        assert_eq!(
            policy.surface_failed(WINDOW, SurfaceFailure::Other),
            Action::None
        );
        assert_eq!(policy.rebuild_done(RebuildResult::Failed), Action::None);
    }

    #[test]
    fn rebuilds_spread_over_more_than_two_minutes_continue() {
        let (mut policy, clock) = policy();

        for generation in 1..=12 {
            assert_eq!(
                policy.device_lost(generation),
                Action::Rebuild,
                "generation {generation}"
            );
            let _ = policy.rebuild_done(RebuildResult::Rebuilt);
            clock.advance(Duration::from_secs(25));
        }
        assert!(!policy.has_given_up());
    }

    #[test]
    fn escalations_and_requests_count_towards_the_storm() {
        let (mut policy, clock) = policy();

        for _ in 0..STORM_REBUILDS {
            assert_eq!(policy.rebuild_requested(), Action::Rebuild);
        }
        for _ in 0..SURFACE_RECOVERIES_BEFORE_REBUILD {
            let _ = policy.surface_failed(WINDOW, SurfaceFailure::Other);
            clock.advance(AFTER_INTERVAL);
        }
        assert_eq!(
            policy.surface_failed(WINDOW, SurfaceFailure::Other),
            Action::GiveUp
        );
    }

    #[test]
    fn timeout_never_escalates() {
        let (mut policy, clock) = policy();

        for _ in 0..20 {
            assert_eq!(
                policy.surface_failed(WINDOW, SurfaceFailure::Timeout),
                Action::None
            );
            clock.advance(AFTER_INTERVAL);
        }
        assert_eq!(
            policy.surface_failed(WINDOW, SurfaceFailure::Other),
            Action::RecoverSurface(WINDOW),
            "timeouts did not count as failed recoveries"
        );
    }
}
