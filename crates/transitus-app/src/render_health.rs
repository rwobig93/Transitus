//! What the app knows about the renderer: rebuilt after a lost graphics device, running without a
//! GPU, or not answering at all.
//!
//! [`RenderHealth`] is pure state. The app polls it once per second with a [`RecoverySnapshot`]
//! (the rebuild outcomes of `transitus-gpu-recovery`) and the log-derived [`GraphicsSnapshot`],
//! and acts on the [`HealthEvent`]s it returns. The rebuild outcomes are the primary signal; the
//! log signals (a present-failure streak, a suspected lost device) only matter when no rebuild
//! answers them in time.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use transitus_core::logging::GraphicsSnapshot;
use transitus_gpu_recovery::{DeviceLoss, Outcome, Rebuild};

/// How long a loss or a failing present may go without a rebuild outcome before the app is
/// restarted.
pub const REBUILD_PATIENCE: Duration = Duration::from_secs(15);
/// After an outcome the log signals still describe the old device; they are ignored this long.
pub const SETTLE: Duration = Duration::from_secs(30);
/// Present failures in a row that count as a stopped renderer.
pub const PRESENT_STREAK: u32 = 5;

/// Whether the shader widgets (terminal, remote display) can draw. False while the interim
/// software renderer is in use, which draws the chrome but not shader primitives.
static SHADERS_AVAILABLE: AtomicBool = AtomicBool::new(true);

/// The rebuild state of `transitus-gpu-recovery` at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoverySnapshot {
    pub loss_generation: u64,
    pub outcome_version: u64,
    pub outcome: Option<Outcome>,
}

impl RecoverySnapshot {
    pub fn current() -> Self {
        Self {
            loss_generation: DeviceLoss::generation(),
            outcome_version: Rebuild::outcome_version(),
            outcome: Rebuild::last_outcome(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
    Normal,
    /// A device was lost and no rebuild outcome has come yet.
    Rebuilding {
        since: Instant,
    },
    /// Drawing with the software renderer; the GPU is retried.
    Degraded {
        since: Instant,
    },
    /// No renderer could be created.
    Failed {
        since: Instant,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaunchReason {
    /// The rebuild gave up after too many rebuilds in a short time.
    RebuildGaveUp,
    /// The renderer failed or lost its device and no rebuild answered in time.
    NoRebuild,
}

impl std::fmt::Display for RelaunchReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::RebuildGaveUp => "the renderer rebuild gave up",
            Self::NoRebuild => "no renderer rebuild followed a graphics failure",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthEvent {
    Rebuilt { adapter: String },
    EnteredDegraded,
    LeftDegraded,
    NeedsRelaunch(RelaunchReason),
}

/// Tracks the renderer's health. See the module docs.
#[derive(Debug)]
pub struct RenderHealth {
    state: HealthState,
    seen_generation: u64,
    seen_outcome_version: u64,
    /// Since when something is wrong and unanswered.
    trouble_since: Option<Instant>,
    /// The log signals are ignored until then (they describe the device before the outcome).
    settled_at: Option<Instant>,
    relaunch_signalled: bool,
    /// The user hid the no graphics device pill; it returns when the state changes.
    pill_dismissed: bool,
}

impl Default for RenderHealth {
    fn default() -> Self {
        Self::new()
    }
}

impl RenderHealth {
    pub fn new() -> Self {
        Self::starting_at(&RecoverySnapshot::current())
    }

    /// Health that treats everything up to `recovery` as already seen.
    pub fn starting_at(recovery: &RecoverySnapshot) -> Self {
        Self {
            state: HealthState::Normal,
            seen_generation: recovery.loss_generation,
            seen_outcome_version: recovery.outcome_version,
            trouble_since: None,
            settled_at: None,
            relaunch_signalled: false,
            pill_dismissed: false,
        }
    }

    #[cfg(test)]
    pub fn state(&self) -> HealthState {
        self.state
    }

    pub fn is_degraded(&self) -> bool {
        matches!(self.state, HealthState::Degraded { .. })
    }

    /// Whether the no graphics device pill shows: degraded and not dismissed since it began.
    pub fn shows_pill(&self) -> bool {
        self.is_degraded() && !self.pill_dismissed
    }

    /// Hides the pill until the state changes.
    pub fn dismiss_pill(&mut self) {
        self.pill_dismissed = true;
    }

    /// Whether the shader widgets can draw, as published by [`Self::publish`].
    pub fn shaders_available() -> bool {
        SHADERS_AVAILABLE.load(Ordering::Relaxed)
    }

    /// Makes [`Self::shaders_available`] follow this health.
    pub fn publish(&self) {
        SHADERS_AVAILABLE.store(!self.is_degraded(), Ordering::Relaxed);
    }

    /// Takes the latest state of the recovery and the log signals and returns what changed.
    /// Polls with nothing new return nothing.
    pub fn observe(
        &mut self,
        now: Instant,
        recovery: &RecoverySnapshot,
        graphics: &GraphicsSnapshot,
    ) -> Vec<HealthEvent> {
        let before = self.state;
        let mut events = Vec::new();
        if recovery.loss_generation != self.seen_generation {
            self.seen_generation = recovery.loss_generation;
            if self.state == HealthState::Normal {
                self.state = HealthState::Rebuilding { since: now };
            }
        }
        if recovery.outcome_version != self.seen_outcome_version {
            self.seen_outcome_version = recovery.outcome_version;
            if let Some(outcome) = &recovery.outcome {
                self.apply(now, outcome, &mut events);
            }
        }
        self.watch_trouble(now, graphics, &mut events);
        if self.state != before {
            self.pill_dismissed = false;
        }
        events
    }

    fn apply(&mut self, now: Instant, outcome: &Outcome, events: &mut Vec<HealthEvent>) {
        match outcome {
            Outcome::Rebuilt { adapter, .. } => {
                if self.is_degraded() {
                    events.push(HealthEvent::LeftDegraded);
                }
                events.push(HealthEvent::Rebuilt {
                    adapter: adapter.clone(),
                });
                self.state = HealthState::Normal;
                self.settle(now);
            }
            Outcome::Degraded { .. } => {
                if !self.is_degraded() {
                    events.push(HealthEvent::EnteredDegraded);
                    self.state = HealthState::Degraded { since: now };
                }
                self.settle(now);
            }
            Outcome::Failed { .. } => {
                // A failed retry while degraded keeps the software renderer.
                if !self.is_degraded() {
                    self.state = HealthState::Failed { since: now };
                }
            }
            Outcome::GaveUp => {
                self.state = HealthState::Failed { since: now };
                self.signal_relaunch(RelaunchReason::RebuildGaveUp, events);
            }
        }
    }

    fn settle(&mut self, now: Instant) {
        self.trouble_since = None;
        self.settled_at = Some(now + SETTLE);
        self.relaunch_signalled = false;
    }

    fn signal_relaunch(&mut self, reason: RelaunchReason, events: &mut Vec<HealthEvent>) {
        if !self.relaunch_signalled {
            self.relaunch_signalled = true;
            events.push(HealthEvent::NeedsRelaunch(reason));
        }
    }

    /// Starts, keeps or ends the clock of an unanswered failure, and asks for a relaunch when it
    /// runs past [`REBUILD_PATIENCE`].
    fn watch_trouble(
        &mut self,
        now: Instant,
        graphics: &GraphicsSnapshot,
        events: &mut Vec<HealthEvent>,
    ) {
        let settled = self.settled_at.is_none_or(|until| now >= until);
        let signalled = settled
            && self.state == HealthState::Normal
            && (graphics.consecutive_present_failures >= PRESENT_STREAK
                || graphics.device_lost_suspected);
        let troubled = signalled
            || matches!(
                self.state,
                HealthState::Rebuilding { .. } | HealthState::Failed { .. }
            );
        if !troubled {
            self.trouble_since = None;
            return;
        }
        let since = *self.trouble_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= REBUILD_PATIENCE {
            self.signal_relaunch(RelaunchReason::NoRebuild, events);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTX: &str = "NVIDIA GeForce RTX 5090";

    fn rebuilt() -> Outcome {
        Outcome::Rebuilt {
            backend: "Dx12".into(),
            adapter: RTX.into(),
        }
    }

    fn degraded() -> Outcome {
        Outcome::Degraded {
            backend: "tiny-skia".into(),
        }
    }

    fn quiet() -> GraphicsSnapshot {
        GraphicsSnapshot::default()
    }

    fn failing() -> GraphicsSnapshot {
        GraphicsSnapshot {
            consecutive_present_failures: PRESENT_STREAK,
            ..GraphicsSnapshot::default()
        }
    }

    /// A health with a fake clock and a hand-driven recovery state.
    struct Rig {
        health: RenderHealth,
        start: Instant,
        recovery: RecoverySnapshot,
    }

    impl Rig {
        fn new() -> Self {
            let recovery = RecoverySnapshot::default();
            Self {
                health: RenderHealth::starting_at(&recovery),
                start: Instant::now(),
                recovery,
            }
        }

        fn lose(&mut self) {
            self.recovery.loss_generation += 1;
        }

        fn outcome(&mut self, outcome: Outcome) {
            self.recovery.outcome_version += 1;
            self.recovery.outcome = Some(outcome);
        }

        fn poll(&mut self, secs: u64, graphics: &GraphicsSnapshot) -> Vec<HealthEvent> {
            let now = self.start + Duration::from_secs(secs);
            self.health.observe(now, &self.recovery, graphics)
        }
    }

    #[test]
    fn a_rebuilt_outcome_gives_one_event_and_returns_to_normal() {
        let mut rig = Rig::new();
        rig.lose();
        assert_eq!(rig.poll(0, &quiet()), []);
        assert!(matches!(rig.health.state(), HealthState::Rebuilding { .. }));

        rig.outcome(rebuilt());
        assert_eq!(
            rig.poll(1, &quiet()),
            [HealthEvent::Rebuilt {
                adapter: RTX.into()
            }]
        );
        assert_eq!(rig.health.state(), HealthState::Normal);
        assert_eq!(rig.poll(2, &quiet()), [], "the same outcome is not news");
        assert_eq!(rig.poll(60, &quiet()), []);
    }

    #[test]
    fn degraded_then_rebuilt_leaves_degraded_before_reporting_the_rebuild() {
        let mut rig = Rig::new();
        rig.lose();
        rig.outcome(degraded());
        assert_eq!(rig.poll(0, &quiet()), [HealthEvent::EnteredDegraded]);
        assert!(rig.health.is_degraded());

        // A repeated degraded outcome (a failed GPU retry) changes nothing.
        rig.outcome(degraded());
        assert_eq!(rig.poll(5, &quiet()), []);
        rig.outcome(Outcome::Failed { error: "x".into() });
        assert_eq!(rig.poll(6, &quiet()), []);
        assert!(rig.health.is_degraded());

        rig.outcome(rebuilt());
        assert_eq!(
            rig.poll(10, &quiet()),
            [
                HealthEvent::LeftDegraded,
                HealthEvent::Rebuilt {
                    adapter: RTX.into()
                }
            ]
        );
        assert!(!rig.health.is_degraded());
    }

    #[test]
    fn giving_up_asks_for_a_relaunch_once() {
        let mut rig = Rig::new();
        rig.lose();
        rig.outcome(Outcome::GaveUp);
        assert_eq!(
            rig.poll(0, &quiet()),
            [HealthEvent::NeedsRelaunch(RelaunchReason::RebuildGaveUp)]
        );
        assert_eq!(rig.poll(1, &quiet()), []);
        assert_eq!(
            rig.poll(60, &quiet()),
            [],
            "the stopped renderer is not asked about twice"
        );
    }

    #[test]
    fn a_present_streak_without_an_outcome_asks_for_a_relaunch_after_the_patience() {
        let mut rig = Rig::new();
        assert_eq!(rig.poll(0, &failing()), []);
        assert_eq!(rig.poll(14, &failing()), []);
        assert_eq!(
            rig.poll(15, &failing()),
            [HealthEvent::NeedsRelaunch(RelaunchReason::NoRebuild)]
        );
        assert_eq!(rig.poll(16, &failing()), []);
    }

    #[test]
    fn an_outcome_before_the_patience_ends_it_even_while_the_log_still_complains() {
        let mut rig = Rig::new();
        assert_eq!(rig.poll(0, &failing()), []);
        rig.lose();
        rig.outcome(rebuilt());
        assert_eq!(
            rig.poll(10, &failing()),
            [HealthEvent::Rebuilt {
                adapter: RTX.into()
            }]
        );
        // The failures of the old device are still in the log summary.
        for secs in [16, 25, 39] {
            assert_eq!(rig.poll(secs, &failing()), [], "at {secs}s");
        }
    }

    #[test]
    fn a_suspected_loss_counts_like_a_streak() {
        let mut rig = Rig::new();
        let lost = GraphicsSnapshot {
            device_lost_suspected: true,
            ..GraphicsSnapshot::default()
        };
        assert_eq!(rig.poll(0, &lost), []);
        assert_eq!(
            rig.poll(15, &lost),
            [HealthEvent::NeedsRelaunch(RelaunchReason::NoRebuild)]
        );
    }

    #[test]
    fn a_streak_that_ends_resets_the_clock() {
        let mut rig = Rig::new();
        assert_eq!(rig.poll(0, &failing()), []);
        assert_eq!(rig.poll(10, &quiet()), []);
        assert_eq!(rig.poll(12, &failing()), []);
        assert_eq!(
            rig.poll(26, &failing()),
            [],
            "14 s since the streak came back"
        );
    }

    #[test]
    fn a_loss_nobody_rebuilds_asks_for_a_relaunch() {
        let mut rig = Rig::new();
        rig.lose();
        assert_eq!(rig.poll(0, &quiet()), []);
        assert_eq!(
            rig.poll(15, &quiet()),
            [HealthEvent::NeedsRelaunch(RelaunchReason::NoRebuild)]
        );
    }

    #[test]
    fn a_quiet_renderer_reports_nothing_however_often_it_is_polled() {
        let mut rig = Rig::new();
        for secs in 0..120 {
            assert_eq!(rig.poll(secs, &quiet()), []);
        }
    }

    #[test]
    fn the_published_flag_follows_the_degraded_state() {
        let mut rig = Rig::new();
        rig.lose();
        rig.outcome(degraded());
        let _ = rig.poll(0, &quiet());
        rig.health.publish();
        assert!(!RenderHealth::shaders_available());

        rig.outcome(rebuilt());
        let _ = rig.poll(1, &quiet());
        rig.health.publish();
        assert!(RenderHealth::shaders_available());
    }
}
