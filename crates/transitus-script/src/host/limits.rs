use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::api::{CancelToken, EngineId, ErrorKind, ScriptError};

/// The resource limits of one script run, the same for every in-process engine so a script
/// author sets one limit whatever the language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most memory the engine's heap may hold.
    pub memory_bytes: usize,
    /// The most interrupt checks a run may pass. Luau checks at every loop iteration and call,
    /// so this bounds CPU work, not waiting.
    pub max_steps: u64,
    /// The longest a run may take, waits included.
    pub wall_clock: Duration,
    /// The most CPU time an out-of-process run may use, when shorter than the wall clock (which
    /// is its CPU limit otherwise).
    pub cpu_time: Option<Duration>,
}

impl Limits {
    pub const DEFAULT_MEMORY_BYTES: usize = 64 * 1024 * 1024;
    pub const DEFAULT_MAX_STEPS: u64 = 1_000_000_000;
    pub const DEFAULT_WALL_CLOCK: Duration = Duration::from_secs(60 * 60);

    /// The CPU time limit of an out-of-process run.
    pub fn cpu_limit(&self) -> Duration {
        self.cpu_time
            .map_or(self.wall_clock, |cpu| cpu.min(self.wall_clock))
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_bytes: Self::DEFAULT_MEMORY_BYTES,
            max_steps: Self::DEFAULT_MAX_STEPS,
            wall_clock: Self::DEFAULT_WALL_CLOCK,
            cpu_time: None,
        }
    }
}

/// Why a run was stopped from outside the script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    Cancelled,
    Steps,
    WallClock,
    Memory,
}

impl Stop {
    const ALL: [Self; 4] = [Self::Cancelled, Self::Steps, Self::WallClock, Self::Memory];

    pub fn kind(self) -> ErrorKind {
        match self {
            Self::Cancelled => ErrorKind::Cancelled,
            Self::Steps | Self::WallClock | Self::Memory => ErrorKind::ResourceLimit,
        }
    }

    pub fn to_error(self, engine: EngineId) -> ScriptError {
        ScriptError::new(engine, self.kind(), self.to_string())
    }

    fn code(self) -> u8 {
        self as u8 + 1
    }
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cancelled => "the script was cancelled",
            Self::Steps => "the script exceeded its instruction limit",
            Self::WallClock => "the script exceeded its time limit",
            Self::Memory => "the script exceeded its memory limit",
        })
    }
}

impl std::error::Error for Stop {}

/// The running account of one run against its [`Limits`] and cancel token, shared by the
/// engine's interrupt hook and every blocking operation the host performs for the script. The
/// first stop is remembered, so a script that catches the error cannot run on: every later
/// check fails the same way.
#[derive(Clone, Debug)]
pub struct Budget(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    limits: Limits,
    deadline: Instant,
    cancel: CancelToken,
    steps: AtomicU64,
    stopped: AtomicU8,
}

/// The clock is read once per this many steps; a step is far cheaper than reading it.
const CLOCK_EVERY: u64 = 1024;

impl Budget {
    pub fn start(limits: Limits, cancel: CancelToken) -> Self {
        Self(Arc::new(Inner {
            limits,
            deadline: Instant::now() + limits.wall_clock,
            cancel,
            steps: AtomicU64::new(0),
            stopped: AtomicU8::new(0),
        }))
    }

    pub fn limits(&self) -> &Limits {
        &self.0.limits
    }

    pub fn deadline(&self) -> Instant {
        self.0.deadline
    }

    pub fn cancel_token(&self) -> &CancelToken {
        &self.0.cancel
    }

    /// Counts one step of script work, then checks like [`Budget::check`].
    pub fn tick(&self) -> Result<(), Stop> {
        let steps = self.0.steps.fetch_add(1, Ordering::Relaxed) + 1;
        if steps > self.0.limits.max_steps {
            return Err(self.stop(Stop::Steps));
        }
        if let Some(stop) = self.stopped() {
            return Err(stop);
        }
        if self.0.cancel.is_cancelled() {
            return Err(self.stop(Stop::Cancelled));
        }
        if steps.is_multiple_of(CLOCK_EVERY) && Instant::now() >= self.0.deadline {
            return Err(self.stop(Stop::WallClock));
        }
        Ok(())
    }

    /// Fails once the run is cancelled or out of time, or was stopped before.
    pub fn check(&self) -> Result<(), Stop> {
        if let Some(stop) = self.stopped() {
            return Err(stop);
        }
        if self.0.cancel.is_cancelled() {
            return Err(self.stop(Stop::Cancelled));
        }
        if Instant::now() >= self.0.deadline {
            return Err(self.stop(Stop::WallClock));
        }
        Ok(())
    }

    /// Records `stop` unless an earlier one is recorded, and returns the one that holds.
    pub fn stop(&self, stop: Stop) -> Stop {
        match self
            .0
            .stopped
            .compare_exchange(0, stop.code(), Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => stop,
            Err(code) => Self::decode(code).unwrap_or(stop),
        }
    }

    /// The first stop of the run, if any.
    pub fn stopped(&self) -> Option<Stop> {
        Self::decode(self.0.stopped.load(Ordering::Acquire))
    }

    /// Time left before the wall-clock limit.
    pub fn remaining(&self) -> Duration {
        self.0.deadline.saturating_duration_since(Instant::now())
    }

    fn decode(code: u8) -> Option<Stop> {
        Stop::ALL.into_iter().find(|stop| stop.code() == code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(max_steps: u64, wall_clock: Duration) -> Limits {
        Limits {
            max_steps,
            wall_clock,
            ..Limits::default()
        }
    }

    #[test]
    fn the_step_limit_stops_the_run_and_stays_stopped() {
        let budget = Budget::start(limits(3, Duration::from_secs(60)), CancelToken::new());

        assert!(budget.tick().is_ok());
        assert!(budget.tick().is_ok());
        assert!(budget.tick().is_ok());
        assert_eq!(budget.tick(), Err(Stop::Steps));
        assert_eq!(budget.check(), Err(Stop::Steps));
        assert_eq!(budget.stopped(), Some(Stop::Steps));
    }

    #[test]
    fn a_cancel_is_seen_at_the_next_check() {
        let cancel = CancelToken::new();
        let budget = Budget::start(Limits::default(), cancel.clone());

        cancel.cancel();

        assert_eq!(budget.tick(), Err(Stop::Cancelled));
        assert_eq!(Stop::Cancelled.kind(), ErrorKind::Cancelled);
    }

    #[test]
    fn the_wall_clock_limit_is_checked_without_steps() {
        let budget = Budget::start(limits(u64::MAX, Duration::ZERO), CancelToken::new());

        assert_eq!(budget.check(), Err(Stop::WallClock));
        assert_eq!(Stop::WallClock.kind(), ErrorKind::ResourceLimit);
    }

    #[test]
    fn the_cpu_limit_is_the_wall_clock_unless_set_shorter() {
        let wall_clock = Duration::from_secs(60);
        let cpu = |cpu_time| Limits {
            wall_clock,
            cpu_time,
            ..Limits::default()
        };

        assert_eq!(cpu(None).cpu_limit(), wall_clock);
        assert_eq!(
            cpu(Some(Duration::from_secs(2))).cpu_limit(),
            Duration::from_secs(2)
        );
        assert_eq!(cpu(Some(Duration::from_secs(600))).cpu_limit(), wall_clock);
    }

    #[test]
    fn the_first_stop_wins() {
        let budget = Budget::start(Limits::default(), CancelToken::new());

        assert_eq!(budget.stop(Stop::Memory), Stop::Memory);
        assert_eq!(budget.stop(Stop::Cancelled), Stop::Memory);
        assert_eq!(budget.stopped(), Some(Stop::Memory));
    }
}
