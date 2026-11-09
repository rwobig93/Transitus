//! How long the app waits for the runs of the exit trigger.
//!
//! The wait ends when the runs are done, when the limit passes, or when the user stops it.
//! Time comes in as an [`Instant`], so tests move it freely.

use std::time::{Duration, Instant};

use transitus_core::model::TriggerSpec;

/// The most the app waits for the exit runs.
pub const EXIT_LIMIT: Duration = Duration::from_secs(TriggerSpec::EXIT_WAIT_SECS);

/// Where the wait stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitProgress {
    Waiting,
    /// Every exit run ended, or none started.
    Finished,
    /// The limit passed with runs still going: they are cancelled and the app quits.
    TimedOut,
    /// The user chose to close without waiting.
    Skipped,
}

impl ExitProgress {
    pub fn is_over(self) -> bool {
        self != Self::Waiting
    }
}

#[derive(Debug)]
pub struct ExitWait {
    deadline: Instant,
    skipped: bool,
}

impl ExitWait {
    /// A wait that began at `now` and ends after `limit` at the latest.
    pub fn begin(now: Instant, limit: Duration) -> Self {
        Self {
            deadline: now + limit,
            skipped: false,
        }
    }

    /// Stops the wait: the next [`Self::progress`] says [`ExitProgress::Skipped`].
    pub fn skip(&mut self) {
        self.skipped = true;
    }

    /// The state at `now` with `outstanding` exit runs waiting to start or not ended.
    pub fn progress(&self, now: Instant, outstanding: usize) -> ExitProgress {
        if self.skipped {
            ExitProgress::Skipped
        } else if outstanding == 0 {
            ExitProgress::Finished
        } else if now >= self.deadline {
            ExitProgress::TimedOut
        } else {
            ExitProgress::Waiting
        }
    }
}

#[cfg(test)]
mod exit_wait {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(10);

    #[test]
    fn it_waits_while_runs_are_out_and_the_limit_is_not_reached() {
        let start = Instant::now();
        let wait = ExitWait::begin(start, LIMIT);
        assert_eq!(wait.progress(start, 2), ExitProgress::Waiting);
        assert_eq!(
            wait.progress(start + Duration::from_millis(9_999), 1),
            ExitProgress::Waiting
        );
    }

    #[test]
    fn it_finishes_as_soon_as_no_run_is_out_even_before_the_limit() {
        let start = Instant::now();
        let wait = ExitWait::begin(start, LIMIT);
        assert_eq!(wait.progress(start, 0), ExitProgress::Finished);
        assert_eq!(
            wait.progress(start + LIMIT * 3, 0),
            ExitProgress::Finished,
            "runs that ended late are not a timeout"
        );
    }

    #[test]
    fn it_times_out_at_the_limit_with_runs_still_out() {
        let start = Instant::now();
        let wait = ExitWait::begin(start, LIMIT);
        assert_eq!(wait.progress(start + LIMIT, 1), ExitProgress::TimedOut);
        assert_eq!(
            wait.progress(start + LIMIT + Duration::from_secs(1), 3),
            ExitProgress::TimedOut
        );
    }

    #[test]
    fn skipping_ends_the_wait_at_once() {
        let start = Instant::now();
        let mut wait = ExitWait::begin(start, LIMIT);
        wait.skip();
        assert_eq!(wait.progress(start, 2), ExitProgress::Skipped);
        assert!(ExitProgress::Skipped.is_over() && !ExitProgress::Waiting.is_over());
    }
}
