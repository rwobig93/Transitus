//! The triggered runs that failed or were refused, which the app tells the user about: the
//! failures of this session and how many of them the user has not looked at yet.

use std::collections::VecDeque;
use std::time::SystemTime;

use transitus_core::model::{ScriptIdentity, TriggerKindId};

use crate::automation::panel::RunId;

/// The most failures kept; the oldest go first.
pub const MAX_FAILURES: usize = 100;

/// The id of the status bar pill that counts the unread failures.
pub const FAILURES_PILL: &str = "trigger-failures-pill";

/// A triggered run that failed, or that could not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggeredFailure {
    /// The run's record in the history; `None` for a launch that was refused, which has none.
    pub run: Option<RunId>,
    pub identity: ScriptIdentity,
    pub trigger: TriggerKindId,
    /// A short plain-words reason, never script output beyond its last error line and never
    /// more than the trigger state keeps.
    pub reason: String,
}

/// One failure kept for the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedRun {
    pub run: Option<RunId>,
    pub identity: ScriptIdentity,
    pub script_name: String,
    pub trigger: TriggerKindId,
    pub reason: String,
    pub at: SystemTime,
}

/// The failed triggered runs of this session, oldest first, and how many are unread.
#[derive(Debug, Default)]
pub struct TriggerFailures {
    entries: VecDeque<FailedRun>,
    unread: usize,
}

impl TriggerFailures {
    /// Keeps `failure` as happened at `at`; the oldest entry goes when [`MAX_FAILURES`] are kept.
    pub fn record(&mut self, failure: TriggeredFailure, at: SystemTime) {
        if self.entries.len() == MAX_FAILURES {
            self.entries.pop_front();
        }
        self.entries.push_back(FailedRun {
            run: failure.run,
            script_name: failure.identity.as_str().to_owned(),
            identity: failure.identity,
            trigger: failure.trigger,
            reason: failure.reason,
            at,
        });
        self.unread = self.unread.saturating_add(1);
    }

    /// How many failures came since the user last looked.
    pub fn unread(&self) -> usize {
        self.unread
    }

    /// The user looked: the count goes to zero and the entries stay.
    pub fn mark_read(&mut self) {
        self.unread = 0;
    }

    /// The failures kept, oldest first.
    pub fn entries(&self) -> impl DoubleEndedIterator<Item = &FailedRun> + ExactSizeIterator {
        self.entries.iter()
    }
}

#[cfg(test)]
mod trigger_failures {
    use transitus_core::model::TriggerKind;

    use super::*;

    fn failure(number: u64) -> TriggeredFailure {
        TriggeredFailure {
            run: Some(RunId(number)),
            identity: ScriptIdentity::parse("a.lua").expect("identity"),
            trigger: TriggerKind::EveryUnlock.id(),
            reason: format!("reason {number}"),
        }
    }

    fn runs(failures: &TriggerFailures) -> Vec<u64> {
        failures
            .entries()
            .map(|entry| entry.run.expect("run").0)
            .collect()
    }

    #[test]
    fn reading_clears_the_count_but_keeps_the_entries_and_the_next_failure_counts_alone() {
        let mut failures = TriggerFailures::default();
        failures.record(failure(1), SystemTime::UNIX_EPOCH);
        failures.record(failure(2), SystemTime::UNIX_EPOCH);
        assert_eq!(failures.unread(), 2);

        failures.mark_read();
        assert_eq!((failures.unread(), runs(&failures)), (0, vec![1, 2]));

        failures.record(failure(3), SystemTime::UNIX_EPOCH);
        assert_eq!((failures.unread(), runs(&failures)), (1, vec![1, 2, 3]));
    }

    #[test]
    fn the_oldest_entry_goes_past_the_cap() {
        let mut failures = TriggerFailures::default();
        for number in 1..=MAX_FAILURES as u64 + 1 {
            failures.record(failure(number), SystemTime::UNIX_EPOCH);
        }

        let kept = runs(&failures);
        assert_eq!(kept.len(), MAX_FAILURES);
        assert_eq!(kept.first(), Some(&2), "the first one was dropped");
        assert_eq!(kept.last(), Some(&(MAX_FAILURES as u64 + 1)));
    }

    #[test]
    fn an_entry_keeps_the_script_trigger_reason_and_time() {
        let mut failures = TriggerFailures::default();
        let at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(5);
        let mut refused = failure(1);
        refused.run = None;
        failures.record(refused, at);

        let entry = failures.entries().next().expect("entry");
        assert_eq!(entry.run, None);
        assert_eq!(entry.script_name, "a.lua");
        assert_eq!(entry.trigger, TriggerKind::EveryUnlock.id());
        assert_eq!(entry.reason, "reason 1");
        assert_eq!(entry.at, at);
    }
}
