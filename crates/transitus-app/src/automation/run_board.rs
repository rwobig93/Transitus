//! Where the updates of running scripts wait for the UI thread: the newest progress and the
//! newest result of every registered run, so a script that reports thousands of times a second
//! costs one slot and one wake-up per burst.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use transitus_script::api::{RunKey, RunProgress, RunResult, RunUpdate};

/// What a run reported since the board was last emptied.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pending {
    pub progress: Option<RunProgress>,
    pub result: Option<RunResult>,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.progress.is_none() && self.result.is_none()
    }
}

#[derive(Default)]
struct Inner {
    slots: HashMap<RunKey, Pending>,
    /// An update waits and the UI thread has been told so.
    woken: bool,
}

/// The shared board of run updates: one slot pair per registered run.
#[derive(Clone, Default)]
pub struct RunBoard(Arc<Mutex<Inner>>);

impl RunBoard {
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Accepts updates for `key` from now on.
    pub fn register(&self, key: &RunKey) {
        self.inner().slots.entry(key.clone()).or_default();
    }

    /// Drops `key` with what it has not delivered.
    pub fn unregister(&self, key: &RunKey) {
        self.inner().slots.remove(key);
    }

    /// Keeps `update` as the newest of its kind for `key`, which must be registered. Returns
    /// whether the UI thread has to be woken: only for the first update after it emptied the
    /// board.
    pub fn post(&self, key: &RunKey, update: RunUpdate) -> bool {
        let mut inner = self.inner();
        let Some(slot) = inner.slots.get_mut(key) else {
            return false;
        };
        match update {
            RunUpdate::Progress(progress) => slot.progress = Some(progress),
            RunUpdate::Result(result) => slot.result = Some(result),
        }
        !std::mem::replace(&mut inner.woken, true)
    }

    /// Empties the board: what every run reported since the last call.
    pub fn take(&self) -> Vec<(RunKey, Pending)> {
        let mut inner = self.inner();
        inner.woken = false;
        inner
            .slots
            .iter_mut()
            .filter(|(_, pending)| !pending.is_empty())
            .map(|(key, pending)| (key.clone(), std::mem::take(pending)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progress(fraction: f32) -> RunUpdate {
        RunUpdate::Progress(RunProgress {
            fraction: Some(fraction),
            message: None,
        })
    }

    fn result(summary: &str) -> RunUpdate {
        RunUpdate::Result(RunResult {
            status: None,
            summary: Some(summary.to_owned()),
            rows: Vec::new(),
            sections: Vec::new(),
        })
    }

    #[test]
    fn an_unregistered_key_is_dropped_without_a_wake() {
        let board = RunBoard::default();
        let key = RunKey::generate();

        assert!(!board.post(&key, progress(0.5)));

        board.register(&key);
        assert!(board.take().is_empty(), "nothing was stored for it");
    }

    #[test]
    fn only_the_newest_progress_and_result_are_kept() {
        let board = RunBoard::default();
        let key = RunKey::generate();
        board.register(&key);

        board.post(&key, progress(0.1));
        board.post(&key, progress(0.2));
        board.post(&key, result("first"));
        board.post(&key, result("second"));

        let taken = board.take();
        assert_eq!(taken.len(), 1);
        let (taken_key, pending) = &taken[0];
        assert_eq!(taken_key, &key);
        assert_eq!(
            pending.progress.as_ref().and_then(|p| p.fraction),
            Some(0.2)
        );
        assert_eq!(
            pending.result.as_ref().and_then(|r| r.summary.as_deref()),
            Some("second")
        );
    }

    #[test]
    fn the_wake_is_asked_for_once_per_burst() {
        let board = RunBoard::default();
        let (first, second) = (RunKey::generate(), RunKey::generate());
        board.register(&first);
        board.register(&second);

        assert!(board.post(&first, progress(0.1)), "the first of a burst");
        assert!(!board.post(&first, progress(0.2)));
        assert!(!board.post(&second, progress(0.3)), "any run in the burst");

        assert_eq!(board.take().len(), 2);
        assert!(board.take().is_empty(), "taking empties the board");
        assert!(
            board.post(&second, progress(0.4)),
            "a new burst wakes again"
        );
    }

    #[test]
    fn unregistering_drops_what_was_not_delivered() {
        let board = RunBoard::default();
        let key = RunKey::generate();
        board.register(&key);
        board.post(&key, result("late"));

        board.unregister(&key);

        assert!(board.take().is_empty());
        assert!(!board.post(&key, progress(0.9)), "no longer registered");
    }
}
