//! The script runs of this session: their numbers, start and end times, state and capped log.
//! [`RunHistory`] owns the list and takes its time from a [`RunClock`], so elapsed times are
//! tested without waiting.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use transitus_core::model::TriggerKindId;
use transitus_script::api::{CancelToken, RunProgress, RunResult};
use transitus_script::host::LogStream;

use super::RunEvent;
use super::panel::RunId;
use crate::strings::ScriptRunState;

/// Runs kept in the list; the oldest finished ones go first.
pub const MAX_RUNS: usize = 20;
/// Log lines kept per run.
pub const MAX_LOG_LINES: usize = 500;

/// Where the history gets the time from: a monotonic reading for elapsed times and the wall
/// clock for the time a run started at.
pub trait RunClock: Send + Sync {
    fn now(&self) -> Instant;
    fn wall(&self) -> SystemTime;
}

/// The real time.
pub struct SystemRunClock;

impl RunClock for SystemRunClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wall(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// A clock the tests move by hand, starting at a fixed wall time.
#[cfg(test)]
pub(crate) struct ManualRunClock {
    start: Instant,
    elapsed: std::sync::Mutex<Duration>,
}

#[cfg(test)]
impl ManualRunClock {
    /// The wall time at the start of every manual clock.
    pub(crate) const WALL_BASE: Duration = Duration::from_secs(1_700_000_000);

    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            elapsed: std::sync::Mutex::new(Duration::ZERO),
        })
    }

    pub(crate) fn advance(&self, by: Duration) {
        *self.elapsed.lock().expect("lock") += by;
    }
}

#[cfg(test)]
impl RunClock for ManualRunClock {
    fn now(&self) -> Instant {
        self.start + *self.elapsed.lock().expect("lock")
    }

    fn wall(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Self::WALL_BASE + *self.elapsed.lock().expect("lock")
    }
}

/// One run: what it is called, how it ended and what it printed.
pub struct RunRecord {
    pub id: RunId,
    pub name: String,
    pub state: ScriptRunState,
    pub cancel: CancelToken,
    /// Cancel was asked for, so a failed end counts as cancelled.
    pub cancel_requested: bool,
    pub started: Instant,
    pub started_at: SystemTime,
    pub finished: Option<Instant>,
    /// How far the run says it is; gone when the run ends.
    pub progress: Option<RunProgress>,
    /// What the run reported as its result, kept after it ends.
    pub result: Option<RunResult>,
    pub log: VecDeque<(LogStream, String)>,
    /// The trigger that started the run, when one did.
    pub trigger: Option<TriggerKindId>,
}

impl RunRecord {
    /// The run's number, which grows with every run of the app's life.
    pub fn number(&self) -> u64 {
        self.id.0
    }

    pub fn is_running(&self) -> bool {
        self.state == ScriptRunState::Running
    }

    /// How long the run has taken at `now`: frozen at the end of a finished run.
    pub fn elapsed(&self, now: Instant) -> Duration {
        self.finished
            .unwrap_or(now)
            .saturating_duration_since(self.started)
    }

    /// The last error line of the log: why a failed run failed.
    pub fn error_line(&self) -> Option<&str> {
        self.log
            .iter()
            .rev()
            .find_map(|(stream, line)| (*stream == LogStream::Error).then_some(line.as_str()))
    }

    pub fn log_len(&self) -> usize {
        self.log.len()
    }
}

/// The runs of the session, oldest first, capped at [`MAX_RUNS`].
pub struct RunHistory {
    runs: Vec<RunRecord>,
    clock: Arc<dyn RunClock>,
}

impl Default for RunHistory {
    fn default() -> Self {
        Self::new(Arc::new(SystemRunClock))
    }
}

impl RunHistory {
    pub fn new(clock: Arc<dyn RunClock>) -> Self {
        Self {
            runs: Vec::new(),
            clock,
        }
    }

    /// Records the start of run `id`, making room first: when the list is full the oldest run
    /// that is not running goes.
    pub fn start(&mut self, id: RunId, name: String, cancel: CancelToken) {
        if self.runs.len() >= MAX_RUNS
            && let Some(oldest) = self.runs.iter().position(|run| !run.is_running())
        {
            self.runs.remove(oldest);
        }
        self.runs.push(RunRecord {
            id,
            name,
            state: ScriptRunState::Running,
            cancel,
            cancel_requested: false,
            started: self.clock.now(),
            started_at: self.clock.wall(),
            finished: None,
            progress: None,
            result: None,
            log: VecDeque::new(),
            trigger: None,
        });
    }

    /// Notes that `trigger` started run `id`.
    pub fn set_trigger(&mut self, id: RunId, trigger: TriggerKindId) {
        if let Some(run) = self.runs.iter_mut().find(|run| run.id == id) {
            run.trigger = Some(trigger);
        }
    }

    /// Applies what a run reported; an unknown run is ignored.
    pub fn apply(&mut self, id: RunId, event: RunEvent) {
        let now = self.clock.now();
        let Some(run) = self.runs.iter_mut().find(|run| run.id == id) else {
            return;
        };
        match event {
            RunEvent::Line(stream, line) => {
                if run.log.len() == MAX_LOG_LINES {
                    run.log.pop_front();
                }
                run.log.push_back((stream, line));
            }
            RunEvent::Finished { succeeded } => {
                run.state = match (succeeded, run.cancel_requested) {
                    (true, _) => ScriptRunState::Succeeded,
                    (false, true) => ScriptRunState::Cancelled,
                    (false, false) => ScriptRunState::Failed,
                };
                run.finished = Some(now);
                run.progress = None;
            }
            RunEvent::Declined => {
                run.state = ScriptRunState::Declined;
                run.finished = Some(now);
                run.progress = None;
            }
        }
    }

    /// Shows how far run `id` is; a run that is not running ignores it.
    pub fn set_progress(&mut self, id: RunId, progress: RunProgress) {
        if let Some(run) = self.running_mut(id) {
            run.progress = Some(progress);
        }
    }

    /// Keeps the result run `id` reported; a run that is not running ignores it.
    pub fn set_result(&mut self, id: RunId, result: RunResult) {
        if let Some(run) = self.running_mut(id) {
            run.result = Some(result);
        }
    }

    fn running_mut(&mut self, id: RunId) -> Option<&mut RunRecord> {
        self.runs
            .iter_mut()
            .find(|run| run.id == id && run.is_running())
    }

    /// Asks run `id` to stop; a failed end then counts as cancelled.
    pub fn request_cancel(&mut self, id: RunId) {
        if let Some(run) = self.runs.iter_mut().find(|run| run.id == id) {
            run.cancel_requested = true;
            run.cancel.cancel();
        }
    }

    pub fn get(&self, id: RunId) -> Option<&RunRecord> {
        self.runs.iter().find(|run| run.id == id)
    }

    pub fn newest_first(&self) -> impl Iterator<Item = &RunRecord> {
        self.runs.iter().rev()
    }

    /// How many runs are still running.
    pub fn running(&self) -> usize {
        self.runs.iter().filter(|run| run.is_running()).count()
    }

    /// How many runs the list holds, finished or not.
    pub fn len(&self) -> usize {
        self.runs.len()
    }

    /// The clock's monotonic reading, for the elapsed time of a running record.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_script::api::{RunProgress, RunResult};

    fn history() -> (RunHistory, Arc<ManualRunClock>) {
        let clock = ManualRunClock::new();
        (RunHistory::new(clock.clone()), clock)
    }

    fn start(history: &mut RunHistory, number: u64) -> CancelToken {
        let cancel = CancelToken::new();
        history.start(RunId(number), format!("run-{number}"), cancel.clone());
        cancel
    }

    fn finish(history: &mut RunHistory, number: u64, succeeded: bool) {
        history.apply(RunId(number), RunEvent::Finished { succeeded });
    }

    #[test]
    fn numbers_stay_unique_and_increasing_across_eviction() {
        let (mut history, _) = history();
        for number in 1..=(MAX_RUNS as u64 + 5) {
            start(&mut history, number);
            finish(&mut history, number, true);
        }

        let numbers: Vec<u64> = history.newest_first().map(RunRecord::number).collect();
        assert_eq!(numbers.len(), MAX_RUNS);
        assert_eq!(numbers.first(), Some(&(MAX_RUNS as u64 + 5)));
        assert!(
            numbers.windows(2).all(|pair| pair[0] > pair[1]),
            "{numbers:?}"
        );
    }

    #[test]
    fn a_full_list_drops_the_oldest_finished_run_and_never_a_running_one() {
        let (mut history, _) = history();
        for number in 1..=MAX_RUNS as u64 {
            start(&mut history, number);
        }
        finish(&mut history, 2, true);
        finish(&mut history, 3, true);

        start(&mut history, 100);

        assert!(history.get(RunId(1)).is_some(), "running, so it stays");
        assert!(
            history.get(RunId(2)).is_none(),
            "the oldest finished one goes"
        );
        assert!(history.get(RunId(3)).is_some());
        assert_eq!(history.len(), MAX_RUNS);

        for number in 101..=130 {
            start(&mut history, number);
        }
        assert_eq!(
            history.running(),
            history.len(),
            "only running runs are left"
        );
        assert!(history.get(RunId(1)).is_some());
        assert!(history.len() > MAX_RUNS, "all running: nothing is dropped");
    }

    #[test]
    fn elapsed_advances_with_the_clock_while_running_and_freezes_at_the_end() {
        let (mut history, clock) = history();
        start(&mut history, 1);

        clock.advance(Duration::from_secs(5));
        let run = history.get(RunId(1)).expect("run");
        assert_eq!(run.elapsed(history.now()), Duration::from_secs(5));
        clock.advance(Duration::from_secs(3));
        let run = history.get(RunId(1)).expect("run");
        assert_eq!(run.elapsed(history.now()), Duration::from_secs(8));

        finish(&mut history, 1, true);
        clock.advance(Duration::from_secs(60));
        let run = history.get(RunId(1)).expect("run");
        assert_eq!(run.elapsed(history.now()), Duration::from_secs(8));
    }

    #[test]
    fn a_failed_end_is_cancelled_only_after_a_cancel_request() {
        let (mut history, _) = history();
        for number in 1..=4 {
            start(&mut history, number);
        }
        let token = history.get(RunId(2)).expect("run").cancel.clone();
        history.request_cancel(RunId(2));
        history.request_cancel(RunId(3));
        assert!(token.is_cancelled(), "the request reaches the run");

        finish(&mut history, 1, false);
        finish(&mut history, 2, false);
        finish(&mut history, 3, true);
        finish(&mut history, 4, true);

        let state = |number| history.get(RunId(number)).expect("run").state;
        assert_eq!(state(1), ScriptRunState::Failed);
        assert_eq!(state(2), ScriptRunState::Cancelled);
        assert_eq!(state(3), ScriptRunState::Succeeded, "it finished anyway");
        assert_eq!(state(4), ScriptRunState::Succeeded);
    }

    #[test]
    fn a_declined_end_is_neither_failed_nor_cancelled() {
        let (mut history, _) = history();
        start(&mut history, 1);
        history.request_cancel(RunId(1));

        history.apply(RunId(1), RunEvent::Declined);

        let run = history.get(RunId(1)).expect("run");
        assert_eq!(run.state, ScriptRunState::Declined);
        assert!(run.finished.is_some());
    }

    #[test]
    fn the_log_drops_its_oldest_line_at_the_cap_and_reports_the_last_error() {
        let (mut history, _) = history();
        start(&mut history, 1);
        let line = |text: String| RunEvent::Line(LogStream::Output, text);
        for index in 0..=MAX_LOG_LINES {
            history.apply(RunId(1), line(format!("line {index}")));
        }
        history.apply(RunId(1), RunEvent::Line(LogStream::Error, "first".into()));
        history.apply(RunId(1), line("after".into()));
        history.apply(RunId(1), RunEvent::Line(LogStream::Error, "second".into()));

        let run = history.get(RunId(1)).expect("run");
        assert_eq!(run.log_len(), MAX_LOG_LINES);
        assert_eq!(
            run.log.front().map(|(_, text)| text.as_str()),
            Some("line 4")
        );
        assert_eq!(run.error_line(), Some("second"));

        start(&mut history, 2);
        assert_eq!(history.get(RunId(2)).expect("run").error_line(), None);
    }

    #[test]
    fn a_run_records_the_wall_time_it_started_at() {
        let (mut history, clock) = history();
        clock.advance(Duration::from_secs(90));
        start(&mut history, 1);
        clock.advance(Duration::from_secs(10));

        let run = history.get(RunId(1)).expect("run");
        assert_eq!(
            run.started_at,
            SystemTime::UNIX_EPOCH + ManualRunClock::WALL_BASE + Duration::from_secs(90)
        );
    }

    fn progress(fraction: f32) -> RunProgress {
        RunProgress {
            fraction: Some(fraction),
            message: None,
        }
    }

    fn result(summary: &str) -> RunResult {
        RunResult {
            status: None,
            summary: Some(summary.to_owned()),
            rows: Vec::new(),
            sections: Vec::new(),
        }
    }

    #[test]
    fn progress_ends_with_the_run_and_the_result_stays() {
        let (mut history, _) = history();
        start(&mut history, 1);

        history.set_progress(RunId(1), progress(0.5));
        history.set_result(RunId(1), result("done"));
        let run = history.get(RunId(1)).expect("run");
        assert_eq!(run.progress, Some(progress(0.5)));
        assert_eq!(run.result, Some(result("done")));

        finish(&mut history, 1, true);
        let run = history.get(RunId(1)).expect("run");
        assert_eq!(run.progress, None, "no longer in progress");
        assert_eq!(run.result, Some(result("done")));
    }

    #[test]
    fn a_finished_or_unknown_run_takes_no_updates() {
        let (mut history, _) = history();
        start(&mut history, 1);
        finish(&mut history, 1, true);

        history.set_progress(RunId(1), progress(0.5));
        history.set_result(RunId(1), result("late"));
        history.set_progress(RunId(9), progress(0.5));

        let run = history.get(RunId(1)).expect("run");
        assert_eq!((run.progress.clone(), run.result.clone()), (None, None));
        assert_eq!(history.len(), 1);
    }

    #[test]
    fn a_result_goes_with_its_record() {
        let (mut history, _) = history();
        for number in 1..=(MAX_RUNS as u64 + 1) {
            start(&mut history, number);
            history.set_result(RunId(number), result("r"));
            finish(&mut history, number, true);
        }

        assert!(history.get(RunId(1)).is_none());
        assert_eq!(history.len(), MAX_RUNS);
    }

    #[test]
    fn events_of_an_unknown_run_are_ignored() {
        let (mut history, _) = history();
        history.apply(RunId(9), RunEvent::Line(LogStream::Output, "x".into()));
        history.request_cancel(RunId(9));
        assert_eq!(history.len(), 0);
    }
}
