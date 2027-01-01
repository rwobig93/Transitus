//! The runs of the exit trigger: they start at once and unattended, the app waits for them and
//! goes on when they end, when the time limit passes or when the user stops waiting. Time comes
//! in as an `Instant` the test moves, so no test waits for the real limit.

use std::time::{Duration, Instant};

use transitus_core::model::TriggerKind;

use super::parameters::{Rig, no_tab};
use super::script_secrets::{lock, unlock};
use super::triggered_runs::{rig_with_vault, write_bound_login};
use crate::automation::triggers::planner::Now;
use crate::automation::triggers::{EXIT_LIMIT, ExitProgress};

/// A script that only ends when it is cancelled.
const NEVER_ENDS: &str = "while true do transitus.run.set_progress{ fraction = 0.5 } end";

fn at(start: Instant, after: Duration) -> Instant {
    start + after
}

impl Rig {
    /// Starts the exit runs as of `start` and lets the launcher start them.
    fn begin_exit(&mut self, start: Instant) -> bool {
        let waits = self.automation.begin_exit(
            start,
            Now {
                monotonic: start,
                local: crate::local_time::LocalTime::now(),
            },
        );
        self.pump_exit(start);
        waits
    }

    fn pump_exit(&mut self, now: Instant) {
        let task = self.automation.pump_triggers_at(now, &mut self.panels);
        self.deliver(task);
    }

    fn exit_progress(&mut self, now: Instant) -> Option<ExitProgress> {
        self.automation.exit_progress(now, &mut self.panels)
    }
}

#[test]
fn the_limit_is_ten_seconds() {
    assert_eq!(EXIT_LIMIT, Duration::from_secs(10));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn there_is_nothing_to_wait_for_without_an_exit_trigger() {
    let mut rig = Rig::new(no_tab());
    rig.write("a.lua", "print('a')");
    rig.with_triggers(&["a.lua"], TriggerKind::AppStart);
    let start = Instant::now();

    assert!(!rig.begin_exit(start));
    assert!(!rig.automation.is_exiting());
    assert!(rig.nothing_started());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_exit_waits_for_a_run_and_goes_on_once_it_ended() {
    let mut rig = Rig::new(no_tab());
    rig.write("bye.lua", "print('bye')");
    rig.with_triggers(&["bye.lua"], TriggerKind::AppExit);
    let start = Instant::now();

    assert!(rig.begin_exit(start), "a run was started");
    assert!(rig.automation.is_exiting());
    assert_eq!(
        rig.exit_progress(at(start, Duration::from_secs(1))),
        None,
        "the end of the run has not been seen yet"
    );

    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded && lines == ["bye"], "{lines:?}");
    assert_eq!(rig.history(), ["bye.lua"]);
    assert_eq!(
        rig.exit_progress(at(start, Duration::from_secs(2))),
        Some(ExitProgress::Finished)
    );
    assert!(!rig.automation.is_exiting());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_exit_goes_on_at_the_limit_and_cancels_a_run_that_does_not_end() {
    let mut rig = Rig::new(no_tab());
    rig.write("stuck.lua", NEVER_ENDS);
    rig.with_triggers(&["stuck.lua"], TriggerKind::AppExit);
    let start = Instant::now();

    assert!(rig.begin_exit(start));
    let just_before = at(start, EXIT_LIMIT - Duration::from_millis(1));
    assert_eq!(
        rig.exit_progress(just_before),
        None,
        "still within the limit"
    );

    assert_eq!(
        rig.exit_progress(at(start, EXIT_LIMIT)),
        Some(ExitProgress::TimedOut)
    );
    assert!(!rig.automation.is_exiting());
    let (succeeded, _) = rig.finished().await;
    assert!(!succeeded, "the run was cancelled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_a_second_time_stops_the_wait_at_once() {
    let mut rig = Rig::new(no_tab());
    rig.write("stuck.lua", NEVER_ENDS);
    rig.with_triggers(&["stuck.lua"], TriggerKind::AppExit);
    let start = Instant::now();

    assert!(rig.begin_exit(start));
    rig.automation.skip_exit();
    assert_eq!(
        rig.exit_progress(at(start, Duration::from_millis(10))),
        Some(ExitProgress::Skipped)
    );
    let (succeeded, _) = rig.finished().await;
    assert!(!succeeded);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exit_run_that_needs_the_vault_is_skipped_when_it_is_locked_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut rig, slot, mut asked) = rig_with_vault(dir.path(), true);
    write_bound_login(&rig);
    rig.with_triggers(&["login.lua"], TriggerKind::AppExit);
    let start = Instant::now();

    rig.begin_exit(start);
    assert!(rig.nothing_started(), "the vault is locked");
    assert_eq!(
        rig.exit_progress(start),
        Some(ExitProgress::Finished),
        "a skipped run is not waited for"
    );
    assert!(asked.try_recv().is_err(), "no unlock dialog");
    assert!(!rig.automation.has_prompt());

    unlock(&slot);
    rig.pump_exit(at(start, Duration::from_secs(60)));
    assert!(rig.nothing_started(), "nothing was held for a later unlock");
    lock(&slot);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_without_a_default_fails_the_exit_run_and_the_exit_goes_on() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "ask.lua",
        "-- transitus:capabilities\n-- api = [\"ui:prompt\"]\n\
         local ok, err = pcall(transitus.ui.confirm, { title = 'Go?' })\n\
         print(ok, tostring(err))\n",
    );
    rig.with_triggers(&["ask.lua"], TriggerKind::AppExit);
    let start = Instant::now();

    assert!(rig.begin_exit(start));
    let (succeeded, lines) = rig.finished().await;
    assert!(
        succeeded && lines.len() == 1 && lines[0].contains("unattended"),
        "{lines:?}"
    );
    assert!(!rig.automation.has_prompt(), "the question never showed");
    assert_eq!(
        rig.exit_progress(at(start, Duration::from_secs(1))),
        Some(ExitProgress::Finished)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_triggers_do_not_hold_the_exit() {
    let mut rig = Rig::new(no_tab());
    rig.write("bye.lua", "print('bye')");
    rig.with_triggers(&["bye.lua"], TriggerKind::AppExit);
    rig.automation.set_triggers_paused(true);

    assert!(!rig.begin_exit(Instant::now()));
    assert!(rig.nothing_started());
}
