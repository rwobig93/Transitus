use std::num::NonZeroUsize;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use super::*;

/// Runs whatever the remote path says, up to a `#`: `block` waits for `release` (or cancel), `fail`
/// fails, `panic` panics, `skip` skips, anything else completes after reporting progress.
#[derive(Default)]
struct Script {
    release: Notify,
    running: AtomicUsize,
    peak: AtomicUsize,
    started: Mutex<Vec<String>>,
}

impl TransferBackend for Script {
    fn run(
        &self,
        job: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
        Box::pin(async move {
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            self.started.lock().unwrap().push(job.remote_path.clone());
            let result = match job.remote_path.split('#').next().unwrap_or_default() {
                "block" => {
                    ctx.progress.set_total(100);
                    ctx.progress.set_done(40);
                    tokio::select! {
                        () = self.release.notified() => Ok(TransferOutcome::Completed),
                        () = ctx.cancel.cancelled() => Err(TransferError::Cancelled),
                    }
                }
                "fail" => Err(TransferError::Remote("no space left".into())),
                "fail-late" => {
                    ctx.progress.set_total(100);
                    ctx.progress.set_done(40);
                    Err(TransferError::Remote("connection lost".into()))
                }
                "panic" => panic!("backend bug"),
                "skip" => Ok(TransferOutcome::Skipped),
                "warn" => Ok(TransferOutcome::CompletedWithWarnings(vec![
                    "b: cannot read".into(),
                ])),
                _ => {
                    ctx.progress.set_total(10);
                    ctx.progress.set_done(10);
                    Ok(TransferOutcome::Completed)
                }
            };
            self.running.fetch_sub(1, Ordering::SeqCst);
            result
        })
    }
}

fn queue_with(script: &Arc<Script>) -> TransferQueue {
    let queue = TransferQueue::current();
    queue.register_backend(TransferProtocol::Sftp, script.clone());
    queue
}

fn upload(remote: &str) -> TransferRequest {
    TransferRequest::upload(TransferProtocol::Sftp, "local.bin", remote)
}

/// A blocking upload to a destination of its own.
fn block(number: usize) -> TransferRequest {
    upload(&format!("block#{number}"))
}

async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition not reached");
}

#[test]
fn the_state_machine_allows_exactly_the_documented_moves() {
    use TransferState::{
        Cancelled, Cancelling, Completed, CompletedWithWarnings, Failed, Queued, Running, Skipped,
    };
    let failed = || Failed("x".into());
    let warned = || CompletedWithWarnings(vec!["w".into()]);
    let states = [
        Queued,
        Running,
        Cancelling,
        Completed,
        Skipped,
        Cancelled,
        failed(),
        warned(),
    ];
    let allowed: &[(TransferState, TransferState)] = &[
        (Queued, Running),
        (Queued, Cancelled),
        (Running, Cancelling),
        (Running, Completed),
        (Running, warned()),
        (Running, Skipped),
        (Running, failed()),
        (Running, Cancelled),
        (Cancelling, Cancelled),
        (Cancelling, Completed),
        (Cancelling, warned()),
        (Cancelling, Skipped),
        (Cancelling, failed()),
        (Failed("y".into()), Queued),
        (Cancelled, Queued),
    ];
    for from in &states {
        for to in &states {
            let expected = allowed.iter().any(|(a, b)| {
                std::mem::discriminant(a) == std::mem::discriminant(from)
                    && std::mem::discriminant(b) == std::mem::discriminant(to)
            });
            assert_eq!(from.can_become(to), expected, "{from:?} -> {to:?}");
        }
    }
}

#[test]
fn finished_and_active_states_are_classified() {
    assert!(TransferState::Running.is_active());
    assert!(TransferState::Cancelling.is_active());
    assert!(!TransferState::Queued.is_active());
    for finished in [
        TransferState::Completed,
        TransferState::CompletedWithWarnings(vec!["w".into()]),
        TransferState::Skipped,
        TransferState::Cancelled,
        TransferState::Failed("x".into()),
    ] {
        assert!(finished.is_finished(), "{finished:?}");
        assert!(!finished.is_active());
    }
    assert!(TransferState::Completed.is_completed());
    assert!(TransferState::CompletedWithWarnings(Vec::new()).is_completed());
    assert!(!TransferState::Skipped.is_completed());
    assert!(!TransferState::Queued.is_finished());
    assert!(!TransferState::Running.is_finished());
}

/// A queued upload to `remote`, outside any queue.
pub(crate) fn upload_job(protocol: TransferProtocol, remote: &str) -> TransferJob {
    TransferJob {
        id: TransferId(1),
        direction: TransferDirection::Upload,
        protocol,
        local_path: "a".into(),
        remote_path: remote.into(),
        state: TransferState::Queued,
        bytes_done: 0,
        bytes_total: None,
        options: TransferOptions::default(),
        note: None,
        part_tag: "0a1b2c3d".into(),
        part_is_only_copy: false,
    }
}

#[test]
fn an_invalid_transition_is_refused_and_changes_nothing() {
    let mut job = TransferJob {
        id: TransferId(1),
        direction: TransferDirection::Upload,
        protocol: TransferProtocol::Sftp,
        local_path: "a".into(),
        remote_path: "b".into(),
        state: TransferState::Completed,
        bytes_done: 9,
        bytes_total: Some(9),
        options: TransferOptions::default(),
        note: Some("old note".into()),
        part_tag: "0a1b2c3d".into(),
        part_is_only_copy: false,
    };
    let err = job.transition(TransferState::Running).unwrap_err();
    assert_eq!(err.from, TransferState::Completed);
    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(job.bytes_done, 9);
    assert_eq!(job.fraction(), Some(1.0));
    job.state = TransferState::Failed("x".into());
    job.transition(TransferState::Queued).unwrap();
    assert_eq!(job.bytes_done, 0, "a retry starts from zero");
    assert_eq!(job.note, None, "and without the earlier note");
}

#[test]
fn the_fraction_needs_a_total_and_stays_in_range() {
    let mut job = TransferJob {
        id: TransferId(1),
        direction: TransferDirection::Download,
        protocol: TransferProtocol::Scp,
        local_path: "a".into(),
        remote_path: "b".into(),
        state: TransferState::Running,
        bytes_done: 50,
        bytes_total: None,
        options: TransferOptions::default(),
        note: None,
        part_tag: "0a1b2c3d".into(),
        part_is_only_copy: false,
    };
    assert_eq!(job.fraction(), None);
    job.bytes_total = Some(200);
    assert_eq!(job.fraction(), Some(0.25));
    job.bytes_done = 500;
    assert_eq!(job.fraction(), Some(1.0));
    job.bytes_total = Some(0);
    assert_eq!(job.fraction(), Some(0.0));
}

#[tokio::test]
async fn a_job_runs_to_completion_and_reports_its_totals() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);

    let id = queue.enqueue(upload("ok")).unwrap();
    let job = queue.wait(id).await.expect("job");

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!((job.bytes_done, job.bytes_total), (10, Some(10)));
    assert!(!queue.has_unfinished());
}

#[tokio::test]
async fn enqueueing_for_a_protocol_without_a_backend_is_refused() {
    let queue = TransferQueue::current();
    assert_eq!(
        queue.enqueue(upload("ok")),
        Err(EnqueueError::NoBackend(TransferProtocol::Sftp))
    );
    assert!(queue.snapshot().is_empty());
}

#[tokio::test]
async fn no_more_jobs_run_at_once_than_the_limit_and_they_start_in_order() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.set_max_concurrent(NonZeroUsize::new(2));

    let ids: Vec<_> = (0..4).map(|n| queue.enqueue(block(n)).unwrap()).collect();
    until(|| script.running.load(Ordering::SeqCst) == 2).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    let states: Vec<_> = queue.snapshot().into_iter().map(|j| j.state).collect();
    assert_eq!(
        states,
        [
            TransferState::Running,
            TransferState::Running,
            TransferState::Queued,
            TransferState::Queued
        ]
    );
    for _ in 0..4 {
        script.release.notify_one();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for id in ids {
        assert_eq!(
            queue.wait(id).await.unwrap().state,
            TransferState::Completed
        );
    }
    assert_eq!(script.peak.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_new_queue_runs_five_jobs_at_once() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    assert_eq!(queue.max_concurrent(), NonZeroUsize::new(5));

    for n in 0..7 {
        queue.enqueue(block(n)).unwrap();
    }
    until(|| script.running.load(Ordering::SeqCst) == 5).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    assert_eq!(script.running.load(Ordering::SeqCst), 5);
    let queued = queue
        .snapshot()
        .into_iter()
        .filter(|job| job.state == TransferState::Queued)
        .count();
    assert_eq!(queued, 2);
}

#[tokio::test]
async fn an_unlimited_queue_runs_every_job_at_once_and_a_cap_set_later_holds_new_ones_back() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.set_max_concurrent(None);
    assert_eq!(queue.max_concurrent(), None);

    for n in 0..12 {
        queue.enqueue(block(n)).unwrap();
    }
    until(|| script.running.load(Ordering::SeqCst) == 12).await;

    queue.set_max_concurrent(NonZeroUsize::new(3));
    let late = queue.enqueue(block(12)).unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(queue.job(late).unwrap().state, TransferState::Queued);
}

#[tokio::test]
async fn raising_the_limit_starts_waiting_jobs() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.set_max_concurrent(NonZeroUsize::new(1));
    let first = queue.enqueue(block(1)).unwrap();
    let second = queue.enqueue(block(2)).unwrap();
    until(|| script.running.load(Ordering::SeqCst) == 1).await;
    assert_eq!(queue.job(second).unwrap().state, TransferState::Queued);

    queue.set_max_concurrent(NonZeroUsize::new(1));
    assert_eq!(queue.max_concurrent(), NonZeroUsize::new(1));
    queue.set_max_concurrent(NonZeroUsize::new(2));
    until(|| script.running.load(Ordering::SeqCst) == 2).await;

    queue.cancel(first);
    queue.cancel(second);
    queue.wait(first).await;
    queue.wait(second).await;
}

#[tokio::test]
async fn progress_is_visible_while_a_job_runs() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let id = queue.enqueue(upload("block")).unwrap();

    until(|| queue.job(id).is_some_and(|j| j.bytes_done == 40)).await;
    let job = queue.job(id).unwrap();
    assert_eq!(job.state, TransferState::Running);
    assert_eq!(job.fraction(), Some(0.4));

    script.release.notify_one();
    let done = queue.wait(id).await.unwrap();
    assert_eq!(
        (done.state, done.bytes_done),
        (TransferState::Completed, 100)
    );
}

#[tokio::test]
async fn changes_can_be_awaited_without_polling() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let mut changes = queue.subscribe();
    let before = *changes.borrow_and_update();

    queue.enqueue(upload("ok")).unwrap();

    tokio::time::timeout(Duration::from_secs(5), changes.changed())
        .await
        .expect("a change is announced")
        .unwrap();
    assert!(*changes.borrow() > before);
}

#[tokio::test]
async fn cancelling_a_queued_job_never_starts_it() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.set_max_concurrent(NonZeroUsize::new(1));
    let running = queue.enqueue(upload("block")).unwrap();
    let queued = queue.enqueue(upload("never-runs")).unwrap();
    until(|| script.running.load(Ordering::SeqCst) == 1).await;

    assert!(queue.cancel(queued));
    assert_eq!(queue.job(queued).unwrap().state, TransferState::Cancelled);
    script.release.notify_one();
    queue.wait(running).await;
    tokio::time::sleep(Duration::from_millis(30)).await;

    assert_eq!(script.started.lock().unwrap().as_slice(), ["block"]);
    assert!(!queue.cancel(queued), "already finished");
}

#[tokio::test]
async fn cancelling_a_running_job_stops_its_backend() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let id = queue.enqueue(upload("block")).unwrap();
    until(|| {
        queue
            .job(id)
            .is_some_and(|j| j.state == TransferState::Running)
    })
    .await;

    assert!(queue.cancel(id));
    assert!(matches!(
        queue.job(id).unwrap().state,
        TransferState::Cancelling | TransferState::Cancelled
    ));
    let job = queue.wait(id).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert_eq!(script.running.load(Ordering::SeqCst), 0);
    assert!(!queue.cancel(id));
}

#[tokio::test]
async fn a_failing_backend_fails_the_job_with_its_reason_and_the_queue_moves_on() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.set_max_concurrent(NonZeroUsize::new(1));
    let bad = queue.enqueue(upload("fail")).unwrap();
    let good = queue.enqueue(upload("ok")).unwrap();

    let bad = queue.wait(bad).await.unwrap();
    assert_eq!(
        bad.state,
        TransferState::Failed("remote error: no space left".into())
    );
    assert_eq!(
        queue.wait(good).await.unwrap().state,
        TransferState::Completed
    );
}

#[tokio::test]
async fn a_panicking_backend_fails_only_its_job() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let id = queue.enqueue(upload("panic")).unwrap();

    let job = queue.wait(id).await.unwrap();

    assert!(
        matches!(&job.state, TransferState::Failed(reason) if reason.contains("unexpectedly")),
        "{:?}",
        job.state
    );
    let next = queue.enqueue(upload("ok")).unwrap();
    assert_eq!(
        queue.wait(next).await.unwrap().state,
        TransferState::Completed
    );
}

#[tokio::test]
async fn a_skipped_job_is_finished_but_not_completed() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let id = queue.enqueue(upload("skip")).unwrap();
    assert_eq!(queue.wait(id).await.unwrap().state, TransferState::Skipped);
}

#[tokio::test]
async fn a_job_with_warnings_keeps_them_and_counts_as_completed() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let id = queue.enqueue(upload("warn")).unwrap();
    let job = queue.wait(id).await.unwrap();
    assert_eq!(
        job.state,
        TransferState::CompletedWithWarnings(vec!["b: cannot read".into()])
    );
    assert!(job.state.is_finished() && job.state.is_completed());
}

#[tokio::test]
async fn a_failed_job_can_be_retried_and_goes_to_the_back() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let failed = queue.enqueue(upload("fail")).unwrap();
    queue.wait(failed).await;
    let other = queue.enqueue(upload("ok")).unwrap();
    queue.wait(other).await;

    assert!(queue.retry(failed));
    queue.wait(failed).await;

    let order: Vec<_> = queue.snapshot().into_iter().map(|j| j.id).collect();
    assert_eq!(order, [other, failed]);
    assert_eq!(script.started.lock().unwrap().len(), 3);
    assert!(!queue.retry(other), "a completed job cannot be retried");
}

#[tokio::test]
async fn a_retry_can_change_the_conflict_policy_of_the_job_only() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let failed = queue.enqueue(upload("fail")).unwrap();
    let untouched = queue.enqueue(upload("fail")).unwrap();
    queue.wait(failed).await;
    queue.wait(untouched).await;

    assert!(queue.retry_with(failed, ConflictPolicy::Resume));
    queue.wait(failed).await;

    let policy = |id| queue.job(id).unwrap().options.conflict;
    assert_eq!(policy(failed), ConflictPolicy::Resume);
    assert_eq!(policy(untouched), ConflictPolicy::Fail);
    assert!(queue.retry(untouched));
    assert_eq!(
        policy(untouched),
        ConflictPolicy::Fail,
        "a plain retry keeps it"
    );
    queue.wait(untouched).await;
}

#[tokio::test]
async fn only_an_sftp_or_ftp_job_that_failed_after_moving_bytes_is_resumable() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.register_backend(TransferProtocol::Scp, script.clone());
    queue.register_backend(TransferProtocol::Ftp, script.clone());
    let late = queue.enqueue(upload("fail-late")).unwrap();
    let early = queue.enqueue(upload("fail")).unwrap();
    let done = queue.enqueue(upload("ok")).unwrap();
    let on = |protocol| TransferRequest::upload(protocol, "local.bin", "fail-late");
    let scp = queue.enqueue(on(TransferProtocol::Scp)).unwrap();
    let ftp = queue.enqueue(on(TransferProtocol::Ftp)).unwrap();
    for id in [late, early, done, scp, ftp] {
        queue.wait(id).await;
    }

    let resumable = |id| queue.job(id).unwrap().resumable();
    assert!(resumable(late));
    assert!(resumable(ftp), "FTP keeps a temporary file like SFTP");
    assert!(!resumable(early), "no bytes moved, so no part to continue");
    assert!(!resumable(done));
    assert!(!resumable(scp), "SCP has no temporary file");
}

#[tokio::test]
async fn a_resume_keeps_the_bytes_in_place_and_a_plain_retry_starts_from_zero() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let late = queue.enqueue(upload("fail-late")).unwrap();
    let restarted = queue.enqueue(upload("fail-late")).unwrap();
    queue.wait(late).await;
    queue.wait(restarted).await;

    // A running blocker holds the queue, so the requeued jobs can be looked at before they
    // run again.
    queue.set_max_concurrent(NonZeroUsize::new(1));
    let blocker = queue.enqueue(upload("block")).unwrap();
    until(|| queue.job(blocker).is_some_and(|j| j.state.is_active())).await;
    assert!(queue.retry_with(late, ConflictPolicy::Resume));
    assert!(queue.retry_with(restarted, ConflictPolicy::Overwrite));

    assert_eq!(queue.job(late).unwrap().bytes_done, 40);
    assert_eq!(queue.job(restarted).unwrap().bytes_done, 0);
    queue.cancel_all();
}

#[test]
fn a_cancel_discards_the_partial_even_when_failures_keep_it() {
    let keeping = TransferOptions::default().keeping_partial_on_failure();
    let failure = TransferError::Remote("connection lost".into());

    assert!(keeping.keeps_partial_after(&failure));
    assert!(!keeping.keeps_partial_after(&TransferError::Cancelled));
    assert!(!TransferOptions::default().keeps_partial_after(&failure));
    let resume = TransferOptions::default().with_conflict(ConflictPolicy::Resume);
    assert!(resume.keeps_partial_after(&TransferError::Cancelled));
}

#[tokio::test]
async fn finished_jobs_can_be_removed_but_unfinished_ones_cannot() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let done = queue.enqueue(upload("ok")).unwrap();
    queue.wait(done).await;
    let running = queue.enqueue(upload("block")).unwrap();
    until(|| queue.job(running).is_some_and(|j| j.state.is_active())).await;

    assert!(!queue.remove(running));
    assert!(queue.remove(done));
    assert!(!queue.remove(done));
    queue.clear_finished();
    assert_eq!(queue.snapshot().len(), 1);

    queue.cancel_all();
    queue.wait(running).await;
    queue.clear_finished();
    assert!(queue.snapshot().is_empty());
    assert_eq!(queue.wait(running).await, None);
}

#[tokio::test]
async fn cancel_all_stops_running_and_queued_jobs() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.set_max_concurrent(NonZeroUsize::new(1));
    let ids: Vec<_> = (0..3).map(|n| queue.enqueue(block(n)).unwrap()).collect();
    until(|| script.running.load(Ordering::SeqCst) == 1).await;

    queue.cancel_all();

    for id in ids {
        assert_eq!(
            queue.wait(id).await.unwrap().state,
            TransferState::Cancelled
        );
    }
    assert_eq!(script.started.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_cancel_token_wakes_waiters_and_is_sticky() {
    let token = CancelToken::new();
    let waiter = tokio::spawn({
        let token = token.clone();
        async move { token.cancelled().await }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!waiter.is_finished());
    token.cancel();
    waiter.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), token.cancelled())
        .await
        .expect("an already cancelled token resolves at once");
    assert!(token.is_cancelled());
}

#[tokio::test]
async fn a_waiting_job_does_not_take_a_slot() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.set_max_concurrent(NonZeroUsize::new(2));
    let first = queue.enqueue(block(1)).unwrap();
    let held = queue.enqueue(block(1)).unwrap();
    let other = queue.enqueue(block(2)).unwrap();
    until(|| script.running.load(Ordering::SeqCst) == 2).await;

    let state = |id| queue.job(id).unwrap().state;
    assert_eq!(state(first), TransferState::Running);
    assert_eq!(state(other), TransferState::Running);
    assert_eq!(state(held), TransferState::Queued);
    assert_eq!(queue.job(held).unwrap().note.as_deref(), Some(WAITING_NOTE));

    // Its destination is free but every slot is taken: it still waits, for another reason.
    queue.set_max_concurrent(NonZeroUsize::new(1));
    queue.cancel(first);
    queue.wait(first).await;
    assert_eq!(state(held), TransferState::Queued);
    assert_eq!(queue.job(held).unwrap().note, None);

    queue.cancel(other);
    queue.wait(other).await;
    until(|| state(held) == TransferState::Running).await;
    queue.cancel_all();
    queue.wait(held).await;
}

#[tokio::test]
async fn cancelling_a_waiting_job_drops_its_note() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.enqueue(block(1)).unwrap();
    let held = queue.enqueue(block(1)).unwrap();
    assert!(queue.job(held).unwrap().note.is_some());

    assert!(queue.cancel(held));

    let job = queue.job(held).unwrap();
    assert_eq!((job.state, job.note), (TransferState::Cancelled, None));
    queue.cancel_all();
}

#[tokio::test]
async fn jobs_in_the_other_direction_or_for_another_name_do_not_wait() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    queue.enqueue(block(1)).unwrap();
    queue.enqueue(upload("block#A")).unwrap();
    // Remote names are compared exactly.
    queue.enqueue(upload("block#a")).unwrap();
    let download = |to: &str| TransferRequest::download(TransferProtocol::Sftp, "block#1", to);
    queue.enqueue(download("dl/one")).unwrap();
    queue.enqueue(download("dl/two")).unwrap();

    until(|| script.running.load(Ordering::SeqCst) == 5).await;
    queue.cancel_all();
}

#[cfg(any(windows, target_os = "macos"))]
#[tokio::test]
async fn names_differing_only_in_case_share_a_key() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let download = |to: &str| TransferRequest::download(TransferProtocol::Sftp, "block", to);
    queue.enqueue(download("dl/Report.TXT")).unwrap();
    let held = queue.enqueue(download("DL/report.txt")).unwrap();

    assert_eq!(queue.job(held).unwrap().note.as_deref(), Some(WAITING_NOTE));
    queue.cancel_all();
}

#[tokio::test]
async fn retry_and_resume_use_the_same_part_name() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let id = queue.enqueue(upload("fail-late")).unwrap();
    let first = queue.wait(id).await.unwrap();
    let other = queue.enqueue(upload("fail-late")).unwrap();
    let other = queue.wait(other).await.unwrap();
    assert_eq!(first.part_tag.len(), 8);
    assert_ne!(first.remote_part(), other.remote_part());

    assert!(queue.retry(id));
    let retried = queue.wait(id).await.unwrap();
    assert!(queue.retry_with(id, ConflictPolicy::Resume));
    let resumed = queue.wait(id).await.unwrap();

    for job in [retried, resumed] {
        assert_eq!(job.remote_part(), first.remote_part());
        assert_eq!(job.local_part(), first.local_part());
    }
}

#[tokio::test]
async fn enqueue_all_schedules_once_and_keeps_order() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script).with_max_concurrent(NonZeroUsize::new(1));
    let before = queue.revision();

    let ids = queue.enqueue_all((0..50).map(block).collect()).unwrap();

    // One change for the jobs and one for the start of the first.
    assert_eq!(queue.revision(), before + 2);
    let listed: Vec<_> = queue.snapshot().into_iter().map(|job| job.id).collect();
    assert_eq!(listed, ids);
    assert_eq!(queue.len(), 50);
    assert_eq!(queue.job(ids[0]).unwrap().state, TransferState::Running);
    assert_eq!(queue.job(ids[1]).unwrap().state, TransferState::Queued);
    let window: Vec<_> = queue.window(48..60).into_iter().map(|job| job.id).collect();
    assert_eq!(window, ids[48..]);
    queue.cancel_all();
}

#[tokio::test]
async fn a_retried_job_moves_to_the_end() {
    let script = Arc::new(Script::default());
    let queue = queue_with(&script);
    let failed = queue.enqueue(upload("fail")).unwrap();
    queue.wait(failed).await.unwrap();
    let done = queue.enqueue(upload("done")).unwrap();
    queue.wait(done).await.unwrap();
    assert!(queue.has_finished());
    assert!(!queue.has_unfinished());

    assert!(queue.retry(failed));

    let listed: Vec<_> = queue.snapshot().into_iter().map(|job| job.id).collect();
    assert_eq!(listed, [done, failed]);
    queue.wait(failed).await.unwrap();
    assert!(queue.remove(failed));
    queue.clear_finished();
    assert!(queue.is_empty());
    assert!(!queue.has_finished());
    assert!(!queue.has_unfinished());
}
