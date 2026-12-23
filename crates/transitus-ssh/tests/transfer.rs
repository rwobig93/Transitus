//! The transfer queue seen from outside the crate: a stand-in for the SCP client that
//! enqueues jobs, reports progress and finishes them using only the public API - proof that a
//! second protocol plugs in without touching `transfer.rs`.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use transitus_ssh::BoxFuture;
use transitus_ssh::transfer::{
    ConflictPolicy, EnqueueError, TransferBackend, TransferContext, TransferDirection,
    TransferError, TransferJob, TransferOptions, TransferOutcome, TransferProtocol, TransferQueue,
    TransferRequest, TransferState,
};

/// What an SCP client would be: it "copies" `SIZE` bytes in steps, reports each step, honors
/// cancellation and fails on a path it does not like.
struct FakeScp {
    steps_run: AtomicU64,
}

const SIZE: u64 = 4000;
const STEP: u64 = 1000;

impl TransferBackend for FakeScp {
    fn run(
        &self,
        job: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
        Box::pin(async move {
            assert_eq!(job.protocol, TransferProtocol::Scp);
            if job.remote_path.contains("forbidden") {
                return Err(TransferError::Remote("scp: permission denied".into()));
            }
            if job.options.conflict == ConflictPolicy::Skip {
                return Ok(TransferOutcome::Skipped);
            }
            ctx.progress.set_total(SIZE);
            let mut done = 0;
            while done < SIZE {
                if ctx.cancel.is_cancelled() {
                    return Err(TransferError::Cancelled);
                }
                tokio::task::yield_now().await;
                done += STEP;
                self.steps_run.fetch_add(1, Ordering::SeqCst);
                ctx.progress.set_done(done);
            }
            Ok(TransferOutcome::Completed)
        })
    }
}

fn queue_with_scp() -> (TransferQueue, Arc<FakeScp>) {
    let queue = TransferQueue::current();
    let backend = Arc::new(FakeScp {
        steps_run: AtomicU64::new(0),
    });
    queue.register_backend(TransferProtocol::Scp, backend.clone());
    (queue, backend)
}

#[tokio::test]
async fn another_protocol_enqueues_and_reports_a_job_through_the_public_api() {
    let (queue, backend) = queue_with_scp();

    let id = queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Scp,
            "local.bin",
            "/remote/file.bin",
        ))
        .expect("scp is registered");
    let job = queue.wait(id).await.expect("job");

    assert_eq!(job.protocol, TransferProtocol::Scp);
    assert_eq!(job.direction, TransferDirection::Upload);
    assert_eq!(job.state, TransferState::Completed);
    assert_eq!((job.bytes_done, job.bytes_total), (SIZE, Some(SIZE)));
    assert_eq!(backend.steps_run.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn errors_skips_and_cancellation_use_the_same_states_as_sftp() {
    let (queue, _backend) = queue_with_scp();

    let denied = queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Scp,
            "/forbidden/file",
            "out.bin",
        ))
        .unwrap();
    let skipped = queue
        .enqueue(
            TransferRequest::download(TransferProtocol::Scp, "/x", "out.bin")
                .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Skip)),
        )
        .unwrap();
    queue.set_max_concurrent(NonZeroUsize::new(1));
    let blocker = queue
        .enqueue(TransferRequest::upload(TransferProtocol::Scp, "a", "/a"))
        .unwrap();
    let cancelled = queue
        .enqueue(TransferRequest::upload(TransferProtocol::Scp, "b", "/b"))
        .unwrap();
    queue.cancel(cancelled);

    assert_eq!(
        queue.wait(denied).await.unwrap().state,
        TransferState::Failed("remote error: scp: permission denied".into())
    );
    assert_eq!(
        queue.wait(skipped).await.unwrap().state,
        TransferState::Skipped
    );
    assert_eq!(
        queue.wait(blocker).await.unwrap().state,
        TransferState::Completed
    );
    assert_eq!(
        queue.wait(cancelled).await.unwrap().state,
        TransferState::Cancelled
    );
}

#[tokio::test]
async fn protocols_without_a_backend_are_refused_and_each_protocol_keeps_its_own() {
    let (queue, _backend) = queue_with_scp();

    assert_eq!(
        queue.enqueue(TransferRequest::upload(TransferProtocol::Sftp, "a", "/a")),
        Err(EnqueueError::NoBackend(TransferProtocol::Sftp))
    );
    assert!(
        queue
            .enqueue(TransferRequest::upload(TransferProtocol::Scp, "a", "/a"))
            .is_ok()
    );
}
