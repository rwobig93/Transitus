//! A protocol-neutral file transfer queue: [`TransferJob`] records, their [`TransferState`]
//! machine, and the [`TransferQueue`] that runs them with a concurrency limit, progress
//! reporting and cancellation.
//!
//! The queue knows nothing about SFTP or SCP. A protocol plugs in by implementing
//! [`TransferBackend`] and registering it for its [`TransferProtocol`] with
//! [`TransferQueue::register_backend`]; SFTP's backend lives in [`crate::sftp`], and the SCP
//! client registers its own without touching this file. Every backend reports through the
//! same [`TransferContext`], so progress, errors and cancellation reach the UI through one code
//! path and the UI has no protocol-specific branches.
//!
//! # Life of a job
//!
//! ```text
//! Queued --> Running --> Completed | CompletedWithWarnings | Skipped | Failed(reason) | Cancelled
//!    |           |
//!    |           +--> Cancelling --> Cancelled | Completed | CompletedWithWarnings | Failed(reason)
//!    +--> Cancelled
//! Failed | Cancelled --retry--> Queued
//! ```
//!
//! [`TransferQueue::cancel`] on a queued job cancels it at once. On a running job it moves to
//! `Cancelling` and trips the job's [`CancelToken`]; the backend stops at its next chunk,
//! removes its temporary file and returns [`TransferError::Cancelled`]. A failed job keeps that
//! file only when it asked to ([`TransferOptions::keep_partial_on_failure`]) or runs under
//! [`ConflictPolicy::Resume`]. A backend never reports
//! `Completed` for data it did not fully write and put in place: [`TransferState::Completed`]
//! means the destination holds the whole file.
//!
//! # Writing a backend
//!
//! Implement [`TransferBackend::run`]: call [`TransferProgress::set_total`] once the size is
//! known and [`TransferProgress::set_done`] as bytes move, watch [`CancelToken::is_cancelled`] or
//! `select!` on [`CancelToken::cancelled`], and return a [`TransferOutcome`] or a
//! [`TransferError`]. The queue has a test double of exactly this shape in its unit tests and
//! `tests/transfer.rs` drives it from outside the crate.

pub mod paths;

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};

use crate::BoxFuture;
use crate::sftp::EntryKind;
pub use paths::PathError;

/// How many transfers run at once unless [`TransferQueue::set_max_concurrent`] says otherwise.
pub const DEFAULT_MAX_CONCURRENT: usize = 2;

/// The wire protocol a job uses; selects the backend that runs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransferProtocol {
    Sftp,
    /// Legacy SCP over an exec channel.
    Scp,
    /// FTP or FTPS (`transitus-ftp`), run by the same file-system backend as SFTP.
    Ftp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferDirection {
    /// Local file to the remote host.
    Upload,
    /// Remote file to this machine.
    Download,
}

/// Identifies a job within its queue; ids are never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransferId(u64);

impl TransferId {
    pub fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// What to do when the destination already exists. Nothing is ever replaced unless the user
/// chose [`Overwrite`](Self::Overwrite) or [`Resume`](Self::Resume), so the default is to fail.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ConflictPolicy {
    /// Fail the job with [`TransferError::Exists`].
    #[default]
    Fail,
    /// Finish the job as [`TransferState::Skipped`], leaving the destination untouched.
    Skip,
    /// Replace the destination once the new file is complete (a failed or cancelled transfer
    /// leaves the old file in place).
    Overwrite,
    /// Continue an interrupted transfer from its temporary file (kept on failure and cancel
    /// under this policy), skip a destination that already has the source's size, and replace
    /// any other destination. Only the length is checked, not the content: resume trusts that
    /// the source did not change in between.
    Resume,
}

/// Per-job settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferOptions {
    pub conflict: ConflictPolicy,
    /// Keep the temporary file when the job fails, so a later [`ConflictPolicy::Resume`] can
    /// continue from it. A user cancel still removes it.
    pub keep_partial_on_failure: bool,
    /// For a download: the most bytes to fetch. A longer remote file is cut at this many bytes
    /// and the job completes with the head of it.
    pub max_bytes: Option<u64>,
}

impl TransferOptions {
    pub fn with_max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = Some(bytes);
        self
    }

    pub fn with_conflict(mut self, conflict: ConflictPolicy) -> Self {
        self.conflict = conflict;
        self
    }

    pub fn keeping_partial_on_failure(mut self) -> Self {
        self.keep_partial_on_failure = true;
        self
    }

    /// Whether a backend leaves its temporary file in place after ending with `error`.
    pub fn keeps_partial_after(&self, error: &TransferError) -> bool {
        self.conflict == ConflictPolicy::Resume
            || (self.keep_partial_on_failure && !matches!(error, TransferError::Cancelled))
    }
}

/// Where a job is in its life; see the module docs for the allowed moves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferState {
    Queued,
    Running,
    /// Cancel was requested; the backend is stopping and cleaning up.
    Cancelling,
    /// The destination holds the complete file.
    Completed,
    /// A folder download finished without the items the server reported problems with. The
    /// messages are safe to show.
    CompletedWithWarnings(Vec<String>),
    /// The destination existed and the [`ConflictPolicy`] said to leave it.
    Skipped,
    Cancelled,
    /// The reason is safe to show.
    Failed(String),
}

impl TransferState {
    /// Finished with everything that was asked for in place (warnings aside).
    pub fn is_completed(&self) -> bool {
        matches!(self, Self::Completed | Self::CompletedWithWarnings(_))
    }

    /// Running or stopping: a backend is working on the job.
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Running | Self::Cancelling)
    }

    /// Nothing more happens to the job unless it is retried.
    pub fn is_finished(&self) -> bool {
        self.is_completed() || matches!(self, Self::Skipped | Self::Cancelled | Self::Failed(_))
    }

    /// Whether the state machine allows moving from `self` to `next`.
    pub fn can_become(&self, next: &TransferState) -> bool {
        use TransferState::{
            Cancelled, Cancelling, Completed, CompletedWithWarnings, Failed, Queued, Running,
            Skipped,
        };
        matches!(
            (self, next),
            (Queued, Running | Cancelled)
                | (
                    Running,
                    Cancelling
                        | Completed
                        | CompletedWithWarnings(_)
                        | Skipped
                        | Failed(_)
                        | Cancelled
                )
                | (
                    Cancelling,
                    Cancelled | Completed | CompletedWithWarnings(_) | Failed(_)
                )
                | (Failed(_) | Cancelled, Queued)
        )
    }
}

/// A move the state machine does not allow.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a transfer cannot go from {from:?} to {to:?}")]
pub struct InvalidTransition {
    pub from: TransferState,
    pub to: TransferState,
}

/// One transfer. Protocol backends receive a copy when the job starts and report through their
/// [`TransferContext`]; the queue's copy is the one the UI reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferJob {
    pub id: TransferId,
    pub direction: TransferDirection,
    pub protocol: TransferProtocol,
    /// The local file: the source of an upload, the destination of a download.
    pub local_path: PathBuf,
    /// The remote file (a POSIX path): the destination of an upload, the source of a download.
    pub remote_path: String,
    pub state: TransferState,
    pub bytes_done: u64,
    /// Known from the start for uploads (and for downloads planned from a listing), otherwise
    /// once the backend has looked at the source.
    pub bytes_total: Option<u64>,
    pub options: TransferOptions,
    /// An informational note from the backend, such as a resume that started over.
    pub note: Option<String>,
}

impl TransferJob {
    /// Moves to `next` if the state machine allows it.
    pub fn transition(&mut self, next: TransferState) -> Result<(), InvalidTransition> {
        if !self.state.can_become(&next) {
            return Err(InvalidTransition {
                from: self.state.clone(),
                to: next,
            });
        }
        if next == TransferState::Queued {
            self.bytes_done = 0;
            self.note = None;
        }
        self.state = next;
        Ok(())
    }

    /// Whether a resume can continue this job: an SFTP or FTP transfer that failed after some
    /// bytes moved, so its temporary file was kept. SCP has no temporary file to continue from.
    pub fn resumable(&self) -> bool {
        matches!(
            self.protocol,
            TransferProtocol::Sftp | TransferProtocol::Ftp
        ) && matches!(self.state, TransferState::Failed(_))
            && self.bytes_done > 0
    }

    /// Progress from 0 to 1, `None` while the total is unknown.
    pub fn fraction(&self) -> Option<f32> {
        let total = self.bytes_total?;
        if total == 0 {
            return Some(if self.state.is_completed() { 1.0 } else { 0.0 });
        }
        #[allow(
            clippy::cast_precision_loss,
            reason = "a progress bar does not need exact byte counts"
        )]
        Some((self.bytes_done.min(total) as f64 / total as f64) as f32)
    }
}

/// What to enqueue. Build it with [`upload`](Self::upload) or [`download`](Self::download).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferRequest {
    pub direction: TransferDirection,
    pub protocol: TransferProtocol,
    pub local_path: PathBuf,
    pub remote_path: String,
    pub bytes_total: Option<u64>,
    pub options: TransferOptions,
}

impl TransferRequest {
    pub fn upload(
        protocol: TransferProtocol,
        local_path: impl Into<PathBuf>,
        remote_path: impl Into<String>,
    ) -> Self {
        Self::new(TransferDirection::Upload, protocol, local_path, remote_path)
    }

    pub fn download(
        protocol: TransferProtocol,
        remote_path: impl Into<String>,
        local_path: impl Into<PathBuf>,
    ) -> Self {
        Self::new(
            TransferDirection::Download,
            protocol,
            local_path,
            remote_path,
        )
    }

    fn new(
        direction: TransferDirection,
        protocol: TransferProtocol,
        local_path: impl Into<PathBuf>,
        remote_path: impl Into<String>,
    ) -> Self {
        Self {
            direction,
            protocol,
            local_path: local_path.into(),
            remote_path: remote_path.into(),
            bytes_total: None,
            options: TransferOptions::default(),
        }
    }

    pub fn with_total(mut self, bytes: u64) -> Self {
        self.bytes_total = Some(bytes);
        self
    }

    pub fn with_options(mut self, options: TransferOptions) -> Self {
        self.options = options;
        self
    }
}

/// How a backend ended a job that did not fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferOutcome {
    /// The destination holds the complete file.
    Completed,
    /// A folder transfer went through except for items the server could not read; the messages
    /// (safe to show) say which.
    CompletedWithWarnings(Vec<String>),
    /// The destination existed and was left alone ([`ConflictPolicy::Skip`] or a resumed file
    /// that was already complete).
    Skipped,
}

/// Why a backend ended a job. The messages are safe to show: server-supplied text in them has
/// been through [`paths::display_safe`].
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    /// The job's [`CancelToken`] fired and the backend stopped.
    #[error("cancelled")]
    Cancelled,
    #[error("`{0}` already exists")]
    Exists(String),
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("local file error: {0}")]
    Local(String),
    #[error("remote error: {0}")]
    Remote(String),
    #[error("the file changed during the transfer: expected {expected} bytes, moved {moved}")]
    SizeMismatch { expected: u64, moved: u64 },
    #[error("{0}")]
    Other(String),
}

impl TransferError {
    pub fn local(context: &str, err: &std::io::Error) -> Self {
        Self::Local(format!("{context}: {err}"))
    }
}

/// Why [`TransferQueue::enqueue`] refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnqueueError {
    #[error("no backend is registered for {0:?} transfers")]
    NoBackend(TransferProtocol),
}

/// A cheap cancellation flag with an async wait, shared by the queue and one running job.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<CancelInner>);

#[derive(Debug, Default)]
struct CancelInner {
    flag: AtomicBool,
    notify: Notify,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.flag.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }

    /// Resolves once [`cancel`](Self::cancel) has been called (immediately if it already was).
    pub async fn cancelled(&self) {
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            // Register before checking the flag, so a cancel in between is not missed.
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// What a backend gets besides the job: where to report progress and the cancel signal.
#[derive(Clone)]
pub struct TransferContext {
    pub progress: TransferProgress,
    pub cancel: CancelToken,
}

/// Progress reports for one job; cheap to clone and call often.
#[derive(Clone)]
pub struct TransferProgress {
    shared: Arc<Shared>,
    id: TransferId,
}

impl TransferProgress {
    /// The size of the whole file, once the backend knows it.
    pub fn set_total(&self, total: u64) {
        self.shared
            .update(self.id, |job| job.bytes_total = Some(total));
    }

    /// Bytes of the file in place so far, including any resumed part.
    pub fn set_done(&self, done: u64) {
        self.shared.update(self.id, |job| job.bytes_done = done);
    }

    /// Attaches a note for the user to the job, replacing an earlier one.
    pub fn set_note(&self, note: &str) {
        self.shared
            .update(self.id, |job| job.note = Some(note.to_owned()));
    }
}

/// Runs the jobs of one protocol.
pub trait TransferBackend: Send + Sync {
    /// Transfers the file `job` describes. The job is a copy as of its start; report changes
    /// through `ctx`. Must return promptly after `ctx.cancel` fires, having removed anything
    /// half-written (unless [`ConflictPolicy::Resume`] asks to keep it).
    fn run(
        &self,
        job: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>>;
}

/// Looks at a path on the server when there is no file system to stat it with (SCP). One look
/// costs a round trip, so it is made once per item before the item is transferred.
pub trait DestinationProbe: Send + Sync {
    /// What is at `remote_path`: `None` when nothing is, an error when the server could not
    /// say (the reason is safe to show).
    fn probe_destination<'a>(
        &'a self,
        remote_path: &'a str,
    ) -> BoxFuture<'a, Result<Option<EntryKind>, TransferError>>;
}

struct Entry {
    job: TransferJob,
    cancel: CancelToken,
}

struct State {
    next_id: u64,
    jobs: Vec<Entry>,
    backends: HashMap<TransferProtocol, Arc<dyn TransferBackend>>,
    max_concurrent: usize,
}

struct Shared {
    state: Mutex<State>,
    /// Counts every change to any job, so waiters and UIs can sleep until something happened.
    changes: watch::Sender<u64>,
    runtime: Handle,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bump(&self) {
        self.changes.send_modify(|revision| *revision += 1);
    }

    /// Applies `change` to an active job (progress updates after cancel finished are dropped).
    fn update(&self, id: TransferId, change: impl FnOnce(&mut TransferJob)) {
        {
            let mut state = self.lock();
            let Some(entry) = state.jobs.iter_mut().find(|e| e.job.id == id) else {
                return;
            };
            if !entry.job.state.is_active() {
                return;
            }
            change(&mut entry.job);
        }
        self.bump();
    }

    /// Starts queued jobs while there is room.
    fn schedule(self: &Arc<Self>) {
        let mut launches = Vec::new();
        {
            let mut guard = self.lock();
            let State {
                jobs,
                backends,
                max_concurrent,
                ..
            } = &mut *guard;
            let running = jobs.iter().filter(|e| e.job.state.is_active()).count();
            let mut free = max_concurrent.saturating_sub(running);
            for entry in jobs.iter_mut() {
                if free == 0 {
                    break;
                }
                if entry.job.state != TransferState::Queued {
                    continue;
                }
                let Some(backend) = backends.get(&entry.job.protocol) else {
                    continue;
                };
                if entry.job.transition(TransferState::Running).is_ok() {
                    launches.push((entry.job.clone(), backend.clone(), entry.cancel.clone()));
                    free -= 1;
                }
            }
        }
        if launches.is_empty() {
            return;
        }
        self.bump();
        for (job, backend, cancel) in launches {
            self.launch(job, backend, cancel);
        }
    }

    fn launch(
        self: &Arc<Self>,
        job: TransferJob,
        backend: Arc<dyn TransferBackend>,
        cancel: CancelToken,
    ) {
        let id = job.id;
        let ctx = TransferContext {
            progress: TransferProgress {
                shared: self.clone(),
                id,
            },
            cancel,
        };
        let shared = self.clone();
        let runtime = self.runtime.clone();
        self.runtime.spawn(async move {
            // The backend runs in its own task so a panic in it ends this one job, not the
            // supervisor that has to record the outcome.
            let worker = runtime.spawn(async move { backend.run(job, ctx).await });
            let result = match worker.await {
                Ok(result) => result,
                Err(err) => Err(TransferError::Other(format!(
                    "the transfer stopped unexpectedly: {err}"
                ))),
            };
            shared.finish(id, result);
        });
    }

    fn finish(self: &Arc<Self>, id: TransferId, result: Result<TransferOutcome, TransferError>) {
        {
            let mut state = self.lock();
            let Some(entry) = state.jobs.iter_mut().find(|e| e.job.id == id) else {
                return;
            };
            let next = match result {
                Ok(TransferOutcome::Completed) => {
                    if let Some(total) = entry.job.bytes_total {
                        entry.job.bytes_done = total;
                    }
                    TransferState::Completed
                }
                Ok(TransferOutcome::CompletedWithWarnings(warnings)) => {
                    TransferState::CompletedWithWarnings(warnings)
                }
                Ok(TransferOutcome::Skipped) => TransferState::Skipped,
                Err(TransferError::Cancelled) => TransferState::Cancelled,
                Err(err) => TransferState::Failed(err.to_string()),
            };
            if let Err(err) = entry.job.transition(next) {
                tracing::warn!(%err, job = %id, "transfer finished in an unexpected state");
            }
        }
        self.bump();
        self.schedule();
    }
}

/// The transfer queue: a cloneable handle, so the UI, the connect flow and a protocol client can
/// all hold one. Jobs run on the tokio runtime it was created with.
#[derive(Clone)]
pub struct TransferQueue {
    shared: Arc<Shared>,
}

impl fmt::Debug for TransferQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.shared.lock();
        f.debug_struct("TransferQueue")
            .field("jobs", &state.jobs.len())
            .field("max_concurrent", &state.max_concurrent)
            .finish_non_exhaustive()
    }
}

impl TransferQueue {
    /// A queue running its jobs on `runtime`, [`DEFAULT_MAX_CONCURRENT`] at a time.
    pub fn new(runtime: Handle) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    next_id: 1,
                    jobs: Vec::new(),
                    backends: HashMap::new(),
                    max_concurrent: DEFAULT_MAX_CONCURRENT,
                }),
                changes: watch::channel(0).0,
                runtime,
            }),
        }
    }

    /// A queue on the runtime of the calling task. Panics outside a tokio runtime.
    pub fn current() -> Self {
        Self::new(Handle::current())
    }

    /// Makes `backend` run the jobs of `protocol` (replacing any earlier one; jobs already
    /// running keep theirs).
    pub fn register_backend(&self, protocol: TransferProtocol, backend: Arc<dyn TransferBackend>) {
        self.shared.lock().backends.insert(protocol, backend);
        self.shared.schedule();
    }

    pub fn max_concurrent(&self) -> usize {
        self.shared.lock().max_concurrent
    }

    /// Sets how many jobs run at once (at least one). Raising it starts queued jobs; lowering
    /// it lets running jobs finish.
    pub fn set_max_concurrent(&self, limit: usize) {
        self.shared.lock().max_concurrent = limit.max(1);
        self.shared.schedule();
    }

    /// Adds a job at the end of the queue. It starts as soon as there is room.
    pub fn enqueue(&self, request: TransferRequest) -> Result<TransferId, EnqueueError> {
        let id = {
            let mut state = self.shared.lock();
            if !state.backends.contains_key(&request.protocol) {
                return Err(EnqueueError::NoBackend(request.protocol));
            }
            let id = TransferId(state.next_id);
            state.next_id += 1;
            state.jobs.push(Entry {
                job: TransferJob {
                    id,
                    direction: request.direction,
                    protocol: request.protocol,
                    local_path: request.local_path,
                    remote_path: request.remote_path,
                    state: TransferState::Queued,
                    bytes_done: 0,
                    bytes_total: request.bytes_total,
                    options: request.options,
                    note: None,
                },
                cancel: CancelToken::new(),
            });
            id
        };
        self.shared.bump();
        self.shared.schedule();
        Ok(id)
    }

    /// Cancels a job: at once when it is queued, otherwise by asking its backend to stop (the
    /// job shows `Cancelling` until it has). Returns `false` for an unknown or finished job.
    pub fn cancel(&self, id: TransferId) -> bool {
        let changed = {
            let mut state = self.shared.lock();
            let Some(entry) = state.jobs.iter_mut().find(|e| e.job.id == id) else {
                return false;
            };
            match entry.job.state {
                TransferState::Queued => entry.job.transition(TransferState::Cancelled).is_ok(),
                TransferState::Running => {
                    entry.cancel.cancel();
                    entry.job.transition(TransferState::Cancelling).is_ok()
                }
                _ => false,
            }
        };
        if changed {
            self.shared.bump();
        }
        changed
    }

    /// Cancels every unfinished job, as when the session they belong to closes.
    pub fn cancel_all(&self) {
        let ids: Vec<TransferId> = self
            .snapshot()
            .into_iter()
            .filter(|job| !job.state.is_finished() && job.state != TransferState::Cancelling)
            .map(|job| job.id)
            .collect();
        for id in ids {
            self.cancel(id);
        }
    }

    /// Puts a failed or cancelled job back at the end of the queue, starting again from zero.
    pub fn retry(&self, id: TransferId) -> bool {
        self.requeue(id, None)
    }

    /// [`retry`](Self::retry) under another [`ConflictPolicy`], such as `Resume` to continue an
    /// interrupted transfer from its temporary file.
    pub fn retry_with(&self, id: TransferId, conflict: ConflictPolicy) -> bool {
        self.requeue(id, Some(conflict))
    }

    fn requeue(&self, id: TransferId, conflict: Option<ConflictPolicy>) -> bool {
        let moved = {
            let mut state = self.shared.lock();
            let Some(index) = state.jobs.iter().position(|e| e.job.id == id) else {
                return false;
            };
            let job = &state.jobs[index].job;
            if !job.state.can_become(&TransferState::Queued)
                || !state.backends.contains_key(&job.protocol)
            {
                return false;
            }
            let mut entry = state.jobs.remove(index);
            let kept = entry.job.bytes_done;
            // Allowed: checked above.
            let _ = entry.job.transition(TransferState::Queued);
            if let Some(conflict) = conflict {
                entry.job.options.conflict = conflict;
            }
            // A resume keeps what is in place, so a second failure before the backend reports
            // progress leaves the job resumable.
            if entry.job.options.conflict == ConflictPolicy::Resume {
                entry.job.bytes_done = kept;
            }
            entry.cancel = CancelToken::new();
            state.jobs.push(entry);
            true
        };
        if moved {
            self.shared.bump();
            self.shared.schedule();
        }
        moved
    }

    /// Drops a finished job from the list. Returns `false` for an unknown or unfinished job.
    pub fn remove(&self, id: TransferId) -> bool {
        let removed = {
            let mut state = self.shared.lock();
            let before = state.jobs.len();
            state
                .jobs
                .retain(|e| !(e.job.id == id && e.job.state.is_finished()));
            state.jobs.len() != before
        };
        if removed {
            self.shared.bump();
        }
        removed
    }

    /// Drops every finished job from the list.
    pub fn clear_finished(&self) {
        self.shared
            .lock()
            .jobs
            .retain(|e| !e.job.state.is_finished());
        self.shared.bump();
    }

    pub fn job(&self, id: TransferId) -> Option<TransferJob> {
        self.shared
            .lock()
            .jobs
            .iter()
            .find(|e| e.job.id == id)
            .map(|e| e.job.clone())
    }

    /// Every job, oldest first (a retried job moves to the end).
    pub fn snapshot(&self) -> Vec<TransferJob> {
        self.shared
            .lock()
            .jobs
            .iter()
            .map(|e| e.job.clone())
            .collect()
    }

    /// Whether any job is queued, running or stopping.
    pub fn has_unfinished(&self) -> bool {
        self.shared
            .lock()
            .jobs
            .iter()
            .any(|e| !e.job.state.is_finished())
    }

    /// A counter that increases whenever any job changes (state or progress); wait on it to
    /// redraw or to react.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.shared.changes.subscribe()
    }

    /// Waits until the job has finished and returns it; `None` when there is no such job (or it
    /// was removed meanwhile).
    pub async fn wait(&self, id: TransferId) -> Option<TransferJob> {
        let mut changes = self.shared.changes.subscribe();
        loop {
            match self.job(id) {
                None => return None,
                Some(job) if job.state.is_finished() => return Some(job),
                Some(_) => {}
            }
            if changes.changed().await.is_err() {
                return self.job(id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use super::*;

    /// Runs whatever the remote path says: `block` waits for `release` (or cancel), `fail`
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
                let result = match job.remote_path.as_str() {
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
            Cancelled, Cancelling, Completed, CompletedWithWarnings, Failed, Queued, Running,
            Skipped,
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
        queue.set_max_concurrent(2);

        let ids: Vec<_> = (0..4)
            .map(|_| queue.enqueue(upload("block")).unwrap())
            .collect();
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
    async fn raising_the_limit_starts_waiting_jobs() {
        let script = Arc::new(Script::default());
        let queue = queue_with(&script);
        queue.set_max_concurrent(1);
        let first = queue.enqueue(upload("block")).unwrap();
        let second = queue.enqueue(upload("block")).unwrap();
        until(|| script.running.load(Ordering::SeqCst) == 1).await;
        assert_eq!(queue.job(second).unwrap().state, TransferState::Queued);

        queue.set_max_concurrent(0);
        assert_eq!(queue.max_concurrent(), 1, "the limit is at least one");
        queue.set_max_concurrent(2);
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
        queue.set_max_concurrent(1);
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
        queue.set_max_concurrent(1);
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
        queue.set_max_concurrent(1);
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
        queue.set_max_concurrent(1);
        let ids: Vec<_> = (0..3)
            .map(|_| queue.enqueue(upload("block")).unwrap())
            .collect();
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
}
