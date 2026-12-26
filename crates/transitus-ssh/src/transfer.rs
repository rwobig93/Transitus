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
//! [`ConflictPolicy::Resume`]. Each job has a temporary file of its own
//! ([`TransferJob::local_part`], [`TransferJob::remote_part`]), the same one after a retry. Jobs
//! that write the same destination run one after the other. A backend never reports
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
pub(crate) mod place;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};

use crate::BoxFuture;
use crate::sftp::EntryKind;
pub use paths::PathError;

/// How many transfers run at once unless [`TransferQueue::set_max_concurrent`] says otherwise.
pub const DEFAULT_MAX_CONCURRENT: NonZeroUsize = NonZeroUsize::new(5).unwrap();

/// Where a finished upload is that did not get its real name.
pub(crate) fn complete_upload_at(part: &str) -> String {
    format!("the complete upload is at `{}`", paths::display_safe(part))
}

/// The error for a finished upload that is neither at its temporary name nor in place.
pub(crate) fn complete_upload_gone(job: &TransferJob) -> TransferError {
    TransferError::Other(format!(
        "neither `{}` nor `{}` is the complete upload now; check the folder on the server, \
         then remove this transfer and upload the file again",
        paths::display_safe(&job.remote_path),
        paths::display_safe(&job.remote_part())
    ))
}

/// The note of a queued job whose destination another job is writing.
const WAITING_NOTE: &str = "Waiting for another transfer to this file";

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

/// What to do when the destination already exists. The default is to fail, and only a job for
/// which [`TransferOptions::may_replace`] holds ever replaces a file.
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
    /// under this policy) and skip a destination that already has the source's size (only the
    /// length is checked, not the content). Any other destination is replaced when the user
    /// agreed to it ([`TransferOptions::replace_agreed`]); otherwise the job fails with
    /// [`TransferError::Exists`].
    Resume,
}

/// Per-job settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferOptions {
    pub conflict: ConflictPolicy,
    /// The user was asked about this destination and chose to replace it. It stays with the job
    /// when it is tried again or resumed, and trying again never sets it.
    pub replace_agreed: bool,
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

    /// The user chose to replace what is at the destination.
    pub fn agreed_to_replace(mut self) -> Self {
        self.replace_agreed = true;
        self.with_conflict(ConflictPolicy::Overwrite)
    }

    /// Whether the job may put its file over an existing one.
    pub fn may_replace(&self) -> bool {
        match self.conflict {
            ConflictPolicy::Overwrite => true,
            ConflictPolicy::Resume => self.replace_agreed,
            ConflictPolicy::Fail | ConflictPolicy::Skip => false,
        }
    }

    pub fn keeping_partial_on_failure(mut self) -> Self {
        self.keep_partial_on_failure = true;
        self
    }

    /// Whether a backend leaves its temporary file in place after ending with `error`.
    pub fn keeps_partial_after(&self, error: &TransferError) -> bool {
        matches!(error, TransferError::Stranded(_))
            || self.conflict == ConflictPolicy::Resume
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
                    Cancelled | Completed | CompletedWithWarnings(_) | Skipped | Failed(_)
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
    /// An informational note, such as a resume that started over or what a queued job waits for.
    pub note: Option<String>,
    /// Part of the name of this job's temporary file, so no other job writes the same one.
    pub part_tag: String,
    /// The temporary file of this upload may be the only whole copy on the server
    /// ([`TransferError::Stranded`]): nothing may remove it.
    pub part_is_only_copy: bool,
}

impl TransferJob {
    /// The temporary file a download writes before it takes the destination's name.
    pub fn local_part(&self) -> PathBuf {
        paths::part_path(&self.local_path, &self.part_tag)
    }

    /// The temporary file an upload writes before it takes the destination's name.
    pub fn remote_part(&self) -> String {
        paths::remote_part_path(&self.remote_path, &self.part_tag)
    }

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
    /// The server opened a channel and refused to run the command on it: a definite answer,
    /// unlike a channel it cannot open or a request it never answers.
    #[error("remote error: {0}")]
    ExecRefused(String),
    /// The upload is complete, but replacing the old file with it failed and may have damaged or
    /// removed the old one. The text says where the complete upload is, and the backend left it
    /// there.
    #[error("{0}")]
    Stranded(String),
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

    /// Says that the temporary file is an ordinary one again: a whole copy has the real name.
    pub(crate) fn release_only_copy(&self) {
        self.shared
            .update(self.id, |job| job.part_is_only_copy = false);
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

    /// Removes the temporary file the finished `job` may have left on a server whose files are
    /// not reached through a [`RemoteFs`](crate::sftp::RemoteFs). Nothing by default.
    fn discard_part(&self, _job: TransferJob) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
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
    destination: Destination,
}

/// The file a job writes, for comparing jobs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Destination {
    Local(String),
    Remote(String),
}

impl Destination {
    fn of(request: &TransferRequest) -> Self {
        match request.direction {
            TransferDirection::Upload => Self::Remote(request.remote_path.clone()),
            TransferDirection::Download => {
                let path = request.local_path.to_string_lossy();
                // Two spellings are one file on the usual file systems of these platforms.
                Self::Local(if cfg!(any(windows, target_os = "macos")) {
                    path.to_lowercase()
                } else {
                    path.into_owned()
                })
            }
        }
    }
}

/// Eight hex digits that keep the temporary files of two jobs apart, also those of two queues.
fn new_part_tag(id: TransferId) -> String {
    let mut bytes = [0u8; 4];
    if let Err(err) = getrandom::fill(&mut bytes) {
        tracing::warn!(%err, "no random numbers; temporary file names are only unique in this queue");
        return format!("{:08x}", id.0);
    }
    format!("{:08x}", u32::from_be_bytes(bytes))
}

/// The jobs by their place in the queue, with what keeps the common calls from walking all of
/// them.
struct State {
    next_id: u64,
    /// The place a new or retried job takes.
    next_sequence: u64,
    jobs: BTreeMap<u64, Entry>,
    sequences: HashMap<TransferId, u64>,
    queued: BTreeSet<u64>,
    /// The queued jobs that carry a note.
    noted: BTreeSet<u64>,
    /// The destinations of the running and stopping jobs.
    writing: HashSet<Destination>,
    active: usize,
    finished: usize,
    backends: HashMap<TransferProtocol, Arc<dyn TransferBackend>>,
    /// `None` runs every queued job at once.
    max_concurrent: Option<NonZeroUsize>,
}

impl State {
    fn get(&self, id: TransferId) -> Option<&Entry> {
        self.jobs.get(self.sequences.get(&id)?)
    }

    fn get_mut(&mut self, id: TransferId) -> Option<&mut Entry> {
        self.jobs.get_mut(self.sequences.get(&id)?)
    }

    fn push(&mut self, entry: Entry) {
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        self.sequences.insert(entry.job.id, sequence);
        self.queued.insert(sequence);
        self.jobs.insert(sequence, entry);
    }

    fn take(&mut self, id: TransferId) -> Option<Entry> {
        let sequence = self.sequences.remove(&id)?;
        self.jobs.remove(&sequence)
    }
}

/// Says on a queued job whether it waits for its destination; `true` when that changed it.
fn note_waiting(job: &mut TransferJob, waits: bool) -> bool {
    let note = waits.then(|| WAITING_NOTE.to_owned());
    let changed = job.note != note;
    job.note = note;
    changed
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
            let Some(entry) = state.get_mut(id) else {
                return;
            };
            if !entry.job.state.is_active() {
                return;
            }
            change(&mut entry.job);
        }
        self.bump();
    }

    /// Starts queued jobs while there is room. A job whose destination another job is writing
    /// stays queued, with a note that says so.
    fn schedule(self: &Arc<Self>) {
        let mut launches = Vec::new();
        let mut noted = false;
        {
            let mut guard = self.lock();
            let State {
                jobs,
                queued,
                noted: waiting,
                writing,
                active,
                backends,
                max_concurrent,
                ..
            } = &mut *guard;
            let mut free =
                max_concurrent.map_or(usize::MAX, |cap| cap.get().saturating_sub(*active));
            let mut started = Vec::new();
            for &sequence in queued.iter() {
                if free == 0 {
                    break;
                }
                let Some(entry) = jobs.get_mut(&sequence) else {
                    continue;
                };
                let waits = writing.contains(&entry.destination);
                noted |= note_waiting(&mut entry.job, waits);
                if waits {
                    waiting.insert(sequence);
                    continue;
                }
                let Some(backend) = backends.get(&entry.job.protocol) else {
                    continue;
                };
                if entry.job.transition(TransferState::Running).is_ok() {
                    launches.push((entry.job.clone(), backend.clone(), entry.cancel.clone()));
                    writing.insert(entry.destination.clone());
                    started.push(sequence);
                    free -= 1;
                }
            }
            for sequence in started {
                queued.remove(&sequence);
                waiting.remove(&sequence);
                *active += 1;
            }
            // With no room left only the notes that no longer hold are looked at.
            waiting.retain(|sequence| {
                let Some(entry) = jobs.get_mut(sequence) else {
                    return false;
                };
                let waits = writing.contains(&entry.destination);
                noted |= note_waiting(&mut entry.job, waits);
                waits
            });
        }
        if noted || !launches.is_empty() {
            self.bump();
        }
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
            let mut guard = self.lock();
            let state = &mut *guard;
            let Some(entry) = state
                .sequences
                .get(&id)
                .and_then(|sequence| state.jobs.get_mut(sequence))
            else {
                return;
            };
            let was_active = entry.job.state.is_active();
            if matches!(result, Err(TransferError::Stranded(_))) {
                entry.job.part_is_only_copy = true;
            }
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
            if was_active && !entry.job.state.is_active() {
                state.active -= 1;
                state.writing.remove(&entry.destination);
                state.finished += 1;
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
                    next_sequence: 0,
                    jobs: BTreeMap::new(),
                    sequences: HashMap::new(),
                    queued: BTreeSet::new(),
                    noted: BTreeSet::new(),
                    writing: HashSet::new(),
                    active: 0,
                    finished: 0,
                    backends: HashMap::new(),
                    max_concurrent: Some(DEFAULT_MAX_CONCURRENT),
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

    /// This queue with its job cap set to `limit` (`None` for no cap).
    #[must_use]
    pub fn with_max_concurrent(self, limit: Option<NonZeroUsize>) -> Self {
        self.set_max_concurrent(limit);
        self
    }

    /// Makes `backend` run the jobs of `protocol` (replacing any earlier one; jobs already
    /// running keep theirs).
    pub fn register_backend(&self, protocol: TransferProtocol, backend: Arc<dyn TransferBackend>) {
        self.shared.lock().backends.insert(protocol, backend);
        self.shared.schedule();
    }

    /// Lets the backend of `job` remove the temporary file it may have left on the server, unless
    /// that may be the only whole copy.
    pub async fn discard_part(&self, job: TransferJob) {
        let backend = self.shared.lock().backends.get(&job.protocol).cloned();
        if let Some(backend) = backend.filter(|_| !job.part_is_only_copy) {
            backend.discard_part(job).await;
        }
    }

    /// How many jobs may run at once; `None` for no cap.
    pub fn max_concurrent(&self) -> Option<NonZeroUsize> {
        self.shared.lock().max_concurrent
    }

    /// Sets how many jobs run at once; `None` removes the cap. Raising it starts queued jobs;
    /// lowering it lets running jobs finish.
    pub fn set_max_concurrent(&self, limit: Option<NonZeroUsize>) {
        self.shared.lock().max_concurrent = limit;
        self.shared.schedule();
    }

    /// Adds a job at the end of the queue. It starts as soon as there is room.
    pub fn enqueue(&self, request: TransferRequest) -> Result<TransferId, EnqueueError> {
        let protocol = request.protocol;
        let added = self.enqueue_all(vec![request])?;
        added
            .first()
            .copied()
            .ok_or(EnqueueError::NoBackend(protocol))
    }

    /// Adds jobs at the end of the queue in one step, in their order. Nothing is added when one
    /// of them has no backend.
    pub fn enqueue_all(
        &self,
        requests: Vec<TransferRequest>,
    ) -> Result<Vec<TransferId>, EnqueueError> {
        let added = {
            let mut state = self.shared.lock();
            if let Some(request) = requests
                .iter()
                .find(|request| !state.backends.contains_key(&request.protocol))
            {
                return Err(EnqueueError::NoBackend(request.protocol));
            }
            let mut added = Vec::with_capacity(requests.len());
            for request in requests {
                let id = TransferId(state.next_id);
                state.next_id += 1;
                state.push(Entry {
                    destination: Destination::of(&request),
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
                        part_tag: new_part_tag(id),
                        part_is_only_copy: false,
                    },
                    cancel: CancelToken::new(),
                });
                added.push(id);
            }
            added
        };
        if !added.is_empty() {
            self.shared.bump();
            self.shared.schedule();
        }
        Ok(added)
    }

    /// Cancels a job: at once when it is queued, otherwise by asking its backend to stop (the
    /// job shows `Cancelling` until it has). Returns `false` for an unknown or finished job.
    pub fn cancel(&self, id: TransferId) -> bool {
        let changed = {
            let mut guard = self.shared.lock();
            let state = &mut *guard;
            let Some(&sequence) = state.sequences.get(&id) else {
                return false;
            };
            let Some(entry) = state.jobs.get_mut(&sequence) else {
                return false;
            };
            match entry.job.state {
                TransferState::Queued => {
                    entry.job.note = entry
                        .job
                        .part_is_only_copy
                        .then(|| complete_upload_at(&entry.job.remote_part()));
                    let cancelled = entry.job.transition(TransferState::Cancelled).is_ok();
                    if cancelled {
                        state.queued.remove(&sequence);
                        state.noted.remove(&sequence);
                        state.finished += 1;
                    }
                    cancelled
                }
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
            .shared
            .lock()
            .jobs
            .values()
            .filter(|e| !e.job.state.is_finished() && e.job.state != TransferState::Cancelling)
            .map(|e| e.job.id)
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
    /// interrupted transfer from its temporary file. What the user agreed to replace does not
    /// change ([`TransferOptions::replace_agreed`]).
    pub fn retry_with(&self, id: TransferId, conflict: ConflictPolicy) -> bool {
        self.requeue(id, Some(conflict))
    }

    fn requeue(&self, id: TransferId, conflict: Option<ConflictPolicy>) -> bool {
        let moved = {
            let mut state = self.shared.lock();
            let Some(job) = state.get(id).map(|e| &e.job) else {
                return false;
            };
            if !job.state.can_become(&TransferState::Queued)
                || !state.backends.contains_key(&job.protocol)
            {
                return false;
            }
            let Some(mut entry) = state.take(id) else {
                return false;
            };
            state.finished -= 1;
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
            state.push(entry);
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
            let finished = state.get(id).is_some_and(|e| e.job.state.is_finished());
            if finished && state.take(id).is_some() {
                state.finished -= 1;
                true
            } else {
                false
            }
        };
        if removed {
            self.shared.bump();
        }
        removed
    }

    /// Drops every finished job from the list.
    pub fn clear_finished(&self) {
        {
            let mut guard = self.shared.lock();
            let State {
                jobs,
                sequences,
                finished,
                ..
            } = &mut *guard;
            jobs.retain(|_, e| {
                let keep = !e.job.state.is_finished();
                if !keep {
                    sequences.remove(&e.job.id);
                }
                keep
            });
            *finished = 0;
        }
        self.shared.bump();
    }

    pub fn job(&self, id: TransferId) -> Option<TransferJob> {
        self.shared.lock().get(id).map(|e| e.job.clone())
    }

    /// Every job, oldest first (a retried job moves to the end).
    pub fn snapshot(&self) -> Vec<TransferJob> {
        self.shared
            .lock()
            .jobs
            .values()
            .map(|e| e.job.clone())
            .collect()
    }

    /// How many jobs are listed.
    pub fn len(&self) -> usize {
        self.shared.lock().jobs.len()
    }

    /// Whether no job is listed.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The jobs at `range` of the list in [`snapshot`](Self::snapshot) order, as far as there
    /// are any.
    pub fn window(&self, range: Range<usize>) -> Vec<TransferJob> {
        self.shared
            .lock()
            .jobs
            .values()
            .skip(range.start)
            .take(range.len())
            .map(|e| e.job.clone())
            .collect()
    }

    /// What `read` makes of each job in list order, without copying the jobs. `read` must not
    /// call the queue.
    pub fn map_jobs<T>(&self, mut read: impl FnMut(&TransferJob) -> T) -> Vec<T> {
        self.shared
            .lock()
            .jobs
            .values()
            .map(|e| read(&e.job))
            .collect()
    }

    /// Whether any job has finished.
    pub fn has_finished(&self) -> bool {
        self.shared.lock().finished > 0
    }

    /// The number [`subscribe`](Self::subscribe) watches.
    pub fn revision(&self) -> u64 {
        *self.shared.changes.borrow()
    }

    /// Whether any job is queued, running or stopping.
    pub fn has_unfinished(&self) -> bool {
        let state = self.shared.lock();
        state.finished < state.jobs.len()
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
pub(crate) mod tests;
