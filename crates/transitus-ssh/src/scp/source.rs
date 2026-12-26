//! Uploads: this side is the SCP source, the server runs `scp -t`.
//!
//! [`upload`] plans what to send first (validating every name before a byte moves), checks the
//! destination against the [`ConflictPolicy`], then runs the sink's request/acknowledge
//! exchange. The remote command is pointed at the destination's parent directory and the
//! records carry the destination's own name, so where a file lands never depends on how the
//! server treats a missing or existing target.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::wire::{
    Ack, AckDecoder, CommandFlags, ProtocolError, Record, SinkDecoder, SinkEvent, SinkLimits,
    SinkRequest, Times, display_safe, validate_name,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::stage::{self, Existing, Stage};
use super::{
    RemoteExit, ScpOptions, ScpPipe, Server, exit_failure, explain, hang_up, or_cancel, wait_exit,
};
use crate::BoxFuture;
use crate::sftp::{EntryKind, SftpError};
use crate::transfer::paths::{self, remote_file_name, remote_parent};
use crate::transfer::{
    ConflictPolicy, TransferContext, TransferError, TransferJob, TransferOutcome,
};

/// Bytes of a file sent per step.
const CHUNK: usize = 64 * 1024;
/// Modes sent for new files and directories; the server applies them (most through its umask).
const FILE_MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;
/// How long the existence check may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
/// How scp words a path that does not exist (`strerror(ENOENT)`).
const NOT_FOUND: &str = "No such file or directory";
/// The mode sent for the temporary sibling of an upload that replaces a file, which may be
/// private.
const PRIVATE_FILE_MODE: u32 = 0o600;
/// The note of an upload that stopped while it wrote to the real name.
const INCOMPLETE_NOTE: &str = "What is on the server may be incomplete";

/// One step of an upload.
enum Op {
    Enter {
        name: String,
        mode: u32,
        mtime: Option<SystemTime>,
    },
    File {
        name: String,
        mode: u32,
        path: PathBuf,
        size: u64,
        mtime: Option<SystemTime>,
    },
    Leave,
}

/// Everything an upload sends, decided before anything is sent.
struct Plan {
    ops: Vec<Op>,
    total: u64,
    is_tree: bool,
}

fn read_error(err: &std::io::Error) -> TransferError {
    TransferError::local("cannot read the local file", err)
}

fn wire_name(name: &str, what: &str) -> Result<(), TransferError> {
    validate_name(name).map_err(|err| {
        TransferError::Remote(format!(
            "`{}` cannot be sent as {what}: {err}",
            display_safe(name)
        ))
    })
}

impl Plan {
    fn single_file(path: &Path, remote_name: &str, meta: &std::fs::Metadata) -> Self {
        Self {
            ops: vec![Op::File {
                name: remote_name.to_owned(),
                mode: FILE_MODE,
                path: path.to_owned(),
                size: meta.len(),
                mtime: meta.modified().ok(),
            }],
            total: meta.len(),
            is_tree: false,
        }
    }

    /// Sends the whole upload to the temporary sibling `part` instead, a file that only the user
    /// can read when `private`.
    fn send_to(&mut self, part: &str, private: bool) {
        let part = part.rsplit('/').next().unwrap_or(part);
        match self.ops.first_mut() {
            Some(Op::Enter { name, .. }) => part.clone_into(name),
            Some(Op::File { name, mode, .. }) => {
                part.clone_into(name);
                if private {
                    *mode = PRIVATE_FILE_MODE;
                }
            }
            Some(Op::Leave) | None => {}
        }
    }

    /// Walks `root` (symbolic links and special files are skipped) into a flat list of steps.
    /// The top directory is sent under `remote_name`.
    async fn tree(
        root: &Path,
        remote_name: &str,
        meta: &std::fs::Metadata,
        limits: &SinkLimits,
    ) -> Result<Self, TransferError> {
        struct Level {
            entries: std::vec::IntoIter<(String, PathBuf)>,
        }
        let mut ops = vec![Op::Enter {
            name: remote_name.to_owned(),
            mode: DIR_MODE,
            mtime: meta.modified().ok(),
        }];
        let mut total = 0u64;
        let mut count = 1usize;
        let mut stack = vec![Level {
            entries: list_dir(root).await?.into_iter(),
        }];
        while let Some(level) = stack.last_mut() {
            let Some((name, path)) = level.entries.next() else {
                stack.pop();
                ops.push(Op::Leave);
                continue;
            };
            let meta = tokio::fs::symlink_metadata(&path)
                .await
                .map_err(|err| read_error(&err))?;
            let kind = meta.file_type();
            if kind.is_symlink() || !(kind.is_dir() || kind.is_file()) {
                tracing::debug!(path = %path.display(), "skipping a link or special file");
                continue;
            }
            count += 1;
            if count > limits.max_entries {
                return Err(TransferError::Other(format!(
                    "the folder has more than {} files and folders",
                    limits.max_entries
                )));
            }
            if kind.is_dir() {
                if stack.len() >= limits.max_depth {
                    return Err(TransferError::Other(format!(
                        "the folder is nested deeper than {} levels",
                        limits.max_depth
                    )));
                }
                ops.push(Op::Enter {
                    name,
                    mode: DIR_MODE,
                    mtime: meta.modified().ok(),
                });
                let entries = list_dir(&path).await?.into_iter();
                stack.push(Level { entries });
            } else {
                total = total.saturating_add(meta.len());
                ops.push(Op::File {
                    name,
                    mode: FILE_MODE,
                    path,
                    size: meta.len(),
                    mtime: meta.modified().ok(),
                });
            }
        }
        // The last `Leave` closes the root pushed above.
        Ok(Self {
            ops,
            total,
            is_tree: true,
        })
    }
}

/// The entries of a directory as `(name, path)`, sorted, with names that cannot go on the wire
/// refused (better an error before sending than a desynchronized stream).
async fn list_dir(dir: &Path) -> Result<Vec<(String, PathBuf)>, TransferError> {
    let mut entries = Vec::new();
    let mut read = tokio::fs::read_dir(dir)
        .await
        .map_err(|err| read_error(&err))?;
    while let Some(entry) = read.next_entry().await.map_err(|err| read_error(&err))? {
        let raw = entry.file_name();
        let Some(name) = raw.to_str() else {
            return Err(TransferError::Local(format!(
                "`{}` is not valid UTF-8 and cannot be sent over SCP",
                display_safe(&raw.to_string_lossy())
            )));
        };
        wire_name(name, "a file name")?;
        entries.push((name.to_owned(), entry.path()));
    }
    entries.sort();
    Ok(entries)
}

fn to_times(mtime: SystemTime) -> Option<Times> {
    let since = mtime.duration_since(UNIX_EPOCH).ok()?;
    Some(Times {
        mtime: since.as_secs(),
        mtime_usec: since.subsec_micros(),
        atime: since.as_secs(),
        atime_usec: since.subsec_micros(),
    })
}

/// Uploads `job.local_path` to `job.remote_path`: a file becomes that remote file, a directory
/// (with [`ScpOptions::recursive`]) that remote directory.
pub(super) async fn upload(
    server: Server<'_>,
    options: &ScpOptions,
    job: &TransferJob,
    ctx: &TransferContext,
) -> Result<TransferOutcome, TransferError> {
    let source = job.local_path.as_path();
    paths::check_local_target(source)?;
    let (stage, unanswered) = match or_cancel(ctx, stage::is_available(server)).await {
        Ok(Ok(true)) => {
            let stage = Stage::new(server.connector, job, options.preserve_times)?;
            (Some(stage), None)
        }
        // Nothing is written before the whole file that is there already has the real name.
        _ if job.part_is_only_copy => return Err(stage::unreachable_shell(job)),
        Ok(Ok(false)) => (None, None),
        Ok(Err(err)) => (None, Some(err)),
        Err(cancelled) => return Err(cancelled),
    };
    if let Some(stage) = stage.as_ref().filter(|_| job.part_is_only_copy) {
        stage.rescue(ctx).await?;
    }
    let meta = tokio::fs::metadata(source)
        .await
        .map_err(|err| read_error(&err))?;
    let shown = display_safe(&job.remote_path);
    let name = remote_file_name(&job.remote_path)
        .ok_or_else(|| TransferError::Remote(format!("`{shown}` has no file name")))?;
    wire_name(name, "the remote name")?;
    let parent = remote_parent(&job.remote_path).unwrap_or_else(|| ".".to_owned());

    let mut plan = if meta.is_dir() {
        if !options.recursive {
            return Err(TransferError::Local(format!(
                "`{}` is a directory and directory transfers are not enabled",
                paths::display_safe(&source.display().to_string())
            )));
        }
        Plan::tree(source, name, &meta, &options.limits).await?
    } else if meta.is_file() {
        Plan::single_file(source, name, &meta)
    } else {
        return Err(TransferError::Local(format!(
            "`{}` is not a regular file",
            paths::display_safe(&source.display().to_string())
        )));
    };
    ctx.progress.set_total(plan.total);

    if let Some(outcome) = check_destination(server, job, &plan, meta.len()).await? {
        return Ok(outcome);
    }

    let Some(stage) = stage else {
        if let Some(unanswered) = unanswered {
            let look = nothing_to_lose(server, job, &plan, unanswered);
            or_cancel(ctx, look).await??;
        }
        return send_in_place(server, options, &parent, &plan, ctx).await;
    };
    let look = or_cancel(ctx, stage.prepare(plan.total)).await??;
    if look.existing != Existing::Nothing
        && let Some(outcome) = keep_or_go_on(job, plan.is_tree, look.existing)?
    {
        return Ok(outcome);
    }
    if look.locked {
        return Err(SftpError::PermissionDenied(shown).into());
    }
    if look.existing == Existing::Folder || !look.staged {
        return send_in_place(server, options, &parent, &plan, ctx).await;
    }
    plan.send_to(&job.remote_part(), look.existing == Existing::File);
    let result = match send(server, options, &parent, &plan, ctx).await.0 {
        Ok(()) => place(&stage, job, &plan, look.existing, ctx).await,
        Err(err) => Err(err),
    };
    if matches!(
        result,
        Ok(TransferOutcome::Completed) | Err(TransferError::Stranded(_))
    ) || stage.discard().await
    {
        return result;
    }
    let left = format!(
        "A temporary file may be left at `{}`",
        display_safe(&job.remote_part())
    );
    match result {
        Err(err) if !matches!(err, TransferError::Cancelled | TransferError::Exists(_)) => {
            Err(TransferError::Other(format!("{err}. {left}")))
        }
        result => {
            ctx.progress.set_note(&left);
            result
        }
    }
}

/// Sends `plan` to its real name right away.
async fn send_in_place(
    server: Server<'_>,
    options: &ScpOptions,
    parent: &str,
    plan: &Plan,
    ctx: &TransferContext,
) -> Result<TransferOutcome, TransferError> {
    let (result, wrote) = send(server, options, parent, plan, ctx).await;
    if wrote && result.is_err() {
        ctx.progress.set_note(INCOMPLETE_NOTE);
    }
    result.map(|()| TransferOutcome::Completed)
}

/// Refuses an upload over an existing file while the server gives no answer about its shell
/// (`unanswered`): with one, the old file might be safe until the new one is complete.
async fn nothing_to_lose(
    server: Server<'_>,
    job: &TransferJob,
    plan: &Plan,
    unanswered: TransferError,
) -> Result<(), TransferError> {
    match (probe(server, &job.remote_path).await, plan.is_tree) {
        (Remote::Missing, _) | (Remote::Dir, true) => Ok(()),
        _ => Err(TransferError::Other(format!(
            "{unanswered}, so `{}` was not replaced; restart the transfer, or delete the file on \
             the server first",
            display_safe(&job.remote_path)
        ))),
    }
}

/// Sends `plan` into the server's folder `parent`. Also returns whether the server had agreed to
/// write something by the time it ended.
async fn send(
    server: Server<'_>,
    options: &ScpOptions,
    parent: &str,
    plan: &Plan,
    ctx: &TransferContext,
) -> (Result<(), TransferError>, bool) {
    let flags = CommandFlags {
        recursive: plan.is_tree,
        // With `-p` a sink gives files that exist the modes sent for new ones. It applies the
        // times it is sent without it too.
        preserve_times: false,
        target_is_directory: options.target_is_directory,
    };
    let pipe = match or_cancel(ctx, server.sink(parent, flags)).await {
        Ok(Ok(pipe)) => pipe,
        Ok(Err(err)) | Err(err) => return (Err(err), false),
    };
    let mut sender = Sender::new(pipe, options, ctx);
    let result = sender.run(plan).await;
    if result.is_err() {
        // Stdin EOF makes the remote scp stop now instead of waiting for the rest.
        hang_up(sender.writer.as_mut()).await;
    }
    (result, sender.wrote)
}

/// Puts the complete upload at the temporary sibling in place, over the file that `existing`
/// says is there only when the job may replace it.
async fn place(
    stage: &Stage<'_>,
    job: &TransferJob,
    plan: &Plan,
    existing: Existing,
    ctx: &TransferContext,
) -> Result<TransferOutcome, TransferError> {
    if existing == Existing::Nothing {
        let taken_by = or_cancel(ctx, stage.move_in_place()).await??;
        if taken_by == Existing::Nothing {
            return Ok(TransferOutcome::Completed);
        }
        if let Some(outcome) = keep_or_go_on(job, plan.is_tree, taken_by)? {
            return Ok(outcome);
        }
        if taken_by == Existing::Folder {
            return Err(TransferError::Other(format!(
                "the folder `{}` appeared during the upload; restart the transfer to add to it",
                display_safe(&job.remote_path)
            )));
        }
    }
    stage.replace(ctx).await?;
    Ok(TransferOutcome::Completed)
}

/// What an upload does about `existing` at its destination: end, or (`Ok(None)`) go on.
fn keep_or_go_on(
    job: &TransferJob,
    is_tree: bool,
    existing: Existing,
) -> Result<Option<TransferOutcome>, TransferError> {
    let shown = display_safe(&job.remote_path);
    match (existing, is_tree) {
        (Existing::Folder, false) => {
            Err(TransferError::Remote(format!("`{shown}` is a directory")))
        }
        (Existing::File, true) => Err(TransferError::Remote(format!(
            "`{shown}` exists and is not a directory"
        ))),
        _ if job.options.may_replace() => Ok(None),
        _ if job.options.conflict == ConflictPolicy::Skip => Ok(Some(TransferOutcome::Skipped)),
        _ => Err(TransferError::Exists(shown)),
    }
}

/// What the remote path is right now.
enum Remote {
    Missing,
    File(u64),
    Dir,
    /// The check itself failed (the reason is safe to show).
    Unknown(String),
}

/// Applies the [`ConflictPolicy`]: `Ok(Some(outcome))` ends the job, `Ok(None)` goes on.
async fn check_destination(
    server: Server<'_>,
    job: &TransferJob,
    plan: &Plan,
    file_size: u64,
) -> Result<Option<TransferOutcome>, TransferError> {
    let policy = job.options.conflict;
    if policy == ConflictPolicy::Overwrite {
        return Ok(None);
    }
    let shown = display_safe(&job.remote_path);
    let remote = probe(server, &job.remote_path).await;
    match (remote, plan.is_tree) {
        (Remote::Missing, _) => Ok(None),
        (Remote::Unknown(reason), _) => Err(TransferError::Other(format!(
            "cannot check whether `{shown}` exists ({reason}); start the upload again and choose \
             to replace"
        ))),
        (Remote::Dir, false) => Err(TransferError::Remote(format!("`{shown}` is a directory"))),
        (Remote::File(_), true) => Err(TransferError::Remote(format!(
            "`{shown}` exists and is not a directory"
        ))),
        _ if policy == ConflictPolicy::Skip => Ok(Some(TransferOutcome::Skipped)),
        // SCP cannot continue a partial file, only recognize a complete one.
        (Remote::File(size), false) if policy == ConflictPolicy::Resume && size == file_size => {
            Ok(Some(TransferOutcome::Skipped))
        }
        // A folder is merged into.
        _ if job.options.may_replace() => Ok(None),
        _ => Err(TransferError::Exists(shown)),
    }
}

/// What is at `path` on the server, from the same short `scp -f` the upload check uses. A
/// server that cannot answer is an error, never "nothing there".
pub(super) async fn destination_kind(
    server: Server<'_>,
    path: &str,
) -> Result<Option<EntryKind>, TransferError> {
    match probe(server, path).await {
        Remote::Missing => Ok(None),
        Remote::File(_) => Ok(Some(EntryKind::File)),
        Remote::Dir => Ok(Some(EntryKind::Dir)),
        Remote::Unknown(reason) => Err(TransferError::Remote(format!(
            "cannot check whether `{}` exists ({reason})",
            display_safe(path)
        ))),
    }
}

/// Asks the server about `path` with a short `scp -f -r`: the first thing a source sends is
/// the header (or an error message), which is all that is needed.
async fn probe(server: Server<'_>, path: &str) -> Remote {
    let Some(name) = remote_file_name(path) else {
        return Remote::Unknown("no file name".into());
    };
    let flags = CommandFlags {
        recursive: true,
        ..CommandFlags::default()
    };
    let asked = async {
        let mut pipe = match server.source(path, flags).await {
            Ok(pipe) => pipe,
            Err(err) => return Remote::Unknown(err.to_string()),
        };
        let answer = probe_answer(&mut pipe, name).await;
        // Closing stdin ends the remote scp without acknowledging (and so without sending) more.
        hang_up(pipe.writer.as_mut()).await;
        answer
    };
    match tokio::time::timeout(PROBE_TIMEOUT, asked).await {
        Ok(remote) => remote,
        Err(_) => Remote::Unknown("timed out".into()),
    }
}

async fn probe_answer(pipe: &mut ScpPipe, name: &str) -> Remote {
    if pipe.writer.write_all(&[0]).await.is_err() || pipe.writer.flush().await.is_err() {
        return Remote::Unknown("the connection was lost".into());
    }
    let mut decoder = SinkDecoder::new(
        SinkRequest {
            top_name: name.to_owned(),
            recursive: true,
        },
        SinkLimits::default(),
    );
    let mut events = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let count = match pipe.reader.read(&mut chunk).await {
            Ok(0) | Err(_) => return Remote::Unknown("the server sent nothing".into()),
            Ok(count) => count,
        };
        let fed = decoder.feed(&chunk[..count], &mut events);
        // Times records come first when `-p` is on; anything else decides.
        for event in events.drain(..) {
            match event {
                SinkEvent::File { size, .. } => return Remote::File(size),
                SinkEvent::Dir { .. } => return Remote::Dir,
                _ => {}
            }
        }
        match fed {
            Ok(()) => {}
            // Only `scp: <path>: No such file or directory` means there is nothing to lose; any
            // other warning (permission denied, an I/O error) says nothing about the path.
            Err(ProtocolError::RemoteWarning(text)) if text.trim_end().ends_with(NOT_FOUND) => {
                return Remote::Missing;
            }
            Err(other) => return Remote::Unknown(other.to_string()),
        }
    }
}

struct Sender<'a> {
    reader: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
    writer: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    exit: Option<BoxFuture<'static, RemoteExit>>,
    options: &'a ScpOptions,
    ctx: &'a TransferContext,
    acks: AckDecoder,
    done: u64,
    /// The server accepted a file or folder, so something of the upload is there.
    wrote: bool,
}

impl<'a> Sender<'a> {
    fn new(pipe: ScpPipe, options: &'a ScpOptions, ctx: &'a TransferContext) -> Self {
        Self {
            reader: pipe.reader,
            writer: pipe.writer,
            exit: Some(pipe.exit),
            options,
            ctx,
            acks: AckDecoder::new(),
            done: 0,
            wrote: false,
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), TransferError> {
        let ctx = self.ctx;
        let writer = &mut self.writer;
        let sent = or_cancel(ctx, async {
            writer.write_all(bytes).await?;
            writer.flush().await
        })
        .await?;
        match sent {
            Ok(()) => Ok(()),
            Err(err) => {
                let lost = TransferError::Remote(format!("the connection was lost: {err}"));
                Err(explain(lost, self.exit.take()).await)
            }
        }
    }

    /// Waits for one acknowledgement.
    async fn ack(&mut self) -> Result<(), TransferError> {
        let ctx = self.ctx;
        let mut chunk = [0u8; 512];
        loop {
            let reader = &mut self.reader;
            let read = or_cancel(ctx, reader.read(&mut chunk)).await?;
            let count = match read {
                Ok(0) => {
                    let ended = TransferError::Remote(
                        "the server closed the connection without answering".into(),
                    );
                    return Err(explain(ended, self.exit.take()).await);
                }
                Ok(count) => count,
                Err(err) => {
                    let lost = TransferError::Remote(format!("the connection was lost: {err}"));
                    return Err(explain(lost, self.exit.take()).await);
                }
            };
            let (used, ack) = self.acks.feed(&chunk[..count])?;
            match ack {
                None => {}
                Some(Ack::Ok) if used == count => return Ok(()),
                Some(Ack::Ok) => {
                    return Err(TransferError::Remote(
                        "the server sent more than one acknowledgement".into(),
                    ));
                }
                Some(other) => return other.into_result().map_err(TransferError::from),
            }
        }
    }

    async fn send_record(&mut self, record: &Record) -> Result<(), TransferError> {
        self.send(&record.encode()?).await?;
        self.ack().await
    }

    async fn send_times(&mut self, mtime: Option<SystemTime>) -> Result<(), TransferError> {
        if !self.options.preserve_times {
            return Ok(());
        }
        match mtime.and_then(to_times) {
            Some(times) => self.send_record(&Record::Times(times)).await,
            None => Ok(()),
        }
    }

    async fn run(&mut self, plan: &Plan) -> Result<(), TransferError> {
        // The sink says it is ready with a first acknowledgement.
        self.ack().await?;
        for op in &plan.ops {
            match op {
                Op::Enter { name, mode, mtime } => {
                    self.send_times(*mtime).await?;
                    self.send_record(&Record::Dir {
                        mode: *mode,
                        name: name.clone(),
                    })
                    .await?;
                    self.wrote = true;
                }
                Op::File {
                    name,
                    mode,
                    path,
                    size,
                    mtime,
                } => {
                    self.send_times(*mtime).await?;
                    let header = Record::File {
                        mode: *mode,
                        size: *size,
                        name: name.clone(),
                    };
                    self.send_file(&header, path, *size).await?;
                }
                Op::Leave => self.send_record(&Record::EndDir).await?,
            }
        }
        // EOF tells the sink we are done; it then exits and reports how it went.
        hang_up(self.writer.as_mut()).await;
        let mut rest = [0u8; 256];
        let drained = tokio::time::timeout(Duration::from_secs(10), async {
            while matches!(self.reader.read(&mut rest).await, Ok(count) if count > 0) {}
        })
        .await;
        if drained.is_ok()
            && let Some(exit) = self.exit.take()
            && let Some(ended) = wait_exit(exit).await
            && ended.failed()
        {
            return Err(exit_failure(&ended));
        }
        Ok(())
    }

    async fn send_file(
        &mut self,
        header: &Record,
        path: &Path,
        size: u64,
    ) -> Result<(), TransferError> {
        let mut file = tokio::fs::File::open(path)
            .await
            .map_err(|err| read_error(&err))?;
        self.send_record(header).await?;
        self.wrote = true;

        let ctx = self.ctx;
        let mut buffer = vec![0u8; CHUNK];
        let mut sent = 0u64;
        while sent < size {
            let want = usize::try_from((size - sent).min(CHUNK as u64)).unwrap_or(CHUNK);
            let read = or_cancel(ctx, file.read(&mut buffer[..want]))
                .await?
                .map_err(|err| read_error(&err))?;
            if read == 0 {
                // The file shrank after it was measured; the sink was promised `size` bytes.
                return Err(TransferError::SizeMismatch {
                    expected: size,
                    moved: sent,
                });
            }
            self.send(&buffer[..read]).await?;
            sent += read as u64;
            self.done += read as u64;
            ctx.progress.set_done(self.done);
        }
        // The status byte that ends the file, then the sink's verdict.
        self.send(&[0]).await?;
        self.ack().await
    }
}
