//! Downloads: this side is the SCP sink, the server runs `scp -f`.
//!
//! [`download`] sends the ready byte, feeds everything the server answers to a
//! [`SinkDecoder`] and acts on its events, acknowledging each one except data and warnings
//! (a folder download goes on after the items the server could not read and lists them in
//! [`TransferOutcome::CompletedWithWarnings`]). The decoder has already
//! pinned the top-level name and bounded every size and count; what is left here is mapping
//! names to local files safely and writing them the way the SFTP backend does (temporary
//! sibling, rename, no links followed, no remote permissions).

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::wire::{
    CommandFlags, SinkDecoder, SinkEvent, SinkRequest, Times, display_safe, validate_name,
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{
    EXIT_WAIT, RemoteExit, ScpOptions, ScpPipe, Server, exit_failure, explain, hang_up, or_cancel,
    wait_exit,
};
use crate::BoxFuture;
use crate::transfer::paths::{self, PART_SUFFIX, remote_file_name, sanitize_component};
use crate::transfer::place::{Placed, Placement};
use crate::transfer::{
    ConflictPolicy, TransferContext, TransferError, TransferJob, TransferOptions, TransferOutcome,
};

/// Bytes read from the server per step.
const CHUNK: usize = 64 * 1024;

/// Warnings kept for the job (the rest are only counted) and the longest one kept.
const MAX_WARNINGS: usize = 20;
const MAX_WARNING_CHARS: usize = 200;

/// Downloads `job.remote_path` to `job.local_path`: a file goes to that path, a directory
/// (with [`ScpOptions::recursive`]) becomes that directory.
pub(super) async fn download(
    server: Server<'_>,
    options: &ScpOptions,
    job: &TransferJob,
    ctx: &TransferContext,
) -> Result<TransferOutcome, TransferError> {
    let dest = job.local_path.as_path();
    paths::check_local_target(dest)?;
    let shown = display_safe(&job.remote_path);
    let top_name = remote_file_name(&job.remote_path)
        .ok_or_else(|| TransferError::Remote(format!("`{shown}` has no file name")))?;
    validate_name(top_name)
        .map_err(|err| TransferError::Remote(format!("cannot download `{shown}`: {err}")))?;
    let flags = CommandFlags {
        recursive: options.recursive,
        preserve_times: options.preserve_times,
        target_is_directory: false,
    };

    let pipe = or_cancel(ctx, server.source(&job.remote_path, flags)).await??;
    let mut receiver = Receiver::new(pipe, top_name, options, job, ctx);
    let result = receiver.run().await;
    receiver.cleanup(result.is_err()).await;
    result
}

/// A directory being filled.
struct Frame {
    path: PathBuf,
    times: Option<Times>,
    /// Local names taken in this directory (lowercase, so case-insensitive file systems
    /// cannot be made to merge two names either).
    names: HashSet<String>,
}

/// The file being written.
struct ActiveFile {
    dest: PathBuf,
    /// `None` while skipping a file inside a directory (its bytes are read and dropped).
    write: Option<PartFile>,
    times: Option<Times>,
}

struct PartFile {
    part: PathBuf,
    file: tokio::fs::File,
}

/// What the local destination is right now (without following a symbolic link).
enum Local {
    Missing,
    File(u64),
    Dir,
    Symlink,
}

async fn local_kind(path: &Path) -> Result<Local, TransferError> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.file_type().is_symlink() => Ok(Local::Symlink),
        Ok(meta) if meta.is_dir() => Ok(Local::Dir),
        Ok(meta) => Ok(Local::File(meta.len())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Local::Missing),
        Err(err) => Err(TransferError::local("cannot inspect the local file", &err)),
    }
}

fn shown(path: &Path) -> String {
    display_safe(&path.display().to_string())
}

fn write_error(err: &io::Error) -> TransferError {
    TransferError::local("cannot write the local file", err)
}

/// The messages the server sent about items it skipped, bounded in count and length.
#[derive(Default)]
struct Warnings {
    kept: Vec<String>,
    /// All of them, including those not kept.
    total: usize,
}

impl Warnings {
    fn add(&mut self, text: &str) {
        self.total += 1;
        if self.kept.len() < MAX_WARNINGS {
            let mut text = text.to_owned();
            if let Some((cut, _)) = text.char_indices().nth(MAX_WARNING_CHARS) {
                text.truncate(cut);
                text.push_str("...");
            }
            self.kept.push(text);
        }
    }

    /// Whether the remote's end is what a scp that reported errors looks like (status 1, not
    /// killed by a signal).
    fn explain_exit(&self, exit: &RemoteExit) -> bool {
        self.total > 0 && exit.signal.is_none() && exit.status == Some(1)
    }

    fn outcome(&mut self) -> TransferOutcome {
        if self.total == 0 {
            return TransferOutcome::Completed;
        }
        let mut kept = std::mem::take(&mut self.kept);
        if self.total > kept.len() {
            kept.push(format!("{} more not shown", self.total - kept.len()));
        }
        TransferOutcome::CompletedWithWarnings(kept)
    }
}

/// What to do with a file the server sends.
enum Decision {
    Write,
    Skip,
}

struct Receiver<'a> {
    reader: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
    writer: Box<dyn AsyncWrite + Send + Unpin>,
    exit: Option<BoxFuture<'static, RemoteExit>>,
    decoder: SinkDecoder,
    options: &'a ScpOptions,
    job: &'a TransferJob,
    ctx: &'a TransferContext,
    frames: Vec<Frame>,
    file: Option<ActiveFile>,
    /// Times from the last `T` record, for the next file or directory.
    times: Option<Times>,
    /// Bytes announced so far (the progress total of a directory transfer).
    announced: u64,
    done: u64,
    /// Set when the job ends early without an error (a skipped single file).
    early: Option<TransferOutcome>,
    /// The received file `(temporary, final)` that is not in place yet. A single file waits here
    /// until the exchange ended cleanly.
    commit: Option<(PathBuf, PathBuf)>,
    /// Whether EOF was already sent on the remote's stdin.
    hung_up: bool,
    /// What the server reported about items it skipped (a folder download goes on after them).
    warnings: Warnings,
}

impl<'a> Receiver<'a> {
    fn new(
        pipe: ScpPipe,
        top_name: &str,
        options: &'a ScpOptions,
        job: &'a TransferJob,
        ctx: &'a TransferContext,
    ) -> Self {
        let request = SinkRequest {
            top_name: top_name.to_owned(),
            recursive: options.recursive,
        };
        Self {
            reader: pipe.reader,
            writer: pipe.writer,
            exit: Some(pipe.exit),
            decoder: SinkDecoder::new(request, options.limits),
            options,
            job,
            ctx,
            frames: Vec::new(),
            file: None,
            times: None,
            announced: 0,
            done: 0,
            early: None,
            commit: None,
            hung_up: false,
            warnings: Warnings::default(),
        }
    }

    async fn ack(&mut self) -> Result<(), TransferError> {
        let ctx = self.ctx;
        let writer = &mut self.writer;
        let sent = or_cancel(ctx, async {
            writer.write_all(&[0]).await?;
            writer.flush().await
        })
        .await?;
        match sent {
            Ok(()) => Ok(()),
            Err(err) => Err(self.lost(&err).await),
        }
    }

    /// The connection failed; say how the remote ended when it can tell.
    async fn lost(&mut self, err: &io::Error) -> TransferError {
        let lost = TransferError::Remote(format!("the connection was lost: {err}"));
        explain(lost, self.exit.take()).await
    }

    async fn run(&mut self) -> Result<TransferOutcome, TransferError> {
        // The ready byte: the source waits for it before sending anything.
        self.ack().await?;
        let mut chunk = vec![0u8; CHUNK];
        let mut events = Vec::new();
        loop {
            let ctx = self.ctx;
            let reader = &mut self.reader;
            let read = or_cancel(ctx, reader.read(&mut chunk)).await?;
            let count = match read {
                Ok(count) => count,
                Err(err) => return Err(self.lost(&err).await),
            };
            if count == 0 {
                break;
            }
            let fed = self.decoder.feed(&chunk[..count], &mut events);
            for event in events.drain(..) {
                self.handle(event).await?;
                if let Some(outcome) = self.early.take() {
                    self.close().await;
                    return Ok(outcome);
                }
            }
            if let Err(err) = fed {
                return Err(self.protocol_failure(err.into()).await);
            }
            if self.decoder.is_complete() {
                break;
            }
        }
        // Everything requested has arrived and been acknowledged. Hang up on our side (a server
        // that keeps the channel open must not hold the job) and see whether it sends more.
        self.close().await;
        self.drain().await?;
        if let Err(err) = self.decoder.finish() {
            return Err(self.protocol_failure(err.into()).await);
        }
        self.finish_exit().await?;
        // A single file goes under its real name only now that the whole exchange (including
        // the remote's exit status) was clean.
        if let Some(Placed::LeftAlone) = self.put_in_place().await? {
            return Ok(TransferOutcome::Skipped);
        }
        Ok(self.warnings.outcome())
    }

    /// Gives the received file its real name, if one is waiting for it.
    async fn put_in_place(&mut self) -> Result<Option<Placed>, TransferError> {
        let Some((part, dest)) = &self.commit else {
            return Ok(None);
        };
        let placement = Placement {
            part,
            dest,
            options: &self.job.options,
        };
        let placed = placement.commit().await?;
        self.commit = None;
        Ok(Some(placed))
    }

    /// Reads what is left until the server ends the stream (bounded); anything the decoder does
    /// not accept after the requested entry fails the job.
    async fn drain(&mut self) -> Result<(), TransferError> {
        let mut chunk = [0u8; 512];
        let mut ignored = Vec::new();
        loop {
            let ctx = self.ctx;
            let reader = &mut self.reader;
            let read = or_cancel(
                ctx,
                tokio::time::timeout(EXIT_WAIT, reader.read(&mut chunk)),
            )
            .await?;
            match read {
                Ok(Ok(count)) if count > 0 => {
                    if let Err(err) = self.decoder.feed(&chunk[..count], &mut ignored) {
                        return Err(self.protocol_failure(err.into()).await);
                    }
                }
                // End of stream, a read error after the fact, or a server that stays silent.
                _ => return Ok(()),
            }
        }
    }

    /// A protocol error, with the remote's own account of how it ended when there is one.
    async fn protocol_failure(&mut self, err: TransferError) -> TransferError {
        // Hang up first: a remote that is waiting for us only exits (and reports) then.
        self.close().await;
        explain(err, self.exit.take()).await
    }

    /// Ends the channel from our side (stdin EOF makes the remote `scp` exit). Only once.
    async fn close(&mut self) {
        if !std::mem::replace(&mut self.hung_up, true) {
            hang_up(self.writer.as_mut()).await;
        }
    }

    async fn finish_exit(&mut self) -> Result<(), TransferError> {
        let Some(exit) = self.exit.take() else {
            return Ok(());
        };
        match wait_exit(exit).await {
            // After reporting errors the remote scp exits with status 1; that is expected
            // once it did report some.
            Some(ended) if ended.failed() && !self.warnings.explain_exit(&ended) => {
                Err(exit_failure(&ended))
            }
            _ => Ok(()),
        }
    }

    async fn handle(&mut self, event: SinkEvent) -> Result<(), TransferError> {
        match event {
            SinkEvent::Times(times) => {
                self.times = self.options.preserve_times.then_some(times);
                self.ack().await
            }
            SinkEvent::Dir { depth, name, .. } => {
                self.enter_dir(depth, &name).await?;
                self.ack().await
            }
            SinkEvent::File {
                size, name, depth, ..
            } => {
                self.begin_file(depth, &name, size).await?;
                if self.early.is_some() {
                    return Ok(());
                }
                self.ack().await
            }
            SinkEvent::Data(bytes) => self.write_data(&bytes).await,
            SinkEvent::FileEnd => {
                self.end_file().await?;
                self.ack().await
            }
            SinkEvent::EndDir => {
                if let Some(frame) = self.frames.pop() {
                    apply_times(&frame.path, frame.times, true).await;
                }
                self.ack().await
            }
            // The server goes on by itself; nothing is sent back.
            SinkEvent::Warning(text) => {
                self.warnings.add(&text);
                Ok(())
            }
        }
    }

    /// Takes the local name for `remote` in the current directory.
    fn local_name(&mut self, remote: &str) -> Result<String, TransferError> {
        if remote.ends_with(PART_SUFFIX) {
            return Err(TransferError::Other(format!(
                "the server sent `{}`, a name reserved for temporary files",
                display_safe(remote)
            )));
        }
        let clean = sanitize_component(remote)?;
        let frame = self
            .frames
            .last_mut()
            .ok_or_else(|| TransferError::Other("a name arrived outside any directory".into()))?;
        if !frame.names.insert(clean.to_lowercase()) {
            return Err(TransferError::Other(format!(
                "the server sent `{}` twice in one folder",
                display_safe(remote)
            )));
        }
        Ok(clean)
    }

    async fn enter_dir(&mut self, depth: usize, name: &str) -> Result<(), TransferError> {
        let path = if depth == 1 {
            let root = self.job.local_path.clone();
            match local_kind(&root).await? {
                Local::Missing => tokio::fs::create_dir_all(&root)
                    .await
                    .map_err(|err| TransferError::local("cannot create the local folder", &err))?,
                Local::Dir => {}
                Local::Symlink => {
                    return Err(TransferError::Local(format!(
                        "`{}` is a symbolic link; not writing through it",
                        shown(&root)
                    )));
                }
                Local::File(_) => {
                    return Err(TransferError::Local(format!(
                        "`{}` is a file, but the server sent a directory",
                        shown(&root)
                    )));
                }
            }
            root
        } else {
            let clean = self.local_name(name)?;
            let path = self.frames.last().map(|frame| frame.path.join(&clean));
            let path = path.ok_or_else(|| TransferError::Other("no parent directory".into()))?;
            match tokio::fs::create_dir(&path).await {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    if !matches!(local_kind(&path).await?, Local::Dir) {
                        return Err(TransferError::Local(format!(
                            "`{}` exists and is not a folder",
                            shown(&path)
                        )));
                    }
                }
                Err(err) => {
                    return Err(TransferError::local("cannot create the local folder", &err));
                }
            }
            path
        };
        self.frames.push(Frame {
            path,
            times: self.times.take(),
            names: HashSet::new(),
        });
        Ok(())
    }

    async fn decide(
        options: &TransferOptions,
        dest: &Path,
        size: u64,
    ) -> Result<Decision, TransferError> {
        match local_kind(dest).await? {
            Local::Missing => Ok(Decision::Write),
            Local::Dir => Err(TransferError::Local(format!(
                "`{}` is a directory",
                shown(dest)
            ))),
            Local::Symlink => Err(TransferError::Local(format!(
                "`{}` is a symbolic link; not writing through it",
                shown(dest)
            ))),
            Local::File(len) => match options.conflict {
                ConflictPolicy::Skip => Ok(Decision::Skip),
                // SCP cannot continue a partial file, only recognize a complete one.
                ConflictPolicy::Resume if len == size => Ok(Decision::Skip),
                _ if options.may_replace() => Ok(Decision::Write),
                _ => Err(TransferError::Exists(shown(dest))),
            },
        }
    }

    async fn begin_file(
        &mut self,
        depth: usize,
        name: &str,
        size: u64,
    ) -> Result<(), TransferError> {
        let dest = if depth == 0 {
            self.job.local_path.clone()
        } else {
            let clean = self.local_name(name)?;
            self.frames
                .last()
                .map(|frame| frame.path.join(clean))
                .ok_or_else(|| TransferError::Other("no parent directory".into()))?
        };
        if depth == 0 {
            self.ctx.progress.set_total(size);
        } else {
            self.announced = self.announced.saturating_add(size);
            self.ctx.progress.set_total(self.announced);
        }
        let times = self.times.take();
        if let Decision::Skip = Self::decide(&self.job.options, &dest, size).await? {
            if depth == 0 {
                // Nothing was acknowledged yet, so the server has sent nothing but the header.
                self.early = Some(TransferOutcome::Skipped);
            } else {
                self.file = Some(ActiveFile {
                    dest,
                    write: None,
                    times: None,
                });
            }
            return Ok(());
        }
        if depth == 0
            && let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty())
        {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|err| TransferError::local("cannot create the local folder", &err))?;
        }
        let part = paths::part_path(&dest, &self.job.part_tag);
        let folder = part
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        self.options.space.ensure(folder, size).await?;
        // Never write through a leftover (or planted) file or link at the temporary name.
        match tokio::fs::remove_file(&part).await {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(write_error(&err)),
        }
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .await
            .map_err(|err| write_error(&err))?;
        self.file = Some(ActiveFile {
            dest,
            write: Some(PartFile { part, file }),
            times,
        });
        Ok(())
    }

    async fn write_data(&mut self, bytes: &[u8]) -> Result<(), TransferError> {
        if let Some(ActiveFile {
            write: Some(part), ..
        }) = &mut self.file
        {
            let ctx = self.ctx;
            or_cancel(ctx, part.file.write_all(bytes))
                .await?
                .map_err(|err| write_error(&err))?;
        }
        self.done += bytes.len() as u64;
        self.ctx.progress.set_done(self.done);
        Ok(())
    }

    async fn end_file(&mut self) -> Result<(), TransferError> {
        let Some(active) = self.file.take() else {
            return Ok(());
        };
        let Some(PartFile { part, mut file }) = active.write else {
            return Ok(());
        };
        // Known to `cleanup` until it is in place, so a failure on the way removes it.
        self.commit = Some((part.clone(), active.dest));
        file.flush().await.map_err(|err| write_error(&err))?;
        file.sync_all().await.map_err(|err| write_error(&err))?;
        drop(file);
        apply_times(&part, active.times, false).await;
        // The single requested file is put in place after the exchange ended cleanly.
        if !self.frames.is_empty() {
            self.put_in_place().await?;
        }
        Ok(())
    }

    /// Removes the temporary file of an unfinished download after a failure.
    async fn cleanup(&mut self, failed: bool) {
        if !failed {
            return;
        }
        if let Some(ActiveFile {
            write: Some(part), ..
        }) = self.file.take()
        {
            drop(part.file);
            let _ = tokio::fs::remove_file(&part.part).await;
        }
        if let Some((part, _)) = self.commit.take() {
            let _ = tokio::fs::remove_file(&part).await;
        }
        // Dropping the pipe closes our end; say so explicitly so the remote scp stops now.
        self.close().await;
    }
}

/// Sets the modification time from a `T` record. Best effort: a time that does not fit the
/// platform or a file system that refuses is not worth failing a finished transfer for.
async fn apply_times(path: &Path, times: Option<Times>, is_dir: bool) {
    let Some(times) = times else { return };
    let Some(mtime) = UNIX_EPOCH.checked_add(Duration::new(
        times.mtime,
        times.mtime_usec.saturating_mul(1000),
    )) else {
        return;
    };
    let path = path.to_owned();
    let result = tokio::task::spawn_blocking(move || set_modified(&path, mtime, is_dir)).await;
    if let Ok(Err(err)) | Err(err) = result.map_err(io::Error::other) {
        tracing::debug!(error = %err, "could not set the modification time");
    }
}

fn set_modified(path: &Path, mtime: SystemTime, is_dir: bool) -> io::Result<()> {
    let file = if is_dir {
        open_directory(path)?
    } else {
        std::fs::OpenOptions::new().write(true).open(path)?
    };
    file.set_modified(mtime)
}

#[cfg(windows)]
fn open_directory(path: &Path) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_FLAG_BACKUP_SEMANTICS`: needed to open a directory handle.
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(not(windows))]
fn open_directory(path: &Path) -> io::Result<std::fs::File> {
    std::fs::File::open(path)
}

#[cfg(test)]
mod tests;
