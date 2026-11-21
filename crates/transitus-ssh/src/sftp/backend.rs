//! The SFTP transfer backend: runs one file per job through a [`RemoteFs`].
//!
//! Every transfer writes to a temporary sibling (`name.transitus-part`) and renames it over the
//! destination only after the last byte is written, flushed and its length checked. So under
//! its real name the destination is either untouched or complete: a cancelled, failed or
//! interrupted transfer leaves at most the temporary file (removed, except under
//! [`ConflictPolicy::Resume`], which keeps it to continue from, and after a failure of a job with
//! [`keep_partial_on_failure`](crate::transfer::TransferOptions::keep_partial_on_failure)).
//!
//! Nothing is created executable: downloads use the local default mode and uploads the server's.
//!
//! Progress counts bytes handed to the file system. Over SFTP an upload keeps up to 16 write
//! requests of 32 KiB in flight, so its reported progress can lead what the server has
//! acknowledged by up to 512 KiB; the job only becomes `Completed` after every write is
//! acknowledged (closing the file) and the file is in place under its real name.

use std::io;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use super::{EntryKind, RemoteFs, RemoteWrite, SftpError, WriteMode};
use crate::BoxFuture;
use crate::transfer::paths::{self, display_safe};
use crate::transfer::{
    ConflictPolicy, TransferBackend, TransferContext, TransferDirection, TransferError,
    TransferJob, TransferOutcome,
};

/// Bytes moved per read/write step; progress is reported and cancellation checked between steps.
const CHUNK: usize = 128 * 1024;

/// How much of the end of a partial file a resume compares with the source before appending.
const RESUME_CHECK: u64 = 64 * 1024;

/// The note a job carries when a resume found its source changed and started over.
const RESTART_NOTE: &str = "source changed, transfer restarted";

impl From<SftpError> for TransferError {
    fn from(err: SftpError) -> Self {
        Self::Remote(err.to_string())
    }
}

/// Runs upload and download jobs against a [`RemoteFs`]. Register it for
/// [`TransferProtocol::Sftp`](crate::transfer::TransferProtocol::Sftp) (or call
/// [`SftpSession::register_transfers`](super::SftpSession::register_transfers)).
pub struct FsTransferBackend {
    fs: Arc<dyn RemoteFs>,
}

impl FsTransferBackend {
    pub fn new(fs: Arc<dyn RemoteFs>) -> Self {
        Self { fs }
    }
}

impl TransferBackend for FsTransferBackend {
    fn run(
        &self,
        job: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
        Box::pin(async move {
            match job.direction {
                TransferDirection::Upload => self.upload(&job, &ctx).await,
                TransferDirection::Download => self.download(&job, &ctx).await,
            }
        })
    }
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

fn local_error(err: &io::Error) -> TransferError {
    TransferError::local("cannot write the local file", err)
}

fn local_read_error(err: &io::Error) -> TransferError {
    TransferError::local("cannot read the local file", err)
}

fn remote_io_error(err: &io::Error) -> TransferError {
    TransferError::Remote(display_safe(&err.to_string()))
}

impl FsTransferBackend {
    async fn download(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
    ) -> Result<TransferOutcome, TransferError> {
        let dest = job.local_path.as_path();
        paths::check_local_target(dest)?;
        let source = self
            .fs
            .stat(&job.remote_path)
            .await?
            .ok_or_else(|| SftpError::NotFound(display_safe(&job.remote_path)))?;
        if source.kind == EntryKind::Dir {
            return Err(TransferError::Remote(format!(
                "`{}` is a directory",
                display_safe(&job.remote_path)
            )));
        }
        let total = match (source.size, job.options.max_bytes) {
            (Some(size), Some(cap)) => Some(size.min(cap)),
            (size, _) => size,
        };
        if let Some(total) = total {
            ctx.progress.set_total(total);
        }

        let policy = job.options.conflict;
        match local_kind(dest).await? {
            Local::Missing => {}
            Local::Dir => {
                return Err(TransferError::Local(format!(
                    "`{}` is a directory",
                    shown(dest)
                )));
            }
            Local::Symlink => {
                return Err(TransferError::Local(format!(
                    "`{}` is a symbolic link; not writing through it",
                    shown(dest)
                )));
            }
            Local::File(len) => match policy {
                ConflictPolicy::Fail => return Err(TransferError::Exists(shown(dest))),
                ConflictPolicy::Skip => return Ok(TransferOutcome::Skipped),
                ConflictPolicy::Overwrite => {}
                ConflictPolicy::Resume if total == Some(len) => {
                    return Ok(TransferOutcome::Skipped);
                }
                ConflictPolicy::Resume => {}
            },
        }
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|err| TransferError::local("cannot create the local folder", &err))?;
        }

        let part = paths::part_path(dest);
        let result = self.download_into(job, ctx, &part, total).await;
        let result = match result {
            Ok(()) => tokio::fs::rename(&part, dest)
                .await
                .map_err(|err| TransferError::local("cannot move the finished file", &err)),
            Err(err) => Err(err),
        };
        match result {
            Ok(()) => Ok(TransferOutcome::Completed),
            Err(err) => {
                if !job.options.keeps_partial_after(&err) {
                    let _ = tokio::fs::remove_file(&part).await;
                }
                Err(err)
            }
        }
    }

    /// Fills `part` with the remote file, resuming from what is already there when asked to.
    async fn download_into(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
        part: &Path,
        total: Option<u64>,
    ) -> Result<(), TransferError> {
        let mut offset = 0;
        if job.options.conflict == ConflictPolicy::Resume
            && let Local::File(len) = local_kind(part).await?
            && total.is_none_or(|total| len <= total)
        {
            offset = len;
        }
        if offset > 0 && !self.download_tail_matches(job, ctx, part, offset).await? {
            offset = 0;
            ctx.progress.set_note(RESTART_NOTE);
        }
        let mut file = if offset > 0 {
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .open(part)
                .await
                .map_err(|err| local_error(&err))?;
            file.seek(io::SeekFrom::Start(offset))
                .await
                .map_err(|err| local_error(&err))?;
            file
        } else {
            // Never write through a leftover (or planted) file or link at the temporary name.
            match tokio::fs::remove_file(part).await {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(local_error(&err)),
            }
            tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(part)
                .await
                .map_err(|err| local_error(&err))?
        };
        ctx.progress.set_done(offset);

        let mut reader = self.fs.open_read(&job.remote_path, offset).await?;
        // A server that sends more than it said, or than the job may fetch, is cut at the cap.
        let mut bounded = (&mut reader).take(
            job.options
                .max_bytes
                .map_or(u64::MAX, |cap| cap.saturating_sub(offset)),
        );
        let moved = pump_to_file(
            &mut bounded,
            &mut file,
            offset,
            ctx,
            remote_io_error,
            local_error,
        )
        .await?;
        if let Some(total) = total
            && moved != total
        {
            return Err(TransferError::SizeMismatch {
                expected: total,
                moved,
            });
        }
        file.flush().await.map_err(|err| local_error(&err))?;
        file.sync_all().await.map_err(|err| local_error(&err))?;
        Ok(())
    }

    /// Whether the end of the local `part` (`len` bytes) equals the same range of the remote file.
    async fn download_tail_matches(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
        part: &Path,
        len: u64,
    ) -> Result<bool, TransferError> {
        let count = len.min(RESUME_CHECK);
        let from = len - count;
        let mut local = tokio::fs::File::open(part)
            .await
            .map_err(|err| local_read_error(&err))?;
        local
            .seek(io::SeekFrom::Start(from))
            .await
            .map_err(|err| local_read_error(&err))?;
        let kept = read_range(&mut local, count, ctx, local_read_error).await?;
        let mut remote = self.fs.open_read(&job.remote_path, from).await?;
        let current = read_range(&mut *remote, count, ctx, remote_io_error).await?;
        Ok(kept == current)
    }

    /// Whether the end of the remote `part` (`len` bytes) equals the same range of the local file.
    async fn upload_tail_matches(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
        part: &str,
        len: u64,
    ) -> Result<bool, TransferError> {
        let count = len.min(RESUME_CHECK);
        let from = len - count;
        let mut remote = self.fs.open_read(part, from).await?;
        let kept = read_range(&mut *remote, count, ctx, remote_io_error).await?;
        let mut local = tokio::fs::File::open(&job.local_path)
            .await
            .map_err(|err| local_read_error(&err))?;
        local
            .seek(io::SeekFrom::Start(from))
            .await
            .map_err(|err| local_read_error(&err))?;
        let current = read_range(&mut local, count, ctx, local_read_error).await?;
        Ok(kept == current)
    }

    async fn upload(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
    ) -> Result<TransferOutcome, TransferError> {
        let source = job.local_path.as_path();
        paths::check_local_target(source)?;
        let meta = tokio::fs::metadata(source)
            .await
            .map_err(|err| TransferError::local("cannot read the local file", &err))?;
        if !meta.is_file() {
            return Err(TransferError::Local(format!(
                "`{}` is not a regular file",
                shown(source)
            )));
        }
        let total = meta.len();
        ctx.progress.set_total(total);

        let dest = job.remote_path.as_str();
        let policy = job.options.conflict;
        let existing = self.fs.stat(dest).await?;
        if let Some(existing) = &existing {
            if existing.kind == EntryKind::Dir {
                return Err(TransferError::Remote(format!(
                    "`{}` is a directory",
                    display_safe(dest)
                )));
            }
            match policy {
                ConflictPolicy::Fail => return Err(TransferError::Exists(display_safe(dest))),
                ConflictPolicy::Skip => return Ok(TransferOutcome::Skipped),
                ConflictPolicy::Overwrite => {}
                ConflictPolicy::Resume if existing.size == Some(total) => {
                    return Ok(TransferOutcome::Skipped);
                }
                ConflictPolicy::Resume => {}
            }
        }

        let part = paths::remote_part_path(dest);
        let result = self
            .upload_into(job, ctx, &part, total, existing.is_some())
            .await;
        match result {
            Ok(()) => Ok(TransferOutcome::Completed),
            Err(err) => {
                if !job.options.keeps_partial_after(&err) {
                    let _ = self.fs.remove_file(&part).await;
                }
                Err(err)
            }
        }
    }

    /// Writes the local file to the remote `part` and renames it over the destination.
    async fn upload_into(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
        part: &str,
        total: u64,
        replace: bool,
    ) -> Result<(), TransferError> {
        let mut offset = 0;
        if job.options.conflict == ConflictPolicy::Resume
            && let Some(existing) = self.fs.stat(part).await?
            && existing.kind == EntryKind::File
            && let Some(len) = existing.size
            && len <= total
        {
            offset = len;
        }
        if offset > 0 && !self.upload_tail_matches(job, ctx, part, offset).await? {
            offset = 0;
            ctx.progress.set_note(RESTART_NOTE);
        }
        let mut file = tokio::fs::File::open(&job.local_path)
            .await
            .map_err(|err| local_read_error(&err))?;
        if offset > 0 {
            file.seek(io::SeekFrom::Start(offset))
                .await
                .map_err(|err| local_read_error(&err))?;
        }
        let mode = if offset > 0 {
            WriteMode::At(offset)
        } else {
            WriteMode::Truncate
        };
        ctx.progress.set_done(offset);

        let mut writer = self.fs.open_write(part, mode).await?;
        let moved = pump(
            &mut file,
            &mut writer,
            offset,
            ctx,
            local_read_error,
            remote_io_error,
        )
        .await?;
        if moved != total {
            return Err(TransferError::SizeMismatch {
                expected: total,
                moved,
            });
        }
        finish_writer(&mut writer, ctx).await?;
        drop(writer);

        // SFTP v3 renames do not replace, so the old file goes first; the new one is complete
        // and safe under the temporary name by then.
        if replace {
            self.fs.remove_file(&job.remote_path).await?;
        }
        self.fs
            .rename(part, &job.remote_path)
            .await
            .map_err(|err| {
                TransferError::Remote(format!(
                    "{err}; the complete upload is at `{}`",
                    display_safe(part)
                ))
            })?;
        Ok(())
    }
}

/// Reads up to `count` bytes (fewer only when `reader` ends first), stopping at once when the
/// job is cancelled.
async fn read_range<R>(
    reader: &mut R,
    count: u64,
    ctx: &TransferContext,
    read_error: fn(&io::Error) -> TransferError,
) -> Result<Vec<u8>, TransferError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut bytes = Vec::new();
    let mut limited = reader.take(count);
    tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => return Err(TransferError::Cancelled),
        read = limited.read_to_end(&mut bytes) => read.map_err(|err| read_error(&err))?,
    };
    Ok(bytes)
}

/// Closes the remote file, which is when the server reports errors from earlier writes.
async fn finish_writer(
    writer: &mut Box<dyn RemoteWrite>,
    ctx: &TransferContext,
) -> Result<(), TransferError> {
    tokio::select! {
        biased;
        () = ctx.cancel.cancelled() => Err(TransferError::Cancelled),
        closed = writer.shutdown() => closed.map_err(|err| remote_io_error(&err)),
    }
}

/// Copies `reader` to `writer` in chunks, reporting progress and stopping at once (mid-read or
/// mid-write) when the job is cancelled. Returns the file position reached, counting `start`.
async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    start: u64,
    ctx: &TransferContext,
    read_error: fn(&io::Error) -> TransferError,
    write_error: fn(&io::Error) -> TransferError,
) -> Result<u64, TransferError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let mut buffer = vec![0u8; CHUNK];
    let mut done = start;
    loop {
        let read = tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => return Err(TransferError::Cancelled),
            read = reader.read(&mut buffer) => read.map_err(|err| read_error(&err))?,
        };
        if read == 0 {
            return Ok(done);
        }
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => return Err(TransferError::Cancelled),
            wrote = writer.write_all(&buffer[..read]) => wrote.map_err(|err| write_error(&err))?,
        }
        done += read as u64;
        ctx.progress.set_done(done);
    }
}

/// [`pump`] into a local file. A buffered file accepts a write before it reaches the disk, so
/// a copy that stops early flushes first: the temporary file a resume continues from then holds
/// every byte reported as done.
async fn pump_to_file<R, W>(
    reader: &mut R,
    writer: &mut W,
    start: u64,
    ctx: &TransferContext,
    read_error: fn(&io::Error) -> TransferError,
    write_error: fn(&io::Error) -> TransferError,
) -> Result<u64, TransferError>
where
    R: AsyncRead + Unpin + ?Sized,
    W: AsyncWrite + Unpin + ?Sized,
{
    let result = pump(reader, writer, start, ctx, read_error, write_error).await;
    if result.is_err() {
        let _ = writer.flush().await;
    }
    result
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::ReadBuf;

    use super::*;
    use crate::sftp::test_support::{Fault, TestFs};
    use crate::transfer::{
        TransferOptions, TransferProtocol, TransferQueue, TransferRequest, TransferState,
    };

    /// A backend over a [`TestFs`], a queue running it, and a scratch local folder.
    struct Harness {
        fs: TestFs,
        queue: TransferQueue,
        dir: tempfile::TempDir,
    }

    impl Harness {
        fn new() -> Self {
            let fs = TestFs::new();
            let queue = TransferQueue::current();
            queue.register_backend(
                TransferProtocol::Sftp,
                Arc::new(FsTransferBackend::new(Arc::new(fs.clone()))),
            );
            Self {
                fs,
                queue,
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn local(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn part(&self, name: &str) -> PathBuf {
            paths::part_path(&self.local(name))
        }

        async fn finish(&self, request: TransferRequest) -> TransferJob {
            let id = self.queue.enqueue(request).unwrap();
            self.queue.wait(id).await.unwrap()
        }

        async fn upload(&self, name: &str, remote: &str, conflict: ConflictPolicy) -> TransferJob {
            self.finish(
                TransferRequest::upload(TransferProtocol::Sftp, self.local(name), remote)
                    .with_options(TransferOptions::default().with_conflict(conflict)),
            )
            .await
        }

        async fn download(
            &self,
            remote: &str,
            name: &str,
            conflict: ConflictPolicy,
        ) -> TransferJob {
            self.finish(
                TransferRequest::download(TransferProtocol::Sftp, remote, self.local(name))
                    .with_options(TransferOptions::default().with_conflict(conflict)),
            )
            .await
        }

        fn write_local(&self, name: &str, data: &[u8]) {
            std::fs::write(self.local(name), data).unwrap();
        }

        fn read_local(&self, name: &str) -> Vec<u8> {
            std::fs::read(self.local(name)).unwrap()
        }
    }

    /// Deterministic bytes that differ from block to block (so a resumed file with a wrong
    /// prefix or a shifted block would not match).
    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from((i * 31 + i / 251) % 256).unwrap())
            .collect()
    }

    /// Polls until `condition` holds. The bound only catches a hang, so it is far above what a
    /// loaded machine needs; `what` names the condition in the failure.
    async fn until(what: &str, mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("not reached within 60 s: {what}"));
    }

    fn failure(job: &TransferJob) -> &str {
        match &job.state {
            TransferState::Failed(reason) => reason,
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_upload_round_trips_with_exact_progress_and_no_leftovers() {
        let h = Harness::new();
        let data = pattern(700_000);
        h.write_local("up.bin", &data);
        h.fs.inner.add_dir("/srv");

        let job = h
            .upload("up.bin", "/srv/up.bin", ConflictPolicy::Fail)
            .await;

        assert_eq!(job.state, TransferState::Completed);
        assert_eq!((job.bytes_done, job.bytes_total), (700_000, Some(700_000)));
        assert_eq!(h.fs.inner.contents("/srv/up.bin").unwrap(), data);
        assert_eq!(
            h.fs.inner.paths(),
            ["/srv", "/srv/up.bin"],
            "no temporary file is left"
        );
        assert_eq!(
            h.fs.inner.mode_of("/srv/up.bin"),
            Some(0o644),
            "the server's default mode, not the local one"
        );
    }

    #[tokio::test]
    async fn a_download_round_trips_and_leaves_no_temporary_file() {
        let h = Harness::new();
        let data = pattern(500_001);
        h.fs.inner.add_file("/srv/down.bin", &data);

        let job = h
            .download("/srv/down.bin", "down.bin", ConflictPolicy::Fail)
            .await;

        assert_eq!(job.state, TransferState::Completed);
        assert_eq!((job.bytes_done, job.bytes_total), (500_001, Some(500_001)));
        assert_eq!(h.read_local("down.bin"), data);
        assert!(!h.part("down.bin").exists());
    }

    #[tokio::test]
    async fn a_download_with_a_cap_fetches_only_the_head_of_a_larger_file() {
        let h = Harness::new();
        let data = pattern(300_000);
        h.fs.inner.add_file("/srv/big.bin", &data);
        h.fs.lie_about_size(1 << 30);

        let job = h
            .finish(
                TransferRequest::download(TransferProtocol::Sftp, "/srv/big.bin", h.local("big"))
                    .with_options(TransferOptions::default().with_max_bytes(100_000)),
            )
            .await;

        assert_eq!(job.state, TransferState::Completed);
        assert_eq!((job.bytes_done, job.bytes_total), (100_000, Some(100_000)));
        assert_eq!(h.read_local("big"), data[..100_000]);
        assert!(!h.part("big").exists());
    }

    #[tokio::test]
    async fn a_server_that_streams_past_its_reported_size_is_cut_at_the_cap() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/endless.bin", &pattern(300_000));
        h.fs.lie_about_size(10);

        let job = h
            .finish(
                TransferRequest::download(
                    TransferProtocol::Sftp,
                    "/srv/endless.bin",
                    h.local("endless"),
                )
                .with_options(TransferOptions::default().with_max_bytes(100_000)),
            )
            .await;

        assert!(
            matches!(job.state, TransferState::Failed(_)),
            "{:?}",
            job.state
        );
        assert!(job.bytes_done <= 100_000, "{}", job.bytes_done);
        assert!(!h.part("endless").exists(), "nothing past the cap is kept");
        assert!(!h.local("endless").exists());
    }

    #[tokio::test]
    async fn a_download_without_a_cap_still_fetches_the_whole_file() {
        let h = Harness::new();
        let data = pattern(300_000);
        h.fs.inner.add_file("/srv/all.bin", &data);

        let job = h
            .download("/srv/all.bin", "all", ConflictPolicy::Fail)
            .await;

        assert_eq!(job.state, TransferState::Completed);
        assert_eq!(h.read_local("all"), data);
    }

    #[tokio::test]
    async fn an_empty_file_transfers_both_ways() {
        let h = Harness::new();
        h.write_local("empty", b"");
        h.fs.inner.add_dir("/srv");
        h.fs.inner.add_file("/srv/remote-empty", b"");

        let up = h.upload("empty", "/srv/empty", ConflictPolicy::Fail).await;
        let down = h
            .download("/srv/remote-empty", "got-empty", ConflictPolicy::Fail)
            .await;

        assert_eq!(
            (up.state, down.state),
            (TransferState::Completed, TransferState::Completed)
        );
        assert!(h.fs.inner.contents("/srv/empty").unwrap().is_empty());
        assert!(h.read_local("got-empty").is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_downloaded_file_is_never_executable_whatever_the_remote_mode() {
        use std::os::unix::fs::PermissionsExt;
        let h = Harness::new();
        h.fs.inner.add_file("/srv/tool.sh", b"#!/bin/sh\n");
        h.fs.inner
            .set_permissions("/srv/tool.sh", 0o4755)
            .await
            .unwrap();

        let job = h
            .download("/srv/tool.sh", "tool.sh", ConflictPolicy::Fail)
            .await;

        assert_eq!(job.state, TransferState::Completed);
        let mode = std::fs::metadata(h.local("tool.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7111, 0, "no execute or setuid bits: {mode:o}");
    }

    #[tokio::test]
    async fn the_default_policy_fails_and_leaves_an_existing_destination_untouched() {
        let h = Harness::new();
        h.write_local("f", b"local original");
        h.fs.inner.add_file("/srv/f", b"remote original");

        let down = h.download("/srv/f", "f", ConflictPolicy::Fail).await;
        let up = h.upload("f", "/srv/f", ConflictPolicy::default()).await;

        assert!(failure(&down).contains("already exists"), "{down:?}");
        assert!(failure(&up).contains("already exists"), "{up:?}");
        assert_eq!(h.read_local("f"), b"local original");
        assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), b"remote original");
        assert!(
            h.fs.written_paths().is_empty(),
            "nothing was written remotely"
        );
        assert!(!h.part("f").exists());
    }

    #[tokio::test]
    async fn skip_leaves_the_destination_alone_and_reports_skipped() {
        let h = Harness::new();
        h.write_local("f", b"local original");
        h.fs.inner.add_file("/srv/f", b"remote original");

        let down = h.download("/srv/f", "f", ConflictPolicy::Skip).await;
        let up = h.upload("f", "/srv/f", ConflictPolicy::Skip).await;

        assert_eq!(
            (down.state, up.state),
            (TransferState::Skipped, TransferState::Skipped)
        );
        assert_eq!(h.read_local("f"), b"local original");
        assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), b"remote original");
    }

    #[tokio::test]
    async fn overwrite_replaces_the_destination_with_the_complete_new_file() {
        let h = Harness::new();
        let new_local = pattern(300_000);
        let new_remote = pattern(200_000);
        h.write_local("f", &new_local);
        h.fs.inner.add_file("/srv/f", b"old remote");
        h.fs.inner.add_file("/srv/g", &new_remote);
        h.write_local("g", b"old local");

        let up = h.upload("f", "/srv/f", ConflictPolicy::Overwrite).await;
        let down = h.download("/srv/g", "g", ConflictPolicy::Overwrite).await;

        assert_eq!(
            (up.state, down.state),
            (TransferState::Completed, TransferState::Completed)
        );
        assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), new_local);
        assert_eq!(h.read_local("g"), new_remote);
        assert!(!h.fs.inner.exists("/srv/f.transitus-part"));
        assert!(!h.part("g").exists());
    }

    #[tokio::test]
    async fn a_download_resumes_from_the_temporary_file() {
        let h = Harness::new();
        let data = pattern(400_000);
        h.fs.inner.add_file("/srv/big", &data);
        // A wrong first byte, before the compared tail, proves the transfer continued instead of
        // restarting.
        std::fs::write(h.part("big"), changed(&data[..100_000], 0)).unwrap();

        let job = h.download("/srv/big", "big", ConflictPolicy::Resume).await;

        assert_eq!(job.state, TransferState::Completed);
        assert_eq!(job.note, None);
        let got = h.read_local("big");
        assert_eq!(got[0], data[0] ^ 0xFF);
        assert_eq!(&got[1..], &data[1..]);
        assert!(!h.part("big").exists());
    }

    #[tokio::test]
    async fn an_upload_resumes_from_the_remote_temporary_file() {
        let h = Harness::new();
        let data = pattern(400_000);
        h.write_local("big", &data);
        h.fs.inner
            .add_file("/srv/big.transitus-part", &changed(&data[..100_000], 0));

        let job = h.upload("big", "/srv/big", ConflictPolicy::Resume).await;

        assert_eq!(job.state, TransferState::Completed);
        assert_eq!(job.note, None);
        let got = h.fs.inner.contents("/srv/big").unwrap();
        assert_eq!(got[0], data[0] ^ 0xFF);
        assert_eq!(&got[1..], &data[1..]);
        assert!(!h.fs.inner.exists("/srv/big.transitus-part"));
    }

    /// `data` with every bit of the byte at `at` flipped.
    fn changed(data: &[u8], at: usize) -> Vec<u8> {
        let mut copy = data.to_vec();
        copy[at] ^= 0xFF;
        copy
    }

    const PART_LEN: usize = 100_000;

    #[tokio::test]
    async fn a_download_whose_source_changed_in_the_compared_tail_starts_over() {
        // The source may be as long as the part or longer.
        for source_len in [PART_LEN, 400_000] {
            let h = Harness::new();
            let old = pattern(400_000);
            let new = changed(&old, PART_LEN - 1)[..source_len].to_vec();
            h.fs.inner.add_file("/srv/big", &new);
            std::fs::write(h.part("big"), &old[..PART_LEN]).unwrap();

            let job = h.download("/srv/big", "big", ConflictPolicy::Resume).await;

            assert_eq!(job.state, TransferState::Completed, "{source_len}");
            assert_eq!(job.note.as_deref(), Some(RESTART_NOTE));
            assert_eq!(h.read_local("big"), new, "{source_len}");
            assert_eq!(job.bytes_done, source_len as u64);
            assert!(!h.part("big").exists());
        }
    }

    #[tokio::test]
    async fn an_upload_whose_source_changed_in_the_compared_tail_starts_over() {
        for source_len in [PART_LEN, 400_000] {
            let h = Harness::new();
            let old = pattern(400_000);
            let new = changed(&old, PART_LEN - 1)[..source_len].to_vec();
            h.write_local("big", &new);
            h.fs.inner
                .add_file("/srv/big.transitus-part", &old[..PART_LEN]);

            let job = h.upload("big", "/srv/big", ConflictPolicy::Resume).await;

            assert_eq!(job.state, TransferState::Completed, "{source_len}");
            assert_eq!(job.note.as_deref(), Some(RESTART_NOTE));
            assert_eq!(
                h.fs.inner.contents("/srv/big").unwrap(),
                new,
                "{source_len}"
            );
            assert_eq!(job.bytes_done, source_len as u64);
            assert!(!h.fs.inner.exists("/srv/big.transitus-part"));
        }
    }

    #[tokio::test]
    async fn the_compared_tail_is_exactly_the_last_64_kib() {
        let window = usize::try_from(RESUME_CHECK).unwrap();
        let old = pattern(400_000);
        // (changed byte, expected restart): the first byte of the window, and the one before it.
        for (at, restarts) in [(PART_LEN - window, true), (PART_LEN - window - 1, false)] {
            let down = Harness::new();
            down.fs.inner.add_file("/srv/big", &changed(&old, at));
            std::fs::write(down.part("big"), &old[..PART_LEN]).unwrap();
            let up = Harness::new();
            up.write_local("big", &changed(&old, at));
            up.fs
                .inner
                .add_file("/srv/big.transitus-part", &old[..PART_LEN]);

            let down_job = down
                .download("/srv/big", "big", ConflictPolicy::Resume)
                .await;
            let up_job = up.upload("big", "/srv/big", ConflictPolicy::Resume).await;

            for job in [&down_job, &up_job] {
                assert_eq!(job.state, TransferState::Completed, "at {at}");
                assert_eq!(job.note.is_some(), restarts, "at {at}");
            }
            let new = changed(&old, at);
            let kept_old_byte = |got: &[u8]| got[at] == old[at];
            assert_eq!(kept_old_byte(&down.read_local("big")), !restarts, "at {at}");
            assert_eq!(
                kept_old_byte(&up.fs.inner.contents("/srv/big").unwrap()),
                !restarts,
                "at {at}"
            );
            if restarts {
                assert_eq!(down.read_local("big"), new);
                assert_eq!(up.fs.inner.contents("/srv/big").unwrap(), new);
            }
        }
    }

    #[tokio::test]
    async fn a_part_shorter_than_the_window_is_compared_whole() {
        let data = pattern(400_000);
        for matches in [true, false] {
            let part = if matches {
                data[..10].to_vec()
            } else {
                changed(&data[..10], 0)
            };
            let down = Harness::new();
            down.fs.inner.add_file("/srv/big", &data);
            std::fs::write(down.part("big"), &part).unwrap();
            let up = Harness::new();
            up.write_local("big", &data);
            up.fs.inner.add_file("/srv/big.transitus-part", &part);

            let down_job = down
                .download("/srv/big", "big", ConflictPolicy::Resume)
                .await;
            let up_job = up.upload("big", "/srv/big", ConflictPolicy::Resume).await;

            for job in [&down_job, &up_job] {
                assert_eq!(job.state, TransferState::Completed, "{matches}");
                assert_eq!(job.note.is_some(), !matches);
            }
            assert_eq!(down.read_local("big"), data);
            assert_eq!(up.fs.inner.contents("/srv/big").unwrap(), data);
        }
    }

    #[tokio::test]
    async fn a_source_read_error_while_comparing_fails_the_job_and_keeps_the_part() {
        let data = pattern(400_000);
        let down = Harness::new();
        down.fs.inner.add_file("/srv/big", &data);
        std::fs::write(down.part("big"), &data[..PART_LEN]).unwrap();
        down.fs.fault_reads(Fault::FailAfter(0));
        let up = Harness::new();
        up.write_local("big", &data);
        up.fs
            .inner
            .add_file("/srv/big.transitus-part", &data[..PART_LEN]);
        up.fs.fault_reads(Fault::FailAfter(0));

        let down_job = down
            .download("/srv/big", "big", ConflictPolicy::Resume)
            .await;
        let up_job = up.upload("big", "/srv/big", ConflictPolicy::Resume).await;

        assert!(
            failure(&down_job).contains("injected failure"),
            "{down_job:?}"
        );
        assert!(failure(&up_job).contains("injected failure"), "{up_job:?}");
        assert_eq!(down_job.note, None);
        assert_eq!(up_job.note, None);
        assert_eq!(std::fs::read(down.part("big")).unwrap(), &data[..PART_LEN]);
        assert!(!down.local("big").exists());
        assert_eq!(
            up.fs.inner.contents("/srv/big.transitus-part").unwrap(),
            &data[..PART_LEN]
        );
        assert!(!up.fs.inner.exists("/srv/big"));
    }

    #[tokio::test]
    async fn resume_skips_a_destination_that_is_already_complete_and_replaces_others() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/same", b"12345");
        h.write_local("same", b"abcde");
        h.fs.inner.add_file("/srv/differs", b"new content");
        h.write_local("differs", b"old");

        let same = h
            .download("/srv/same", "same", ConflictPolicy::Resume)
            .await;
        let differs = h
            .download("/srv/differs", "differs", ConflictPolicy::Resume)
            .await;

        assert_eq!(same.state, TransferState::Skipped);
        assert_eq!(h.read_local("same"), b"abcde");
        assert_eq!(differs.state, TransferState::Completed);
        assert_eq!(h.read_local("differs"), b"new content");
    }

    #[tokio::test]
    async fn a_stale_temporary_file_is_discarded_unless_resuming() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/f", b"real content");
        std::fs::write(h.part("f"), b"stale junk that is longer than the file").unwrap();

        let job = h.download("/srv/f", "f", ConflictPolicy::Fail).await;

        assert_eq!(job.state, TransferState::Completed);
        assert_eq!(h.read_local("f"), b"real content");
    }

    #[tokio::test]
    async fn cancelling_a_download_mid_transfer_leaves_no_file_under_any_name() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/big", &pattern(2_000_000));
        h.fs.fault_reads(Fault::StallAfter(300_000));
        let id = h
            .queue
            .enqueue(TransferRequest::download(
                TransferProtocol::Sftp,
                "/srv/big",
                h.local("big"),
            ))
            .unwrap();
        until("bytes_done >= 300000", || {
            h.queue.job(id).is_some_and(|j| j.bytes_done >= 300_000)
        })
        .await;
        until("the temporary file exists", || h.part("big").exists()).await;

        assert!(h.queue.cancel(id));
        let job = h.queue.wait(id).await.unwrap();

        assert_eq!(job.state, TransferState::Cancelled);
        assert!(
            !h.local("big").exists(),
            "never marked done under its real name"
        );
        assert!(!h.part("big").exists(), "the partial file is removed");
    }

    #[tokio::test]
    async fn cancelling_an_upload_keeps_the_old_destination_and_removes_the_partial_upload() {
        let h = Harness::new();
        h.write_local("big", &pattern(2_000_000));
        h.fs.inner.add_file("/srv/big", b"old remote content");
        h.fs.fault_writes(Fault::StallAfter(300_000));
        let id = h
            .queue
            .enqueue(
                TransferRequest::upload(TransferProtocol::Sftp, h.local("big"), "/srv/big")
                    .with_options(
                        TransferOptions::default().with_conflict(ConflictPolicy::Overwrite),
                    ),
            )
            .unwrap();
        until("bytes_done >= 300000", || {
            h.queue.job(id).is_some_and(|j| j.bytes_done >= 300_000)
        })
        .await;

        assert!(h.queue.cancel(id));
        let job = h.queue.wait(id).await.unwrap();

        assert_eq!(job.state, TransferState::Cancelled);
        assert_eq!(
            h.fs.inner.contents("/srv/big").unwrap(),
            b"old remote content"
        );
        assert!(!h.fs.inner.exists("/srv/big.transitus-part"));
    }

    #[tokio::test]
    async fn resume_keeps_the_temporary_file_when_cancelled() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/big", &pattern(2_000_000));
        h.fs.fault_reads(Fault::StallAfter(300_000));
        let id = h
            .queue
            .enqueue(
                TransferRequest::download(TransferProtocol::Sftp, "/srv/big", h.local("big"))
                    .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Resume)),
            )
            .unwrap();
        until("bytes_done >= 300000", || {
            h.queue.job(id).is_some_and(|j| j.bytes_done >= 300_000)
        })
        .await;

        h.queue.cancel(id);
        let job = h.queue.wait(id).await.unwrap();

        assert_eq!(job.state, TransferState::Cancelled);
        assert!(!h.local("big").exists());
        let kept = h.part("big").metadata().unwrap().len();
        assert!(
            kept >= job.bytes_done.max(300_000),
            "kept to resume from: {kept} bytes on disk, {} reported done",
            job.bytes_done
        );
    }

    fn keeping(request: TransferRequest) -> TransferRequest {
        request.with_options(TransferOptions::default().keeping_partial_on_failure())
    }

    #[tokio::test]
    async fn a_failed_download_keeps_its_part_and_a_resume_continues_from_its_length() {
        let h = Harness::new();
        let data = pattern(1_000_000);
        h.fs.inner.add_file("/srv/big", &data);
        h.fs.fault_reads(Fault::FailAfter(200_000));

        let failed = h
            .finish(keeping(TransferRequest::download(
                TransferProtocol::Sftp,
                "/srv/big",
                h.local("big"),
            )))
            .await;

        assert!(failure(&failed).contains("injected failure"), "{failed:?}");
        let kept = h.part("big").metadata().unwrap().len();
        assert!((200_000..1_000_000).contains(&kept), "{kept} bytes kept");
        assert_eq!(failed.bytes_done, kept);
        assert!(failed.resumable());
        assert!(!h.local("big").exists());

        // A recognizably wrong first byte proves the kept bytes were not fetched again.
        let mut part = std::fs::read(h.part("big")).unwrap();
        part[0] = b'X';
        std::fs::write(h.part("big"), part).unwrap();
        h.fs.fault_reads(Fault::None);
        assert!(h.queue.retry_with(failed.id, ConflictPolicy::Resume));
        let resumed = h.queue.wait(failed.id).await.unwrap();

        assert_eq!(resumed.state, TransferState::Completed);
        let got = h.read_local("big");
        assert_eq!(got[0], b'X');
        assert_eq!(&got[1..], &data[1..]);
        assert!(!h.part("big").exists());
    }

    #[tokio::test]
    async fn a_failed_upload_keeps_its_part_and_a_resume_continues_from_its_length() {
        let h = Harness::new();
        let data = pattern(1_000_000);
        h.write_local("big", &data);
        h.fs.inner.add_dir("/srv");
        h.fs.fault_writes(Fault::FailAfter(200_000));

        let failed = h
            .finish(keeping(TransferRequest::upload(
                TransferProtocol::Sftp,
                h.local("big"),
                "/srv/big",
            )))
            .await;

        assert!(failure(&failed).contains("injected failure"), "{failed:?}");
        let mut part = h.fs.inner.contents("/srv/big.transitus-part").unwrap();
        assert!((200_000..1_000_000).contains(&part.len()), "{}", part.len());
        assert!(failed.resumable());
        assert!(!h.fs.inner.exists("/srv/big"));

        part[0] = b'X';
        h.fs.inner.add_file("/srv/big.transitus-part", &part);
        h.fs.fault_writes(Fault::None);
        assert!(h.queue.retry_with(failed.id, ConflictPolicy::Resume));
        let resumed = h.queue.wait(failed.id).await.unwrap();

        assert_eq!(resumed.state, TransferState::Completed);
        let got = h.fs.inner.contents("/srv/big").unwrap();
        assert_eq!(got[0], b'X');
        assert_eq!(&got[1..], &data[1..]);
        assert!(!h.fs.inner.exists("/srv/big.transitus-part"));
    }

    #[tokio::test]
    async fn cancelling_a_job_that_keeps_its_part_on_failure_still_removes_it() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/down", &pattern(2_000_000));
        h.write_local("up", &pattern(2_000_000));
        h.fs.fault_reads(Fault::StallAfter(300_000));
        h.fs.fault_writes(Fault::StallAfter(300_000));
        let down = h
            .queue
            .enqueue(keeping(TransferRequest::download(
                TransferProtocol::Sftp,
                "/srv/down",
                h.local("down"),
            )))
            .unwrap();
        let up = h
            .queue
            .enqueue(keeping(TransferRequest::upload(
                TransferProtocol::Sftp,
                h.local("up"),
                "/srv/up",
            )))
            .unwrap();
        until("both bytes_done >= 300000", || {
            [down, up]
                .iter()
                .all(|id| h.queue.job(*id).is_some_and(|j| j.bytes_done >= 300_000))
        })
        .await;

        assert!(h.queue.cancel(down) && h.queue.cancel(up));
        let down = h.queue.wait(down).await.unwrap();
        let up = h.queue.wait(up).await.unwrap();

        assert_eq!(down.state, TransferState::Cancelled);
        assert_eq!(up.state, TransferState::Cancelled);
        assert!(!h.part("down").exists());
        assert!(!h.fs.inner.exists("/srv/up.transitus-part"));
        assert!(!down.resumable() && !up.resumable());
    }

    /// Accepts writes at once but lands them only on a flush, like a buffered file.
    struct DeferredWriter {
        pending: u64,
        landed: Arc<AtomicU64>,
    }

    impl AsyncWrite for DeferredWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.pending += buf.len() as u64;
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let pending = std::mem::take(&mut self.pending);
            self.landed.fetch_add(pending, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Yields three small reads, then never again.
    struct StallingReader(u8);

    impl AsyncRead for StallingReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0 == 0 {
                return Poll::Pending;
            }
            self.0 -= 1;
            buf.put_slice(&[7; 1024]);
            Poll::Ready(Ok(()))
        }
    }

    /// Copies a stalling reader into a [`DeferredWriter`] and reports what landed.
    struct DeferredBackend {
        landed: Arc<AtomicU64>,
    }

    impl TransferBackend for DeferredBackend {
        fn run(
            &self,
            _: TransferJob,
            ctx: TransferContext,
        ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
            Box::pin(async move {
                let mut writer = DeferredWriter {
                    pending: 0,
                    landed: self.landed.clone(),
                };
                pump_to_file(
                    &mut StallingReader(3),
                    &mut writer,
                    0,
                    &ctx,
                    remote_io_error,
                    local_error,
                )
                .await
                .map(|_| TransferOutcome::Completed)
            })
        }
    }

    #[tokio::test]
    async fn a_cancelled_copy_into_a_file_lands_every_byte_it_reported() {
        let dir = tempfile::tempdir().unwrap();
        let landed = Arc::new(AtomicU64::new(0));
        let queue = TransferQueue::current();
        queue.register_backend(
            TransferProtocol::Sftp,
            Arc::new(DeferredBackend {
                landed: landed.clone(),
            }),
        );
        let id = queue
            .enqueue(TransferRequest::download(
                TransferProtocol::Sftp,
                "/srv/f",
                dir.path().join("f"),
            ))
            .unwrap();
        until("bytes_done == 3072", || {
            queue.job(id).is_some_and(|j| j.bytes_done == 3 * 1024)
        })
        .await;

        assert!(queue.cancel(id));
        let job = queue.wait(id).await.unwrap();

        assert_eq!(job.state, TransferState::Cancelled);
        assert_eq!(landed.load(Ordering::SeqCst), 3 * 1024);
    }

    #[tokio::test]
    async fn a_read_failure_mid_download_fails_the_job_and_cleans_up() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/big", &pattern(1_000_000));
        h.fs.fault_reads(Fault::FailAfter(200_000));

        let job = h.download("/srv/big", "big", ConflictPolicy::Fail).await;

        assert!(failure(&job).contains("injected failure"), "{job:?}");
        assert!(!h.local("big").exists());
        assert!(!h.part("big").exists());
    }

    #[tokio::test]
    async fn a_write_failure_mid_upload_fails_the_job_and_removes_the_partial_upload() {
        let h = Harness::new();
        h.write_local("big", &pattern(1_000_000));
        h.fs.inner.add_dir("/srv");
        h.fs.fault_writes(Fault::FailAfter(200_000));

        let job = h.upload("big", "/srv/big", ConflictPolicy::Fail).await;

        assert!(failure(&job).contains("injected failure"), "{job:?}");
        assert_eq!(h.fs.inner.paths(), ["/srv"]);
    }

    #[tokio::test]
    async fn a_file_that_changed_size_during_the_transfer_is_not_marked_done() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/f", b"12345");
        h.fs.lie_about_size(9);

        let job = h.download("/srv/f", "f", ConflictPolicy::Fail).await;

        assert!(
            failure(&job).contains("changed during the transfer"),
            "{job:?}"
        );
        assert!(!h.local("f").exists());
        assert!(!h.part("f").exists());
    }

    #[tokio::test]
    async fn local_targets_with_parent_components_are_refused_before_anything_is_written() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/f", b"data");
        let sneaky = h.dir.path().join("sub").join("..").join("escaped");

        let job = h
            .finish(TransferRequest::download(
                TransferProtocol::Sftp,
                "/srv/f",
                sneaky,
            ))
            .await;

        assert!(failure(&job).contains("directory"), "{job:?}");
        assert!(!h.local("escaped").exists());
        assert!(!h.local("sub").exists());
    }

    #[tokio::test]
    async fn directories_and_missing_sources_fail_cleanly() {
        let h = Harness::new();
        h.fs.inner.add_dir("/srv/dir");
        std::fs::create_dir(h.local("localdir")).unwrap();

        let down_dir = h.download("/srv/dir", "x", ConflictPolicy::Fail).await;
        let down_missing = h.download("/srv/none", "y", ConflictPolicy::Fail).await;
        let up_dir = h.upload("localdir", "/srv/z", ConflictPolicy::Fail).await;
        let up_missing = h
            .upload("no-such-file", "/srv/w", ConflictPolicy::Fail)
            .await;
        let down_onto_dir = {
            h.fs.inner.add_file("/srv/file", b"1");
            h.download("/srv/file", "localdir", ConflictPolicy::Overwrite)
                .await
        };

        assert!(failure(&down_dir).contains("is a directory"));
        assert!(failure(&down_missing).contains("was not found"));
        assert!(failure(&up_dir).contains("not a regular file"));
        assert!(failure(&up_missing).contains("cannot read the local file"));
        assert!(failure(&down_onto_dir).contains("is a directory"));
        assert!(!h.local("x").exists() && !h.local("y").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_never_writes_through_a_local_symbolic_link() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/f", b"attacker data");
        let target = h.local("victim");
        std::fs::write(&target, b"precious").unwrap();
        std::os::unix::fs::symlink(&target, h.local("link")).unwrap();

        let job = h
            .download("/srv/f", "link", ConflictPolicy::Overwrite)
            .await;

        assert!(failure(&job).contains("symbolic link"), "{job:?}");
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
    }

    #[tokio::test]
    async fn parents_of_a_download_target_are_created() {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/f", b"data");

        let job = h
            .download("/srv/f", "deep/er/f", ConflictPolicy::Fail)
            .await;

        assert_eq!(job.state, TransferState::Completed);
        assert_eq!(h.read_local("deep/er/f"), b"data");
    }
}
