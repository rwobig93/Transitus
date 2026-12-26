//! The SFTP transfer backend: runs one file per job through a [`RemoteFs`].
//!
//! Every transfer writes to a temporary sibling of its own (`name.<tag>.transitus-part`, see
//! [`TransferJob::part_tag`]) and renames it over the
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

        let part = job.local_part();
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

        let part = job.remote_part();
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
            // Looked for first: an FTP server answers the removal of a missing file with the
            // same general error as a refused one.
            if self.fs.stat(part).await?.is_some() {
                self.fs.remove_file(part).await?;
            }
            WriteMode::CreateNew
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

        // SFTP v3 renames do not replace, so without an atomic replace the old file goes first;
        // the new one is complete and safe under the temporary name by then.
        let moved = if replace {
            self.fs.replace(part, &job.remote_path).await.map(drop)
        } else {
            self.fs.rename(part, &job.remote_path).await
        };
        moved.map_err(|err| {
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
mod tests;
