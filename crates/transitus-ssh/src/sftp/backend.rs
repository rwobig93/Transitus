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
//! The one step that can lose the old file is replacing it on a server without an atomic
//! rename. When that step fails the job ends with [`TransferError::Stranded`]: the temporary
//! file is the whole new file, stays, and is named in the error. Trying again puts it in place
//! before anything else is written.
//!
//! The destination is looked at before the transfer and again before the rename, so a file that
//! appears meanwhile is not replaced unless
//! [`may_replace`](crate::transfer::TransferOptions::may_replace) says so.
//!
//! A new file gets the default mode of where it is created: nothing is created executable. A
//! file that replaces another one keeps that file's mode, and its temporary file is private
//! (`0600`) until then:
//!
//! - an upload also tries to keep the owner, or else the group alone. When the server refuses
//!   the owner the set-ID bits go, and a changed group gets no more than everyone else;
//! - when the server refuses the mode, the upload fails unless the new file is no more open than
//!   the old one;
//! - a server that does not tell the mode of the old file gives the new one its default, and the
//!   job says so;
//! - a download does it on Unix; on Windows the folder's access list applies as always.
//!
//! Progress counts bytes handed to the file system. Over SFTP an upload keeps up to 16 write
//! requests of 32 KiB in flight, so its reported progress can lead what the server has
//! acknowledged by up to 512 KiB; the job only becomes `Completed` after every write is
//! acknowledged (closing the file) and the file is in place under its real name.

use std::io;
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

use super::{EntryKind, FileEntry, RemoteFs, RemoteWrite, SftpError, WriteMode};
use crate::BoxFuture;
use crate::transfer::paths::{self, display_safe, format_size};
use crate::transfer::place::{self, Placed, Placement};
use crate::transfer::{
    ConflictPolicy, TransferBackend, TransferContext, TransferDirection, TransferError,
    TransferJob, TransferOutcome, complete_upload_at, complete_upload_gone,
};

/// Bytes moved per read/write step; progress is reported and cancellation checked between steps.
const CHUNK: usize = 128 * 1024;

/// How much of the end of a partial file a resume compares with the source before appending.
const RESUME_CHECK: u64 = 64 * 1024;

/// The note a job carries when a resume found its source changed and started over.
const RESTART_NOTE: &str = "source changed, transfer restarted";

/// The mode of a temporary file that is going to replace a file.
const PRIVATE_MODE: u32 = 0o600;

const NOT_PRIVATE_NOTE: &str = "The temporary file could not be made private";
const MODE_NOTE: &str = "Permissions could not be set";
const UNKNOWN_MODE_NOTE: &str =
    "The permissions of the old file are unknown; the new one has the server's default";
const OWNER_NOTE: &str =
    "The file now belongs to your account; its owner or group could not be kept";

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
                TransferDirection::Upload => self.upload(job, &ctx).await,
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

/// The error for a failed replacement whose new file is whole at `part`.
fn stranded(err: SftpError, part: &str) -> TransferError {
    let err = TransferError::from(err);
    TransferError::Stranded(format!("{err}; {}", complete_upload_at(part)))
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
                // While its own temporary file waits, this download has not been put in place.
                ConflictPolicy::Resume
                    if total == Some(len)
                        && matches!(local_kind(&job.local_part()).await?, Local::Missing) =>
                {
                    return Ok(TransferOutcome::Skipped);
                }
                ConflictPolicy::Resume if job.options.may_replace() => {}
                ConflictPolicy::Resume => return Err(TransferError::Exists(shown(dest))),
            },
        }
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|err| TransferError::local("cannot create the local folder", &err))?;
        }

        let part = job.local_part();
        let result = self
            .download_into(job, ctx, &part, total, source.size)
            .await;
        let result = match result {
            Ok(()) => {
                let placement = Placement {
                    part: &part,
                    dest,
                    options: &job.options,
                };
                placement.commit().await
            }
            Err(err) => Err(err),
        };
        match result {
            Ok(Placed::InPlace) => Ok(TransferOutcome::Completed),
            Ok(Placed::LeftAlone) => Ok(TransferOutcome::Skipped),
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
        source_size: Option<u64>,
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
            place::make_private(part, &job.local_path)
                .await
                .map_err(|err| local_error(&err))?;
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
            place::create_part(part, &job.local_path)
                .await
                .map_err(|err| local_error(&err))?
        };
        ctx.progress.set_done(offset);

        let mut reader = self.fs.open_read(&job.remote_path, offset).await?;
        // A file that grows is copied up to the size it had at the start. One with no size, or
        // said to be empty, is only cut at what the job may fetch.
        let end = total.filter(|&total| total > 0).or(job.options.max_bytes);
        let mut bounded =
            (&mut reader).take(end.map_or(u64::MAX, |end| end.saturating_sub(offset)));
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
        // A total that `max_bytes` cut is not where the source ended.
        if let Some(size) = source_size
            && size > 0
            && total == Some(size)
        {
            note_growth(&mut reader, size, ctx, remote_io_error).await?;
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
        mut job: TransferJob,
        ctx: &TransferContext,
    ) -> Result<TransferOutcome, TransferError> {
        paths::check_local_target(&job.local_path)?;
        let rescued = job.part_is_only_copy;
        if rescued {
            self.rescue(&job, ctx).await?;
            job.part_is_only_copy = false;
        }
        let job = &job;
        let source = job.local_path.as_path();
        let dest = job.remote_path.as_str();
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

        let conflict = job.options.conflict;
        let existing = self.at_destination(job).await?;
        if let Some(existing) = &existing {
            if conflict == ConflictPolicy::Skip {
                return Ok(TransferOutcome::Skipped);
            }
            if conflict == ConflictPolicy::Resume && existing.size == Some(total) {
                if rescued {
                    if self.upload_tail_matches(job, ctx, dest, total).await? {
                        return Ok(TransferOutcome::Completed);
                    }
                } else if self.fs.stat(&job.remote_part()).await?.is_none() {
                    // While its own temporary file waits, this upload has not been put in place.
                    return Ok(TransferOutcome::Skipped);
                }
            }
            if !job.options.may_replace() {
                return Err(TransferError::Exists(display_safe(dest)));
            }
        }

        let private = match &existing {
            Some(existing) => self.known_mode(dest, existing).await?.is_some(),
            None => false,
        };
        let part = job.remote_part();
        let result = match self.upload_into(job, ctx, &part, total, private).await {
            Ok(()) => self.place_upload(job, ctx, &part).await,
            Err(err) => Err(err),
        };
        if let Err(err) = &result
            && !job.options.keeps_partial_after(err)
        {
            let _ = self.fs.remove_file(&part).await;
        }
        result
    }

    /// What has the destination's name on the server, which must not be a folder.
    async fn at_destination(&self, job: &TransferJob) -> Result<Option<FileEntry>, TransferError> {
        let existing = self.fs.stat(&job.remote_path).await?;
        if existing.as_ref().is_some_and(|e| e.kind == EntryKind::Dir) {
            return Err(TransferError::Remote(format!(
                "`{}` is a directory",
                display_safe(&job.remote_path)
            )));
        }
        Ok(existing)
    }

    /// The permission bits of the file at `path`, for which `stat` gave `entry`.
    async fn known_mode(&self, path: &str, entry: &FileEntry) -> Result<Option<u32>, SftpError> {
        if entry.kind != EntryKind::File {
            return Ok(None);
        }
        match entry.mode {
            Some(mode) => Ok(Some(mode)),
            None => self.fs.listed_mode(path).await,
        }
    }

    /// Gives the complete upload at `part` the mode and, if the server lets it, the owner of
    /// `old`, the file at the destination it is about to replace. Fails, with the upload
    /// removed unless it may be the only whole copy, when it would be more open than `old`.
    async fn take_over(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
        part: &str,
        old: &FileEntry,
    ) -> Result<(), TransferError> {
        let dest = job.remote_path.as_str();
        let Some(mut mode) = self.known_mode(dest, old).await? else {
            ctx.progress.set_note(UNKNOWN_MODE_NOTE);
            return Ok(());
        };
        if let (Some(theirs), Some(ours)) = (self.fs.owner(dest).await?, self.fs.owner(part).await?)
            && theirs != ours
            && self.fs.set_owner(part, theirs).await.is_err()
        {
            // An account can give a file to a group it is in, but not to another user.
            let same_group = theirs.1 == ours.1
                || (theirs.0 != ours.0
                    && self.fs.set_owner(part, (ours.0, theirs.1)).await.is_ok());
            mode = without_owner(mode, same_group);
            ctx.progress.set_note(OWNER_NOTE);
        }
        let Err(refused) = self.fs.set_permissions(part, mode).await else {
            return Ok(());
        };
        let has = match self.fs.stat(part).await? {
            Some(entry) => self.known_mode(part, &entry).await?,
            None => None,
        };
        if has.is_some_and(|has| has & !mode == 0) {
            if has != Some(mode) {
                ctx.progress.set_note(MODE_NOTE);
            }
            return Ok(());
        }
        if !job.part_is_only_copy {
            let _ = self.fs.remove_file(part).await;
        }
        Err(TransferError::Remote(format!(
            "the server does not allow setting permissions ({refused}), so replacing this file \
             would expose it; delete it on the server first"
        )))
    }

    /// After an attempt that ended [`TransferError::Stranded`]: gives the whole file of that
    /// attempt its real name, so the server holds a whole file under it before this attempt
    /// writes anything. Until the file is seen there, its temporary name stays untouched and
    /// protected.
    async fn rescue(&self, job: &TransferJob, ctx: &TransferContext) -> Result<(), TransferError> {
        let dest = job.remote_path.as_str();
        let part = job.remote_part();
        let kept = |err: TransferError| match err {
            TransferError::Stranded(_) => err,
            err => TransferError::Stranded(format!("{err}; {}", complete_upload_at(&part))),
        };
        let found = async {
            let whole = self.fs.stat(&part).await?;
            if whole.is_some() {
                match self.at_destination(job).await? {
                    None => self.fs.rename(&part, dest).await?,
                    Some(_) if !job.options.may_replace() => {
                        return Err(TransferError::Exists(display_safe(dest)));
                    }
                    old => self.replace_with(job, ctx, &part, old.as_ref()).await?,
                }
            }
            Ok((whole, self.fs.stat(dest).await?))
        };
        let (whole, there) = found.await.map_err(kept)?;
        // Without the temporary file the last attempt may have worked although its answer was
        // lost: then the destination has the size of the upload.
        let in_place = there.is_some_and(|there| match &whole {
            Some(whole) => there.size == whole.size,
            None => there.size.is_some() && there.size == job.bytes_total,
        });
        if in_place {
            ctx.progress.release_only_copy();
            return Ok(());
        }
        Err(complete_upload_gone(job))
    }

    /// Puts the complete upload at `part` over `old`, or over what took the name since.
    async fn replace_with(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
        part: &str,
        old: Option<&FileEntry>,
    ) -> Result<(), TransferError> {
        // SFTP v3 renames do not replace, so without an atomic replace the old file goes
        // first; from then on `part` can be the only whole copy.
        if let Some(old) = old {
            self.take_over(job, ctx, part, old).await?;
        }
        let dest = job.remote_path.as_str();
        let Err(err) = self.fs.replace(part, dest).await else {
            return Ok(());
        };
        // With the old file gone, `part` keeps the mode that goes with the real name.
        if old.is_some() && matches!(self.fs.stat(dest).await, Ok(Some(_))) {
            let _ = self.fs.set_permissions(part, PRIVATE_MODE).await;
        }
        Err(stranded(err, part))
    }

    /// Gives the complete upload at `part` its real name. The destination is looked at again:
    /// something may have taken the name while the bytes moved, and some servers replace on a
    /// plain rename.
    async fn place_upload(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
        part: &str,
    ) -> Result<TransferOutcome, TransferError> {
        let dest = job.remote_path.as_str();
        let old = self.at_destination(job).await?;
        if old.is_none() {
            match self.fs.rename(part, dest).await {
                Ok(()) => return Ok(TransferOutcome::Completed),
                Err(SftpError::Exists(_)) => {}
                Err(err) => {
                    let err = TransferError::from(err);
                    if !job.options.keeps_partial_after(&err) {
                        return Err(err);
                    }
                    return Err(TransferError::Other(format!(
                        "{err}; {}",
                        complete_upload_at(part)
                    )));
                }
            }
        }
        if job.options.may_replace() {
            self.replace_with(job, ctx, part, old.as_ref()).await?;
            return Ok(TransferOutcome::Completed);
        }
        if job.options.conflict == ConflictPolicy::Skip {
            let _ = self.fs.remove_file(part).await;
            return Ok(TransferOutcome::Skipped);
        }
        Err(TransferError::Exists(display_safe(dest)))
    }

    /// Writes the local file to the remote `part`, which only the user can read when `private`.
    async fn upload_into(
        &self,
        job: &TransferJob,
        ctx: &TransferContext,
        part: &str,
        total: u64,
        private: bool,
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
            // It was not private when nothing had the real name as it was created.
            if private && self.fs.set_permissions(part, PRIVATE_MODE).await.is_err() {
                ctx.progress.set_note(NOT_PRIVATE_NOTE);
            }
            WriteMode::At(offset)
        } else {
            // Looked for first: an FTP server answers the removal of a missing file with the
            // same general error as a refused one.
            if self.fs.stat(part).await?.is_some() {
                self.fs.remove_file(part).await?;
            }
            WriteMode::CreateNew {
                mode: private.then_some(PRIVATE_MODE),
            }
        };
        ctx.progress.set_done(offset);

        let mut writer = match self.fs.open_write(part, mode).await {
            Err(SftpError::Unsupported(_)) if private && offset == 0 => {
                ctx.progress.set_note(NOT_PRIVATE_NOTE);
                self.fs.open_write(part, WriteMode::At(0)).await?
            }
            opened => opened?,
        };
        // As for a download, a file said to be empty is not cut.
        let end = if total > 0 { total } else { u64::MAX };
        let mut bounded = (&mut file).take(end.saturating_sub(offset));
        let moved = pump(
            &mut bounded,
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
        if total > 0 {
            note_growth(&mut file, total, ctx, local_read_error).await?;
        }
        finish_writer(&mut writer, ctx).await
    }
}

/// `mode` for a file that could not get the owner it goes with: no set-ID bits, and for another
/// group no more than for everyone else.
fn without_owner(mode: u32, same_group: bool) -> u32 {
    let mode = mode & !0o6000;
    if same_group {
        mode
    } else {
        mode & (!0o070 | ((mode & 0o007) << 3))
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

/// Notes on the job that `reader`, read up to the `size` its file had at the start, has more.
async fn note_growth<R>(
    reader: &mut R,
    size: u64,
    ctx: &TransferContext,
    read_error: fn(&io::Error) -> TransferError,
) -> Result<(), TransferError>
where
    R: AsyncRead + Unpin + ?Sized,
{
    if !read_range(reader, 1, ctx, read_error).await?.is_empty() {
        ctx.progress.set_note(&format!(
            "The file grew during the transfer; the first {} were copied",
            format_size(size)
        ));
    }
    Ok(())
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
