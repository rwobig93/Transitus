//! SFTP over an existing SSH connection: [`SftpSession`] (a [`russh_sftp`] 4.x client on a
//! `sftp` subsystem channel of the authenticated [`SshClient`] - no second TCP connection and no
//! credential prompt), the [`RemoteFs`] trait the browser and the transfer engine work against,
//! and the SFTP [`TransferBackend`](crate::transfer::TransferBackend) ([`FsTransferBackend`]).
//!
//! # Layers
//!
//! - [`RemoteFs`] is the file operations both the browser panel and the transfer engine need
//!   (list, stat, read, write, mkdir, remove, rename, chmod). [`SftpSession`] implements it over
//!   the wire and [`MemoryFs`] in memory, so everything above it is tested without a network.
//! - [`FsTransferBackend`] moves one file per [`TransferJob`](crate::transfer::TransferJob)
//!   through any [`RemoteFs`]: temporary file plus rename, so an interrupted or cancelled
//!   transfer never leaves a partial file under the real name.
//! - [`plan_upload`] and [`plan_download`] (with [`plan_upload_to`] and [`plan_download_to`] for a
//!   renamed target) turn a picked file or directory into the list of file jobs. Names from the
//!   server are untrusted there: see [`crate::transfer::paths`].
//!
//! Wiring a session into a queue is one call, [`SftpSession::register_transfers`].
//!
//! # Permissions
//!
//! Downloads never copy the remote permission bits (a downloaded file is not executable unless
//! the user makes it so), and uploads create files with the server's default mode. Changing a
//! remote mode is an explicit action: [`RemoteFs::set_permissions`].

mod backend;
mod memory;
pub mod mode;
mod plan;
#[cfg(test)]
mod test_support;

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, SeekFrom};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh_sftp::client::error::Error as ClientError;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, StatusCode};
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite};

use crate::BoxFuture;
use crate::client::SshClient;
use crate::error::SshError;
use crate::resources::{Resource, ResourceGuard};
use crate::transfer::paths::{display_safe, remote_file_name};
use crate::transfer::{TransferProtocol, TransferQueue};

pub use backend::FsTransferBackend;
pub use memory::MemoryFs;
pub use plan::{
    DeleteError, DeleteLimits, DeletePlan, DeleteReport, MAX_PLAN_DEPTH, MAX_PLAN_ENTRIES,
    PlanSkip, TransferPlan, plan_delete, plan_download, plan_download_to, plan_upload,
    plan_upload_to,
};

/// How long one SFTP request may take before the session gives up on it.
const REQUEST_TIMEOUT_SECS: u64 = 30;

/// Errors from SFTP operations, and from every other [`RemoteFs`] (FTP among them), so their
/// texts name no protocol. Server-supplied text in them has control characters replaced, so
/// they are safe to show.
#[derive(Debug, thiserror::Error)]
pub enum SftpError {
    #[error(transparent)]
    Ssh(#[from] SshError),
    #[error("`{0}` was not found")]
    NotFound(String),
    #[error("permission denied for `{0}`")]
    PermissionDenied(String),
    #[error("`{0}` already exists")]
    Exists(String),
    #[error("{0}")]
    Protocol(String),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("this file system does not support {0}")]
    Unsupported(&'static str),
}

impl SftpError {
    fn from_client(path: &str, err: &ClientError) -> Self {
        let shown = || display_safe(path);
        match err {
            ClientError::Status(status) => match status.status_code {
                StatusCode::NoSuchFile => Self::NotFound(shown()),
                StatusCode::PermissionDenied => Self::PermissionDenied(shown()),
                _ => Self::Protocol(format!(
                    "{} ({})",
                    display_safe(&status.error_message),
                    status.status_code
                )),
            },
            other => Self::Protocol(display_safe(&other.to_string())),
        }
    }
}

/// What a directory entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// One line of a local or remote directory listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// As the file system reports it. Untrusted for remote listings: pass it through
    /// [`crate::transfer::paths::sanitize_component`] before it names a local file and through
    /// [`display_safe`] before it is shown.
    pub name: String,
    pub kind: EntryKind,
    pub size: Option<u64>,
    /// The permission bits (`0o7777` at most); `None` when the file system has none.
    pub mode: Option<u32>,
    pub modified: Option<SystemTime>,
}

impl FileEntry {
    pub fn is_dir(&self) -> bool {
        self.kind == EntryKind::Dir
    }

    fn from_attrs(name: String, attrs: &FileAttributes) -> Self {
        let kind = match attrs.file_type() {
            FileType::Dir => EntryKind::Dir,
            FileType::File => EntryKind::File,
            FileType::Symlink => EntryKind::Symlink,
            FileType::Other => EntryKind::Other,
        };
        Self {
            name,
            kind,
            size: attrs.size,
            mode: attrs.permissions.map(|mode| mode & mode::MODE_MASK),
            modified: attrs
                .mtime
                .map(|secs| UNIX_EPOCH + Duration::from_secs(u64::from(secs))),
        }
    }
}

/// A remote file being read; any `AsyncRead` will do.
pub trait RemoteRead: AsyncRead + Send + Unpin {}
impl<T: AsyncRead + Send + Unpin> RemoteRead for T {}

/// A remote file being written. `shutdown` closes it and reports any write error the server
/// only reveals then, so a transfer must call it before treating the file as written.
pub trait RemoteWrite: AsyncWrite + Send + Unpin {}
impl<T: AsyncWrite + Send + Unpin> RemoteWrite for T {}

/// Where [`RemoteFs::open_write`] starts writing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteMode {
    /// Create the file or empty it, and write from the start.
    Truncate,
    /// Keep the content and write from this offset (used to resume).
    At(u64),
}

/// Which changes a [`RemoteFs`] can make on its server, so a browser offers only what works.
/// Listing, stat and the transfers are always there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsAbilities {
    /// [`RemoteFs::create_dir`].
    pub create_dir: bool,
    /// [`RemoteFs::rename`].
    pub rename: bool,
    /// [`RemoteFs::remove_file`] and [`RemoteFs::remove_dir`].
    pub remove: bool,
    /// [`RemoteFs::set_permissions`].
    pub set_permissions: bool,
}

impl FsAbilities {
    pub const ALL: Self = Self {
        create_dir: true,
        rename: true,
        remove: true,
        set_permissions: true,
    };

    pub const NONE: Self = Self {
        create_dir: false,
        rename: false,
        remove: false,
        set_permissions: false,
    };
}

/// How [`RemoteFs::replace`] got the new file in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replaced {
    /// One server-side rename that swapped the files; the target never went missing.
    Atomic,
    /// The target was removed and then the file renamed into its place.
    RemoveThenRename,
}

/// The file operations of a (remote) file system. Paths are POSIX paths as text; relative paths
/// are relative to the session's start directory.
pub trait RemoteFs: Send + Sync {
    /// The changes this file system can make; every one unless it says otherwise.
    fn abilities(&self) -> FsAbilities {
        FsAbilities::ALL
    }

    /// The absolute form of `path`; `"."` is the start directory (usually the home directory).
    fn canonicalize<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String, SftpError>>;

    /// The entries of a directory, without `.` and `..`, in no particular order. Symbolic links
    /// are listed as [`EntryKind::Symlink`], not followed.
    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, SftpError>>;

    /// The entry at `path` with symbolic links followed, or `None` if there is none.
    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>>;

    fn open_read<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteRead>, SftpError>>;

    fn open_write<'a>(
        &'a self,
        path: &'a str,
        mode: WriteMode,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteWrite>, SftpError>>;

    fn create_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>>;

    /// Removes the file or symbolic link at `path` (a link is removed, not what it points to).
    fn remove_file<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>>;

    /// `rmdir`: removes the empty directory at `path`. Fails for a directory with entries and
    /// for anything that is not a directory.
    fn remove_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>>;

    /// Renames `from` to `to`. Like SFTP v3 this fails when `to` exists.
    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), SftpError>>;

    /// Renames the file `from` to `to`, replacing the file already there. The default removes
    /// `to` first, so a failure in between loses it; file systems with an atomic replace override
    /// this and report [`Replaced::Atomic`].
    fn replace<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<Replaced, SftpError>> {
        Box::pin(async move {
            self.remove_file(to).await?;
            self.rename(from, to).await?;
            Ok(Replaced::RemoveThenRename)
        })
    }

    /// `chmod`: sets the permission bits (only `0o7777` of `bits` is used).
    fn set_permissions<'a>(
        &'a self,
        path: &'a str,
        bits: u32,
    ) -> BoxFuture<'a, Result<(), SftpError>>;
}

/// An SFTP session on its own channel of an authenticated SSH connection.
///
/// Dropping it (or [`close`](Self::close)) ends the SFTP channel; the SSH connection stays. The
/// channel counts as a [`Resource::Channel`] on the connection's probe until then.
pub struct SftpSession {
    inner: russh_sftp::client::SftpSession,
    _guard: ResourceGuard,
}

impl fmt::Debug for SftpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpSession").finish_non_exhaustive()
    }
}

impl SftpSession {
    /// Opens the `sftp` subsystem on a new channel of `client`, which must be authenticated.
    pub async fn open(client: &SshClient) -> Result<Self, SftpError> {
        if client.authenticated().is_none() {
            return Err(SshError::NotAuthenticated.into());
        }
        let timeout = client.config().channel_request_timeout;
        let mut channel = client
            .handle()
            .channel_open_session()
            .await
            .map_err(SshError::Protocol)?;
        let guard = client.config().probe.track(Resource::Channel);
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(SshError::Protocol)?;
        crate::pty::wait_reply(&mut channel, "sftp", timeout, &mut VecDeque::new()).await?;

        let config = russh_sftp::client::Config {
            request_timeout_secs: REQUEST_TIMEOUT_SECS,
            ..russh_sftp::client::Config::default()
        };
        let start = russh_sftp::client::SftpSession::new_with_config(channel.into_stream(), config);
        let inner = tokio::time::timeout(timeout, start)
            .await
            .map_err(|_| SshError::ChannelRequestTimeout("sftp"))?
            .map_err(|err| SftpError::from_client("", &err))?;
        Ok(Self {
            inner,
            _guard: guard,
        })
    }

    /// Ends the SFTP channel.
    pub async fn close(&self) -> Result<(), SftpError> {
        self.inner
            .close()
            .await
            .map_err(|err| SftpError::from_client("", &err))
    }

    /// Makes `queue` run its [`TransferProtocol::Sftp`] jobs over this session. Registering
    /// again (for example after a reconnect) replaces the session; jobs already running keep
    /// using the old one.
    pub fn register_transfers(self: &Arc<Self>, queue: &TransferQueue) {
        let fs: Arc<dyn RemoteFs> = self.clone();
        queue.register_backend(TransferProtocol::Sftp, Arc::new(FsTransferBackend::new(fs)));
    }
}

impl RemoteFs for SftpSession {
    fn canonicalize<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String, SftpError>> {
        Box::pin(async move {
            self.inner
                .canonicalize(path)
                .await
                .map_err(|err| SftpError::from_client(path, &err))
        })
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, SftpError>> {
        Box::pin(async move {
            let dir = self
                .inner
                .read_dir(path)
                .await
                .map_err(|err| SftpError::from_client(path, &err))?;
            Ok(dir
                .map(|entry| FileEntry::from_attrs(entry.file_name(), &entry.metadata()))
                .collect())
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>> {
        Box::pin(async move {
            match self.inner.metadata(path).await {
                Ok(attrs) => {
                    let name = remote_file_name(path).unwrap_or("/").to_owned();
                    Ok(Some(FileEntry::from_attrs(name, &attrs)))
                }
                Err(ClientError::Status(status))
                    if status.status_code == StatusCode::NoSuchFile =>
                {
                    Ok(None)
                }
                Err(err) => Err(SftpError::from_client(path, &err)),
            }
        })
    }

    fn open_read<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteRead>, SftpError>> {
        Box::pin(async move {
            let mut file = self
                .inner
                .open(path)
                .await
                .map_err(|err| SftpError::from_client(path, &err))?;
            if offset > 0 {
                file.seek(SeekFrom::Start(offset)).await?;
            }
            Ok(Box::new(file) as Box<dyn RemoteRead>)
        })
    }

    fn open_write<'a>(
        &'a self,
        path: &'a str,
        mode: WriteMode,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteWrite>, SftpError>> {
        Box::pin(async move {
            // No attributes: the server's default mode applies, never the local one.
            let (flags, offset) = match mode {
                WriteMode::Truncate => (
                    OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                    0,
                ),
                WriteMode::At(offset) => (OpenFlags::CREATE | OpenFlags::WRITE, offset),
            };
            let mut file = self
                .inner
                .open_with_flags(path, flags)
                .await
                .map_err(|err| SftpError::from_client(path, &err))?;
            if offset > 0 {
                file.seek(SeekFrom::Start(offset)).await?;
            }
            Ok(Box::new(file) as Box<dyn RemoteWrite>)
        })
    }

    fn create_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.inner
                .create_dir(path)
                .await
                .map_err(|err| SftpError::from_client(path, &err))
        })
    }

    fn remove_file<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.inner
                .remove_file(path)
                .await
                .map_err(|err| SftpError::from_client(path, &err))
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.inner
                .remove_dir(path)
                .await
                .map_err(|err| SftpError::from_client(path, &err))
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.inner
                .rename(from, to)
                .await
                .map_err(|err| SftpError::from_client(from, &err))
        })
    }

    fn replace<'a>(
        &'a self,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<Replaced, SftpError>> {
        Box::pin(async move {
            // `Ok(false)` means the server lacks `posix-rename@openssh.com`.
            if self
                .inner
                .posix_rename(from, to)
                .await
                .map_err(|err| SftpError::from_client(from, &err))?
            {
                return Ok(Replaced::Atomic);
            }
            self.remove_file(to).await?;
            self.rename(from, to).await?;
            Ok(Replaced::RemoveThenRename)
        })
    }

    fn set_permissions<'a>(
        &'a self,
        path: &'a str,
        bits: u32,
    ) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let attrs = FileAttributes {
                permissions: Some(bits & mode::MODE_MASK),
                ..FileAttributes::empty()
            };
            self.inner
                .set_metadata(path, attrs)
                .await
                .map_err(|err| SftpError::from_client(path, &err))
        })
    }
}
