//! Test doubles for the unit tests of this module: a [`MemoryFs`] that can list extra hostile
//! entries, lie about sizes, and stall or fail reads and writes part-way.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{FileEntry, MemoryFs, RemoteFs, RemoteRead, RemoteWrite, SftpError, WriteMode};
use crate::BoxFuture;
use crate::transfer::CancelToken;

/// What happens to the byte stream of a read or write once `n` bytes went through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fault {
    #[default]
    None,
    /// No further progress: the operation stays pending forever.
    StallAfter(u64),
    /// The operation fails with an I/O error.
    FailAfter(u64),
}

#[derive(Default)]
struct Knobs {
    extra_entries: Vec<FileEntry>,
    read: Fault,
    write: Fault,
    size_override: Option<u64>,
    /// Every opened write path, in order.
    written: Vec<String>,
    /// What `canonicalize(".")` answers instead of the root.
    home: Option<String>,
    /// Paths whose removal (file or directory) fails.
    undeletable: Vec<String>,
    cancel_on_list: Option<CancelAfter>,
    cancel_on_remove: Option<CancelAfter>,
    /// What `canonicalize` answers for a path instead of the path itself.
    real_paths: Vec<(String, String)>,
    /// Runs once, as the next read or write is opened.
    on_open: Option<Box<dyn FnOnce() + Send>>,
    /// Paths `stat` fails for.
    unlookable: Vec<String>,
    /// Folders `list` fails for.
    unlistable: Vec<String>,
    /// Paths nothing can be renamed to.
    unnameable: Vec<String>,
    rename_replaces: bool,
    /// The mode a file is given when it is created with one, instead of the asked one.
    created_as: Option<u32>,
    refuse_permissions: bool,
    /// The owner of every path that is not in `owners`; `None` tells no owners at all.
    owner: Option<(u32, u32)>,
    owners: Vec<(String, (u32, u32))>,
    /// The users and the groups a file can be given to; `None` for all.
    owners_allowed: Option<(Vec<u32>, Vec<u32>)>,
}

/// Cancels a token once the call it watches has been made `left` times.
struct CancelAfter {
    token: CancelToken,
    left: usize,
}

impl CancelAfter {
    fn tick(slot: &mut Option<Self>) {
        if let Some(watch) = slot {
            watch.left = watch.left.saturating_sub(1);
            if watch.left == 0 {
                watch.token.cancel();
            }
        }
    }
}

#[derive(Clone)]
pub struct TestFs {
    pub inner: MemoryFs,
    knobs: Arc<Mutex<Knobs>>,
}

impl TestFs {
    pub fn new() -> Self {
        Self {
            inner: MemoryFs::new(),
            knobs: Arc::default(),
        }
    }

    fn knobs(&self) -> std::sync::MutexGuard<'_, Knobs> {
        self.knobs.lock().unwrap()
    }

    pub fn list_also(&self, entries: impl IntoIterator<Item = FileEntry>) {
        self.knobs().extra_entries.extend(entries);
    }

    pub fn fault_reads(&self, fault: Fault) {
        self.knobs().read = fault;
    }

    pub fn fault_writes(&self, fault: Fault) {
        self.knobs().write = fault;
    }

    /// Makes `stat` report this size for files.
    pub fn lie_about_size(&self, size: u64) {
        self.knobs().size_override = Some(size);
    }

    pub fn written_paths(&self) -> Vec<String> {
        self.knobs().written.clone()
    }

    /// Makes the start directory `home` instead of the root.
    pub fn set_home(&self, home: &str) {
        self.knobs().home = Some(home.to_owned());
    }

    /// Runs `hook` as the next read or write is opened, like something else that happens while
    /// a transfer runs.
    pub fn on_open(&self, hook: impl FnOnce() + Send + 'static) {
        self.knobs().on_open = Some(Box::new(hook));
    }

    fn opened(&self) {
        let hook = self.knobs().on_open.take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Makes renaming something to `path` fail (or work again).
    pub fn refuse_renaming_to(&self, path: &str, refuse: bool) {
        let mut knobs = self.knobs();
        knobs.unnameable.retain(|known| known != path);
        if refuse {
            knobs.unnameable.push(path.to_owned());
        }
    }

    /// Makes looking at `path` fail, like a server that is busy (or work again).
    pub fn refuse_looking_at(&self, path: &str, refuse: bool) {
        let mut knobs = self.knobs();
        knobs.unlookable.retain(|known| known != path);
        if refuse {
            knobs.unlookable.push(path.to_owned());
        }
    }

    /// Makes listing the folder `path` fail, like one the user cannot read.
    pub fn refuse_listing(&self, path: &str) {
        self.knobs().unlistable.push(path.to_owned());
    }

    /// Makes a plain rename replace its target, as some servers do.
    pub fn rename_replaces(&self) {
        self.knobs().rename_replaces = true;
    }

    /// Makes every change of permissions fail; files get `created_as` whatever they are created
    /// with.
    pub fn refuse_permissions(&self, created_as: u32) {
        let mut knobs = self.knobs();
        knobs.refuse_permissions = true;
        knobs.created_as = Some(created_as);
    }

    /// Makes `path` belong to `owner` and everything else to `ours`. A file can be given to
    /// anyone when `allow` is `None`, else to these users and groups only.
    pub fn set_owners(
        &self,
        ours: (u32, u32),
        path: &str,
        owner: (u32, u32),
        allow: Option<(&[u32], &[u32])>,
    ) {
        let mut knobs = self.knobs();
        knobs.owner = Some(ours);
        knobs.owners = vec![(path.to_owned(), owner)];
        knobs.owners_allowed = allow.map(|(users, groups)| (users.to_vec(), groups.to_vec()));
    }

    /// The user and group `path` was given to.
    pub fn owner_of(&self, path: &str) -> Option<(u32, u32)> {
        let knobs = self.knobs();
        let known = knobs.owners.iter().rev().find(|(known, _)| known == path);
        known.map(|(_, owner)| *owner)
    }

    /// Makes removing `path` fail, like a server that refuses (or work again).
    pub fn refuse_removing(&self, path: &str, refuse: bool) {
        let mut knobs = self.knobs();
        knobs.undeletable.retain(|known| known != path);
        if refuse {
            knobs.undeletable.push(path.to_owned());
        }
    }

    /// Cancels `token` as the `calls`th listing is made, like a user pressing Cancel mid-walk.
    pub fn cancel_after_lists(&self, token: &CancelToken, calls: usize) {
        self.knobs().cancel_on_list = Some(CancelAfter {
            token: token.clone(),
            left: calls,
        });
    }

    /// Cancels `token` as the `calls`th removal (file or folder) is made.
    pub fn cancel_after_removals(&self, token: &CancelToken, calls: usize) {
        self.knobs().cancel_on_remove = Some(CancelAfter {
            token: token.clone(),
            left: calls,
        });
    }

    /// Makes `canonicalize(path)` answer `real`, like a path that now runs through a link.
    pub fn resolve_to(&self, path: &str, real: &str) {
        self.knobs()
            .real_paths
            .push((path.to_owned(), real.to_owned()));
    }

    fn check_removable(&self, path: &str) -> Result<(), SftpError> {
        CancelAfter::tick(&mut self.knobs().cancel_on_remove);
        if self.knobs().undeletable.iter().any(|p| p == path) {
            Err(SftpError::PermissionDenied(path.to_owned()))
        } else {
            Ok(())
        }
    }
}

struct FaultStream<T> {
    inner: T,
    fault: Fault,
    moved: u64,
}

impl<T> FaultStream<T> {
    /// `Some(poll)` when the fault applies now.
    fn gate<R>(&self) -> Option<Poll<io::Result<R>>> {
        match self.fault {
            Fault::StallAfter(n) if self.moved >= n => Some(Poll::Pending),
            Fault::FailAfter(n) if self.moved >= n => {
                Some(Poll::Ready(Err(io::Error::other("injected failure"))))
            }
            _ => None,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for FaultStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(poll) = this.gate() {
            return poll;
        }
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        this.moved += (buf.filled().len() - before) as u64;
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for FaultStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(poll) = this.gate() {
            return poll;
        }
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            this.moved += *n as u64;
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl RemoteFs for TestFs {
    fn canonicalize<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String, SftpError>> {
        if path == "."
            && let Some(home) = self.knobs().home.clone()
        {
            return Box::pin(async move { Ok(home) });
        }
        let real = (self.knobs().real_paths.iter())
            .find(|(from, _)| from == path)
            .map(|(_, real)| real.clone());
        match real {
            Some(real) => Box::pin(async move { Ok(real) }),
            None => self.inner.canonicalize(path),
        }
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, SftpError>> {
        Box::pin(async move {
            CancelAfter::tick(&mut self.knobs().cancel_on_list);
            if self.knobs().unlistable.iter().any(|known| known == path) {
                return Err(SftpError::PermissionDenied(path.to_owned()));
            }
            let mut entries = self.inner.list(path).await?;
            entries.extend(self.knobs().extra_entries.clone());
            Ok(entries)
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>> {
        Box::pin(async move {
            if self.knobs().unlookable.iter().any(|known| known == path) {
                return Err(SftpError::Protocol("busy".to_owned()));
            }
            let mut entry = self.inner.stat(path).await?;
            if let (Some(entry), Some(size)) = (&mut entry, self.knobs().size_override)
                && entry.kind == super::EntryKind::File
            {
                entry.size = Some(size);
            }
            Ok(entry)
        })
    }

    // Asked of the tree itself, like a server that looks up one entry.
    fn lstat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>> {
        self.inner.lstat(path)
    }

    fn open_read<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteRead>, SftpError>> {
        Box::pin(async move {
            self.opened();
            let inner = self.inner.open_read(path, offset).await?;
            let fault = self.knobs().read;
            Ok(Box::new(FaultStream {
                inner,
                fault,
                moved: 0,
            }) as Box<dyn RemoteRead>)
        })
    }

    fn open_write<'a>(
        &'a self,
        path: &'a str,
        mode: WriteMode,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteWrite>, SftpError>> {
        Box::pin(async move {
            self.opened();
            let created_as = self.knobs().created_as;
            let mode = match mode {
                WriteMode::CreateNew { mode: Some(_) } if created_as.is_some() => {
                    WriteMode::CreateNew { mode: created_as }
                }
                mode => mode,
            };
            let inner = self.inner.open_write(path, mode).await?;
            let fault = {
                let mut knobs = self.knobs();
                knobs.written.push(path.to_owned());
                knobs.write
            };
            Ok(Box::new(FaultStream {
                inner,
                fault,
                moved: 0,
            }) as Box<dyn RemoteWrite>)
        })
    }

    fn create_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        self.inner.create_dir(path)
    }

    fn remove_file<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.check_removable(path)?;
            self.inner.remove_file(path).await
        })
    }

    fn remove_dir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            self.check_removable(path)?;
            self.inner.remove_dir(path).await
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let (refused, replaces) = {
                let knobs = self.knobs();
                (
                    knobs.unnameable.iter().any(|path| path == to),
                    knobs.rename_replaces,
                )
            };
            if refused {
                Err(SftpError::PermissionDenied(to.to_owned()))
            } else if replaces {
                self.inner.replace(from, to).await.map(drop)
            } else {
                self.inner.rename(from, to).await
            }
        })
    }

    fn set_permissions<'a>(
        &'a self,
        path: &'a str,
        mode: u32,
    ) -> BoxFuture<'a, Result<(), SftpError>> {
        if self.knobs().refuse_permissions {
            return Box::pin(async move { Err(SftpError::PermissionDenied(path.to_owned())) });
        }
        self.inner.set_permissions(path, mode)
    }

    fn owner<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<(u32, u32)>, SftpError>> {
        Box::pin(async move {
            let knobs = self.knobs();
            let known = knobs.owners.iter().find(|(known, _)| known == path);
            Ok(known.map(|(_, owner)| *owner).or(knobs.owner))
        })
    }

    fn set_owner<'a>(
        &'a self,
        path: &'a str,
        owner: (u32, u32),
    ) -> BoxFuture<'a, Result<(), SftpError>> {
        Box::pin(async move {
            let mut knobs = self.knobs();
            if let Some((users, groups)) = &knobs.owners_allowed
                && !(users.contains(&owner.0) && groups.contains(&owner.1))
            {
                return Err(SftpError::PermissionDenied(path.to_owned()));
            }
            knobs.owners.push((path.to_owned(), owner));
            Ok(())
        })
    }
}
