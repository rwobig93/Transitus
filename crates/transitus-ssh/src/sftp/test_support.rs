//! Test doubles for the unit tests of this module: a [`MemoryFs`] that can list extra hostile
//! entries, lie about sizes, and stall or fail reads and writes part-way.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{FileEntry, MemoryFs, RemoteFs, RemoteRead, RemoteWrite, SftpError, WriteMode};
use crate::BoxFuture;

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
        self.inner.canonicalize(path)
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<FileEntry>, SftpError>> {
        Box::pin(async move {
            let mut entries = self.inner.list(path).await?;
            entries.extend(self.knobs().extra_entries.clone());
            Ok(entries)
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Option<FileEntry>, SftpError>> {
        Box::pin(async move {
            let mut entry = self.inner.stat(path).await?;
            if let (Some(entry), Some(size)) = (&mut entry, self.knobs().size_override)
                && entry.kind == super::EntryKind::File
            {
                entry.size = Some(size);
            }
            Ok(entry)
        })
    }

    fn open_read<'a>(
        &'a self,
        path: &'a str,
        offset: u64,
    ) -> BoxFuture<'a, Result<Box<dyn RemoteRead>, SftpError>> {
        Box::pin(async move {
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
        self.inner.remove_file(path)
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), SftpError>> {
        self.inner.rename(from, to)
    }

    fn set_permissions<'a>(
        &'a self,
        path: &'a str,
        mode: u32,
    ) -> BoxFuture<'a, Result<(), SftpError>> {
        self.inner.set_permissions(path, mode)
    }
}
