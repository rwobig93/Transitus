//! A file transfer's data connection as the `AsyncRead` / `AsyncWrite` the transfer backend
//! pumps: the end of the data (EOF when reading, `shutdown` when writing) also reads the
//! server's final reply, so a transfer the server reports as failed (`426` after a dropped data
//! connection) is an error, not a short file. A data connection that makes no progress for the
//! session's timeout fails, so a stalled server cannot hold a transfer forever.
//!
//! The control connection travels with the stream and goes back to the pool once that reply
//! was read; a stream dropped before (a cancel) closes the connection instead.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, Sleep};
use transitus_ssh::BoxFuture;

use crate::control::Stream;
use crate::fs::Lease;

/// The data connection of a transfer, its control connection and the stall deadline.
struct Open {
    data: Stream,
    lease: Lease,
    stall: Pin<Box<Sleep>>,
    timeout: Duration,
}

impl Open {
    fn new(data: Stream, mut lease: Lease) -> Box<Self> {
        let timeout = lease.client().timeout();
        Box::new(Self {
            data,
            lease,
            stall: Box::pin(tokio::time::sleep(timeout)),
            timeout,
        })
    }

    /// Passes `poll` on, failing it once the data connection made no progress for `timeout`.
    fn guard<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            self.stall.as_mut().reset(Instant::now() + self.timeout);
            return poll;
        }
        ready!(self.stall.as_mut().poll(cx));
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the data connection stalled",
        )))
    }
}

enum State {
    Streaming(Box<Open>),
    Finishing(BoxFuture<'static, io::Result<()>>),
    Done,
}

/// Reads the reply that ends the transfer, then drops the data connection. Closing it earlier
/// with unread bytes in it (TLS 1.3 session tickets after an upload) would reset the connection
/// and could discard upload bytes the server has not read yet. A download has read everything
/// by its end, so `close_first` closes the data connection before the reply: vsftpd over TLS
/// sends the reply only once the client sent its `close_notify`.
async fn finish(open: Box<Open>, close_first: bool) -> io::Result<()> {
    let Open {
        mut data,
        mut lease,
        timeout,
        ..
    } = *open;
    if close_first {
        // The server may have closed already, which is fine.
        let _ = tokio::time::timeout(timeout, data.shutdown()).await;
    }
    let result = lease.client().finish_transfer().await;
    drop(data);
    lease.finish(&result);
    result.map_err(io::Error::from)
}

impl State {
    fn start_finishing(&mut self, close_first: bool) {
        if let Self::Streaming(open) = std::mem::replace(self, Self::Done) {
            *self = Self::Finishing(Box::pin(finish(open, close_first)));
        }
    }

    fn poll_finishing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Finishing(finishing) => {
                let result = ready!(finishing.as_mut().poll(cx));
                *self = Self::Done;
                Poll::Ready(result)
            }
            _ => Poll::Ready(Ok(())),
        }
    }
}

/// A download (`RETR`) in progress.
pub(crate) struct DataReader(State);

impl DataReader {
    pub fn new(data: Stream, lease: Lease) -> Self {
        Self(State::Streaming(Open::new(data, lease)))
    }
}

impl AsyncRead for DataReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let state = &mut self.get_mut().0;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let State::Streaming(open) = state {
            let before = buf.filled().len();
            let poll = Pin::new(&mut open.data).poll_read(cx, buf);
            match ready!(open.guard(cx, poll)) {
                Ok(()) if buf.filled().len() > before => return Poll::Ready(Ok(())),
                Ok(()) => {}
                // A TLS data connection closed without close_notify: the final reply decides.
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
            state.start_finishing(true);
        }
        state.poll_finishing(cx)
    }
}

/// An upload (`STOR`, `APPE`) in progress. `shutdown` completes it.
pub(crate) struct DataWriter(State);

impl DataWriter {
    pub fn new(data: Stream, lease: Lease) -> Self {
        Self(State::Streaming(Open::new(data, lease)))
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the upload is already finished")
}

impl AsyncWrite for DataWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().0 {
            State::Streaming(open) => {
                let poll = Pin::new(&mut open.data).poll_write(cx, buf);
                open.guard(cx, poll)
            }
            _ => Poll::Ready(Err(closed())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            State::Streaming(open) => {
                let poll = Pin::new(&mut open.data).poll_flush(cx);
                open.guard(cx, poll)
            }
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = &mut self.get_mut().0;
        if let State::Streaming(open) = state {
            let poll = Pin::new(&mut open.data).poll_shutdown(cx);
            ready!(open.guard(cx, poll))?;
            state.start_finishing(false);
        }
        state.poll_finishing(cx)
    }
}
