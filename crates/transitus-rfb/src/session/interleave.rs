//! [`Interleaved`]: sends queued input while a server message is still being read.
//!
//! One stream carries both directions, and the read of a server message holds it until the
//! message is complete. The session loop therefore puts encoded messages into an [`InputQueue`],
//! and every read of the stream first writes what waits there.
//!
//! # Whole messages
//!
//! Queued messages leave only between the messages the session writes itself:
//!
//! - Only [`InputQueue::commit`] releases them, called by a read and by the session loop once a
//!   server message is complete. Neither happens while the session writes a message.
//! - A write first finishes what was released, so a partly sent message is never cut in two and
//!   input keeps its order. It releases nothing, since it may be the second half of a message.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Encoded client messages waiting for the link. Cheap to clone.
#[derive(Clone, Default)]
pub(super) struct InputQueue(Arc<Mutex<Waiting>>);

#[derive(Default)]
struct Waiting {
    bytes: Vec<u8>,
    /// How many of `bytes`, from the front, go out before anything else.
    committed: usize,
}

impl InputQueue {
    /// Queues one encoded message, unless more than `limit` bytes would wait then.
    pub(super) fn push(&self, message: &[u8], limit: usize) -> bool {
        let mut waiting = self.lock();
        let fits = waiting.bytes.len() + message.len() <= limit;
        if fits {
            waiting.bytes.extend_from_slice(message);
        }
        fits
    }

    /// Puts everything queued in front of the next write.
    pub(super) fn commit(&self) {
        let mut waiting = self.lock();
        waiting.committed = waiting.bytes.len();
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        // Every update leaves the counters whole, so a poisoned lock is still usable.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A stream that writes the messages of its [`InputQueue`] between those of its owner.
pub(super) struct Interleaved<S> {
    inner: S,
    input: InputQueue,
}

impl<S> Interleaved<S> {
    pub(super) fn new(inner: S, input: InputQueue) -> Self {
        Self { inner, input }
    }
}

impl<S: AsyncWrite + Unpin> Interleaved<S> {
    /// Writes the committed messages.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut waiting = self.input.lock();
        while waiting.committed > 0 {
            let committed = &waiting.bytes[..waiting.committed];
            let written = ready!(Pin::new(&mut self.inner).poll_write(cx, committed))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            waiting.bytes.drain(..written);
            waiting.committed -= written;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Interleaved<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.input.commit();
        // A full link must not hold up the read: the write is tried again on the next one, which
        // the link wakes as well.
        if let Poll::Ready(Err(error)) = Pin::new(&mut *this).poll_flush(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Interleaved<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::pin::pin;
    use std::task::Waker;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::security::Ra2Stream;

    /// Takes one byte on every second write and has nothing to read.
    #[derive(Default)]
    struct SlowLink {
        written: Vec<u8>,
        full: bool,
    }

    impl AsyncRead for SlowLink {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for SlowLink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.full = !self.full;
            if !self.full {
                return Poll::Pending;
            }
            self.written.push(buf[0]);
            Poll::Ready(Ok(1))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn queued_input_never_splits_a_client_message() {
        let mut cx = Context::from_waker(Waker::noop());
        let input = InputQueue::default();
        let mut stream = Interleaved::new(SlowLink::default(), input.clone());

        // A read sends the first byte of the first message.
        assert!(input.push(b"first", 64));
        let mut byte = [0u8; 1];
        assert!(pin!(stream.read(&mut byte)).poll(&mut cx).is_pending());
        assert_eq!(stream.inner.written, b"f");

        // More arrives while the session's own message is being written, in two parts.
        {
            let mut answer = pin!(async {
                stream.write_all(b"AN").await?;
                stream.write_all(b"SWER").await
            });
            let mut polls = 0;
            while answer.as_mut().poll(&mut cx).is_pending() {
                polls += 1;
                if polls == 6 {
                    assert!(input.push(b"second", 64));
                }
            }
            assert!(polls > 6, "the message arrived in the middle of the answer");
        }
        assert_eq!(stream.inner.written, b"firstANSWER");

        // The next write of the session comes after the rest of the input.
        input.commit();
        let mut request = pin!(stream.write_all(b"REQUEST"));
        while request.as_mut().poll(&mut cx).is_pending() {}
        assert_eq!(stream.inner.written, b"firstANSWERsecondREQUEST");
    }

    #[test]
    fn a_message_over_the_limit_is_refused_whole() {
        let input = InputQueue::default();
        assert!(input.push(b"abc", 5));
        assert!(!input.push(b"def", 5));
        assert!(input.push(b"de", 5));
        assert_eq!(input.lock().bytes, b"abcde");
    }

    #[tokio::test]
    async fn input_leaves_an_encrypted_stream_whose_read_waits_on_a_full_link() {
        let keys = [[1u8; 16], [2u8; 16]];
        // Too small for one encrypted frame of the queued input.
        let (near, far) = tokio::io::duplex(16);
        let near = Ra2Stream::new(near, &keys[0], &keys[1]).unwrap();
        let mut server = Ra2Stream::new(far, &keys[1], &keys[0]).unwrap();
        let input = InputQueue::default();
        let mut stream = Interleaved::new(near, input.clone());

        let mut byte = [0u8; 1];
        let mut read = pin!(stream.read_exact(&mut byte));
        let begun = poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await;
        assert!(begun.is_pending());
        let typed: Vec<u8> = (0..200).collect();
        assert!(input.push(&typed, 1024));

        let serve = async {
            let mut received = vec![0u8; typed.len()];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, typed);
            server.write_all(b"x").await.unwrap();
            server.flush().await.unwrap();
        };
        let (read, ()) = tokio::join!(read, serve);
        read.unwrap();
        assert_eq!(&byte, b"x");
    }
}
