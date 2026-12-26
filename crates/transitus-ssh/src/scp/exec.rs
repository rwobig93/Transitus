//! [`SshExecConnector`]: runs `scp` on exec channels of an authenticated [`SshClient`].
//!
//! The channel's stdout and stderr are kept apart. The generic session reader
//! ([`crate::pty::SshChannelReader`]) merges stderr into the stream, as a terminal would; for
//! SCP that would let a shell rc file or a device banner written to stderr corrupt the protocol,
//! and it would hide the actual error text. Here stderr only feeds the diagnostics in
//! [`RemoteExit`].

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use super::wire::display_safe_bytes;
use bytes::{Buf, Bytes};
use russh::client::Handle;
use russh::{ChannelMsg, ChannelReadHalf};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::{RemoteExit, ScpConnector, ScpPipe};
use crate::BoxFuture;
use crate::client::{ClientHandler, SshClient};
use crate::error::SshError;
use crate::exec::EXIT_GRACE;
use crate::resources::{Resource, ResourceGuard, ResourceProbe};
use crate::transfer::TransferError;

/// How much of stderr is kept (the end of it, where the reason usually is).
const STDERR_KEEP: usize = 2048;
/// Chunks of stdout buffered between the channel and the protocol driver.
const STDOUT_QUEUE: usize = 16;

/// Opens exec channels for `scp` on one SSH connection.
pub struct SshExecConnector {
    handle: Arc<Handle<ClientHandler>>,
    timeout: Duration,
    probe: ResourceProbe,
}

impl SshExecConnector {
    /// A connector on `client`, which must be authenticated. It holds a share of the client's
    /// connection handle, so authenticate the client first.
    pub fn new(client: &SshClient) -> Result<Self, SshError> {
        if client.authenticated().is_none() {
            return Err(SshError::NotAuthenticated);
        }
        Ok(Self {
            handle: client.shared_handle(),
            timeout: client.config().channel_request_timeout,
            probe: client.config().probe.clone(),
        })
    }

    async fn open_channel(&self, command: &str) -> Result<ScpPipe, SshError> {
        let mut channel = self.handle.channel_open_session().await?;
        let guard = Arc::new(self.probe.track(Resource::Channel));
        channel.exec(true, command.as_bytes()).await?;
        let mut pending = VecDeque::new();
        if let Err(err) =
            crate::pty::wait_reply(&mut channel, "exec", self.timeout, &mut pending).await
        {
            // A dropped channel stays open on the server, and some devices allow only one.
            let _ = channel.close().await;
            return Err(err);
        }

        let (read, write) = channel.split();
        let (stdout_tx, stdout_rx) = mpsc::channel(STDOUT_QUEUE);
        let (exit_tx, exit_rx) = oneshot::channel();
        let task_guard = self.probe.track(Resource::Task);
        tokio::spawn(pump(
            read,
            pending,
            stdout_tx,
            exit_tx,
            guard.clone(),
            task_guard,
        ));
        Ok(ScpPipe {
            reader: Box::new(ExecReader {
                rx: stdout_rx,
                leftover: Bytes::new(),
            }),
            writer: Box::new(ExecWriter {
                inner: Box::pin(write.make_writer()),
                _guard: guard,
            }),
            exit: Box::pin(async move { exit_rx.await.unwrap_or_default() }),
        })
    }
}

impl ScpConnector for SshExecConnector {
    fn open<'a>(&'a self, command: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>> {
        Box::pin(async move {
            self.open_channel(command).await.map_err(|err| {
                let reason = crate::transfer::paths::display_safe(&format!(
                    "cannot run scp on the server: {err}"
                ));
                match err {
                    SshError::ChannelRequestRefused(_) => TransferError::ExecRefused(reason),
                    _ => TransferError::Remote(reason),
                }
            })
        })
    }
}

/// Keeps the last [`STDERR_KEEP`] bytes written.
#[derive(Default)]
struct Tail(Vec<u8>);

impl Tail {
    fn push(&mut self, data: &[u8]) {
        self.0.extend_from_slice(data);
        if self.0.len() > STDERR_KEEP {
            let excess = self.0.len() - STDERR_KEEP;
            self.0.drain(..excess);
        }
    }
}

/// Moves channel messages to their destinations until the channel closes: stdout to the reader,
/// stderr and the exit report to the [`RemoteExit`].
async fn pump(
    mut read: ChannelReadHalf,
    mut pending: VecDeque<ChannelMsg>,
    stdout: mpsc::Sender<Bytes>,
    exit_tx: oneshot::Sender<RemoteExit>,
    _channel: Arc<ResourceGuard>,
    _task: ResourceGuard,
) {
    let mut stdout = Some(stdout);
    let mut stderr = Tail::default();
    let mut exit = RemoteExit::default();
    let mut deadline = None;
    loop {
        let message = match pending.pop_front() {
            Some(message) => message,
            None => {
                let next = match deadline {
                    Some(at) => tokio::time::timeout_at(at, read.wait())
                        .await
                        .ok()
                        .flatten(),
                    None => read.wait().await,
                };
                match next {
                    Some(message) => message,
                    None => break,
                }
            }
        };
        match message {
            ChannelMsg::Data { data } => {
                if let Some(sender) = &stdout
                    && sender.send(data).await.is_err()
                {
                    // Nobody reads any more (the transfer ended or was cancelled).
                    break;
                }
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => stderr.push(&data),
            ChannelMsg::ExitStatus { exit_status } => exit.status = Some(exit_status),
            ChannelMsg::ExitSignal { signal_name, .. } => {
                exit.signal = Some(format!("{signal_name:?}"));
            }
            // The remote ended its output; the exit report may still follow before the close.
            ChannelMsg::Eof => {
                stdout = None;
                exit.closed = true;
                deadline.get_or_insert_with(|| Instant::now() + EXIT_GRACE);
            }
            ChannelMsg::Close => {
                exit.closed = true;
                break;
            }
            _ => {}
        }
    }
    drop(stdout);
    exit.stderr = display_safe_bytes(&stderr.0);
    let _ = exit_tx.send(exit);
}

/// The remote's stdout as an `AsyncRead`.
struct ExecReader {
    rx: mpsc::Receiver<Bytes>,
    leftover: Bytes,
}

impl AsyncRead for ExecReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.leftover.is_empty() {
            match ready!(this.rx.poll_recv(cx)) {
                Some(chunk) => this.leftover = chunk,
                None => return Poll::Ready(Ok(())),
            }
        }
        let take = this.leftover.len().min(buf.remaining());
        buf.put_slice(&this.leftover[..take]);
        this.leftover.advance(take);
        Poll::Ready(Ok(()))
    }
}

/// The remote's stdin as an `AsyncWrite`; shutdown sends EOF.
struct ExecWriter {
    inner: Pin<Box<dyn AsyncWrite + Send>>,
    _guard: Arc<ResourceGuard>,
}

impl AsyncWrite for ExecWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().inner.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.as_mut().poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[test]
    fn stderr_keeps_only_its_tail() {
        let mut tail = Tail::default();
        tail.push(&vec![b'a'; STDERR_KEEP]);
        tail.push(b"end");
        assert_eq!(tail.0.len(), STDERR_KEEP);
        assert!(tail.0.ends_with(b"end"));
    }

    #[tokio::test]
    async fn the_reader_streams_chunks_and_ends_when_the_sender_is_gone() {
        let (tx, rx) = mpsc::channel(4);
        let mut reader = ExecReader {
            rx,
            leftover: Bytes::new(),
        };
        tx.send(Bytes::from_static(b"hello ")).await.unwrap();
        tx.send(Bytes::from_static(b"world")).await.unwrap();
        drop(tx);
        let mut out = String::new();
        reader.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "hello world");
    }
}
