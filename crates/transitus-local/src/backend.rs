//! The OS seam: [`PtyBackend`] starts a shell on a pseudo terminal and hands
//! back a [`PtyProcess`]; [`SystemPty`] is the real one, [`crate::fake::FakePty`]
//! the scripted one for tests.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch};

use crate::shell::ShellLaunch;

pub type PtyReader = Box<dyn AsyncRead + Send + Unpin>;
pub type PtyWriter = Box<dyn AsyncWrite + Send + Unpin>;

/// Error starting or driving a local shell.
#[derive(Debug, thiserror::Error)]
pub enum LocalError {
    #[error("could not start {program}: {source}")]
    Spawn { program: String, source: io::Error },
    #[error("local shells are not supported on this platform")]
    Unsupported,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// How the shell ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShellExit {
    /// Exit code, when the shell exited normally.
    pub code: Option<i32>,
    /// Terminating signal (Unix), when it was killed by one.
    pub signal: Option<i32>,
}

impl ShellExit {
    pub fn code(code: i32) -> Self {
        Self {
            code: Some(code),
            signal: None,
        }
    }
}

impl From<std::process::ExitStatus> for ShellExit {
    fn from(status: std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        let signal = std::os::unix::process::ExitStatusExt::signal(&status);
        #[cfg(not(unix))]
        let signal = None;
        Self {
            code: status.code(),
            signal,
        }
    }
}

impl fmt::Display for ShellExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.code, self.signal) {
            (Some(code), _) => write!(f, "exit code {code}"),
            (None, Some(signal)) => write!(f, "signal {signal}"),
            (None, None) => f.write_str("unknown exit status"),
        }
    }
}

/// Out-of-band control of a running shell, shared by the backend's halves.
pub trait PtyControl: Send + Sync {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()>;
    /// Closes the terminal side the application holds, so the shell sees a
    /// hangup (SIGHUP on Unix, a closed console on Windows). Idempotent.
    fn hang_up(&self);
    /// Ends the shell forcibly. Idempotent.
    fn kill(&self);
}

/// A shell running on a pseudo terminal.
pub struct PtyProcess {
    pid: u32,
    halves: Option<(PtyReader, PtyWriter)>,
    control: Box<dyn PtyControl>,
    exit: watch::Receiver<Option<ShellExit>>,
}

impl PtyProcess {
    /// `exit` turns `Some` once the shell has been reaped; a dropped sender
    /// without a value counts as an unknown exit.
    pub fn new(
        pid: u32,
        reader: PtyReader,
        writer: PtyWriter,
        control: Box<dyn PtyControl>,
        exit: watch::Receiver<Option<ShellExit>>,
    ) -> Self {
        Self {
            pid,
            halves: Some((reader, writer)),
            control,
            exit,
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The terminal output and input streams; `None` after the first call.
    pub fn take_halves(&mut self) -> Option<(PtyReader, PtyWriter)> {
        self.halves.take()
    }

    pub fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        self.control.resize(cols, rows)
    }

    /// The exit status, once the shell has ended.
    pub fn exit_status(&self) -> Option<ShellExit> {
        *self.exit.borrow()
    }

    /// A receiver that turns `Some` when the shell ends.
    pub fn exit_watch(&self) -> watch::Receiver<Option<ShellExit>> {
        self.exit.clone()
    }

    /// Waits for the shell to end.
    pub async fn wait(&mut self) -> ShellExit {
        Self::wait_on(&mut self.exit).await
    }

    pub(crate) async fn wait_on(exit: &mut watch::Receiver<Option<ShellExit>>) -> ShellExit {
        exit.wait_for(Option::is_some)
            .await
            .map(|status| status.unwrap_or_default())
            .unwrap_or_default()
    }

    /// Hangs up, gives the shell `grace` to exit, then kills it and waits
    /// `grace` again for it to be reaped. `None` if it still did not end.
    pub async fn terminate(&mut self, grace: Duration) -> Option<ShellExit> {
        self.control.hang_up();
        if let Ok(exit) = tokio::time::timeout(grace, self.wait()).await {
            return Some(exit);
        }
        self.control.kill();
        tokio::time::timeout(grace, self.wait()).await.ok()
    }

    /// Hangs up and kills at once, for a drop without an orderly close.
    pub(crate) fn abandon(&self) {
        self.control.hang_up();
        if self.exit_status().is_none() {
            self.control.kill();
        }
    }
}

/// Starts shells on pseudo terminals.
pub trait PtyBackend: Send + Sync + 'static {
    /// Starts `launch` on a terminal of `cols` x `rows`. Must be called
    /// inside a tokio runtime.
    fn spawn(&self, launch: &ShellLaunch, cols: u16, rows: u16) -> Result<PtyProcess, LocalError>;
}

/// The operating system's pseudo terminal (Unix pty, Windows ConPTY).
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemPty;

impl PtyBackend for SystemPty {
    fn spawn(&self, launch: &ShellLaunch, cols: u16, rows: u16) -> Result<PtyProcess, LocalError> {
        #[cfg(unix)]
        {
            crate::unix::spawn(launch, cols, rows)
        }
        #[cfg(windows)]
        {
            crate::windows::spawn(launch, cols, rows)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (launch, cols, rows);
            Err(LocalError::Unsupported)
        }
    }
}

/// `AsyncRead` over chunks from a bounded channel; EOF once every sender is
/// gone. Backpressure is the channel's bound.
pub(crate) struct ChannelReader {
    chunks: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    offset: usize,
}

impl ChannelReader {
    pub(crate) fn new(chunks: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            chunks,
            pending: Vec::new(),
            offset: 0,
        }
    }
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.offset >= this.pending.len() {
            match this.chunks.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    this.pending = chunk;
                    this.offset = 0;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let available = &this.pending[this.offset..];
        let n = available.len().min(buf.remaining());
        buf.put_slice(&available[..n]);
        this.offset += n;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn channel_reader_splits_chunks_and_ends_when_senders_drop() {
        let (tx, rx) = mpsc::channel(4);
        let mut reader = ChannelReader::new(rx);
        tx.send(b"hello".to_vec()).await.unwrap();
        tx.send(Vec::new()).await.unwrap();
        tx.send(b" world".to_vec()).await.unwrap();
        drop(tx);

        let mut small = [0u8; 3];
        assert_eq!(reader.read(&mut small).await.unwrap(), 3);
        assert_eq!(&small, b"hel");
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"lo world");
    }

    #[test]
    fn exit_display_prefers_the_code() {
        assert_eq!(ShellExit::code(3).to_string(), "exit code 3");
        let signalled = ShellExit {
            code: None,
            signal: Some(9),
        };
        assert_eq!(signalled.to_string(), "signal 9");
        assert_eq!(ShellExit::default().to_string(), "unknown exit status");
    }
}
