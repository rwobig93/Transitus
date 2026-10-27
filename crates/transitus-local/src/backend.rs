//! The OS seam: [`PtyBackend`] starts a shell on a pseudo terminal and hands
//! back a [`PtyProcess`]; [`SystemPty`] is the real one, [`crate::fake::FakePty`]
//! the scripted one for tests.

use std::fmt;
use std::future::Future;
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

type Wait = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A terminal output stream whose end (EOF or an error) is held back, for up to `grace`, until
/// the shell's exit is known: the terminal side usually closes a moment before the shell is
/// reaped, and whoever sees the output end should be able to read why.
pub(crate) struct EndsWithExit {
    inner: PtyReader,
    exit: watch::Receiver<Option<ShellExit>>,
    grace: Duration,
    held: Option<(io::Result<()>, Wait)>,
}

impl EndsWithExit {
    pub(crate) fn new(
        inner: PtyReader,
        exit: watch::Receiver<Option<ShellExit>>,
        grace: Duration,
    ) -> Self {
        Self {
            inner,
            exit,
            grace,
            held: None,
        }
    }
}

impl AsyncRead for EndsWithExit {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.held.is_none() {
            let before = buf.filled().len();
            let result = std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, buf));
            let ended = result.is_err() || buf.filled().len() == before;
            if !ended || this.exit.borrow().is_some() {
                return Poll::Ready(result);
            }
            let (mut exit, grace) = (this.exit.clone(), this.grace);
            let wait: Wait = Box::pin(async move {
                let _ = tokio::time::timeout(grace, exit.wait_for(Option::is_some)).await;
            });
            this.held = Some((result, wait));
        }
        let (_, wait) = this.held.as_mut().expect("held above");
        std::task::ready!(wait.as_mut().poll(cx));
        let (result, _) = this.held.take().expect("held above");
        Poll::Ready(result)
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

    fn ended_stream() -> PtyReader {
        let (tx, rx) = mpsc::channel(1);
        drop(tx);
        Box::new(ChannelReader::new(rx))
    }

    #[tokio::test(start_paused = true)]
    async fn the_output_end_waits_for_the_exit() {
        let (exit, rx) = watch::channel(None);
        let mut reader = EndsWithExit::new(ended_stream(), rx, Duration::from_secs(2));
        let mut buf = [0u8; 4];
        let mut read = Box::pin(reader.read(&mut buf));
        tokio::time::timeout(Duration::from_millis(500), &mut read)
            .await
            .expect_err("EOF is held while the exit is unknown");
        exit.send_replace(Some(ShellExit::code(3)));
        assert_eq!(read.await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_output_end_is_not_held_longer_than_the_grace() {
        let (_exit, rx) = watch::channel(None);
        let mut reader = EndsWithExit::new(ended_stream(), rx, Duration::from_secs(2));
        let started = tokio::time::Instant::now();
        assert_eq!(reader.read(&mut [0u8; 4]).await.unwrap(), 0);
        assert_eq!(started.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn the_output_end_is_not_held_when_the_exit_is_known() {
        let (_exit, rx) = watch::channel(Some(ShellExit::code(0)));
        let mut reader = EndsWithExit::new(ended_stream(), rx, Duration::from_secs(2));
        let started = tokio::time::Instant::now();
        assert_eq!(reader.read(&mut [0u8; 4]).await.unwrap(), 0);
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn output_before_the_end_is_never_held() {
        let (tx, rx) = mpsc::channel(1);
        let (_exit, exit_rx) = watch::channel(None);
        let mut reader = EndsWithExit::new(
            Box::new(ChannelReader::new(rx)),
            exit_rx,
            Duration::from_secs(2),
        );
        tx.send(b"ok".to_vec()).await.unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(reader.read(&mut buf).await.unwrap(), 2);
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
