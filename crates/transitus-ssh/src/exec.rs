//! [`ExecCapture`]: runs one command on its own session channel of an authenticated
//! [`SshClient`] and returns what it wrote to stdout and stderr, apart from each other, with the
//! exit status or signal.
//!
//! The run never touches a terminal: there is no PTY, no environment and no forwarding. The
//! output is bounded by a byte cap per stream and the whole run by a timeout, and the channel is
//! closed however the run ends, including when the caller drops the future.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use russh::client::{Handle, Msg};
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Sig};
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::client::{ClientHandler, SshClient};
use crate::error::SshError;
use crate::resources::{Resource, ResourceGuard, ResourceProbe};

/// Runs that may be in flight on one [`ExecCapture`] at once.
const MAX_CONCURRENT: usize = 4;
/// How long the exit report may trail the end of the remote's output before the run completes
/// without one; a server that sends EOF and then neither reports nor closes must not hold the
/// report back until the caller gives up.
pub(crate) const EXIT_GRACE: Duration = Duration::from_millis(1500);
/// The extended data type of stderr (RFC 4254 section 5.2).
const STDERR: u32 = 1;

/// Bounds of one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecLimits {
    /// The whole run, from opening the channel to the end of the output.
    pub timeout: Duration,
    /// Bytes of stdout kept (the head); the rest is discarded.
    pub max_stdout: usize,
    /// Bytes of stderr kept (the head); the rest is discarded.
    pub max_stderr: usize,
}

/// What a finished command produced. `Debug` shows sizes only: the output may hold secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// `None` when the server ended the channel without reporting a status.
    pub exit_status: Option<u32>,
    /// The signal that ended the command, when the server reported one.
    pub signal: Option<String>,
    /// A stream exceeded its cap and the rest of it was discarded.
    pub truncated: bool,
}

impl fmt::Debug for ExecOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecOutput")
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("exit_status", &self.exit_status)
            .field("signal", &self.signal)
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Runs commands on exec channels of one SSH connection.
pub struct ExecCapture {
    handle: Arc<Handle<ClientHandler>>,
    request_timeout: Duration,
    probe: ResourceProbe,
    slots: Arc<Semaphore>,
}

impl fmt::Debug for ExecCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecCapture")
            .field("free_slots", &self.slots.available_permits())
            .finish_non_exhaustive()
    }
}

impl ExecCapture {
    /// A capture helper on `client`, which must be authenticated. It holds a share of the
    /// client's connection handle, so authenticate the client first.
    pub fn new(client: &SshClient) -> Result<Self, SshError> {
        if client.authenticated().is_none() {
            return Err(SshError::NotAuthenticated);
        }
        Ok(Self {
            handle: client.shared_handle(),
            request_timeout: client.config().channel_request_timeout,
            probe: client.config().probe.clone(),
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        })
    }

    /// Runs `command` and collects its output. `input` is written to the command's stdin,
    /// which is closed afterwards so commands that read it end; it is never logged or kept.
    ///
    /// A fifth concurrent run fails at once with [`SshError::ExecBusy`]. The channel is closed
    /// when the run ends, fails, times out ([`SshError::ExecTimeout`]) or the future is dropped.
    pub async fn run(
        &self,
        command: &str,
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<ExecOutput, SshError> {
        let _slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| SshError::ExecBusy)?;
        tokio::time::timeout(limits.timeout, self.execute(command, input, limits))
            .await
            .map_err(|_| SshError::ExecTimeout {
                after: limits.timeout,
            })?
    }

    async fn execute(
        &self,
        command: &str,
        input: Option<&[u8]>,
        limits: ExecLimits,
    ) -> Result<ExecOutput, SshError> {
        let channel = self.handle.channel_open_session().await?;
        let mut closer = ChannelCloser::new(channel, self.probe.track(Resource::Channel));
        let mut pending = VecDeque::new();
        closer
            .request_exec(command, self.request_timeout, &mut pending)
            .await?;
        let mut read = closer.split()?;
        let write = closer.write()?;

        let mut collected = Collected::new(limits);
        let mut deadline = None;
        let mut sending = true;
        // A failed write only means the remote is already gone; the read side tells the story.
        let send = async {
            if let Some(input) = input {
                let _ = write.data(input).await;
            }
            let _ = write.eof().await;
        };
        tokio::pin!(send);

        loop {
            let message = match pending.pop_front() {
                Some(message) => message,
                None => tokio::select! {
                        biased;
                        () = &mut send, if sending => {
                            sending = false;
                            continue;
                        }
                        next = next_message(&mut read, deadline) => match next {
                            Next::Message(message) => message,
                            Next::GraceOver => break,
                            Next::Ended if collected.eof => break,
                            Next::Ended => return Err(SshError::ChannelClosed),
                        },
                },
            };
            if collected.apply(message) {
                closer.mark_peer_closed();
                break;
            }
            if collected.eof && deadline.is_none() {
                deadline = Some(Instant::now() + EXIT_GRACE);
            }
            if collected.is_complete() {
                break;
            }
        }
        Ok(collected.into_output())
    }
}

enum Next {
    Message(ChannelMsg),
    /// The exit report did not follow the end of the output in time.
    GraceOver,
    /// The connection went away.
    Ended,
}

async fn next_message(read: &mut ChannelReadHalf, deadline: Option<Instant>) -> Next {
    let message = match deadline {
        Some(at) => match tokio::time::timeout_at(at, read.wait()).await {
            Ok(message) => message,
            Err(_) => return Next::GraceOver,
        },
        None => read.wait().await,
    };
    message.map_or(Next::Ended, Next::Message)
}

/// The head of a stream, up to a cap.
struct Capped {
    data: Vec<u8>,
    cap: usize,
    truncated: bool,
}

impl Capped {
    fn new(cap: usize) -> Self {
        Self {
            data: Vec::new(),
            cap,
            truncated: false,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        let take = (self.cap - self.data.len()).min(bytes.len());
        self.data.extend_from_slice(&bytes[..take]);
        self.truncated |= take < bytes.len();
    }
}

/// What the channel messages of one run add up to.
struct Collected {
    stdout: Capped,
    stderr: Capped,
    exit_status: Option<u32>,
    signal: Option<String>,
    eof: bool,
}

impl Collected {
    fn new(limits: ExecLimits) -> Self {
        Self {
            stdout: Capped::new(limits.max_stdout),
            stderr: Capped::new(limits.max_stderr),
            exit_status: None,
            signal: None,
            eof: false,
        }
    }

    /// Takes one message in; `true` when it closed the channel.
    fn apply(&mut self, message: ChannelMsg) -> bool {
        match message {
            ChannelMsg::Data { data } => self.stdout.push(&data),
            ChannelMsg::ExtendedData { data, ext: STDERR } => self.stderr.push(&data),
            ChannelMsg::ExitStatus { exit_status } => self.exit_status = Some(exit_status),
            ChannelMsg::ExitSignal { signal_name, .. } => {
                self.signal = Some(match signal_name {
                    Sig::Custom(name) => name,
                    other => format!("{other:?}"),
                });
            }
            ChannelMsg::Eof => self.eof = true,
            ChannelMsg::Close => return true,
            _ => {}
        }
        false
    }

    /// The output ended and the exit report arrived.
    fn is_complete(&self) -> bool {
        self.eof && (self.exit_status.is_some() || self.signal.is_some())
    }

    fn into_output(self) -> ExecOutput {
        ExecOutput {
            truncated: self.stdout.truncated || self.stderr.truncated,
            stdout: self.stdout.data,
            stderr: self.stderr.data,
            exit_status: self.exit_status,
            signal: self.signal,
        }
    }
}

enum Held {
    Whole(Channel<Msg>),
    Write(ChannelWriteHalf<Msg>),
}

/// Owns the channel and sends `close` when dropped, unless the remote closed it first; russh
/// leaves a channel open when its handles are dropped.
struct ChannelCloser {
    held: Option<Held>,
    peer_closed: AtomicBool,
    guard: Option<ResourceGuard>,
}

impl ChannelCloser {
    fn new(channel: Channel<Msg>, guard: ResourceGuard) -> Self {
        Self {
            held: Some(Held::Whole(channel)),
            peer_closed: AtomicBool::new(false),
            guard: Some(guard),
        }
    }

    async fn request_exec(
        &mut self,
        command: &str,
        timeout: Duration,
        pending: &mut VecDeque<ChannelMsg>,
    ) -> Result<(), SshError> {
        let Some(Held::Whole(channel)) = &mut self.held else {
            return Err(SshError::ChannelClosed);
        };
        channel.exec(true, command.as_bytes()).await?;
        crate::pty::wait_reply(channel, "exec", timeout, pending).await
    }

    /// Keeps the write half and returns the read half.
    fn split(&mut self) -> Result<ChannelReadHalf, SshError> {
        match self.held.take() {
            Some(Held::Whole(channel)) => {
                let (read, write) = channel.split();
                self.held = Some(Held::Write(write));
                Ok(read)
            }
            other => {
                self.held = other;
                Err(SshError::ChannelClosed)
            }
        }
    }

    fn write(&self) -> Result<&ChannelWriteHalf<Msg>, SshError> {
        match &self.held {
            Some(Held::Write(write)) => Ok(write),
            _ => Err(SshError::ChannelClosed),
        }
    }

    fn mark_peer_closed(&self) {
        self.peer_closed.store(true, Ordering::Relaxed);
    }
}

impl Drop for ChannelCloser {
    fn drop(&mut self) {
        let (Some(held), Some(guard)) = (self.held.take(), self.guard.take()) else {
            return;
        };
        if self.peer_closed.load(Ordering::Relaxed) {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        // The channel count stays up until the close has been sent.
        runtime.spawn(async move {
            let _guard = guard;
            let _ = match held {
                Held::Whole(channel) => channel.close().await,
                Held::Write(write) => write.close().await,
            };
        });
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    fn limits(max_stdout: usize, max_stderr: usize) -> ExecLimits {
        ExecLimits {
            timeout: Duration::from_secs(1),
            max_stdout,
            max_stderr,
        }
    }

    fn data(bytes: &'static [u8]) -> ChannelMsg {
        ChannelMsg::Data {
            data: Bytes::from_static(bytes),
        }
    }

    #[test]
    fn a_cap_keeps_the_head_and_flags_the_rest() {
        let mut collected = Collected::new(limits(4, 2));
        collected.apply(data(b"abc"));
        collected.apply(data(b"defg"));
        collected.apply(ChannelMsg::ExtendedData {
            data: Bytes::from_static(b"xyz"),
            ext: STDERR,
        });
        let output = collected.into_output();
        assert_eq!(output.stdout, b"abcd");
        assert_eq!(output.stderr, b"xy");
        assert!(output.truncated);
    }

    #[test]
    fn output_within_the_caps_is_not_truncated() {
        let mut collected = Collected::new(limits(4, 4));
        collected.apply(data(b"abcd"));
        assert!(!collected.into_output().truncated);
    }

    #[test]
    fn other_extended_data_is_ignored() {
        let mut collected = Collected::new(limits(8, 8));
        collected.apply(ChannelMsg::ExtendedData {
            data: Bytes::from_static(b"zz"),
            ext: 2,
        });
        let output = collected.into_output();
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
    }

    #[test]
    fn completion_needs_the_end_of_output_and_an_exit_report() {
        let mut collected = Collected::new(limits(8, 8));
        assert!(!collected.apply(ChannelMsg::ExitStatus { exit_status: 3 }));
        assert!(!collected.is_complete());
        collected.apply(ChannelMsg::Eof);
        assert!(collected.is_complete());
        assert!(collected.apply(ChannelMsg::Close));
    }

    #[test]
    fn debug_shows_sizes_not_content() {
        let output = ExecOutput {
            stdout: b"secret".to_vec(),
            stderr: Vec::new(),
            exit_status: Some(0),
            signal: None,
            truncated: false,
        };
        let text = format!("{output:?}");
        assert!(!text.contains("secret") && text.contains("stdout_len: 6"));
    }
}
