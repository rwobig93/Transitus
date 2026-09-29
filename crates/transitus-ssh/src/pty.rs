//! Session channels: PTY request, environment, shell/exec, resize and teardown.
//!
//! [`SshSession`] splits into an owned [`SshChannelReader`]/[`SshChannelWriter`] pair (plain
//! `AsyncRead`/`AsyncWrite`, backpressure from the SSH channel window) plus a cloneable
//! [`SessionControl`] for resize, keepalive writes and close. Every part holds a share of the
//! channel's [`Resource::Channel`] guard, so the leak
//! tests can see when the last part is gone. When the connection dies the reader reports EOF
//! and writes fail - nothing waits on a dead session.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use russh::client::{Handle, Msg};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Pty};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::broadcast;

use crate::BoxFuture;
use crate::error::SshError;
use crate::events::{SshEvent, SshWarning};
use crate::handler::{ClientHandler, SessionShared};
use crate::resources::{Resource, ResourceGuard};
use crate::x11::X11Forwarder;

/// Pseudo-terminal parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtyRequest {
    /// `TERM` value sent in the pty-req.
    pub term: String,
    pub cols: u32,
    pub rows: u32,
    pub pixel_width: u32,
    pub pixel_height: u32,
    /// RFC 4254 terminal modes; empty means the server's defaults.
    pub modes: Vec<(Pty, u32)>,
}

impl Default for PtyRequest {
    fn default() -> Self {
        Self {
            term: "xterm-256color".into(),
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
            modes: Vec::new(),
        }
    }
}

/// What the session channel runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionCommand {
    /// The user's login shell.
    Shell,
    /// A single command.
    Exec(String),
}

/// A session channel request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRequest {
    pub pty: Option<PtyRequest>,
    /// `env` requests sent before the shell/exec. Servers typically accept only what their
    /// `AcceptEnv` allows; refusals are ignored (sent without want-reply).
    pub env: Vec<(String, String)>,
    pub command: SessionCommand,
    /// X11 forwarding for this session (5-6); see [`SessionRequest::with_x11`].
    pub x11: Option<X11Forwarder>,
}

/// Locale variables forwarded by [`SessionRequest::inherit_locale`], matching OpenSSH's
/// default `SendEnv LANG LC_*`.
fn is_locale_var(name: &str) -> bool {
    name == "LANG" || name.starts_with("LC_")
}

impl SessionRequest {
    /// An interactive shell with a PTY.
    pub fn shell(pty: PtyRequest) -> Self {
        Self {
            pty: Some(pty),
            env: Vec::new(),
            command: SessionCommand::Shell,
            x11: None,
        }
    }

    /// A command without a PTY.
    pub fn exec(command: impl Into<String>) -> Self {
        Self {
            pty: None,
            env: Vec::new(),
            command: SessionCommand::Exec(command.into()),
            x11: None,
        }
    }

    /// Requests X11 forwarding for this session through `forwarder` (which must have been
    /// attached to the connection's config). Forwarding problems are reported as
    /// [`SshWarning`]s, never as a failed session.
    pub fn with_x11(mut self, forwarder: &X11Forwarder) -> Self {
        self.x11 = Some(forwarder.clone());
        self
    }

    /// Adds an explicit environment variable.
    pub fn with_env(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((name.into(), value.into()));
        self
    }

    /// Adds the local `LANG`/`LC_*` variables (explicit entries with the same name win).
    pub fn inherit_locale(mut self) -> Self {
        // `vars_os`: `std::env::vars` panics on a non-UTF-8 variable anywhere in the
        // environment; such variables are skipped here instead.
        let mut inherited: Vec<(String, String)> = std::env::vars_os()
            .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
            .filter(|(name, _)| is_locale_var(name))
            .filter(|(name, _)| !self.env.iter().any(|(existing, _)| existing == name))
            .collect();
        inherited.sort();
        self.env.extend(inherited);
        self
    }
}

/// How the remote side exited, as reported on the channel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitInfo {
    pub status: Option<u32>,
    pub signal: Option<String>,
}

type ChannelGuard = Arc<ResourceGuard>;

struct ControlInner {
    write: ChannelWriteHalf<Msg>,
    exit: Arc<Mutex<ExitInfo>>,
    _guard: ChannelGuard,
}

/// Cloneable control handle for a session channel.
#[derive(Clone)]
pub struct SessionControl(Arc<ControlInner>);

impl SessionControl {
    /// Sends a `window-change` request.
    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), SshError> {
        self.0
            .write
            .window_change(cols, rows, 0, 0)
            .await
            .map_err(|_| SshError::ChannelClosed)
    }

    /// Writes `bytes` to the channel through the same framing as user input (used by the
    /// custom keepalive).
    pub async fn send(&self, bytes: Vec<u8>) -> Result<(), SshError> {
        self.0
            .write
            .data_bytes(Bytes::from(bytes))
            .await
            .map_err(|_| SshError::ChannelClosed)
    }

    /// Sends EOF then close. Errors are ignored: a dead session is already closed.
    pub async fn close(&self) {
        let _ = self.0.write.eof().await;
        let _ = self.0.write.close().await;
    }

    pub fn exit_info(&self) -> ExitInfo {
        lock(&self.0.exit).clone()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// An open session channel.
pub struct SshSession {
    control: SessionControl,
    io: Option<(SshChannelReader, SshChannelWriter)>,
}

impl SshSession {
    pub fn control(&self) -> SessionControl {
        self.control.clone()
    }

    /// Takes the reader/writer pair (once).
    pub fn take_io(&mut self) -> Option<(SshChannelReader, SshChannelWriter)> {
        self.io.take()
    }

    pub async fn resize(&self, cols: u32, rows: u32) -> Result<(), SshError> {
        self.control.resize(cols, rows).await
    }

    pub async fn close(&self) {
        self.control.close().await;
    }

    pub fn exit_info(&self) -> ExitInfo {
        self.control.exit_info()
    }
}

impl std::fmt::Debug for SessionControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionControl")
            .field("channel", &self.0.write.id())
            .field("exit", &self.exit_info())
            .finish()
    }
}

impl std::fmt::Debug for SshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSession")
            .field("control", &self.control)
            .field("io_taken", &self.io.is_none())
            .finish()
    }
}

impl std::fmt::Debug for SshChannelReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshChannelReader")
            .field("done", &matches!(self.state, ReaderState::Done))
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for SshChannelWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshChannelWriter").finish_non_exhaustive()
    }
}

pub(crate) async fn wait_reply(
    channel: &mut russh::Channel<Msg>,
    request: &'static str,
    timeout: Duration,
    pending: &mut VecDeque<ChannelMsg>,
) -> Result<(), SshError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        match tokio::time::timeout_at(deadline, channel.wait()).await {
            Err(_) => return Err(SshError::ChannelRequestTimeout(request)),
            Ok(None) => return Err(SshError::ChannelClosed),
            Ok(Some(ChannelMsg::Success)) => return Ok(()),
            Ok(Some(ChannelMsg::Failure)) => return Err(SshError::ChannelRequestRefused(request)),
            // Anything else (early output, window adjustments) is replayed to the reader.
            Ok(Some(other)) => pending.push_back(other),
        }
    }
}

pub(crate) async fn open_session(
    handle: &Handle<ClientHandler>,
    shared: &SessionShared,
    request: &SessionRequest,
    timeout: Duration,
) -> Result<SshSession, SshError> {
    let mut channel = handle.channel_open_session().await?;
    let guard: ChannelGuard = Arc::new(shared.probe.track(Resource::Channel));
    let mut pending = VecDeque::new();

    if shared.agent_forwarding.is_some() {
        tracing::warn!("agent forwarding enabled for this session");
        let _ = shared
            .events
            .send(SshEvent::Warning(SshWarning::AgentForwardingEnabled));
        channel.agent_forward(false).await?;
    }
    for (name, value) in &request.env {
        channel
            .set_env(false, name.as_str(), value.as_str())
            .await?;
    }
    if let Some(pty) = &request.pty {
        channel
            .request_pty(
                true,
                &pty.term,
                pty.cols,
                pty.rows,
                pty.pixel_width,
                pty.pixel_height,
                &pty.modes,
            )
            .await?;
        wait_reply(&mut channel, "pty-req", timeout, &mut pending).await?;
    }
    if let Some(x11) = &request.x11 {
        x11.request_forwarding(&mut channel, shared, timeout, &mut pending)
            .await?;
    }
    match &request.command {
        SessionCommand::Shell => {
            channel.request_shell(true).await?;
            wait_reply(&mut channel, "shell", timeout, &mut pending).await?;
        }
        SessionCommand::Exec(command) => {
            channel.exec(true, command.as_bytes()).await?;
            wait_reply(&mut channel, "exec", timeout, &mut pending).await?;
        }
    }

    let (read, write) = channel.split();
    let exit = Arc::new(Mutex::new(ExitInfo::default()));
    let writer = SshChannelWriter {
        inner: Box::pin(write.make_writer()),
        _guard: guard.clone(),
    };
    let reader = SshChannelReader {
        state: ReaderState::Idle(read),
        pending,
        leftover: Bytes::new(),
        exit: exit.clone(),
        events: shared.events.clone(),
        _guard: guard.clone(),
    };
    let control = SessionControl(Arc::new(ControlInner {
        write,
        exit,
        _guard: guard,
    }));
    Ok(SshSession {
        control,
        io: Some((reader, writer)),
    })
}

type WaitFuture = BoxFuture<'static, (ChannelReadHalf, Option<ChannelMsg>)>;

enum ReaderState {
    Idle(ChannelReadHalf),
    Waiting(WaitFuture),
    Done,
}

/// Channel output as an `AsyncRead`: stdout, with stderr (extended data type 1) merged in as
/// a terminal would show it. Reports EOF once the server closes the channel or the
/// connection ends; exit status/signal are captured along the way.
pub struct SshChannelReader {
    state: ReaderState,
    pending: VecDeque<ChannelMsg>,
    leftover: Bytes,
    exit: Arc<Mutex<ExitInfo>>,
    events: broadcast::Sender<SshEvent>,
    _guard: ChannelGuard,
}

impl SshChannelReader {
    /// Applies one channel message; returns `true` when the channel is finished.
    fn apply(&mut self, msg: ChannelMsg) -> bool {
        match msg {
            ChannelMsg::Data { data } => self.leftover = data,
            ChannelMsg::ExtendedData { data, ext: 1 } => self.leftover = data,
            ChannelMsg::ExitStatus { exit_status } => {
                lock(&self.exit).status = Some(exit_status);
                let _ = self.events.send(SshEvent::ExitStatus(exit_status));
            }
            ChannelMsg::ExitSignal { signal_name, .. } => {
                lock(&self.exit).signal = Some(format!("{signal_name:?}"));
            }
            // EOF only ends the remote's output; exit-status may still follow before close.
            ChannelMsg::Close => return true,
            _ => {}
        }
        false
    }

    fn finish(&mut self) {
        // Dropping the read half releases russh's channel receiver.
        self.state = ReaderState::Done;
    }
}

impl AsyncRead for SshChannelReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.leftover.is_empty() {
                let n = this.leftover.len().min(buf.remaining());
                buf.put_slice(&this.leftover.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if let Some(msg) = this.pending.pop_front() {
                if this.apply(msg) {
                    this.finish();
                }
                continue;
            }
            match std::mem::replace(&mut this.state, ReaderState::Done) {
                ReaderState::Done => return Poll::Ready(Ok(())),
                ReaderState::Idle(mut read) => {
                    this.state = ReaderState::Waiting(Box::pin(async move {
                        let msg = read.wait().await;
                        (read, msg)
                    }));
                }
                ReaderState::Waiting(mut wait) => match wait.as_mut().poll(cx) {
                    Poll::Pending => {
                        this.state = ReaderState::Waiting(wait);
                        return Poll::Pending;
                    }
                    Poll::Ready((_, None)) => this.finish(),
                    Poll::Ready((read, Some(msg))) => {
                        this.state = ReaderState::Idle(read);
                        if this.apply(msg) {
                            this.finish();
                        }
                    }
                },
            }
        }
    }
}

/// Channel input as an `AsyncWrite`; shutdown sends EOF.
pub struct SshChannelWriter {
    inner: Pin<Box<dyn AsyncWrite + Send>>,
    _guard: ChannelGuard,
}

impl AsyncWrite for SshChannelWriter {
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
    use super::*;

    #[test]
    fn locale_filter_matches_openssh_sendenv_default() {
        assert!(is_locale_var("LANG"));
        assert!(is_locale_var("LC_ALL"));
        assert!(is_locale_var("LC_CTYPE"));
        assert!(!is_locale_var("LANGUAGE"));
        assert!(!is_locale_var("PATH"));
    }

    #[test]
    fn explicit_env_wins_over_inherited_locale() {
        let request = SessionRequest::exec("true")
            .with_env("LANG", "C.UTF-8")
            .inherit_locale();
        let langs: Vec<_> = request
            .env
            .iter()
            .filter(|(name, _)| name == "LANG")
            .collect();
        assert_eq!(langs, [&("LANG".to_owned(), "C.UTF-8".to_owned())]);
    }
}
