//! [`FakePty`]: a scripted [`PtyBackend`] for tests without a real terminal.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;
use tokio::sync::{mpsc, watch};

use crate::backend::{ChannelReader, LocalError, PtyBackend, PtyControl, PtyProcess, ShellExit};
use crate::shell::ShellLaunch;

const OUTPUT_CAPACITY: usize = 64;
const FIRST_PID: u32 = 1000;
const SIGHUP: i32 = 1;
const SIGKILL: i32 = 9;

#[derive(Default)]
struct State {
    script: Vec<u8>,
    ignores_hang_up: bool,
    fails_spawn: bool,
    launches: Vec<ShellLaunch>,
    sizes: Vec<(u16, u16)>,
    input: Vec<u8>,
    hang_ups: usize,
    kills: usize,
    live: Option<Live>,
}

struct Live {
    output: Option<mpsc::Sender<Vec<u8>>>,
    exit: watch::Sender<Option<ShellExit>>,
    hung_up: bool,
}

impl State {
    /// Ends the live shell: output reaches EOF, the exit is published.
    fn end(&mut self, exit: ShellExit) {
        if let Some(live) = &mut self.live {
            live.output = None;
            if live.exit.borrow().is_none() {
                live.exit.send_replace(Some(exit));
            }
        }
    }
}

/// A scripted shell. Clones share state, so a test keeps one clone to
/// script and inspect while the transport owns another.
#[derive(Clone, Default)]
pub struct FakePty {
    state: Arc<Mutex<State>>,
}

impl FakePty {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Output the next shell prints as soon as it starts.
    pub fn script(&self, output: &[u8]) {
        self.lock().script = output.to_vec();
    }

    /// The shell survives a hangup, so only a kill ends it.
    pub fn ignore_hang_up(&self) {
        self.lock().ignores_hang_up = true;
    }

    /// The next spawns fail with a spawn error.
    pub fn fail_spawn(&self) {
        self.lock().fails_spawn = true;
    }

    /// Prints `output` from the running shell; `false` if none runs or its
    /// output buffer is full.
    pub fn emit(&self, output: &[u8]) -> bool {
        self.lock()
            .live
            .as_ref()
            .and_then(|live| live.output.as_ref())
            .is_some_and(|tx| tx.try_send(output.to_vec()).is_ok())
    }

    /// The running shell exits on its own with `code`.
    pub fn exit(&self, code: i32) {
        self.lock().end(ShellExit::code(code));
    }

    /// Every launch the backend was asked to start, in order.
    pub fn launches(&self) -> Vec<ShellLaunch> {
        self.lock().launches.clone()
    }

    /// The start size of each shell and every resize after it, as (cols, rows).
    pub fn sizes(&self) -> Vec<(u16, u16)> {
        self.lock().sizes.clone()
    }

    /// Everything written to the shells so far.
    pub fn input(&self) -> Vec<u8> {
        self.lock().input.clone()
    }

    pub fn hang_ups(&self) -> usize {
        self.lock().hang_ups
    }

    pub fn kills(&self) -> usize {
        self.lock().kills
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl PtyBackend for FakePty {
    fn spawn(&self, launch: &ShellLaunch, cols: u16, rows: u16) -> Result<PtyProcess, LocalError> {
        let mut state = self.lock();
        if state.fails_spawn {
            return Err(LocalError::Spawn {
                program: launch.choice.file_name(),
                source: io::Error::from(io::ErrorKind::NotFound),
            });
        }
        state.launches.push(launch.clone());
        state.sizes.push((cols, rows));
        let pid = FIRST_PID + u32::try_from(state.launches.len()).unwrap_or(u32::MAX - FIRST_PID);

        let (output_tx, output_rx) = mpsc::channel(OUTPUT_CAPACITY);
        if !state.script.is_empty() {
            let _ = output_tx.try_send(state.script.clone());
        }
        let (exit_tx, exit_rx) = watch::channel(None);
        state.live = Some(Live {
            output: Some(output_tx),
            exit: exit_tx,
            hung_up: false,
        });
        drop(state);

        Ok(PtyProcess::new(
            pid,
            Box::new(ChannelReader::new(output_rx)),
            Box::new(FakeWriter(self.state.clone())),
            Box::new(FakeControl(self.state.clone())),
            exit_rx,
        ))
    }
}

struct FakeControl(Arc<Mutex<State>>);

impl PtyControl for FakeControl {
    fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        lock(&self.0).sizes.push((cols, rows));
        Ok(())
    }

    fn hang_up(&self) {
        let mut state = lock(&self.0);
        let ignores = state.ignores_hang_up;
        let Some(live) = &mut state.live else {
            return;
        };
        if std::mem::replace(&mut live.hung_up, true) {
            return;
        }
        live.output = None;
        state.hang_ups += 1;
        if !ignores {
            state.end(ShellExit {
                code: None,
                signal: Some(SIGHUP),
            });
        }
    }

    fn kill(&self) {
        let mut state = lock(&self.0);
        state.kills += 1;
        state.end(ShellExit {
            code: None,
            signal: Some(SIGKILL),
        });
    }
}

struct FakeWriter(Arc<Mutex<State>>);

impl AsyncWrite for FakeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = lock(&self.0);
        if state.live.as_ref().is_none_or(|live| live.hung_up) {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        }
        state.input.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
