//! [`LocalShellTransport`]: a local shell on a pseudo terminal as a
//! [`Transport`].
//!
//! The [`ConnectTarget`] is ignored; what runs is fixed by the
//! [`ShellLaunch`] given at construction. A shell that exits is not
//! restarted ([`local_policy`]), and its [`ShellExit`] stays readable through
//! [`LocalShellTransport::exit_watch`] after the transport moved into a
//! `ConnectionLifecycle`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{broadcast, watch};
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_proto::transport::{
    ConnectTarget, Transport, TransportError, TransportEvent, TransportHalves, TransportState,
};

use crate::backend::{EndsWithExit, PtyBackend, PtyProcess, ShellExit, SystemPty};
use crate::shell::ShellLaunch;

const EVENTS_CAPACITY: usize = 16;

/// How long a hung-up shell may take to exit before it is killed.
pub const CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Terminal size used until the first resize.
pub const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// A local shell is never restarted automatically: it ended because the
/// user exited it or it was closed.
pub fn local_policy() -> ReconnectPolicy {
    ReconnectPolicy {
        enabled: false,
        ..ReconnectPolicy::default()
    }
}

/// State, events and the last exit, shared with the per-shell exit task.
struct Status {
    state: Mutex<TransportState>,
    events: broadcast::Sender<TransportEvent>,
    exit: watch::Sender<Option<ShellExit>>,
}

impl Status {
    fn new() -> Self {
        let (events, _) = broadcast::channel(EVENTS_CAPACITY);
        let (exit, _) = watch::channel(None);
        Self {
            state: Mutex::new(TransportState::Closed),
            events,
            exit,
        }
    }

    fn get(&self) -> TransportState {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, new_state: TransportState) {
        let changed = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *state, new_state) != new_state
        };
        if changed {
            let _ = self.events.send(TransportEvent::StateChanged(new_state));
        }
    }
}

/// One running shell. `ended` is set by whichever comes first, its own exit
/// or a close, so the exit is published and logged once.
struct Shell {
    process: PtyProcess,
    ended: Arc<AtomicBool>,
    split_taken: bool,
}

impl Shell {
    fn publish(status: &Status, exit: Option<ShellExit>) {
        match exit {
            Some(exit) => {
                tracing::info!(code = ?exit.code, signal = ?exit.signal, "local shell exited")
            }
            None => tracing::warn!("local shell did not exit after hangup and kill"),
        }
        status.exit.send_replace(exit);
    }
}

/// A [`Transport`] running the local shell described by a [`ShellLaunch`].
pub struct LocalShellTransport<B: PtyBackend = SystemPty> {
    backend: B,
    launch: ShellLaunch,
    size: (u16, u16),
    status: Arc<Status>,
    shell: Option<Shell>,
}

impl LocalShellTransport<SystemPty> {
    /// A transport over the operating system's pseudo terminal.
    pub fn new(launch: ShellLaunch) -> Self {
        Self::with_backend(SystemPty, launch)
    }
}

impl<B: PtyBackend> LocalShellTransport<B> {
    /// A transport over a custom [`PtyBackend`] (a fake, in tests).
    pub fn with_backend(backend: B, launch: ShellLaunch) -> Self {
        Self {
            backend,
            launch,
            size: DEFAULT_SIZE,
            status: Arc::new(Status::new()),
            shell: None,
        }
    }

    /// Starts the shell at `cols` x `rows` instead of [`DEFAULT_SIZE`].
    pub fn with_size(mut self, cols: u16, rows: u16) -> Self {
        self.size = (cols, rows);
        self
    }

    /// How the last shell ended; `None` while it runs or before the first.
    pub fn exit_status(&self) -> Option<ShellExit> {
        *self.status.exit.borrow()
    }

    /// Follows [`exit_status`](Self::exit_status); take it before moving the
    /// transport into a `ConnectionLifecycle`.
    pub fn exit_watch(&self) -> watch::Receiver<Option<ShellExit>> {
        self.status.exit.subscribe()
    }

    /// Hangs up the running shell, waits [`CLOSE_GRACE`], then kills and
    /// reaps it.
    async fn release(&mut self) {
        let Some(mut shell) = self.shell.take() else {
            return;
        };
        let first = !shell.ended.swap(true, Ordering::SeqCst);
        let exit = shell.process.terminate(CLOSE_GRACE).await;
        if first {
            Shell::publish(&self.status, exit);
        }
    }

    /// Reports the shell's own exit as `Disconnected`, unless a close came first.
    fn watch_exit(&self, process: &PtyProcess, ended: Arc<AtomicBool>) {
        let mut exit = process.exit_watch();
        let status = self.status.clone();
        tokio::spawn(async move {
            let code = PtyProcess::wait_on(&mut exit).await;
            if !ended.swap(true, Ordering::SeqCst) {
                Shell::publish(&status, Some(code));
                status.set(TransportState::Closed);
                let _ = status.events.send(TransportEvent::Disconnected);
            }
        });
    }
}

impl<B: PtyBackend> Transport for LocalShellTransport<B> {
    async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
        self.release().await;
        self.status.set(TransportState::Connecting);
        self.status.exit.send_replace(None);
        let (cols, rows) = self.size;
        let process = match self.backend.spawn(&self.launch, cols, rows) {
            Ok(process) => process,
            Err(err) => {
                let err = TransportError::Connect(err.to_string());
                self.status.set(TransportState::Failed(err.kind()));
                return Err(err);
            }
        };
        tracing::info!(
            program = %self.launch.choice.file_name(),
            pid = process.pid(),
            "local shell started"
        );
        let ended = Arc::new(AtomicBool::new(false));
        self.watch_exit(&process, ended.clone());
        self.shell = Some(Shell {
            process,
            ended,
            split_taken: false,
        });
        self.status.set(TransportState::Connected);
        Ok(())
    }

    fn split(&mut self) -> TransportHalves {
        let shell = self
            .shell
            .as_mut()
            .expect("split called before connect, or after close");
        assert!(!shell.split_taken, "split called more than once");
        shell.split_taken = true;
        let (reader, writer) = shell
            .process
            .take_halves()
            .expect("a fresh process has its halves");
        // The published exit, not the process's: the exit task publishes it after the process
        // watch fires, and whoever sees the output end must be able to read `exit_status`.
        let reader = EndsWithExit::new(reader, self.status.exit.subscribe(), CLOSE_GRACE);
        TransportHalves {
            reader: Box::new(reader),
            writer,
        }
    }

    async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), TransportError> {
        self.size = (cols, rows);
        match &self.shell {
            Some(shell) => shell.process.resize(cols, rows).map_err(TransportError::Io),
            None => Ok(()),
        }
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        self.release().await;
        self.status.set(TransportState::Closed);
        Ok(())
    }

    fn state(&self) -> TransportState {
        self.status.get()
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.status.events.subscribe()
    }
}

impl<B: PtyBackend> Drop for LocalShellTransport<B> {
    /// Dropped without a close (for example after the lifecycle stopped on a
    /// read error): give the shell the same grace in the background when a
    /// runtime is around, otherwise end it at once.
    fn drop(&mut self) {
        let Some(mut shell) = self.shell.take() else {
            return;
        };
        let status = self.status.clone();
        let first = !shell.ended.swap(true, Ordering::SeqCst);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    let exit = shell.process.terminate(CLOSE_GRACE).await;
                    if first {
                        Shell::publish(&status, exit);
                    }
                });
            }
            Err(_) => shell.process.abandon(),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    use super::*;
    use crate::fake::FakePty;
    use crate::shell::{ShellChoice, ShellLaunch};

    const WAIT: Duration = Duration::from_secs(5);

    fn launch() -> ShellLaunch {
        ShellLaunch {
            choice: ShellChoice {
                program: "/bin/sh".into(),
                args: Vec::new(),
                label: "sh".to_owned(),
            },
            cwd: Some("/home/u".into()),
            env: vec![("TERM".into(), "xterm-256color".into())],
        }
    }

    async fn connected(fake: &FakePty) -> LocalShellTransport<FakePty> {
        let mut transport = LocalShellTransport::with_backend(fake.clone(), launch());
        transport
            .connect(ConnectTarget::new("ignored"))
            .await
            .unwrap();
        transport
    }

    async fn next_event(events: &mut broadcast::Receiver<TransportEvent>) -> TransportEvent {
        timeout(WAIT, events.recv()).await.unwrap().unwrap()
    }

    #[test]
    fn local_policy_never_reconnects() {
        assert!(!local_policy().enabled);
    }

    #[tokio::test]
    async fn connect_spawns_the_launch_at_the_configured_size() {
        let fake = FakePty::new();
        let mut transport =
            LocalShellTransport::with_backend(fake.clone(), launch()).with_size(120, 40);
        transport
            .connect(ConnectTarget::new("localhost"))
            .await
            .unwrap();
        assert_eq!(fake.launches(), vec![launch()]);
        assert_eq!(fake.sizes(), vec![(120, 40)]);
        assert_eq!(transport.state(), TransportState::Connected);
        assert_eq!(transport.exit_status(), None);
    }

    #[tokio::test]
    async fn a_spawn_failure_is_a_connect_error() {
        let fake = FakePty::new();
        fake.fail_spawn();
        let mut transport = LocalShellTransport::with_backend(fake, launch());
        let err = transport.connect(ConnectTarget::new("")).await.unwrap_err();
        assert!(matches!(&err, TransportError::Connect(text) if text.contains("sh")));
        assert!(matches!(transport.state(), TransportState::Failed(_)));
    }

    #[tokio::test]
    async fn split_carries_output_and_input() {
        let fake = FakePty::new();
        fake.script(b"$ ");
        let mut transport = connected(&fake).await;
        let TransportHalves {
            mut reader,
            mut writer,
        } = transport.split();

        let mut buf = [0u8; 16];
        let n = timeout(WAIT, reader.read(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"$ ");
        assert!(fake.emit(b"more"));
        let n = timeout(WAIT, reader.read(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"more");

        writer.write_all(b"ls\r").await.unwrap();
        assert_eq!(fake.input(), b"ls\r");
    }

    #[tokio::test]
    #[should_panic(expected = "split called more than once")]
    async fn split_twice_panics() {
        let fake = FakePty::new();
        let mut transport = connected(&fake).await;
        let _first = transport.split();
        let _second = transport.split();
    }

    #[tokio::test]
    async fn resize_reaches_the_terminal_and_sizes_the_next_shell() {
        let fake = FakePty::new();
        let mut transport = LocalShellTransport::with_backend(fake.clone(), launch());
        transport.resize(100, 30).await.unwrap();
        transport
            .connect(ConnectTarget::new("localhost"))
            .await
            .unwrap();
        transport.resize(132, 50).await.unwrap();
        assert_eq!(fake.sizes(), vec![(100, 30), (132, 50)]);
    }

    #[tokio::test]
    async fn shell_exit_reports_disconnected_and_the_exit_code() {
        let fake = FakePty::new();
        let mut transport = connected(&fake).await;
        let mut exit = transport.exit_watch();
        let mut events = transport.subscribe_events();
        let TransportHalves { mut reader, .. } = transport.split();

        fake.exit(3);

        assert_eq!(
            next_event(&mut events).await,
            TransportEvent::StateChanged(TransportState::Closed)
        );
        assert_eq!(next_event(&mut events).await, TransportEvent::Disconnected);
        let mut rest = Vec::new();
        timeout(WAIT, reader.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(transport.exit_status(), Some(ShellExit::code(3)));
        assert_eq!(
            *exit.wait_for(Option::is_some).await.unwrap(),
            Some(ShellExit::code(3))
        );
        assert_eq!(fake.kills(), 0);
    }

    #[tokio::test]
    async fn the_output_ends_only_once_the_exit_is_readable() {
        let fake = FakePty::new();
        let mut transport = connected(&fake).await;
        let TransportHalves { mut reader, .. } = transport.split();

        fake.exit(0);

        let mut rest = Vec::new();
        timeout(WAIT, reader.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(transport.exit_status(), Some(ShellExit::code(0)));
    }

    #[tokio::test]
    async fn close_hangs_up_and_does_not_report_a_disconnect() {
        let fake = FakePty::new();
        let mut transport = connected(&fake).await;
        let mut events = transport.subscribe_events();

        transport.close().await.unwrap();

        assert_eq!(fake.hang_ups(), 1);
        assert_eq!(fake.kills(), 0);
        assert_eq!(transport.state(), TransportState::Closed);
        assert_eq!(transport.exit_status().unwrap().signal, Some(1));
        assert_eq!(
            next_event(&mut events).await,
            TransportEvent::StateChanged(TransportState::Closed)
        );
        tokio::task::yield_now().await;
        assert!(events.try_recv().is_err(), "no Disconnected after a close");
        transport.close().await.unwrap();
        assert_eq!(fake.hang_ups(), 1, "close is idempotent");
    }

    #[tokio::test(start_paused = true)]
    async fn close_kills_a_shell_that_ignores_the_hangup_after_the_grace() {
        let fake = FakePty::new();
        fake.ignore_hang_up();
        let mut transport = connected(&fake).await;

        let started = tokio::time::Instant::now();
        transport.close().await.unwrap();

        assert_eq!(started.elapsed(), CLOSE_GRACE);
        assert_eq!((fake.hang_ups(), fake.kills()), (1, 1));
        assert_eq!(transport.exit_status().unwrap().signal, Some(9));
    }

    #[tokio::test]
    async fn reconnect_ends_the_previous_shell_first() {
        let fake = FakePty::new();
        let mut transport = connected(&fake).await;
        transport
            .connect(ConnectTarget::new("again"))
            .await
            .unwrap();
        assert_eq!(fake.launches().len(), 2);
        assert_eq!(fake.hang_ups(), 1);
        assert_eq!(transport.exit_status(), None, "the new shell is running");
    }

    #[tokio::test(start_paused = true)]
    async fn drop_without_close_still_ends_the_shell() {
        let fake = FakePty::new();
        fake.ignore_hang_up();
        let transport = connected(&fake).await;
        let mut exit = transport.exit_watch();
        drop(transport);

        let exit = exit.wait_for(Option::is_some).await.unwrap().unwrap();
        assert_eq!(exit.signal, Some(9));
        assert_eq!((fake.hang_ups(), fake.kills()), (1, 1));
    }
}
