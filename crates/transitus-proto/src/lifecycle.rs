//! Connection lifecycle: drives a [`Transport`] through connect/reconnect
//! transitions and owns its background tasks (the read loop and, when
//! configured, the [`KeepaliveScheduler`]) behind a single handle whose
//! `Drop` cancels everything it spawned - the teardown guarantee
//! `known-issues.md`'s Tabby ~42 MB/closed-tab leak (#11718, #10777,
//! #10414) motivates.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;

use transitus_core::model::KeepaliveProfile;

use crate::attempts::{Attempt, AttemptRun, ConnectAttempts};
use crate::keepalive::{ActivityTracker, KeepaliveHooks, KeepaliveScheduler};
use crate::transport::{
    ConnectTarget, ErrorKind, Transport, TransportError, TransportEvent, TransportHalves,
    TransportState,
};

const EVENTS_CAPACITY: usize = 32;
const COMMAND_CAPACITY: usize = 32;
const DATA_CAPACITY: usize = 64;
const READ_BUFFER_SIZE: usize = 8192;

/// Counts spawned background tasks currently alive, so tests can prove
/// teardown does not leak orphaned tokio tasks. Cloning a [`TaskProbe`]
/// before dropping its owning [`ConnectionLifecycle`] lets a test observe
/// the count reach zero after drop.
#[derive(Clone, Default)]
pub struct TaskProbe(Arc<AtomicUsize>);

impl TaskProbe {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of tasks currently holding a guard from this probe.
    pub fn active(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    pub(crate) fn guard(&self) -> TaskGuard {
        self.0.fetch_add(1, Ordering::SeqCst);
        TaskGuard(self.0.clone())
    }
}

/// RAII guard held for the lifetime of a spawned task; decrements its
/// [`TaskProbe`] on drop, including on panic or cancellation, so a task
/// never has to remember to decrement it manually on every exit path.
pub(crate) struct TaskGuard(Arc<AtomicUsize>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Reconnect/backoff policy for [`ConnectionLifecycle`].
///
/// Reconnect is disabled by default: a silent auto-reconnect can mask a
/// security-relevant disconnect - an SSH host-key change or a
/// MITM-induced drop - so a session must opt in explicitly rather than
/// inherit reconnect-by-default for free. This item does not implement
/// host-key verification; it only makes sure the lifecycle's default
/// behavior does not silently paper over a dropped connection.
#[derive(Clone, Debug, PartialEq)]
pub struct ReconnectPolicy {
    pub enabled: bool,
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_attempts: 5,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
        }
    }
}

impl ReconnectPolicy {
    /// Exponential backoff (base `initial_backoff`, doubling per attempt)
    /// with full jitter, capped at `max_backoff`.
    pub fn backoff_for(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX);
        let exponential = self
            .initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff);
        let jittered = exponential.as_secs_f64() * rand::random_range(0.5..1.0);
        Duration::from_secs_f64(jittered)
    }
}

enum Command {
    Write(Vec<u8>),
    Resize(u16, u16),
    Close,
}

/// Runs on the lifecycle's task before every connect attempt after the
/// first (each retry and each reconnect): it may change the transport and
/// the target the attempt uses, or stop the lifecycle with an error, which
/// ends it in [`TransportState::Failed`] without another attempt. It runs on
/// the background task, so it must not reach into UI state.
pub type Refresh<T> =
    Box<dyn FnMut(&mut T, &mut ConnectTarget) -> Result<(), TransportError> + Send>;

/// Handle to a running connection: drives `T: Transport` through
/// connect/reconnect transitions on a background task, emitting
/// [`TransportEvent`]s at each step. Dropping it cancels that task and, if
/// a keepalive scheduler is running, that task too.
pub struct ConnectionLifecycle {
    commands: mpsc::Sender<Command>,
    events: broadcast::Sender<TransportEvent>,
    state: Arc<Mutex<TransportState>>,
    /// The attempt of the first connect in progress, kept for subscribers that come later.
    attempt: Arc<Mutex<Option<Attempt>>>,
    cancel: CancellationToken,
    task_probe: TaskProbe,
    data_rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
}

impl ConnectionLifecycle {
    /// Spawns the background task that owns `transport` and drives it
    /// through connect (and, per `policy`, reconnect) transitions. If
    /// `keepalive` is set, a [`KeepaliveScheduler`] is spawned for each
    /// successful connection and torn down on disconnect/reconnect/drop
    /// along with it.
    pub fn spawn<T: Transport>(
        transport: T,
        target: ConnectTarget,
        policy: ReconnectPolicy,
        keepalive: Option<(KeepaliveProfile, KeepaliveHooks)>,
    ) -> Self {
        Self::spawn_with(
            transport,
            target,
            (policy, ConnectAttempts::once()),
            keepalive,
            None,
        )
    }

    /// Spawns a lifecycle whose first connect makes up to `attempts` (an attempt starts again
    /// only after a failure [`TransportError::retryable`] allows, each announced as
    /// [`TransportEvent::Attempt`], [`TransportEvent::ConnectGaveUp`] before it fails) and that
    /// never reconnects once the connection is lost.
    pub fn spawn_attempting<T: Transport>(
        transport: T,
        target: ConnectTarget,
        attempts: ConnectAttempts,
        keepalive: Option<(KeepaliveProfile, KeepaliveHooks)>,
    ) -> Self {
        Self::spawn_with(
            transport,
            target,
            (ReconnectPolicy::default(), attempts),
            keepalive,
            None,
        )
    }

    /// [`spawn`](Self::spawn), with `refresh` run before every connect
    /// attempt after the first (see [`Refresh`]).
    pub fn spawn_refreshing<T: Transport>(
        transport: T,
        target: ConnectTarget,
        policy: ReconnectPolicy,
        keepalive: Option<(KeepaliveProfile, KeepaliveHooks)>,
        refresh: Refresh<T>,
    ) -> Self {
        Self::spawn_with(
            transport,
            target,
            (policy, ConnectAttempts::once()),
            keepalive,
            Some(refresh),
        )
    }

    fn spawn_with<T: Transport>(
        transport: T,
        target: ConnectTarget,
        (policy, attempts): (ReconnectPolicy, ConnectAttempts),
        keepalive: Option<(KeepaliveProfile, KeepaliveHooks)>,
        refresh: Option<Refresh<T>>,
    ) -> Self {
        let (events, _) = broadcast::channel(EVENTS_CAPACITY);
        let (commands_tx, commands_rx) = mpsc::channel(COMMAND_CAPACITY);
        let (data_tx, data_rx) = mpsc::channel(DATA_CAPACITY);
        let state = Arc::new(Mutex::new(TransportState::Connecting));
        let attempt = Arc::new(Mutex::new(None));
        let cancel = CancellationToken::new();
        let task_probe = TaskProbe::new();

        let supervisor = Supervisor {
            transport,
            target,
            policy,
            attempts,
            commands: commands_rx,
            data_tx,
            events: events.clone(),
            state: state.clone(),
            attempt: attempt.clone(),
            cancel: cancel.clone(),
            task_probe: task_probe.clone(),
            keepalive,
            refresh,
        };
        let guard = task_probe.guard();
        tokio::spawn(async move {
            let _guard = guard;
            supervisor.run().await;
        });

        Self {
            commands: commands_tx,
            events,
            state,
            attempt,
            cancel,
            task_probe,
            data_rx: Mutex::new(Some(data_rx)),
        }
    }

    /// The connection's current state.
    pub fn state(&self) -> TransportState {
        *self.state.lock().unwrap()
    }

    /// The attempt of the first connect that is running or about to run again, `None` once
    /// that connect succeeded or gave up. A subscriber that comes after the lifecycle started
    /// may have missed its [`TransportEvent::Attempt`]: read this after subscribing.
    pub fn attempt(&self) -> Option<Attempt> {
        *self.attempt.lock().unwrap()
    }

    /// Subscribes to state-change and health events; each call returns an
    /// independent receiver.
    pub fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.events.subscribe()
    }

    /// A [`TaskProbe`] clone that survives this handle being dropped, for
    /// teardown/leak tests.
    pub fn task_probe(&self) -> TaskProbe {
        self.task_probe.clone()
    }

    /// Takes the receiving half of the inbound byte-data channel. `None`
    /// if already taken.
    pub fn take_data_rx(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.data_rx.lock().unwrap().take()
    }

    /// Writes `bytes` through the connection's write path - the same path
    /// a custom keepalive uses.
    pub async fn write(&self, bytes: Vec<u8>) -> Result<(), TransportError> {
        self.commands
            .send(Command::Write(bytes))
            .await
            .map_err(|_| TransportError::Closed)
    }

    /// Resizes the remote pty/display, where applicable.
    pub async fn resize(&self, cols: u16, rows: u16) -> Result<(), TransportError> {
        self.commands
            .send(Command::Resize(cols, rows))
            .await
            .map_err(|_| TransportError::Closed)
    }

    /// Requests a graceful close. Equivalent to dropping the handle, except
    /// it awaits the request being queued rather than only signaling
    /// cancellation.
    pub async fn close(&self) -> Result<(), TransportError> {
        let _ = self.commands.send(Command::Close).await;
        Ok(())
    }
}

impl Drop for ConnectionLifecycle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Supervisor<T: Transport> {
    transport: T,
    target: ConnectTarget,
    policy: ReconnectPolicy,
    /// The attempts of the first connect.
    attempts: ConnectAttempts,
    commands: mpsc::Receiver<Command>,
    data_tx: mpsc::Sender<Vec<u8>>,
    events: broadcast::Sender<TransportEvent>,
    state: Arc<Mutex<TransportState>>,
    attempt: Arc<Mutex<Option<Attempt>>>,
    cancel: CancellationToken,
    task_probe: TaskProbe,
    keepalive: Option<(KeepaliveProfile, KeepaliveHooks)>,
    refresh: Option<Refresh<T>>,
}

/// How long the transport gets to close after its keepalive gave up on the peer.
const KEEPALIVE_CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Completes when the keepalive scheduler of the connection gave up on the peer; never without one.
async fn keepalive_tripped_wait(tripped: &Option<CancellationToken>) {
    match tripped {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

fn set_state(
    state: &Arc<Mutex<TransportState>>,
    events: &broadcast::Sender<TransportEvent>,
    new_state: TransportState,
) {
    *state.lock().unwrap() = new_state;
    let _ = events.send(TransportEvent::StateChanged(new_state));
}

impl<T: Transport> Supervisor<T> {
    fn set_state(&self, state: TransportState) {
        set_state(&self.state, &self.events, state);
    }

    /// Waits out a reconnect backoff, or returns `true` if cancelled first.
    ///
    /// A free function rather than a `&self` method: an `async fn(&self)`
    /// method's returned future borrows the whole `Supervisor<T>`, which
    /// requires `Supervisor<T>: Sync` for the enclosing `run` future to
    /// stay `Send` (needed to `tokio::spawn` it). Borrowing only the
    /// individually-`Sync` fields it needs avoids that requirement.
    async fn wait_backoff(
        cancel: &CancellationToken,
        policy: &ReconnectPolicy,
        state: &Arc<Mutex<TransportState>>,
        events: &broadcast::Sender<TransportEvent>,
        attempt: u32,
    ) -> bool {
        set_state(state, events, TransportState::Reconnecting);
        let backoff = policy.backoff_for(attempt);
        tokio::select! {
            _ = cancel.cancelled() => true,
            _ = tokio::time::sleep(backoff) => false,
        }
    }

    async fn run(mut self) {
        let mut attempt: u32 = 0;
        let mut first = true;
        // The attempts of the first connect; gone once it connected or gave up.
        let mut initial: Option<AttemptRun> = Some(self.attempts.start());
        loop {
            if !std::mem::take(&mut first)
                && let Some(refresh) = &mut self.refresh
                && let Err(err) = refresh(&mut self.transport, &mut self.target)
            {
                *self.attempt.lock().unwrap() = None;
                self.set_state(TransportState::Failed(err.kind()));
                return;
            }
            if let Some(run) = &mut initial {
                let begun = run.begin();
                // Stored before it is sent, so no subscriber can miss it both ways.
                *self.attempt.lock().unwrap() = Some(begun);
                let _ = self.events.send(TransportEvent::Attempt(begun));
            }
            self.set_state(TransportState::Connecting);
            let connected = tokio::select! {
                _ = self.cancel.cancelled() => return,
                result = self.transport.connect(self.target.clone()) => result,
            };
            if let Err(err) = connected {
                if let Some(run) = &mut initial
                    && let Some(pause) = run.failed(err.retryable())
                {
                    let _ = self.events.send(TransportEvent::Retrying(
                        run.retrying(pause, err.to_string()),
                    ));
                    tokio::select! {
                        _ = self.cancel.cancelled() => return,
                        () = tokio::time::sleep(pause) => {}
                    }
                    continue;
                }
                let gave_up = initial.take().map(|run| run.summary());
                *self.attempt.lock().unwrap() = None;
                if self.policy.enabled && attempt < self.policy.max_attempts {
                    attempt += 1;
                    if Self::wait_backoff(
                        &self.cancel,
                        &self.policy,
                        &self.state,
                        &self.events,
                        attempt,
                    )
                    .await
                    {
                        return;
                    }
                    continue;
                }
                if let Some(summary) = gave_up {
                    let _ = self.events.send(TransportEvent::ConnectGaveUp(summary));
                }
                self.set_state(TransportState::Failed(err.kind()));
                return;
            }
            initial = None;
            *self.attempt.lock().unwrap() = None;
            attempt = 0;
            self.set_state(TransportState::Connected);

            let activity = Arc::new(ActivityTracker::new());
            let keepalive_scheduler = self.keepalive.clone().map(|(profile, hooks)| {
                KeepaliveScheduler::spawn(
                    profile,
                    hooks,
                    activity.clone(),
                    self.events.clone(),
                    self.task_probe.clone(),
                )
            });

            let keepalive_tripped = keepalive_scheduler
                .as_ref()
                .map(KeepaliveScheduler::tripped);

            let TransportHalves {
                mut reader,
                mut writer,
            } = self.transport.split();
            let mut buf = vec![0u8; READ_BUFFER_SIZE];

            let disconnect_reason = 'io: loop {
                tokio::select! {
                    _ = self.cancel.cancelled() => {
                        let _ = self.transport.close().await;
                        self.set_state(TransportState::Closed);
                        return;
                    }
                    () = keepalive_tripped_wait(&keepalive_tripped) => break 'io ErrorKind::Keepalive,
                    cmd = self.commands.recv() => match cmd {
                        Some(Command::Write(bytes)) => {
                            activity.mark();
                            if writer.write_all(&bytes).await.is_err() {
                                break 'io ErrorKind::Io;
                            }
                        }
                        Some(Command::Resize(cols, rows)) => {
                            let _ = self.transport.resize(cols, rows).await;
                        }
                        Some(Command::Close) | None => {
                            let _ = self.transport.close().await;
                            self.set_state(TransportState::Closed);
                            return;
                        }
                    },
                    read = reader.read(&mut buf) => match read {
                        Ok(0) => break 'io ErrorKind::Io,
                        Ok(n) => {
                            activity.mark();
                            if self.data_tx.send(buf[..n].to_vec()).await.is_err() {
                                break 'io ErrorKind::Io;
                            }
                        }
                        Err(_) => break 'io ErrorKind::Io,
                    },
                }
            };
            drop(keepalive_scheduler);
            if disconnect_reason == ErrorKind::Keepalive {
                // The peer is not answering, so a graceful close may never return.
                let _ = tokio::time::timeout(KEEPALIVE_CLOSE_GRACE, self.transport.close()).await;
            }

            let _ = self.events.send(TransportEvent::Disconnected);
            if self.policy.enabled && attempt < self.policy.max_attempts {
                attempt += 1;
                if Self::wait_backoff(
                    &self.cancel,
                    &self.policy,
                    &self.state,
                    &self.events,
                    attempt,
                )
                .await
                {
                    return;
                }
                continue;
            }
            self.set_state(TransportState::Failed(disconnect_reason));
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering as AtomicOrdering;

    use transitus_core::model::KeepaliveProfileId;

    use super::*;
    use crate::mock::{MockTransport, MockTransportConfig};

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_disabled_by_default_does_not_reconnect_after_forced_disconnect() {
        let mock = MockTransport::new(MockTransportConfig {
            force_disconnect_after: Some(Duration::from_millis(10)),
            ..Default::default()
        });
        let connect_calls = mock.connect_counter();

        let lifecycle = ConnectionLifecycle::spawn(
            mock,
            ConnectTarget::new("mock"),
            ReconnectPolicy::default(),
            None,
        );
        settle().await; // let the supervisor connect and the forced-disconnect timer register

        tokio::time::advance(Duration::from_millis(50)).await;
        settle().await;

        assert_eq!(
            connect_calls.load(AtomicOrdering::SeqCst),
            1,
            "default policy must not attempt a reconnect"
        );
        assert_eq!(lifecycle.state(), TransportState::Failed(ErrorKind::Io));
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_enabled_reconnects_after_forced_disconnect() {
        let mock = MockTransport::new(MockTransportConfig {
            force_disconnect_after: Some(Duration::from_millis(10)),
            ..Default::default()
        });
        let connect_calls = mock.connect_counter();

        let policy = ReconnectPolicy {
            enabled: true,
            max_attempts: 2,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(20),
        };
        let _lifecycle = ConnectionLifecycle::spawn(mock, ConnectTarget::new("mock"), policy, None);
        settle().await; // let the supervisor connect and the forced-disconnect timer register

        // Step in small increments rather than one large jump: each
        // reconnect cycle only registers its next timer (disconnect delay,
        // then backoff) once the previous one fires and the task resumes,
        // so a single big `advance` cannot see timers that do not exist
        // yet at the time it is called.
        for _ in 0..200 {
            tokio::time::advance(Duration::from_millis(5)).await;
            settle().await;
            if connect_calls.load(AtomicOrdering::SeqCst) >= 2 {
                break;
            }
        }

        assert!(
            connect_calls.load(AtomicOrdering::SeqCst) >= 2,
            "enabled policy must attempt at least one reconnect"
        );
    }

    fn quick_retry() -> ReconnectPolicy {
        ReconnectPolicy {
            enabled: true,
            max_attempts: 2,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(20),
        }
    }

    /// Advances paused time in small steps until `done` holds (or gives up after 10 s).
    async fn advance_until(done: impl Fn() -> bool) {
        for _ in 0..2000 {
            tokio::time::advance(Duration::from_millis(5)).await;
            settle().await;
            if done() {
                return;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_changes_the_target_of_the_next_attempt_only() {
        let mock = MockTransport::new(MockTransportConfig {
            force_disconnect_after: Some(Duration::from_millis(10)),
            ..Default::default()
        });
        let targets = mock.target_log();
        let refreshes = Arc::new(AtomicUsize::new(0));
        let counted = refreshes.clone();
        let refresh: Refresh<MockTransport> = Box::new(move |_, target| {
            counted.fetch_add(1, AtomicOrdering::SeqCst);
            *target = ConnectTarget::new("edited");
            Ok(())
        });
        let _lifecycle = ConnectionLifecycle::spawn_refreshing(
            mock,
            ConnectTarget::new("saved"),
            quick_retry(),
            None,
            refresh,
        );
        settle().await;
        assert_eq!(
            refreshes.load(AtomicOrdering::SeqCst),
            0,
            "not before the first"
        );

        advance_until(|| targets.lock().unwrap().len() >= 2).await;

        let seen = targets.lock().unwrap().clone();
        assert_eq!(
            seen[..2],
            [ConnectTarget::new("saved"), ConnectTarget::new("edited")]
        );
        assert_eq!(refreshes.load(AtomicOrdering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_stops_fails_the_lifecycle_without_another_attempt() {
        let mock = MockTransport::new(MockTransportConfig {
            force_disconnect_after: Some(Duration::from_millis(10)),
            ..Default::default()
        });
        let connect_calls = mock.connect_counter();
        let refresh: Refresh<MockTransport> =
            Box::new(|_, _| Err(TransportError::Connect("the session is gone".into())));
        let lifecycle = ConnectionLifecycle::spawn_refreshing(
            mock,
            ConnectTarget::new("saved"),
            quick_retry(),
            None,
            refresh,
        );
        settle().await;

        advance_until(|| matches!(lifecycle.state(), TransportState::Failed(_))).await;
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(5)).await;
            settle().await;
        }

        assert_eq!(
            lifecycle.state(),
            TransportState::Failed(ErrorKind::Connect)
        );
        assert_eq!(connect_calls.load(AtomicOrdering::SeqCst), 1);
    }

    /// A [`MockTransport`] whose connects first fail with the scripted errors, in order.
    struct Scripted {
        failures: std::collections::VecDeque<fn() -> TransportError>,
        calls: Arc<AtomicUsize>,
        inner: MockTransport,
    }

    impl Scripted {
        fn new(failures: &[fn() -> TransportError]) -> Self {
            Self {
                failures: failures.iter().copied().collect(),
                calls: Arc::default(),
                inner: MockTransport::new(MockTransportConfig::default()),
            }
        }
    }

    impl Transport for Scripted {
        async fn connect(&mut self, target: ConnectTarget) -> Result<(), TransportError> {
            self.calls.fetch_add(1, AtomicOrdering::SeqCst);
            match self.failures.pop_front() {
                Some(failure) => Err(failure()),
                None => self.inner.connect(target).await,
            }
        }

        fn split(&mut self) -> TransportHalves {
            self.inner.split()
        }

        async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), TransportError> {
            self.inner.resize(cols, rows).await
        }

        async fn close(&mut self) -> Result<(), TransportError> {
            self.inner.close().await
        }

        fn state(&self) -> TransportState {
            self.inner.state()
        }

        fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
            self.inner.subscribe_events()
        }
    }

    const PER: Duration = Duration::from_secs(10);
    const PAUSE: Duration = Duration::from_secs(2);

    fn refused() -> TransportError {
        TransportError::Transient("refused".into())
    }

    fn denied() -> TransportError {
        TransportError::Auth("denied".into())
    }

    const REFUSED_EVERY_TIME: [fn() -> TransportError; 3] = [refused; 3];

    fn drain(events: &mut broadcast::Receiver<TransportEvent>) -> Vec<TransportEvent> {
        std::iter::from_fn(|| events.try_recv().ok()).collect()
    }

    fn attempt(attempt: u32) -> TransportEvent {
        TransportEvent::Attempt(crate::attempts::Attempt {
            attempt,
            of: 3,
            per_attempt: Some(PER),
        })
    }

    /// Spawns `transport` under three attempts and returns it with its events and connect count.
    fn attempting(
        transport: Scripted,
    ) -> (
        ConnectionLifecycle,
        broadcast::Receiver<TransportEvent>,
        Arc<AtomicUsize>,
    ) {
        let calls = transport.calls.clone();
        let lifecycle = ConnectionLifecycle::spawn_attempting(
            transport,
            ConnectTarget::new("mock"),
            ConnectAttempts::new(3, Some(PER), PAUSE),
            None,
        );
        let events = lifecycle.subscribe_events();
        (lifecycle, events, calls)
    }

    #[tokio::test(start_paused = true)]
    async fn a_retryable_failure_takes_every_attempt_then_gives_up_with_the_summary() {
        let (lifecycle, mut events, calls) = attempting(Scripted::new(&REFUSED_EVERY_TIME));

        advance_until(|| matches!(lifecycle.state(), TransportState::Failed(_))).await;

        assert_eq!(calls.load(AtomicOrdering::SeqCst), 3);
        let seen = drain(&mut events);
        let attempts: Vec<_> = seen
            .iter()
            .filter(|event| matches!(event, TransportEvent::Attempt(_)))
            .cloned()
            .collect();
        assert_eq!(attempts, [attempt(1), attempt(2), attempt(3)]);
        let pauses: Vec<_> = seen
            .iter()
            .filter_map(|event| match event {
                TransportEvent::Retrying(retrying) => Some((retrying.failed, retrying.after)),
                _ => None,
            })
            .collect();
        assert_eq!(
            pauses,
            [(1, PAUSE), (2, PAUSE)],
            "a pause is announced after each failed attempt but the last"
        );
        let Some(TransportEvent::ConnectGaveUp(summary)) = seen
            .iter()
            .find(|event| matches!(event, TransportEvent::ConnectGaveUp(_)))
        else {
            panic!("no summary in {seen:?}");
        };
        assert_eq!((summary.made, summary.of), (3, 3));
        assert!(summary.total >= PAUSE * 2, "the pauses count: {summary:?}");
        assert_eq!(
            seen.last(),
            Some(&TransportEvent::StateChanged(TransportState::Failed(
                ErrorKind::Connect
            )))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_sign_in_is_not_tried_again() {
        let (lifecycle, mut events, calls) = attempting(Scripted::new(&[denied, refused]));

        advance_until(|| matches!(lifecycle.state(), TransportState::Failed(_))).await;
        tokio::time::advance(PAUSE * 5).await;
        settle().await;

        assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(lifecycle.state(), TransportState::Failed(ErrorKind::Auth));
        assert!(drain(&mut events).contains(&TransportEvent::ConnectGaveUp(
            crate::attempts::AttemptSummary {
                made: 1,
                of: 3,
                per_attempt: Some(PER),
                slowest: Duration::ZERO,
                total: Duration::ZERO,
            }
        )));
    }

    #[tokio::test(start_paused = true)]
    async fn a_later_attempt_can_connect() {
        let (lifecycle, _events, calls) = attempting(Scripted::new(&[refused]));

        advance_until(|| lifecycle.state() == TransportState::Connected).await;
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 2);
        assert_eq!(lifecycle.state(), TransportState::Connected);
    }

    #[tokio::test(start_paused = true)]
    async fn a_subscriber_that_came_late_reads_the_attempt_it_missed() {
        let lifecycle = ConnectionLifecycle::spawn_attempting(
            Scripted::new(&REFUSED_EVERY_TIME),
            ConnectTarget::new("mock"),
            ConnectAttempts::new(3, Some(PER), PAUSE),
            None,
        );
        settle().await;

        let mut events = lifecycle.subscribe_events();
        let first = crate::attempts::Attempt {
            attempt: 1,
            of: 3,
            per_attempt: Some(PER),
        };
        assert_eq!(lifecycle.attempt(), Some(first), "pausing after the first");

        advance_until(|| matches!(lifecycle.state(), TransportState::Failed(_))).await;
        assert_eq!(lifecycle.attempt(), None, "gone once the connect gave up");
        let attempts: Vec<_> = drain(&mut events)
            .into_iter()
            .filter(|event| matches!(event, TransportEvent::Attempt(_)))
            .collect();
        assert_eq!(attempts, [attempt(2), attempt(3)]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_attempt_is_gone_once_the_connect_succeeded() {
        let (lifecycle, _events, _calls) = attempting(Scripted::new(&[refused]));

        advance_until(|| lifecycle.state() == TransportState::Connected).await;
        assert_eq!(lifecycle.attempt(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_lifecycle_during_the_pause_stops_it_at_once() {
        let (lifecycle, _events, calls) = attempting(Scripted::new(&REFUSED_EVERY_TIME));
        let probe = lifecycle.task_probe();
        settle().await;
        assert_eq!(
            calls.load(AtomicOrdering::SeqCst),
            1,
            "pausing after the first"
        );

        drop(lifecycle);
        settle().await;

        assert_eq!(probe.active(), 0, "the pause did not hold the task");
        tokio::time::advance(PAUSE * 5).await;
        settle().await;
        assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
    }

    /// A lifecycle whose protocol keepalive probes every 10 s and never gets an answer.
    fn unanswered(limit: Option<u32>) -> ConnectionLifecycle {
        let hook = crate::keepalive::ProtocolKeepaliveHook::new(|| async {
            Err(TransportError::Keepalive("no reply".into()))
        });
        let profile = KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "unanswered".into(),
            protocol_keepalive: Some(Duration::from_secs(10)),
            protocol_keepalive_count_max: limit,
            tcp_keepalive: None,
            custom: None,
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        };
        let hooks = KeepaliveHooks {
            protocol: Some(hook),
            custom_write: None,
        };
        ConnectionLifecycle::spawn(
            MockTransport::new(MockTransportConfig::default()),
            ConnectTarget::new("mock"),
            ReconnectPolicy::default(),
            Some((profile, hooks)),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn the_connection_ends_when_the_keepalive_misses_its_limit_and_not_before() {
        let lifecycle = unanswered(Some(3));
        let mut events = lifecycle.subscribe_events();
        settle().await;
        assert_eq!(lifecycle.state(), TransportState::Connected);

        for _ in 0..2 {
            tokio::time::advance(Duration::from_secs(10)).await;
            settle().await;
        }
        assert_eq!(
            lifecycle.state(),
            TransportState::Connected,
            "two misses are under the limit"
        );

        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(
            lifecycle.state(),
            TransportState::Failed(ErrorKind::Keepalive)
        );
        let mut seen = Vec::new();
        while let Ok(event) = events.try_recv() {
            seen.push(event);
        }
        assert!(
            seen.contains(&TransportEvent::KeepaliveTimeout { missed: 3 }),
            "{seen:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_limit_of_zero_keeps_the_connection_however_many_probes_go_unanswered() {
        let lifecycle = unanswered(Some(0));
        settle().await;

        for _ in 0..100 {
            tokio::time::advance(Duration::from_secs(10)).await;
            settle().await;
        }

        assert_eq!(lifecycle.state(), TransportState::Connected);
    }

    #[tokio::test]
    async fn dropping_lifecycle_cancels_all_spawned_tasks() {
        let mock = MockTransport::new(MockTransportConfig::default());
        let hook = mock.protocol_keepalive_hook();
        let profile = KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "teardown-test".into(),
            protocol_keepalive: Some(Duration::from_millis(5)),
            protocol_keepalive_count_max: Some(3),
            tcp_keepalive: None,
            custom: None,
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        };
        let hooks = KeepaliveHooks {
            protocol: Some(hook),
            custom_write: None,
        };

        let lifecycle = ConnectionLifecycle::spawn(
            mock,
            ConnectTarget::new("mock"),
            ReconnectPolicy::default(),
            Some((profile, hooks)),
        );
        let probe = lifecycle.task_probe();

        settle().await;
        assert!(
            probe.active() >= 2,
            "expected the supervisor and keepalive tasks to be running, got {}",
            probe.active()
        );

        drop(lifecycle);

        let mut settled = false;
        for _ in 0..200 {
            if probe.active() == 0 {
                settled = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            settled,
            "tasks still active {} ticks after drop: {}",
            200,
            probe.active()
        );
    }
}
