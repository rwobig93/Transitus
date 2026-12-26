//! Connection lifecycle: drives a [`Transport`] through connect/reconnect
//! transitions and owns its background tasks (the read loop and, when
//! configured, the [`KeepaliveScheduler`]) behind a single handle whose
//! `Drop` cancels everything it spawned - the teardown guarantee
//! `known-issues.md`'s Tabby ~42 MB/closed-tab leak (#11718, #10777,
//! #10414) motivates.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Handle;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use transitus_core::model::KeepaliveProfile;

use crate::attempts::{Attempt, AttemptRun, ConnectAttempts, Retrying};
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

/// Reconnect/backoff policy for [`ConnectionLifecycle`] and the RDP and VNC
/// sessions.
///
/// Reconnect is disabled by default: a silent auto-reconnect can mask a
/// security-relevant disconnect - an SSH host-key change or a
/// MITM-induced drop - so a session must opt in explicitly rather than
/// inherit reconnect-by-default for free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// Reconnects in a row before giving up; 0 disables reconnecting. A
    /// connection that stayed up for 30 s starts the count again; one the
    /// peer drops sooner (a peer that accepts and closes at once) does not.
    /// [`ConnectionLifecycle`] and the RDP and VNC sessions share this rule.
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 0,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(30),
        }
    }
}

impl ReconnectPolicy {
    /// The default backoff with as many reconnects as `attempts` allows.
    pub fn from_attempts(attempts: &ConnectAttempts) -> Self {
        Self {
            max_attempts: attempts.reconnect_tries(),
            ..Self::default()
        }
    }

    /// The base delay before attempt `attempt` (1-based): doubling from
    /// `initial_backoff`, capped at `max_backoff`.
    pub fn backoff(&self, attempt: u32) -> Duration {
        let factor = 1u32
            .checked_shl(attempt.saturating_sub(1).min(16))
            .unwrap_or(u32::MAX);
        self.initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }

    /// The wait before attempt `attempt`: the base delay scaled into
    /// `[0.5, 1.0]` by `sample` (a value in `[0, 1]`; out of range is clamped,
    /// NaN counts as 1), so clients that lost the same server do not retry in
    /// lockstep.
    pub fn backoff_jittered(&self, attempt: u32, sample: impl FnOnce() -> f64) -> Duration {
        let unit = sample();
        let unit = if unit.is_nan() {
            1.0
        } else {
            unit.clamp(0.0, 1.0)
        };
        self.backoff(attempt).mul_f64(0.5 + 0.5 * unit)
    }

    /// [`backoff_jittered`](Self::backoff_jittered) with a random sample.
    pub fn backoff_random(&self, attempt: u32) -> Duration {
        self.backoff_jittered(attempt, rand::random::<f64>)
    }
}

/// What a [`ReconnectLadder`] decided after a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LadderStep {
    GiveUp,
    /// The first connect failed: wait `delay`, then make connect attempt number `attempt`
    /// (from 2).
    Connect {
        attempt: u32,
        delay: Duration,
    },
    /// An established connection was lost: wait `delay`, then make reconnect attempt number
    /// `attempt` (from 1).
    Reconnect {
        attempt: u32,
        delay: Duration,
    },
}

/// The attempt bookkeeping of a connection that connects up to [`ConnectAttempts::attempts`]
/// times before it first comes up and reconnects with backoff after it has been up. Pure
/// decisions: the caller sleeps, emits events and decides which errors are `transient`.
#[derive(Clone, Debug)]
pub struct ReconnectLadder {
    policy: ReconnectPolicy,
    connect_attempts: u32,
    pause: Duration,
    /// Reconnects made since the connection was last stable.
    attempt: u32,
    /// First-connect attempts made, the one in flight included.
    connects: u32,
    was_up: bool,
}

impl ReconnectLadder {
    pub fn new(policy: ReconnectPolicy, attempts: &ConnectAttempts) -> Self {
        Self {
            policy,
            connect_attempts: attempts.attempts(),
            pause: attempts.pause(),
            attempt: 0,
            connects: 1,
            was_up: false,
        }
    }

    pub fn policy(&self) -> &ReconnectPolicy {
        &self.policy
    }

    /// Replaces the policy; the attempts made so far still count.
    pub fn set_policy(&mut self, policy: ReconnectPolicy) {
        self.policy = policy;
    }

    /// Replaces the first-connect attempts and their pause; the attempts made so far still
    /// count.
    pub fn set_attempts(&mut self, attempts: &ConnectAttempts) {
        self.connect_attempts = attempts.attempts();
        self.pause = attempts.pause();
    }

    /// The connection came up.
    pub fn up(&mut self) {
        self.was_up = true;
    }

    /// The connection that came up `lasted` this long before it ended: after 30 s the
    /// reconnect count starts over.
    pub fn ran(&mut self, lasted: Duration) {
        if lasted >= STABLE_CONNECTION {
            self.attempt = 0;
        }
    }

    /// Whether a connection has come up.
    pub fn was_up(&self) -> bool {
        self.was_up
    }

    /// Whether reconnects were made since the connection was last stable.
    pub fn is_reconnecting(&self) -> bool {
        self.attempt > 0
    }

    /// A connect attempt failed or the connection was lost. Only a `transient` failure is
    /// attempted again.
    pub fn failed(&mut self, transient: bool) -> LadderStep {
        if !transient {
            return LadderStep::GiveUp;
        }
        if !self.was_up {
            if self.connects >= self.connect_attempts {
                return LadderStep::GiveUp;
            }
            self.connects += 1;
            return LadderStep::Connect {
                attempt: self.connects,
                delay: self.pause,
            };
        }
        if self.attempt >= self.policy.max_attempts {
            return LadderStep::GiveUp;
        }
        self.attempt += 1;
        LadderStep::Reconnect {
            attempt: self.attempt,
            delay: self.policy.backoff_random(self.attempt),
        }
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
/// a keepalive scheduler is running, that task too; a task still running
/// 3 s later (a transport whose close never returns) is aborted.
pub struct ConnectionLifecycle {
    /// The runtime the supervisor runs on, so a drop on a thread outside it can still reap it.
    runtime: Handle,
    supervisor: Option<JoinHandle<()>>,
    commands: mpsc::Sender<Command>,
    events: broadcast::Sender<TransportEvent>,
    state: Arc<Mutex<TransportState>>,
    /// Where the first connect is, kept for subscribers that come later.
    first_connect: Arc<Mutex<FirstConnect>>,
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
        let first_connect = Arc::new(Mutex::new(FirstConnect::default()));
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
            first_connect: first_connect.clone(),
            cancel: cancel.clone(),
            task_probe: task_probe.clone(),
            keepalive,
            refresh,
        };
        let guard = task_probe.guard();
        let runtime = Handle::current();
        let supervisor = runtime.spawn(async move {
            let _guard = guard;
            supervisor.run().await;
        });

        Self {
            runtime,
            supervisor: Some(supervisor),
            commands: commands_tx,
            events,
            state,
            first_connect,
            cancel,
            task_probe,
            data_rx: Mutex::new(Some(data_rx)),
        }
    }

    /// The connection's current state.
    pub fn state(&self) -> TransportState {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The attempt of the first connect that is running or about to run again, `None` once
    /// that connect succeeded or gave up. A subscriber that comes after the lifecycle started
    /// may have missed its [`TransportEvent::Attempt`]: read this after subscribing.
    pub fn attempt(&self) -> Option<Attempt> {
        self.first_connect().attempt
    }

    /// The pause after a failed attempt of the first connect, until the next attempt starts. A
    /// subscriber that comes after the lifecycle started may have missed its
    /// [`TransportEvent::Retrying`]: read this after subscribing.
    pub fn retrying(&self) -> Option<Retrying> {
        self.first_connect().retrying
    }

    fn first_connect(&self) -> FirstConnect {
        self.first_connect
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
        self.data_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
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
        if let Some(mut supervisor) = self.supervisor.take() {
            // Cancellation lets the transport close gracefully; a close that never returns
            // would keep the task, its socket and its buffers alive for good.
            self.runtime.spawn(async move {
                if tokio::time::timeout(DROP_GRACE, &mut supervisor)
                    .await
                    .is_err()
                {
                    supervisor.abort();
                }
            });
        }
    }
}

/// The attempt of the first connect that is running or about to run again, and the pause after
/// it failed; both `None` once that connect succeeded or gave up.
#[derive(Clone, Debug, Default)]
struct FirstConnect {
    attempt: Option<Attempt>,
    retrying: Option<Retrying>,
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
    first_connect: Arc<Mutex<FirstConnect>>,
    cancel: CancellationToken,
    task_probe: TaskProbe,
    keepalive: Option<(KeepaliveProfile, KeepaliveHooks)>,
    refresh: Option<Refresh<T>>,
}

/// How long the transport gets to close after its keepalive gave up on the peer.
const KEEPALIVE_CLOSE_GRACE: Duration = Duration::from_secs(2);

/// How long a dropped lifecycle's task gets to close its transport before it is aborted.
const DROP_GRACE: Duration = Duration::from_secs(3);

/// How long a connection must stay up before losing it starts the reconnect count again.
const STABLE_CONNECTION: Duration = Duration::from_secs(30);

/// Completes when the keepalive scheduler of the connection gave up on the peer; never without one.
async fn keepalive_tripped_wait(tripped: &Option<CancellationToken>) {
    match tripped {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

/// How the I/O loop of a live connection ended.
enum Ended {
    /// On purpose: the lifecycle was dropped or asked to close.
    Closed,
    Lost(ErrorKind),
}

/// Runs one step of the I/O loop (a write or a resize) unless the
/// lifecycle is cancelled or the keepalive gives up on the peer first, so a peer that stopped
/// reading cannot hold the connection past either.
async fn interruptible<F: Future>(
    cancel: &CancellationToken,
    keepalive_tripped: &Option<CancellationToken>,
    step: F,
) -> Result<F::Output, Ended> {
    tokio::select! {
        () = cancel.cancelled() => Err(Ended::Closed),
        () = keepalive_tripped_wait(keepalive_tripped) => Err(Ended::Lost(ErrorKind::Keepalive)),
        output = step => Ok(output),
    }
}

fn set_state(
    state: &Arc<Mutex<TransportState>>,
    events: &broadcast::Sender<TransportEvent>,
    new_state: TransportState,
) {
    *state.lock().unwrap_or_else(PoisonError::into_inner) = new_state;
    let _ = events.send(TransportEvent::StateChanged(new_state));
}

impl<T: Transport> Supervisor<T> {
    fn set_state(&self, state: TransportState) {
        set_state(&self.state, &self.events, state);
    }

    /// Where the first connect is, for subscribers that come later. Updated before the matching
    /// event is sent, so no subscriber can miss it both ways.
    fn first_connect(&self) -> MutexGuard<'_, FirstConnect> {
        self.first_connect
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
        // One step ahead of the attempt count: the first reconnect waits up to
        // twice `initial_backoff`.
        let backoff = policy.backoff_random(attempt.saturating_add(1));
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
                *self.first_connect() = FirstConnect::default();
                self.set_state(TransportState::Failed(err.kind()));
                return;
            }
            if let Some(run) = &mut initial {
                let begun = run.begin();
                *self.first_connect() = FirstConnect {
                    attempt: Some(begun),
                    retrying: None,
                };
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
                    let retrying = run.retrying(pause, err.to_string());
                    self.first_connect().retrying = Some(retrying.clone());
                    let _ = self.events.send(TransportEvent::Retrying(retrying));
                    tokio::select! {
                        _ = self.cancel.cancelled() => return,
                        () = tokio::time::sleep(pause) => {}
                    }
                    continue;
                }
                let gave_up = initial.take().map(|run| run.summary());
                *self.first_connect() = FirstConnect::default();
                if attempt < self.policy.max_attempts {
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
            *self.first_connect() = FirstConnect::default();
            let connected_at = tokio::time::Instant::now();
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
            let data_tx = &self.data_tx;

            let ended = 'io: loop {
                tokio::select! {
                    _ = self.cancel.cancelled() => break 'io Ended::Closed,
                    () = keepalive_tripped_wait(&keepalive_tripped) => {
                        break 'io Ended::Lost(ErrorKind::Keepalive);
                    }
                    cmd = self.commands.recv() => match cmd {
                        Some(Command::Write(bytes)) => {
                            activity.mark();
                            let written = interruptible(
                                &self.cancel,
                                &keepalive_tripped,
                                writer.write_all(&bytes),
                            );
                            match written.await {
                                Ok(Ok(())) => {}
                                Ok(Err(_)) => break 'io Ended::Lost(ErrorKind::Io),
                                Err(ended) => break 'io ended,
                            }
                        }
                        Some(Command::Resize(cols, rows)) => {
                            let resized = interruptible(
                                &self.cancel,
                                &keepalive_tripped,
                                self.transport.resize(cols, rows),
                            );
                            if let Err(ended) = resized.await {
                                break 'io ended;
                            }
                        }
                        Some(Command::Close) | None => break 'io Ended::Closed,
                    },
                    // Waits for room before it reads, so input, a resize and a close still go
                    // out while the receiver is behind.
                    (room, read) = async {
                        let room = data_tx.reserve().await;
                        (room, reader.read(&mut buf).await)
                    } => match (room, read) {
                        (_, Ok(0) | Err(_)) | (Err(_), _) => break 'io Ended::Lost(ErrorKind::Io),
                        (Ok(room), Ok(n)) => {
                            activity.mark();
                            room.send(buf[..n].to_vec());
                        }
                    },
                }
            };
            let disconnect_reason = match ended {
                Ended::Closed => {
                    let _ = self.transport.close().await;
                    self.set_state(TransportState::Closed);
                    return;
                }
                Ended::Lost(reason) => reason,
            };
            drop(keepalive_scheduler);
            if disconnect_reason == ErrorKind::Keepalive {
                // The peer is not answering, so a graceful close may never return.
                let _ = tokio::time::timeout(KEEPALIVE_CLOSE_GRACE, self.transport.close()).await;
            }

            let _ = self.events.send(TransportEvent::Disconnected);
            if connected_at.elapsed() >= STABLE_CONNECTION {
                attempt = 0;
            }
            if attempt < self.policy.max_attempts {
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

    fn ladder(connects: u32, reconnects: u32) -> ReconnectLadder {
        let policy = ReconnectPolicy {
            max_attempts: reconnects,
            ..ReconnectPolicy::default()
        };
        let attempts = ConnectAttempts::new(
            connects,
            Some(Duration::from_secs(5)),
            Duration::from_secs(3),
        );
        ReconnectLadder::new(policy, &attempts)
    }

    #[test]
    fn a_failed_first_connect_is_attempted_again_after_the_pause_up_to_the_total() {
        let mut l = ladder(3, 5);
        for attempt in 2..=3 {
            assert_eq!(
                l.failed(true),
                LadderStep::Connect {
                    attempt,
                    delay: Duration::from_secs(3)
                }
            );
        }
        assert_eq!(l.failed(true), LadderStep::GiveUp, "three made of three");
    }

    #[test]
    fn a_fatal_failure_is_never_attempted_again() {
        let mut first = ladder(3, 5);
        assert_eq!(first.failed(false), LadderStep::GiveUp);
        let mut up = ladder(3, 5);
        up.up();
        assert_eq!(up.failed(false), LadderStep::GiveUp);
    }

    #[test]
    fn a_lost_connection_backs_off_up_to_the_limit_within_the_jitter_band() {
        let mut l = ladder(1, 3);
        l.up();
        for (expected, base) in [(1, 500), (2, 1000), (3, 2000)] {
            let LadderStep::Reconnect { attempt, delay } = l.failed(true) else {
                panic!("attempt {expected} must reconnect");
            };
            let base = Duration::from_millis(base);
            assert_eq!(attempt, expected);
            assert!(delay >= base / 2 && delay <= base, "{delay:?} vs {base:?}");
        }
        assert_eq!(l.failed(true), LadderStep::GiveUp, "capped at 3");
    }

    #[test]
    fn the_backoff_stops_growing_at_the_maximum() {
        let mut l = ladder(1, 40);
        l.up();
        let max = ReconnectPolicy::default().max_backoff;
        for _ in 0..30 {
            let LadderStep::Reconnect { delay, .. } = l.failed(true) else {
                panic!("must reconnect");
            };
            assert!(delay <= max);
        }
    }

    #[test]
    fn a_short_connection_does_not_restart_the_count() {
        let mut l = ladder(1, 1);
        l.up();
        assert!(matches!(
            l.failed(true),
            LadderStep::Reconnect { attempt: 1, .. }
        ));
        l.up();
        l.ran(STABLE_CONNECTION - Duration::from_millis(1));
        assert!(l.is_reconnecting());
        assert_eq!(l.failed(true), LadderStep::GiveUp);
    }

    #[test]
    fn a_stable_connection_restarts_the_count() {
        let mut l = ladder(1, 1);
        l.up();
        assert!(matches!(
            l.failed(true),
            LadderStep::Reconnect { attempt: 1, .. }
        ));
        l.up();
        l.ran(STABLE_CONNECTION);
        assert!(!l.is_reconnecting());
        assert!(matches!(
            l.failed(true),
            LadderStep::Reconnect { attempt: 1, .. }
        ));
    }

    #[test]
    fn a_connection_that_never_came_up_does_not_reconnect() {
        let mut l = ladder(1, 5);
        assert!(!l.was_up());
        assert_eq!(l.failed(true), LadderStep::GiveUp);
    }

    #[test]
    fn new_limits_keep_the_attempts_already_made() {
        let mut l = ladder(5, 5);
        l.up();
        assert!(matches!(
            l.failed(true),
            LadderStep::Reconnect { attempt: 1, .. }
        ));
        l.set_policy(ReconnectPolicy {
            max_attempts: 2,
            ..ReconnectPolicy::default()
        });
        assert!(matches!(
            l.failed(true),
            LadderStep::Reconnect { attempt: 2, .. }
        ));
        assert_eq!(l.failed(true), LadderStep::GiveUp, "two made of two");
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

    #[test]
    fn backoff_doubles_from_the_initial_delay_and_is_capped() {
        let policy = ReconnectPolicy {
            max_attempts: 10,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(3),
        };
        let delays: Vec<_> = (1..=5).map(|n| policy.backoff(n).as_millis()).collect();
        assert_eq!(delays, [500, 1000, 2000, 3000, 3000]);
    }

    #[test]
    fn jittered_backoff_stays_between_half_the_base_and_the_base() {
        let policy = ReconnectPolicy {
            max_attempts: 20,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(3),
        };
        for attempt in 1..=20 {
            let base = policy.backoff(attempt);
            assert_eq!(policy.backoff_jittered(attempt, || 0.0), base / 2);
            assert_eq!(policy.backoff_jittered(attempt, || 1.0), base);
            for _ in 0..20 {
                let real = policy.backoff_random(attempt);
                assert!(
                    real >= base / 2 && real <= base,
                    "{real:?} outside {base:?}"
                );
                assert!(real <= policy.max_backoff);
            }
        }
        // Out of range or invalid samples cannot leave the bounds.
        let base = policy.backoff(3);
        assert_eq!(policy.backoff_jittered(3, || -4.0), base / 2);
        assert_eq!(policy.backoff_jittered(3, || 9.0), base);
        assert_eq!(policy.backoff_jittered(3, || f64::NAN), base);
    }

    #[test]
    fn real_jitter_differs_between_retries() {
        let policy = ReconnectPolicy::default();
        let delays: std::collections::HashSet<_> =
            (0..20).map(|_| policy.backoff_random(4)).collect();
        assert!(delays.len() > 1, "twenty retries all waited {delays:?}");
    }

    #[test]
    fn a_policy_from_attempts_reconnects_only_when_they_allow_it() {
        let every = ConnectAttempts::limited(3, Duration::from_secs(5));
        assert_eq!(ReconnectPolicy::from_attempts(&every).max_attempts, 3);
        let first_only = every.without_reconnect();
        assert_eq!(ReconnectPolicy::from_attempts(&first_only).max_attempts, 0);
        assert_eq!(ReconnectPolicy::default().max_attempts, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_reconnect_waits_between_one_and_two_initial_backoffs() {
        let policy = ReconnectPolicy {
            max_attempts: 1,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
        };
        for _ in 0..10 {
            let lifecycle = ConnectionLifecycle::spawn(
                MockTransport::new(MockTransportConfig {
                    force_disconnect_after: Some(Duration::from_millis(10)),
                    ..Default::default()
                }),
                ConnectTarget::new("mock"),
                policy,
                None,
            );
            let mut events = lifecycle.subscribe_events();
            let mut lost_at = None;
            let waited = loop {
                match events.recv().await.expect("lifecycle events") {
                    TransportEvent::Disconnected => lost_at = Some(tokio::time::Instant::now()),
                    TransportEvent::StateChanged(TransportState::Connected) => {
                        if let Some(lost_at) = lost_at {
                            break lost_at.elapsed();
                        }
                    }
                    _ => {}
                }
            };
            assert!(
                waited >= Duration::from_secs(1) && waited < Duration::from_secs(2),
                "{waited:?}"
            );
        }
    }

    fn quick_retry() -> ReconnectPolicy {
        ReconnectPolicy {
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
    async fn a_subscriber_that_came_late_reads_the_attempt_and_the_pause_it_missed() {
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
        let pause = |retrying: Option<Retrying>| retrying.map(|r| (r.failed, r.of, r.after));
        assert_eq!(pause(lifecycle.retrying()), Some((1, 3, PAUSE)));

        tokio::time::advance(PAUSE).await;
        settle().await;
        assert_eq!(lifecycle.attempt().map(|begun| begun.attempt), Some(2));
        assert_eq!(
            pause(lifecycle.retrying()),
            Some((2, 3, PAUSE)),
            "the pause after the second replaced the first"
        );

        advance_until(|| matches!(lifecycle.state(), TransportState::Failed(_))).await;
        assert_eq!(lifecycle.attempt(), None, "gone once the connect gave up");
        assert_eq!(lifecycle.retrying(), None);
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
        assert_eq!(lifecycle.retrying(), None);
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
        unanswered_over(MockTransport::new(MockTransportConfig::default()), limit)
    }

    fn unanswered_over<T: Transport>(transport: T, limit: Option<u32>) -> ConnectionLifecycle {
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
            transport,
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

    /// Never ready in either direction: a peer that neither sends nor reads.
    struct Silent;

    impl tokio::io::AsyncRead for Silent {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for Silent {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Connects to a [`Silent`] peer: every write and resize waits forever, and so does
    /// `close` when `close_hangs`.
    struct Stalled {
        close_hangs: bool,
        closes: Arc<AtomicUsize>,
        events: broadcast::Sender<TransportEvent>,
    }

    impl Stalled {
        fn new(close_hangs: bool) -> Self {
            Self {
                close_hangs,
                closes: Arc::default(),
                events: broadcast::channel(4).0,
            }
        }
    }

    impl Transport for Stalled {
        async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
            Ok(())
        }

        fn split(&mut self) -> TransportHalves {
            TransportHalves {
                reader: Box::new(Silent),
                writer: Box::new(Silent),
            }
        }

        async fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), TransportError> {
            std::future::pending().await
        }

        async fn close(&mut self) -> Result<(), TransportError> {
            self.closes.fetch_add(1, AtomicOrdering::SeqCst);
            if self.close_hangs {
                std::future::pending::<()>().await;
            }
            Ok(())
        }

        fn state(&self) -> TransportState {
            TransportState::Connected
        }

        fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
            self.events.subscribe()
        }
    }

    fn stalled(close_hangs: bool) -> (ConnectionLifecycle, TaskProbe, Arc<AtomicUsize>) {
        let transport = Stalled::new(close_hangs);
        let closes = transport.closes.clone();
        let lifecycle = ConnectionLifecycle::spawn(
            transport,
            ConnectTarget::new("stalled"),
            ReconnectPolicy::default(),
            None,
        );
        let probe = lifecycle.task_probe();
        (lifecycle, probe, closes)
    }

    /// Connects to a peer that sends without end; what is written to it comes out of `far`.
    struct Flooding {
        near: Option<tokio::io::DuplexStream>,
        events: broadcast::Sender<TransportEvent>,
    }

    impl Transport for Flooding {
        async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
            Ok(())
        }

        fn split(&mut self) -> TransportHalves {
            TransportHalves {
                reader: Box::new(tokio::io::repeat(b'x')),
                writer: Box::new(self.near.take().expect("split once")),
            }
        }

        async fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), TransportError> {
            Ok(())
        }

        async fn close(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        fn state(&self) -> TransportState {
            TransportState::Connected
        }

        fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
            self.events.subscribe()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn input_goes_out_while_the_receiver_takes_no_output() {
        let (near, mut far) = tokio::io::duplex(64);
        let lifecycle = ConnectionLifecycle::spawn(
            Flooding {
                near: Some(near),
                events: broadcast::channel(4).0,
            },
            ConnectTarget::new("flooding"),
            ReconnectPolicy::default(),
            None,
        );
        let output = lifecycle.take_data_rx().expect("the receiver");
        settle().await;
        assert_eq!(output.len(), DATA_CAPACITY, "the receiver is behind");

        lifecycle.write(vec![3]).await.unwrap();

        let mut typed = [0];
        let read = tokio::io::AsyncReadExt::read_exact(&mut far, &mut typed);
        tokio::time::timeout(Duration::from_secs(1), read)
            .await
            .expect("the input is stuck behind the output")
            .unwrap();
        assert_eq!(typed, [3]);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_lifecycle_during_a_write_the_peer_never_takes_ends_the_task() {
        let (lifecycle, probe, closes) = stalled(false);
        settle().await;
        lifecycle.write(b"typed".to_vec()).await.unwrap();
        settle().await;
        assert_eq!(lifecycle.state(), TransportState::Connected);
        assert_eq!(probe.active(), 1);

        drop(lifecycle);
        settle().await;

        assert_eq!(probe.active(), 0, "the write held the task");
        assert_eq!(closes.load(AtomicOrdering::SeqCst), 1, "closed gracefully");
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_lifecycle_during_a_resize_that_never_finishes_ends_the_task() {
        let (lifecycle, probe, _closes) = stalled(false);
        settle().await;
        lifecycle.resize(120, 40).await.unwrap();
        settle().await;
        assert_eq!(probe.active(), 1);

        drop(lifecycle);
        settle().await;

        assert_eq!(probe.active(), 0, "the resize held the task");
    }

    #[tokio::test(start_paused = true)]
    async fn the_keepalive_ends_a_connection_whose_write_the_peer_never_takes() {
        let lifecycle = unanswered_over(Stalled::new(false), Some(3));
        settle().await;
        lifecycle.write(b"typed".to_vec()).await.unwrap();
        settle().await;

        for _ in 0..3 {
            tokio::time::advance(Duration::from_secs(10)).await;
            settle().await;
        }

        assert_eq!(
            lifecycle.state(),
            TransportState::Failed(ErrorKind::Keepalive)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_lifecycle_whose_close_never_returns_is_aborted_after_the_grace() {
        let (lifecycle, probe, closes) = stalled(true);
        settle().await;
        lifecycle.write(b"typed".to_vec()).await.unwrap();
        settle().await;

        drop(lifecycle);
        settle().await;
        assert_eq!(closes.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(probe.active(), 1, "the close gets its grace");

        tokio::time::advance(DROP_GRACE).await;
        settle().await;

        assert_eq!(probe.active(), 0, "the hung close held the task");
    }

    /// Reconnects up to `max_attempts` times to a [`MockTransport`] the peer drops `up_for`
    /// after each connect.
    fn dropped_after(
        up_for: Duration,
        max_attempts: u32,
    ) -> (ConnectionLifecycle, Arc<AtomicUsize>) {
        let mock = MockTransport::new(MockTransportConfig {
            force_disconnect_after: Some(up_for),
            ..Default::default()
        });
        let connects = mock.connect_counter();
        let policy = ReconnectPolicy {
            max_attempts,
            ..quick_retry()
        };
        let lifecycle = ConnectionLifecycle::spawn(mock, ConnectTarget::new("mock"), policy, None);
        (lifecycle, connects)
    }

    /// Advances paused time in `step`s, `steps` times, unless the lifecycle failed first.
    async fn run_for(lifecycle: &ConnectionLifecycle, step: Duration, steps: usize) {
        settle().await;
        for _ in 0..steps {
            if matches!(lifecycle.state(), TransportState::Failed(_)) {
                return;
            }
            tokio::time::advance(step).await;
            settle().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_closes_every_connection_at_once_is_given_up_after_max_attempts() {
        let (lifecycle, connects) = dropped_after(Duration::from_millis(10), 3);

        run_for(&lifecycle, Duration::from_millis(5), 2000).await;

        assert_eq!(lifecycle.state(), TransportState::Failed(ErrorKind::Io));
        assert_eq!(
            connects.load(AtomicOrdering::SeqCst),
            4,
            "the first and 3 more"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_stayed_up_starts_the_reconnect_count_again() {
        let up_for = STABLE_CONNECTION + Duration::from_secs(1);
        let (lifecycle, connects) = dropped_after(up_for, 1);

        run_for(&lifecycle, Duration::from_millis(100), 1000).await;

        assert!(
            connects.load(AtomicOrdering::SeqCst) >= 3,
            "reconnected after every stable connection"
        );
        assert!(!matches!(lifecycle.state(), TransportState::Failed(_)));
    }

    #[tokio::test(start_paused = true)]
    async fn unlimited_attempts_keep_reconnecting_to_a_peer_that_closes_at_once() {
        let (lifecycle, connects) = dropped_after(Duration::from_millis(10), u32::MAX);

        run_for(&lifecycle, Duration::from_millis(5), 2000).await;

        assert!(connects.load(AtomicOrdering::SeqCst) >= 20);
        assert!(!matches!(lifecycle.state(), TransportState::Failed(_)));
    }
}
