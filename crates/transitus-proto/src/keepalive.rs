//! Keepalive scheduling for a [`Transport`](crate::transport::Transport):
//! protocol-native keepalive (an injected hook - SSH's
//! `keepalive@openssh.com` request, Telnet's NOP, ... - the actual payload
//! construction is protocol-specific and out of scope here), TCP
//! keepalive (a socket-option helper applied once at connect time, not
//! scheduled), and a custom string/key-sequence sent after an idle
//! threshold, via the same write path used for user input.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::broadcast;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use transitus_core::model::{KeepaliveProfile, KeepaliveSequence};

use crate::BoxFuture;
use crate::lifecycle::TaskProbe;
use crate::transport::{TransportError, TransportEvent};

/// Tracks time since the last read/write activity on a connection, so the
/// custom keepalive can wait for an idle threshold before sending.
///
/// Uses [`tokio::time::Instant`], not `std::time::Instant`: only the former
/// respects `tokio::time::pause`/`advance`, which the keepalive timing
/// tests rely on instead of real sleeps.
pub struct ActivityTracker {
    started: Instant,
    last_activity_millis: AtomicU64,
}

impl ActivityTracker {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            last_activity_millis: AtomicU64::new(0),
        }
    }

    /// Records activity now.
    pub fn mark(&self) {
        let elapsed = self.started.elapsed().as_millis() as u64;
        self.last_activity_millis.store(elapsed, Ordering::Relaxed);
    }

    /// Time elapsed since the last [`mark`](Self::mark) call (or since
    /// construction, if never marked).
    pub fn idle_for(&self) -> Duration {
        let elapsed = self.started.elapsed().as_millis() as u64;
        let last = self.last_activity_millis.load(Ordering::Relaxed);
        Duration::from_millis(elapsed.saturating_sub(last))
    }
}

impl Default for ActivityTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Protocol-native keepalive hook: the protocol crate's own round-trip
/// keepalive (SSH's `keepalive@openssh.com` request, Telnet's NOP, ...).
/// `Ok` resets the missed-keepalive count; `Err` counts as one missed
/// keepalive.
#[derive(Clone)]
pub struct ProtocolKeepaliveHook(
    Arc<dyn Fn() -> BoxFuture<'static, Result<(), TransportError>> + Send + Sync>,
);

impl ProtocolKeepaliveHook {
    pub fn new<F, Fut>(hook: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), TransportError>> + Send + 'static,
    {
        Self(Arc::new(move || Box::pin(hook())))
    }

    async fn call(&self) -> Result<(), TransportError> {
        (self.0)().await
    }
}

/// Custom keepalive write hook: writes `payload` through the same
/// protocol-native write path the protocol crate uses for user input, so a
/// custom keepalive never bypasses e.g. SSH channel framing.
#[derive(Clone)]
pub struct CustomKeepaliveHook(
    Arc<dyn Fn(KeepaliveSequence) -> BoxFuture<'static, Result<(), TransportError>> + Send + Sync>,
);

impl CustomKeepaliveHook {
    pub fn new<F, Fut>(hook: F) -> Self
    where
        F: Fn(KeepaliveSequence) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), TransportError>> + Send + 'static,
    {
        Self(Arc::new(move |seq| Box::pin(hook(seq))))
    }

    /// Runs the hook once for `payload`, returning the transport's error if it cannot send.
    pub async fn call(&self, payload: KeepaliveSequence) -> Result<(), TransportError> {
        (self.0)(payload).await
    }
}

/// Hooks a [`KeepaliveScheduler`] drives; both are optional so a profile
/// with only one mechanism configured does not require a no-op stand-in
/// for the other.
#[derive(Clone, Default)]
pub struct KeepaliveHooks {
    pub protocol: Option<ProtocolKeepaliveHook>,
    pub custom_write: Option<CustomKeepaliveHook>,
}

/// Drives protocol-native and custom keepalives for one connection as a
/// single background task. TCP keepalive is not scheduled here - see
/// [`apply_tcp_keepalive`], called once by the protocol crate right after
/// connect.
pub struct KeepaliveScheduler {
    cancel: CancellationToken,
    tripped: CancellationToken,
}

impl KeepaliveScheduler {
    /// Spawns the scheduler's background task, guarded by `probe` so
    /// teardown tests can observe it exit after [`drop`](Self::drop)
    /// cancels it.
    pub fn spawn(
        profile: KeepaliveProfile,
        hooks: KeepaliveHooks,
        activity: Arc<ActivityTracker>,
        events: broadcast::Sender<TransportEvent>,
        probe: TaskProbe,
    ) -> Self {
        let cancel = CancellationToken::new();
        let tripped = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task_tripped = tripped.clone();
        let guard = probe.guard();
        tokio::spawn(async move {
            let _guard = guard;
            run(profile, hooks, activity, events, task_cancel, task_tripped).await;
        });
        Self { cancel, tripped }
    }

    /// Cancelled once the protocol keepalive missed its limit: the connection is to be ended.
    pub fn tripped(&self) -> CancellationToken {
        self.tripped.clone()
    }
}

impl Drop for KeepaliveScheduler {
    fn drop(&mut self) {
        // Sole shutdown signal for the spawned task: it does not observe
        // any channel closing, so removing this call leaves the task
        // running forever - the mutation the teardown test guards
        // against.
        self.cancel.cancel();
    }
}

async fn run(
    profile: KeepaliveProfile,
    hooks: KeepaliveHooks,
    activity: Arc<ActivityTracker>,
    events: broadcast::Sender<TransportEvent>,
    cancel: CancellationToken,
    tripped: CancellationToken,
) {
    let protocol_loop = protocol_keepalive_loop(&profile, &hooks, &events, &cancel, &tripped);
    let custom_loop = custom_keepalive_loop(&profile, &hooks, &activity, &cancel);
    tokio::join!(protocol_loop, custom_loop);
}

async fn protocol_keepalive_loop(
    profile: &KeepaliveProfile,
    hooks: &KeepaliveHooks,
    events: &broadcast::Sender<TransportEvent>,
    cancel: &CancellationToken,
    tripped: &CancellationToken,
) {
    let (Some(interval), Some(hook)) = (profile.protocol_keepalive, hooks.protocol.as_ref()) else {
        return;
    };
    let mut missed = 0u32;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(interval) => {}
        }
        match hook.call().await {
            Ok(()) => missed = 0,
            Err(_) => {
                missed += 1;
                // A limit of 0 never ends the connection.
                if let Some(max) = profile.protocol_keepalive_count_max
                    && max > 0
                    && missed >= max
                {
                    let _ = events.send(TransportEvent::KeepaliveTimeout { missed });
                    tripped.cancel();
                    return;
                }
            }
        }
    }
}

async fn custom_keepalive_loop(
    profile: &KeepaliveProfile,
    hooks: &KeepaliveHooks,
    activity: &Arc<ActivityTracker>,
    cancel: &CancellationToken,
) {
    let (Some(custom), Some(hook)) = (profile.custom.as_ref(), hooks.custom_write.as_ref()) else {
        return;
    };
    loop {
        let idle = activity.idle_for();
        if idle < custom.idle_threshold {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(custom.idle_threshold - idle) => {}
            }
            continue;
        }
        let _ = hook.call(custom.payload.clone()).await;
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(custom.interval) => {}
        }
    }
}

/// Socket setup for an interactive connection: Nagle off (a failure is returned) and, with an
/// `idle` time, TCP keepalive (best-effort: a failure is logged at debug and does not fail an
/// otherwise good connection).
pub fn tune_interactive_socket(
    stream: &tokio::net::TcpStream,
    idle: Option<Duration>,
) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    if let Some(idle) = idle
        && let Err(err) = apply_tcp_keepalive(stream, idle)
    {
        tracing::debug!(error = %err, "TCP keepalive could not be enabled");
    }
    Ok(())
}

/// Applies TCP-level keepalive (`SO_KEEPALIVE`, idle time, and
/// interval/retry-count where the platform exposes them) to `stream`.
/// Called once by the protocol crate right after a successful TCP connect -
/// not scheduled by [`KeepaliveScheduler`], since the kernel drives it from
/// there on.
pub fn apply_tcp_keepalive(stream: &tokio::net::TcpStream, idle: Duration) -> std::io::Result<()> {
    let socket = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(idle)
        .with_interval(idle)
        .with_retries(3);
    socket.set_tcp_keepalive(&keepalive)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::Ordering;

    use transitus_core::model::{CustomKeepalive, KeepaliveProfileId};

    use super::*;
    use crate::mock::{MockTransport, MockTransportConfig};

    fn test_profile(custom: CustomKeepalive) -> KeepaliveProfile {
        KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "test".into(),
            protocol_keepalive: None,
            protocol_keepalive_count_max: None,
            tcp_keepalive: None,
            custom: Some(custom),
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        }
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn custom_keepalive_waits_for_idle_threshold_then_repeats_on_interval() {
        let mock = MockTransport::new(MockTransportConfig::default());
        let hook = mock.custom_keepalive_hook();
        let activity = Arc::new(ActivityTracker::new());
        let (events, _rx) = broadcast::channel(8);
        let probe = TaskProbe::new();

        let profile = test_profile(CustomKeepalive {
            payload: KeepaliveSequence::Text("\0".into()),
            interval: Duration::from_secs(30),
            idle_threshold: Duration::from_secs(60),
        });
        let hooks = KeepaliveHooks {
            protocol: None,
            custom_write: Some(hook),
        };
        let scheduler = KeepaliveScheduler::spawn(profile, hooks, activity, events, probe);
        settle().await; // let the task run once so it registers its first sleep before we advance time

        tokio::time::advance(Duration::from_secs(59)).await;
        settle().await;
        assert_eq!(
            mock.write_log().len(),
            0,
            "must not send before idle threshold"
        );

        tokio::time::advance(Duration::from_secs(2)).await;
        settle().await;
        assert_eq!(
            mock.write_log().len(),
            1,
            "must send once idle threshold elapses"
        );

        tokio::time::advance(Duration::from_secs(30)).await;
        settle().await;
        assert_eq!(
            mock.write_log().len(),
            2,
            "must repeat every interval while still idle"
        );

        drop(scheduler);
    }

    /// Counts how often the wrapped future is polled, i.e. how often its task is woken.
    struct PollCounter<F> {
        inner: Pin<Box<F>>,
        polls: Arc<AtomicU64>,
    }

    impl<F: Future> Future for PollCounter<F> {
        type Output = F::Output;

        fn poll(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            self.polls.fetch_add(1, Ordering::Relaxed);
            self.inner.as_mut().poll(cx)
        }
    }

    /// An idle session costs the scheduler task one wakeup per configured interval and
    /// nothing in between (no ticking, no polling of the activity tracker). Fifty idle sessions
    /// then add up to well under two wakeups per second. Fails if the loops are changed to
    /// poll, if a shorter timer is added, or if a hook fires more often than configured.
    #[tokio::test(start_paused = true)]
    async fn idle_scheduler_wakes_only_when_a_keepalive_is_due() {
        let calls = Arc::new(AtomicU64::new(0));
        let counted = calls.clone();
        let protocol = ProtocolKeepaliveHook::new(move || {
            let counted = counted.clone();
            async move {
                counted.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        });
        let custom_calls = Arc::new(AtomicU64::new(0));
        let custom_counted = custom_calls.clone();
        let custom = CustomKeepaliveHook::new(move |_| {
            let custom_counted = custom_counted.clone();
            async move {
                custom_counted.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        });
        let mut profile = test_profile(CustomKeepalive {
            payload: KeepaliveSequence::Text("\0".into()),
            interval: Duration::from_secs(60),
            idle_threshold: Duration::from_secs(120),
        });
        profile.protocol_keepalive = Some(Duration::from_secs(30));
        profile.protocol_keepalive_count_max = Some(3);
        let hooks = KeepaliveHooks {
            protocol: Some(protocol),
            custom_write: Some(custom),
        };
        let (events, _rx) = broadcast::channel(8);
        let cancel = CancellationToken::new();
        let polls = Arc::new(AtomicU64::new(0));
        let task = PollCounter {
            inner: Box::pin(run(
                profile,
                hooks,
                Arc::new(ActivityTracker::new()),
                events,
                cancel.clone(),
                CancellationToken::new(),
            )),
            polls: polls.clone(),
        };
        let handle = tokio::spawn(task);
        settle().await;

        // Ten minutes in one-second steps: a polling loop would be woken on every step.
        for _ in 0..600 {
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
        }
        let protocol_calls = calls.load(Ordering::SeqCst);
        let custom_sends = custom_calls.load(Ordering::SeqCst);
        let wakeups = polls.load(Ordering::Relaxed);

        assert_eq!(protocol_calls, 20, "one protocol keepalive per 30 s");
        assert_eq!(
            custom_sends, 9,
            "first custom write after the 120 s threshold, then one per 60 s"
        );
        // Spawn poll + 20 protocol timers + 1 threshold timer + 9 custom intervals.
        assert!(
            wakeups <= 32,
            "scheduler task woke {wakeups} times in 600 s for {protocol_calls} + {custom_sends} keepalives"
        );

        cancel.cancel();
        handle.await.expect("scheduler task ends on cancel");
    }

    #[tokio::test(start_paused = true)]
    async fn protocol_keepalive_missed_replies_emit_timeout_after_count_max() {
        let mock = MockTransport::new(MockTransportConfig::default());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let failing_calls = calls.clone();
        let hook = ProtocolKeepaliveHook::new(move || {
            let failing_calls = failing_calls.clone();
            async move {
                failing_calls.fetch_add(1, Ordering::SeqCst);
                Err(TransportError::Keepalive("no reply".into()))
            }
        });
        let activity = Arc::new(ActivityTracker::new());
        let (events, mut rx) = broadcast::channel(8);
        let probe = TaskProbe::new();

        let mut profile = test_profile(CustomKeepalive {
            payload: KeepaliveSequence::Text("x".into()),
            interval: Duration::from_secs(9999),
            idle_threshold: Duration::from_secs(9999),
        });
        profile.protocol_keepalive = Some(Duration::from_secs(10));
        profile.protocol_keepalive_count_max = Some(2);
        let hooks = KeepaliveHooks {
            protocol: Some(hook),
            custom_write: None,
        };
        let scheduler = KeepaliveScheduler::spawn(profile, hooks, activity, events, probe);
        settle().await; // let the task run once so it registers its first sleep before we advance time

        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(
            rx.try_recv().is_err(),
            "must not time out on the first miss"
        );
        assert!(!scheduler.tripped().is_cancelled(), "not before the limit");

        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            rx.try_recv(),
            Ok(TransportEvent::KeepaliveTimeout { missed: 2 })
        );
        assert!(
            scheduler.tripped().is_cancelled(),
            "the limit ends the connection"
        );

        tokio::time::advance(Duration::from_secs(100)).await;
        settle().await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the probes stop at the limit"
        );

        let _ = mock;
        drop(scheduler);
    }

    #[tokio::test(start_paused = true)]
    async fn a_miss_limit_of_zero_never_ends_the_connection() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let failing_calls = calls.clone();
        let hook = ProtocolKeepaliveHook::new(move || {
            let failing_calls = failing_calls.clone();
            async move {
                failing_calls.fetch_add(1, Ordering::SeqCst);
                Err(TransportError::Keepalive("no reply".into()))
            }
        });
        let (events, mut rx) = broadcast::channel(8);
        let mut profile = test_profile(CustomKeepalive {
            payload: KeepaliveSequence::Text("x".into()),
            interval: Duration::from_secs(9999),
            idle_threshold: Duration::from_secs(9999),
        });
        profile.protocol_keepalive = Some(Duration::from_secs(10));
        profile.protocol_keepalive_count_max = Some(0);
        let hooks = KeepaliveHooks {
            protocol: Some(hook),
            custom_write: None,
        };
        let scheduler = KeepaliveScheduler::spawn(
            profile,
            hooks,
            Arc::new(ActivityTracker::new()),
            events,
            TaskProbe::new(),
        );
        settle().await;

        for _ in 0..50 {
            tokio::time::advance(Duration::from_secs(10)).await;
            settle().await;
        }

        assert_eq!(calls.load(Ordering::SeqCst), 50, "it keeps probing");
        assert!(rx.try_recv().is_err(), "no timeout is reported");
        assert!(!scheduler.tripped().is_cancelled());
    }
}
