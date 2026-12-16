//! The byte pump between one session's transport and its terminal, with backpressure in both
//! directions.
//!
//! # Output (transport to terminal)
//!
//! The `ConnectionLifecycle` read loop fills a bounded channel (64 reads of at most 8 KiB);
//! the pump's output task drains it, joins reads into chunks of at most
//! [`FEED_CHUNK_BYTES`] (one `TermParser::feed` call each) and hands them to the UI thread,
//! which feeds them with `Terminal::feed`. At most [`OUTPUT_WINDOW`] chunks are in flight to
//! the UI: the output task takes a credit per chunk and the UI returns it
//! ([`Pump::consumed`]) after feeding. When the UI falls behind, the output task stops
//! reading, the lifecycle channel fills, the lifecycle stops reading the transport and the
//! transport's own flow control (TCP window, SSH channel window, serial driver buffer) pushes
//! back on the peer. Memory ahead of the parser is therefore bounded per session (about
//! `OUTPUT_WINDOW * 64 KiB` here plus the lifecycle's 512 KiB), however fast the remote
//! writes. Each chunk is its own UI message, so the UI thread yields between chunks.
//!
//! # Input (terminal to transport)
//!
//! Keys, pastes, mouse and focus reports ([`InputSink`]) and the parser's replies
//! ([`ReplyChannel`]) are called on the UI thread and must not block. They go into one
//! [`InputQueue`] bounded by bytes: [`InputSink::room`] reports what is left (paste chunks wait
//! for room), and bytes that do not fit are dropped with a log line rather than blocking. The
//! pump's input task writes the queue to the lifecycle in order. Resizes go through a `watch`
//! channel on the same task (the latest size wins), so a resize never waits behind a large
//! output burst and never drops in-flight data.
//!
//! # Teardown
//!
//! Dropping the [`Pump`] (or [`Pump::shutdown`]) cancels both tasks; they drop their share
//! of the lifecycle, whose `Drop` cancels its supervisor, which closes the transport. Nothing
//! keeps running after a tab closes: every task holds a [`LiveGuard`] so tests can prove it.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Semaphore, broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use transitus_core::sync::MutexExt;
use transitus_proto::attempts::{Attempt, Retrying};
use transitus_proto::lifecycle::{ConnectionLifecycle, TaskProbe};
use transitus_proto::transport::{TransportEvent, TransportState};
use transitus_ssh::events::SshEvent;
use transitus_telnet::NegotiatedOptions;
use transitus_term::reply::ReplyChannel;

pub use transitus_term::parser::FEED_CHUNK_BYTES;

use crate::widgets::terminal::InputSink;
use crate::workspace::{LiveGuard, LiveTracker};

/// Output chunks in flight between the output task and the UI thread, per session.
pub const OUTPUT_WINDOW: usize = 4;
/// Pump events queued for the UI thread, per session (chunks are limited by the window).
const UI_QUEUE: usize = 16;
/// User input and terminal replies waiting for the transport, per session.
pub const INPUT_QUEUE_BYTES: usize = 256 * 1024;

/// A piece of remote output; never printed (it may hold anything the host sent).
#[derive(Clone, PartialEq, Eq)]
pub struct Chunk(pub Vec<u8>);

impl fmt::Debug for Chunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Chunk({} bytes)", self.0.len())
    }
}

/// What the pump tells the UI thread, in order.
#[derive(Clone, Debug)]
pub enum PumpEvent {
    /// Feed this to the terminal, then call [`Pump::consumed`].
    Output(Chunk),
    /// The output burst ended: a good moment to flush the session log.
    Idle,
    /// A lifecycle state change or health event.
    Transport(TransportEvent),
    /// SSH detail: banner, negotiated algorithms, auth method, warnings, session end.
    Ssh(SshEvent),
    /// Telnet: whether the server echoes (the options watch; reset on every connect).
    RemoteEcho(bool),
    /// The transport side ended for good (the lifecycle stopped); no more events follow.
    Ended,
}

/// One connection's input channel and the bytes waiting in it.
struct Channel {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    queued: AtomicUsize,
}

struct InputShared {
    current: Mutex<Option<Arc<Channel>>>,
    capacity: usize,
    dropped: AtomicUsize,
}

/// The bounded, non-blocking input path of one session. It outlives connections: the terminal
/// keeps the same sink and reply channel across reconnects, and each connection
/// [`attach`](Self::attach)es a fresh channel. Without a connection input is dropped.
#[derive(Clone)]
pub struct InputQueue(Arc<InputShared>);

impl fmt::Debug for InputQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputQueue")
            .field("room", &self.room())
            .finish_non_exhaustive()
    }
}

impl Default for InputQueue {
    fn default() -> Self {
        Self::new(INPUT_QUEUE_BYTES)
    }
}

impl InputQueue {
    pub fn new(capacity: usize) -> Self {
        Self(Arc::new(InputShared {
            current: Mutex::new(None),
            capacity,
            dropped: AtomicUsize::new(0),
        }))
    }

    fn current(&self) -> Option<Arc<Channel>> {
        self.0.current.lock_recover().clone()
    }

    /// Starts a new connection's channel (replacing the previous one) and returns its
    /// receiving end for the pump.
    pub fn attach(&self) -> InputReceiver {
        let (tx, rx) = mpsc::unbounded_channel();
        let channel = Arc::new(Channel {
            tx,
            queued: AtomicUsize::new(0),
        });
        *self.0.current.lock_recover() = Some(channel.clone());
        InputReceiver { rx, channel }
    }

    /// No connection: input is dropped until the next [`attach`](Self::attach).
    pub fn detach(&self) {
        self.0.current.lock_recover().take();
    }

    /// Queues `bytes` for the transport. Never blocks: returns false (and drops them) when no
    /// connection is attached or they do not fit.
    pub fn push(&self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let Some(channel) = self.current() else {
            self.0.dropped.fetch_add(bytes.len(), Ordering::Relaxed);
            return false;
        };
        let fits = channel
            .queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                (queued + bytes.len() <= self.0.capacity).then_some(queued + bytes.len())
            })
            .is_ok();
        if !fits || channel.tx.send(bytes.to_vec()).is_err() {
            if fits {
                channel.queued.fetch_sub(bytes.len(), Ordering::AcqRel);
            }
            self.0.dropped.fetch_add(bytes.len(), Ordering::Relaxed);
            tracing::debug!(
                bytes = bytes.len(),
                "session input dropped: queue full or closed"
            );
            return false;
        }
        true
    }

    /// Bytes that fit right now; 0 without a connection (pastes wait).
    pub fn room(&self) -> usize {
        self.current().map_or(0, |channel| {
            self.0
                .capacity
                .saturating_sub(channel.queued.load(Ordering::Acquire))
        })
    }

    /// Bytes dropped so far because they did not fit or nothing was connected.
    pub fn dropped(&self) -> usize {
        self.0.dropped.load(Ordering::Relaxed)
    }

    /// The terminal's input sink over this queue.
    pub fn sink(&self) -> Box<dyn InputSink> {
        Box::new(QueueSink(self.clone()))
    }

    /// The parser's reply channel over this queue.
    pub fn reply(&self) -> Box<dyn ReplyChannel> {
        Box::new(QueueSink(self.clone()))
    }
}

/// [`InputSink`] and [`ReplyChannel`] over an [`InputQueue`].
struct QueueSink(InputQueue);

impl InputSink for QueueSink {
    fn send(&mut self, bytes: &[u8]) {
        self.0.push(bytes);
    }

    fn room(&self) -> usize {
        self.0.room()
    }
}

impl ReplyChannel for QueueSink {
    fn send(&mut self, bytes: &[u8]) {
        self.0.push(bytes);
    }
}

/// The pump's end of one connection's input channel.
pub struct InputReceiver {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    channel: Arc<Channel>,
}

impl InputReceiver {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    /// `len` bytes left the queue (handed to the lifecycle).
    fn done(&self, len: usize) {
        self.channel.queued.fetch_sub(len, Ordering::AcqRel);
    }
}

/// What a connection gives the pump: the running lifecycle and the protocol's side channels.
pub struct PumpSources {
    pub lifecycle: ConnectionLifecycle,
    /// SSH events, subscribed before the lifecycle started so none is missed.
    pub ssh_events: Option<broadcast::Receiver<SshEvent>>,
    /// Telnet option changes.
    pub telnet_options: Option<watch::Receiver<NegotiatedOptions>>,
}

/// One connection's running pump. Dropping it tears the connection down (see the module docs).
pub struct Pump {
    cancel: CancellationToken,
    lifecycle: Arc<ConnectionLifecycle>,
    resize: watch::Sender<Option<(u16, u16)>>,
    credits: Arc<Semaphore>,
    task_probe: TaskProbe,
}

impl fmt::Debug for Pump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pump")
            .field("state", &self.lifecycle.state())
            .finish_non_exhaustive()
    }
}

impl Pump {
    /// Starts the output and input tasks on the current tokio runtime. Returns the pump and
    /// the receiver of its events for the UI thread. `tracker` counts the two tasks.
    pub fn spawn(
        sources: PumpSources,
        input: InputReceiver,
        tracker: Option<&LiveTracker>,
    ) -> (Self, mpsc::Receiver<PumpEvent>) {
        let PumpSources {
            lifecycle,
            ssh_events,
            telnet_options,
        } = sources;
        let cancel = CancellationToken::new();
        let credits = Arc::new(Semaphore::new(OUTPUT_WINDOW));
        let (ui_tx, ui_rx) = mpsc::channel(UI_QUEUE);
        let (resize_tx, resize_rx) = watch::channel(None);
        let task_probe = lifecycle.task_probe();
        let data = lifecycle.take_data_rx();
        // The lifecycle is already running and may have changed state, begun an attempt or failed
        // one and paused before this subscription: what is read after subscribing is sent first,
        // so nothing is missed.
        let events = lifecycle.subscribe_events();
        let initial = lifecycle.state();
        let attempt = lifecycle.attempt();
        let retrying = lifecycle.retrying();
        let lifecycle = Arc::new(lifecycle);

        let output = OutputTask {
            initial: Some(initial),
            attempt,
            retrying,
            data,
            events: Some(events),
            ssh: ssh_events,
            options: telnet_options,
            ui: ui_tx,
            credits: credits.clone(),
            cancel: cancel.clone(),
            pending: None,
        };
        let guard = tracker.map(LiveTracker::guard);
        tokio::spawn(output.run(guard));

        let guard = tracker.map(LiveTracker::guard);
        tokio::spawn(input_task(
            lifecycle.clone(),
            input,
            resize_rx,
            cancel.clone(),
            guard,
        ));

        (
            Self {
                cancel,
                lifecycle,
                resize: resize_tx,
                credits,
                task_probe,
            },
            ui_rx,
        )
    }

    /// Asks the transport to resize its PTY/window (a no-op for serial). Never blocks; the
    /// latest size wins.
    pub fn resize(&self, cols: u16, rows: u16) {
        self.resize.send_replace(Some((cols, rows)));
    }

    /// The UI fed one output chunk: the output task may send another.
    pub fn consumed(&self) {
        self.credits.add_permits(1);
    }

    /// The lifecycle's current state.
    pub fn state(&self) -> TransportState {
        self.lifecycle.state()
    }

    /// Counts the lifecycle's own tasks (supervisor, keepalive) for leak tests.
    pub fn task_probe(&self) -> TaskProbe {
        self.task_probe.clone()
    }

    /// Stops both tasks and with them the connection.
    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct OutputTask {
    /// The lifecycle state when the pump subscribed, sent before any event.
    initial: Option<TransportState>,
    /// The attempt of the first connect when the pump subscribed, sent before the state.
    attempt: Option<Attempt>,
    /// The pause after that attempt failed, when the pump subscribed during it; sent after the
    /// attempt.
    retrying: Option<Retrying>,
    data: Option<mpsc::Receiver<Vec<u8>>>,
    events: Option<broadcast::Receiver<TransportEvent>>,
    ssh: Option<broadcast::Receiver<SshEvent>>,
    options: Option<watch::Receiver<NegotiatedOptions>>,
    ui: mpsc::Sender<PumpEvent>,
    credits: Arc<Semaphore>,
    cancel: CancellationToken,
    /// A read that did not fit into the previous chunk.
    pending: Option<Vec<u8>>,
}

async fn recv_broadcast<T: Clone>(
    rx: &mut Option<broadcast::Receiver<T>>,
) -> Result<T, broadcast::error::RecvError> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn options_changed(
    rx: &mut Option<watch::Receiver<NegotiatedOptions>>,
) -> Result<bool, watch::error::RecvError> {
    match rx {
        Some(rx) => {
            rx.changed().await?;
            Ok(rx.borrow_and_update().remote_echo)
        }
        None => std::future::pending().await,
    }
}

impl OutputTask {
    async fn run(mut self, _guard: Option<LiveGuard>) {
        if self.run_until_ended().await {
            // Events the lifecycle sent just before it stopped (its final state).
            while let Some(Ok(event)) = self.events.as_mut().map(broadcast::Receiver::try_recv) {
                if !self.send(PumpEvent::Transport(event)).await {
                    return;
                }
            }
            let _ = self.send(PumpEvent::Ended).await;
        }
    }

    /// Forwards everything until the data channel closes (true) or the pump is cancelled or
    /// the UI is gone (false).
    async fn run_until_ended(&mut self) -> bool {
        if let Some(attempt) = self.attempt.take()
            && !self
                .send(PumpEvent::Transport(TransportEvent::Attempt(attempt)))
                .await
        {
            return false;
        }
        if let Some(retrying) = self.retrying.take()
            && !self
                .send(PumpEvent::Transport(TransportEvent::Retrying(retrying)))
                .await
        {
            return false;
        }
        if let Some(state) = self.initial.take()
            && !self
                .send(PumpEvent::Transport(TransportEvent::StateChanged(state)))
                .await
        {
            return false;
        }
        let Some(mut data) = self.data.take() else {
            return true;
        };
        loop {
            let event = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return false,
                event = recv_broadcast(&mut self.events) => match event {
                    Ok(event) => PumpEvent::Transport(event),
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        tracing::debug!(missed, "session pump missed lifecycle events");
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        self.events = None;
                        continue;
                    }
                },
                event = recv_broadcast(&mut self.ssh) => match event {
                    Ok(event) => PumpEvent::Ssh(event),
                    Err(broadcast::error::RecvError::Lagged(missed)) => {
                        tracing::debug!(missed, "session pump missed ssh events");
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        self.ssh = None;
                        continue;
                    }
                },
                echo = options_changed(&mut self.options) => match echo {
                    Ok(echo) => PumpEvent::RemoteEcho(echo),
                    Err(_) => {
                        self.options = None;
                        continue;
                    }
                },
                read = next_read(&mut self.pending, &mut data) => match read {
                    Some(first) => {
                        let chunk = self.gather(first, &mut data);
                        if !self.take_credit().await {
                            return false;
                        }
                        if !self.send(PumpEvent::Output(Chunk(chunk))).await {
                            return false;
                        }
                        if self.pending.is_none() && data.is_empty() {
                            PumpEvent::Idle
                        } else {
                            continue;
                        }
                    }
                    None => return true,
                },
            };
            if !self.send(event).await {
                return false;
            }
        }
    }

    /// Joins `first` with the reads already waiting, up to [`FEED_CHUNK_BYTES`].
    fn gather(&mut self, mut chunk: Vec<u8>, data: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
        if chunk.len() > FEED_CHUNK_BYTES {
            self.pending = Some(chunk.split_off(FEED_CHUNK_BYTES));
            return chunk;
        }
        while let Ok(next) = data.try_recv() {
            if chunk.len() + next.len() > FEED_CHUNK_BYTES {
                self.pending = Some(next);
                break;
            }
            chunk.extend_from_slice(&next);
        }
        chunk
    }

    async fn take_credit(&self) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            permit = self.credits.acquire() => match permit {
                Ok(permit) => {
                    permit.forget();
                    true
                }
                Err(_) => false,
            },
        }
    }

    async fn send(&self, event: PumpEvent) -> bool {
        tokio::select! {
            () = self.cancel.cancelled() => false,
            sent = self.ui.send(event) => sent.is_ok(),
        }
    }
}

/// The carried-over read first, else the next one from the lifecycle.
async fn next_read(
    pending: &mut Option<Vec<u8>>,
    data: &mut mpsc::Receiver<Vec<u8>>,
) -> Option<Vec<u8>> {
    match pending.take() {
        Some(read) => Some(read),
        None => data.recv().await,
    }
}

async fn input_task(
    lifecycle: Arc<ConnectionLifecycle>,
    mut input: InputReceiver,
    mut resize: watch::Receiver<Option<(u16, u16)>>,
    cancel: CancellationToken,
    _guard: Option<LiveGuard>,
) {
    let (mut input_open, mut resize_open) = (true, true);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            changed = resize.changed(), if resize_open => {
                if changed.is_err() {
                    resize_open = false;
                    continue;
                }
                let size = *resize.borrow_and_update();
                if let Some((cols, rows)) = size {
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        result = lifecycle.resize(cols, rows) => {
                            if let Err(err) = result {
                                tracing::debug!(error = %err, "session resize not delivered");
                            }
                        }
                    }
                }
            }
            bytes = input.recv(), if input_open => match bytes {
                Some(bytes) => {
                    let len = bytes.len();
                    tokio::select! {
                        () = cancel.cancelled() => return,
                        result = lifecycle.write(bytes) => {
                            input.done(len);
                            if let Err(err) = result {
                                tracing::debug!(error = %err, "session input not delivered");
                            }
                        }
                    }
                }
                None => input_open = false,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use transitus_proto::attempts::ConnectAttempts;
    use transitus_proto::lifecycle::ReconnectPolicy;
    use transitus_proto::transport::{ConnectTarget, Transport, TransportError, TransportHalves};

    use super::*;
    use crate::session::test_support::{RecordingTransport, bounded, wait_until};

    fn spawn(
        transport: RecordingTransport,
        tracker: &LiveTracker,
    ) -> (Pump, mpsc::Receiver<PumpEvent>, InputQueue) {
        let lifecycle = ConnectionLifecycle::spawn(
            transport,
            ConnectTarget::new("test"),
            ReconnectPolicy::default(),
            None,
        );
        let queue = InputQueue::default();
        let (pump, rx) = Pump::spawn(
            PumpSources {
                lifecycle,
                ssh_events: None,
                telnet_options: None,
            },
            queue.attach(),
            Some(tracker),
        );
        (pump, rx, queue)
    }

    async fn next_output(rx: &mut mpsc::Receiver<PumpEvent>) -> Vec<u8> {
        loop {
            match bounded(rx.recv()).await.expect("pump running") {
                PumpEvent::Output(Chunk(bytes)) => return bytes,
                _ => continue,
            }
        }
    }

    #[test]
    fn the_input_queue_is_bounded_by_bytes_and_never_blocks() {
        let queue = InputQueue::new(10);
        assert_eq!(queue.room(), 0, "nothing attached");
        assert!(!queue.push(b"lost"));

        let mut receiver = queue.attach();
        assert_eq!(queue.room(), 10);
        assert!(queue.push(b"123456"));
        assert!(!queue.push(b"78901"), "would exceed the bound");
        assert!(queue.push(b"7890"));
        assert_eq!(queue.room(), 0);
        assert_eq!(queue.dropped(), 4 + 5);

        let first = receiver.rx.try_recv().expect("queued");
        receiver.done(first.len());
        assert_eq!(queue.room(), 6);

        queue.detach();
        assert_eq!(queue.room(), 0);
    }

    #[test]
    fn a_new_connection_starts_with_an_empty_queue() {
        let queue = InputQueue::new(8);
        let _old = queue.attach();
        assert!(queue.push(b"12345678"));

        let _new = queue.attach();
        assert_eq!(queue.room(), 8);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn output_is_chunked_for_the_parser_and_input_reaches_the_transport() {
        let tracker = LiveTracker::default();
        let transport = RecordingTransport::new();
        let peer = transport.peer();
        let (pump, mut rx, queue) = spawn(transport.clone(), &tracker);

        let payload = vec![b'x'; FEED_CHUNK_BYTES + 1000];
        let writer = tokio::spawn({
            let peer = peer.clone();
            let payload = payload.clone();
            async move { peer.send(&payload).await }
        });
        let mut received = Vec::new();
        while received.len() < payload.len() {
            let chunk = next_output(&mut rx).await;
            assert!(chunk.len() <= FEED_CHUNK_BYTES, "one feed call per chunk");
            received.extend(chunk);
            pump.consumed();
        }
        writer.await.expect("writer");
        assert_eq!(received, payload);

        assert!(queue.push(b"ls\r"));
        wait_until(|| transport.written() == b"ls\r").await;

        drop(pump);
        wait_until(|| tracker.live() == 0).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_ui_holds_the_remote_back_instead_of_buffering() {
        let tracker = LiveTracker::default();
        let transport = RecordingTransport::new();
        let peer = transport.peer();
        let (pump, mut rx, _queue) = spawn(transport, &tracker);

        // 8 MiB from the remote while the UI never returns a credit.
        let total = 8 * 1024 * 1024;
        let writer = tokio::spawn({
            let peer = peer.clone();
            async move { peer.send(&vec![b'y'; total]).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut in_flight = 0;
        while let Ok(event) = rx.try_recv() {
            if let PumpEvent::Output(Chunk(bytes)) = event {
                in_flight += bytes.len();
            }
        }
        assert!(
            in_flight <= OUTPUT_WINDOW * FEED_CHUNK_BYTES,
            "{in_flight} bytes reached the UI without credit"
        );
        assert!(!writer.is_finished(), "the remote is held back");
        let accepted = peer.accepted();
        assert!(
            accepted < total / 2,
            "the transport took {accepted} of {total} bytes with nobody consuming"
        );

        drop(pump);
        writer.abort();
        wait_until(|| tracker.live() == 0).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_resize_reaches_the_transport_within_one_pump_cycle() {
        let tracker = LiveTracker::default();
        let transport = RecordingTransport::new();
        let peer = transport.peer();
        let (pump, mut rx, _queue) = spawn(transport.clone(), &tracker);
        wait_until(|| pump.state() == TransportState::Connected).await;

        // Output keeps flowing while the resize happens.
        peer.send(b"before").await;
        pump.resize(132, 50);
        peer.send(b"after").await;

        wait_until(|| transport.resizes() == [(132, 50)]).await;
        let mut seen = Vec::new();
        while seen.len() < b"beforeafter".len() {
            seen.extend(next_output(&mut rx).await);
            pump.consumed();
        }
        assert_eq!(seen, b"beforeafter", "no in-flight data dropped");

        // Rapid resizes coalesce to the latest.
        pump.resize(10, 10);
        pump.resize(100, 40);
        wait_until(|| transport.resizes().last() == Some(&(100, 40))).await;
        drop(pump);
        wait_until(|| tracker.live() == 0).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_closed_remote_ends_the_pump_with_the_final_state() {
        let tracker = LiveTracker::default();
        let transport = RecordingTransport::new();
        let peer = transport.peer();
        let (pump, mut rx, _queue) = spawn(transport, &tracker);
        wait_until(|| pump.state() == TransportState::Connected).await;

        peer.hang_up();

        let mut states = Vec::new();
        loop {
            match bounded(rx.recv()).await {
                Some(PumpEvent::Transport(TransportEvent::StateChanged(state))) => {
                    states.push(state)
                }
                Some(PumpEvent::Ended) | None => break,
                Some(_) => {}
            }
        }
        assert!(
            states
                .iter()
                .any(|s| matches!(s, TransportState::Failed(_))),
            "{states:?}"
        );
        drop(pump);
        wait_until(|| tracker.live() == 0).await;
    }

    /// Refuses every connect, as a closed port does.
    struct Refusing;

    impl Transport for Refusing {
        async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
            Err(TransportError::Transient("refused".into()))
        }

        fn split(&mut self) -> TransportHalves {
            unreachable!("never connected")
        }

        async fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), TransportError> {
            Ok(())
        }

        async fn close(&mut self) -> Result<(), TransportError> {
            Ok(())
        }

        fn state(&self) -> TransportState {
            TransportState::Closed
        }

        fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
            broadcast::channel(1).1
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pump_that_starts_during_a_pause_between_attempts_sends_the_pause() {
        let tracker = LiveTracker::default();
        let lifecycle = ConnectionLifecycle::spawn_attempting(
            Refusing,
            ConnectTarget::new("test"),
            ConnectAttempts::new(3, Some(Duration::from_secs(5)), Duration::from_secs(60)),
            None,
        );
        // The first attempt failed before anything subscribed.
        wait_until(|| lifecycle.retrying().is_some()).await;

        let queue = InputQueue::default();
        let (pump, mut rx) = Pump::spawn(
            PumpSources {
                lifecycle,
                ssh_events: None,
                telnet_options: None,
            },
            queue.attach(),
            Some(&tracker),
        );

        let mut first = Vec::new();
        while first.len() < 3 {
            match bounded(rx.recv()).await.expect("pump running") {
                PumpEvent::Transport(event) => first.push(event),
                _ => continue,
            }
        }
        assert!(
            matches!(
                first.as_slice(),
                [
                    TransportEvent::Attempt(Attempt { attempt: 1, .. }),
                    TransportEvent::Retrying(Retrying { failed: 1, .. }),
                    TransportEvent::StateChanged(TransportState::Connecting),
                ]
            ),
            "{first:?}"
        );
        drop(pump);
        wait_until(|| tracker.live() == 0).await;
    }
}
