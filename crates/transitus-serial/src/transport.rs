//! [`SerialTransport`]: the [`Transport`] implementation for serial ports,
//! its user-triggered [`SerialControl`] handle and the reconnect-on-unplug
//! policy helper.
//!
//! ## Reconnect-on-unplug
//! The transport itself makes an unplug *observable*: once the device is
//! gone, reads and writes fail (or hit EOF), which the transport turns into a
//! `BrokenPipe` error, a [`TransportState::Failed`] state and a
//! [`TransportEvent::Disconnected`]. Re-opening the same path on an interval
//! and surfacing `Reconnecting` is the shared
//! [`ConnectionLifecycle`](transitus_proto::lifecycle::ConnectionLifecycle)'s
//! job, exactly as for SSH and Telnet; [`reconnect_policy`] builds the
//! [`ReconnectPolicy`] that makes it retry a serial port indefinitely at a
//! fixed interval (a device that is unplugged may come back an hour later).
//!
//! ## Limitations
//! - Resize is a no-op: serial has no notion of terminal dimensions, and no
//!   out-of-band NAWS-like convention is implemented.
//! - Keepalive does not apply: there is no protocol to keep alive and no TCP
//!   socket, so no keepalive hooks exist for this transport.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::broadcast;
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_proto::transport::{
    ConnectTarget, ErrorKind, Transport, TransportError, TransportEvent, TransportHalves,
    TransportState,
};

use crate::port::{
    PortBackend, SerialConfig, SerialError, SerialLink, SerialPortInfo, SystemBackend,
    is_unplug_error,
};

const EVENTS_CAPACITY: usize = 16;

/// How long [`SerialControl::send_break`] holds the break by default. 250 ms
/// is long enough for every common device (a break must exceed one character
/// time; Cisco/Juniper consoles want 300 ms or less for ROMMON entry).
pub const DEFAULT_BREAK_DURATION: Duration = Duration::from_millis(250);

/// Default pause between attempts to reopen an unplugged port.
pub const DEFAULT_RECONNECT_INTERVAL: Duration = Duration::from_secs(2);

/// A [`ReconnectPolicy`] that keeps retrying the same serial port about
/// every `interval` for as long as the session lives. The lifecycle applies
/// jitter, so an attempt happens between 0.5x and 1x `interval` after the
/// previous one.
pub fn reconnect_policy(interval: Duration) -> ReconnectPolicy {
    ReconnectPolicy {
        enabled: true,
        max_attempts: u32::MAX,
        initial_backoff: interval,
        max_backoff: interval,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The open port shared by the reader half, the writer half and the control
/// handle. `None` once the transport closed it, which releases the OS
/// handle immediately even if a half is still alive somewhere.
struct Shared<L>(Arc<Mutex<Option<L>>>);

impl<L> Clone for Shared<L> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "serial port is closed")
}

/// Modem-control operations on whatever port is currently open.
trait ControlSink: Send + Sync {
    fn set_break(&self, asserted: bool) -> io::Result<()>;
    fn set_dtr(&self, level: bool) -> io::Result<()>;
    fn set_rts(&self, level: bool) -> io::Result<()>;
}

impl<L: SerialLink> ControlSink for Mutex<Option<L>> {
    fn set_break(&self, asserted: bool) -> io::Result<()> {
        lock(self)
            .as_mut()
            .ok_or_else(closed_error)?
            .set_break(asserted)
    }

    fn set_dtr(&self, level: bool) -> io::Result<()> {
        lock(self).as_mut().ok_or_else(closed_error)?.set_dtr(level)
    }

    fn set_rts(&self, level: bool) -> io::Result<()> {
        lock(self).as_mut().ok_or_else(closed_error)?.set_rts(level)
    }
}

/// Explicit, user-triggered control-line actions: break, DTR and RTS. Never
/// invoked automatically.
///
/// Obtained from [`SerialTransport::control`] before the transport is handed
/// to a `ConnectionLifecycle`. It is cloneable and follows the transport
/// across reconnects: it always acts on the currently open port, and returns
/// [`SerialError::NotConnected`] while there is none.
#[derive(Clone, Default)]
pub struct SerialControl {
    sink: Arc<Mutex<Option<Arc<dyn ControlSink>>>>,
}

impl SerialControl {
    fn attach(&self, sink: Arc<dyn ControlSink>) {
        *lock(&self.sink) = Some(sink);
    }

    fn current(&self) -> Result<Arc<dyn ControlSink>, SerialError> {
        lock(&self.sink).clone().ok_or(SerialError::NotConnected)
    }

    fn map(result: io::Result<()>) -> Result<(), SerialError> {
        result.map_err(|err| {
            if err.kind() == io::ErrorKind::NotConnected {
                SerialError::NotConnected
            } else {
                SerialError::Control(err)
            }
        })
    }

    /// Asserts or clears the break condition. Prefer
    /// [`send_break`](Self::send_break), which pairs the two.
    pub fn set_break(&self, asserted: bool) -> Result<(), SerialError> {
        Self::map(self.current()?.set_break(asserted))
    }

    /// Sets the DTR line.
    pub fn set_dtr(&self, level: bool) -> Result<(), SerialError> {
        Self::map(self.current()?.set_dtr(level))
    }

    /// Sets the RTS line.
    pub fn set_rts(&self, level: bool) -> Result<(), SerialError> {
        Self::map(self.current()?.set_rts(level))
    }

    /// Sends a break: asserts it, holds it for `duration`, then clears it.
    /// The break is cleared even if this future is dropped mid-way.
    pub async fn send_break(&self, duration: Duration) -> Result<(), SerialError> {
        let sink = self.current()?;
        Self::map(sink.set_break(true))?;
        let release = BreakRelease {
            sink,
            released: false,
        };
        tokio::time::sleep(duration).await;
        release.finish()
    }
}

/// Clears an asserted break when dropped, so a cancelled
/// [`SerialControl::send_break`] cannot leave the line held.
struct BreakRelease {
    sink: Arc<dyn ControlSink>,
    released: bool,
}

impl BreakRelease {
    fn finish(mut self) -> Result<(), SerialError> {
        self.released = true;
        SerialControl::map(self.sink.set_break(false))
    }
}

impl Drop for BreakRelease {
    fn drop(&mut self) {
        // Only reached un-finished when the future was cancelled; the port
        // may already be gone, so the result is ignored.
        if !self.released {
            let _ = self.sink.set_break(false);
        }
    }
}

/// Transport state plus its event stream, shared with the I/O halves so they
/// can report an unplug from inside a poll.
struct Status {
    state: Mutex<TransportState>,
    events: broadcast::Sender<TransportEvent>,
}

impl Status {
    fn new() -> Self {
        let (events, _) = broadcast::channel(EVENTS_CAPACITY);
        Self {
            state: Mutex::new(TransportState::Closed),
            events,
        }
    }

    fn get(&self) -> TransportState {
        *lock(&self.state)
    }

    fn set(&self, new_state: TransportState) {
        let changed = {
            let mut state = lock(&self.state);
            let changed = *state != new_state;
            *state = new_state;
            changed
        };
        if changed {
            let _ = self.events.send(TransportEvent::StateChanged(new_state));
        }
    }
}

/// One open connection, for reporting its disconnect exactly once.
struct Connection {
    status: Arc<Status>,
    finished: AtomicBool,
}

impl Connection {
    /// The device went away: `Failed(Io)` (an unsolicited disconnect is never
    /// `Closed`) followed by `Disconnected`, once per connection.
    fn report_disconnect(&self) {
        if !self.finished.swap(true, Ordering::SeqCst) {
            self.status.set(TransportState::Failed(ErrorKind::Io));
            let _ = self.status.events.send(TransportEvent::Disconnected);
        }
    }

    /// An explicit close happened; later I/O errors are not disconnects.
    fn finish(&self) {
        self.finished.store(true, Ordering::SeqCst);
    }

    fn map_error(&self, err: io::Error) -> io::Error {
        if is_unplug_error(&err) {
            self.report_disconnect();
            io::Error::new(io::ErrorKind::BrokenPipe, "serial device disconnected")
        } else {
            err
        }
    }
}

/// One direction of the shared port; the transport hands out one as reader
/// and one as writer. Bytes pass through unmodified.
struct Half<L> {
    shared: Shared<L>,
    connection: Arc<Connection>,
}

impl<L: SerialLink> AsyncRead for Half<L> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = lock(&this.shared.0);
        let Some(link) = guard.as_mut() else {
            return Poll::Ready(Err(closed_error()));
        };
        let wants_data = buf.remaining() > 0;
        let before = buf.filled().len();
        match Pin::new(link).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if wants_data && buf.filled().len() == before => {
                this.connection.report_disconnect();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(this.connection.map_error(err))),
            other => other,
        }
    }
}

impl<L: SerialLink> AsyncWrite for Half<L> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut guard = lock(&this.shared.0);
        let Some(link) = guard.as_mut() else {
            return Poll::Ready(Err(closed_error()));
        };
        match Pin::new(link).poll_write(cx, buf) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(this.connection.map_error(err))),
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = lock(&this.shared.0);
        let Some(link) = guard.as_mut() else {
            return Poll::Ready(Err(closed_error()));
        };
        match Pin::new(link).poll_flush(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(this.connection.map_error(err))),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut guard = lock(&this.shared.0);
        let Some(link) = guard.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(link).poll_shutdown(cx)
    }
}

struct Open<L> {
    shared: Shared<L>,
    connection: Arc<Connection>,
    split_taken: bool,
}

/// A [`Transport`] over a serial port. The [`ConnectTarget`] is the device
/// path (`/dev/ttyUSB0`, `COM3`); the line parameters come from the
/// [`SerialConfig`] given at construction.
pub struct SerialTransport<B: PortBackend = SystemBackend> {
    backend: Arc<B>,
    config: SerialConfig,
    status: Arc<Status>,
    control: SerialControl,
    open: Option<Open<B::Link>>,
}

impl SerialTransport<SystemBackend> {
    /// A transport over the machine's real serial ports.
    pub fn new(config: SerialConfig) -> Self {
        Self::with_backend(SystemBackend, config)
    }

    /// The serial ports currently present, for a port picker.
    pub fn list_ports() -> Result<Vec<SerialPortInfo>, SerialError> {
        SystemBackend::list_ports().map_err(|source| SerialError::Open {
            path: "(enumeration)".into(),
            source,
        })
    }
}

impl<B: PortBackend> SerialTransport<B> {
    /// A transport over a custom [`PortBackend`] (a fake, in tests).
    pub fn with_backend(backend: B, config: SerialConfig) -> Self {
        Self {
            backend: Arc::new(backend),
            config,
            status: Arc::new(Status::new()),
            control: SerialControl::default(),
            open: None,
        }
    }

    /// The line parameters connections are opened with.
    pub fn config(&self) -> &SerialConfig {
        &self.config
    }

    /// Opens the next connection with `config`; an open port keeps the
    /// parameters it was opened with.
    pub fn reconfigure(&mut self, config: SerialConfig) {
        self.config = config;
    }

    /// A handle for the user-triggered break/DTR/RTS actions. Take it before
    /// moving the transport into a `ConnectionLifecycle`.
    pub fn control(&self) -> SerialControl {
        self.control.clone()
    }

    /// Closes the open port, if any, releasing the OS handle now.
    fn release(&mut self) {
        if let Some(open) = self.open.take() {
            open.connection.finish();
            lock(&open.shared.0).take();
        }
    }
}

impl<B: PortBackend> Transport for SerialTransport<B> {
    async fn connect(&mut self, target: ConnectTarget) -> Result<(), TransportError> {
        // A reconnect must not keep the previous (dead) handle open: the OS
        // may refuse to reopen the port while it is.
        self.release();
        self.status.set(TransportState::Connecting);

        let path = target.0.trim();
        let opened = if path.is_empty() {
            Err(TransportError::Connect(
                "no serial port selected".to_owned(),
            ))
        } else {
            self.backend.open(path, &self.config).map_err(|err| {
                TransportError::Connect(SerialError::from_open(path, err).to_string())
            })
        };
        let link = match opened {
            Ok(link) => link,
            Err(err) => {
                self.status.set(TransportState::Failed(err.kind()));
                return Err(err);
            }
        };

        let shared = Shared(Arc::new(Mutex::new(Some(link))));
        self.control.attach(shared.0.clone());
        self.open = Some(Open {
            shared,
            connection: Arc::new(Connection {
                status: self.status.clone(),
                finished: AtomicBool::new(false),
            }),
            split_taken: false,
        });
        self.status.set(TransportState::Connected);
        Ok(())
    }

    fn split(&mut self) -> TransportHalves {
        let open = self
            .open
            .as_mut()
            .expect("split called before connect, or after close");
        assert!(!open.split_taken, "split called more than once");
        open.split_taken = true;
        let half = || Half {
            shared: open.shared.clone(),
            connection: open.connection.clone(),
        };
        TransportHalves {
            reader: Box::new(half()),
            writer: Box::new(half()),
        }
    }

    /// No-op: a serial line has no terminal dimensions.
    async fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), TransportError> {
        Ok(())
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        self.release();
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

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;
    use transitus_core::model::{DataBits, FlowControl, Parity, StopBits};
    use transitus_proto::lifecycle::ConnectionLifecycle;

    use super::*;
    use crate::fake::{ControlCall, FakeBackend};

    const WAIT: Duration = Duration::from_secs(5);

    fn transport(backend: &FakeBackend) -> SerialTransport<FakeBackend> {
        SerialTransport::with_backend(backend.clone(), SerialConfig::default())
    }

    async fn connected(backend: &FakeBackend, path: &str) -> SerialTransport<FakeBackend> {
        backend.plug(path);
        let mut transport = transport(backend);
        transport.connect(ConnectTarget::new(path)).await.unwrap();
        transport
    }

    #[test]
    fn reconnect_policy_retries_forever_at_a_fixed_interval() {
        let policy = reconnect_policy(Duration::from_secs(3));
        assert!(policy.enabled);
        assert_eq!(policy.max_attempts, u32::MAX);
        assert_eq!(policy.initial_backoff, Duration::from_secs(3));
        assert_eq!(policy.max_backoff, Duration::from_secs(3));
    }

    #[tokio::test]
    async fn connect_opens_the_path_with_the_configured_line_parameters() {
        let backend = FakeBackend::new();
        backend.plug("/dev/ttyUSB0");
        let config = SerialConfig {
            baud_rate: 115_200,
            data_bits: DataBits::Seven,
            parity: Parity::Even,
            stop_bits: StopBits::Two,
            flow_control: FlowControl::Hardware,
        };
        let mut transport = SerialTransport::with_backend(backend.clone(), config);

        transport
            .connect(ConnectTarget::new("/dev/ttyUSB0"))
            .await
            .unwrap();

        assert_eq!(backend.opens(), vec![("/dev/ttyUSB0".to_owned(), config)]);
        assert_eq!(transport.state(), TransportState::Connected);

        let slower = SerialConfig {
            baud_rate: 9_600,
            ..config
        };
        transport.reconfigure(slower);
        transport
            .connect(ConnectTarget::new("/dev/ttyUSB0"))
            .await
            .unwrap();
        assert_eq!(
            backend.opens().last(),
            Some(&("/dev/ttyUSB0".to_owned(), slower)),
            "the next open uses the new parameters"
        );
    }

    #[tokio::test]
    async fn bytes_pass_through_unmodified_in_both_directions() {
        let backend = FakeBackend::new();
        let mut transport = connected(&backend, "COM3").await;
        let mut peer = backend.take_peer("COM3").unwrap();
        let TransportHalves {
            mut reader,
            mut writer,
        } = transport.split();
        // Includes NUL, 0xFF, ESC, CR/LF and IAC-like bytes: no framing or
        // escaping may be applied.
        let payload = [0x00, 0xFF, 0x1B, b'[', b'A', b'\r', b'\n', 0xFF, 0xFA];

        writer.write_all(&payload).await.unwrap();
        let mut received = vec![0u8; payload.len()];
        timeout(WAIT, peer.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, payload);

        peer.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        timeout(WAIT, reader.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, payload);
    }

    #[tokio::test]
    async fn connecting_to_a_missing_port_fails_with_not_found_guidance() {
        let backend = FakeBackend::new();
        let mut transport = transport(&backend);

        let err = transport
            .connect(ConnectTarget::new("COM9"))
            .await
            .unwrap_err();

        assert!(
            matches!(&err, TransportError::Connect(msg) if msg.contains("COM9") && msg.contains("unplugged"))
        );
        assert_eq!(
            transport.state(),
            TransportState::Failed(ErrorKind::Connect)
        );
    }

    #[tokio::test]
    async fn connecting_without_a_port_path_fails() {
        let backend = FakeBackend::new();
        let mut transport = transport(&backend);

        let err = transport
            .connect(ConnectTarget::new("  "))
            .await
            .unwrap_err();

        assert!(matches!(err, TransportError::Connect(_)));
        assert!(backend.opens().is_empty());
    }

    #[tokio::test]
    async fn permission_denied_open_surfaces_platform_guidance() {
        let backend = FakeBackend::new();
        backend.plug("/dev/ttyUSB0");
        backend.deny_permission(true);
        let mut transport = transport(&backend);

        let err = transport
            .connect(ConnectTarget::new("/dev/ttyUSB0"))
            .await
            .unwrap_err();

        let TransportError::Connect(message) = err else {
            panic!("expected a connect error, got {err:?}");
        };
        assert!(message.contains("/dev/ttyUSB0"));
        if cfg!(target_os = "linux") {
            assert!(message.contains("dialout"), "{message}");
        } else {
            assert!(!message.contains("dialout"), "{message}");
        }
        assert_eq!(
            transport.state(),
            TransportState::Failed(ErrorKind::Connect)
        );
    }

    #[tokio::test]
    async fn control_actions_reach_the_port_and_need_a_connection() {
        let backend = FakeBackend::new();
        backend.plug("COM3");
        let mut transport = transport(&backend);
        let control = transport.control();

        assert!(matches!(
            control.set_dtr(true),
            Err(SerialError::NotConnected)
        ));

        transport.connect(ConnectTarget::new("COM3")).await.unwrap();
        control.set_dtr(true).unwrap();
        control.set_rts(false).unwrap();
        control.set_break(true).unwrap();
        control.set_break(false).unwrap();

        assert_eq!(
            backend.control_calls(),
            vec![
                ControlCall::Dtr(true),
                ControlCall::Rts(false),
                ControlCall::Break(true),
                ControlCall::Break(false),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn send_break_asserts_holds_then_clears() {
        let backend = FakeBackend::new();
        let transport = connected(&backend, "COM3").await;
        let control = transport.control();

        let send = tokio::spawn({
            let control = control.clone();
            async move { control.send_break(DEFAULT_BREAK_DURATION).await }
        });
        tokio::time::sleep(DEFAULT_BREAK_DURATION / 2).await;
        assert_eq!(
            backend.control_calls(),
            vec![ControlCall::Break(true)],
            "break must still be held mid-way"
        );

        send.await.unwrap().unwrap();
        assert_eq!(
            backend.control_calls(),
            vec![ControlCall::Break(true), ControlCall::Break(false)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_send_break_still_clears_the_break() {
        let backend = FakeBackend::new();
        let transport = connected(&backend, "COM3").await;
        let control = transport.control();

        let result = timeout(
            Duration::from_millis(10),
            control.send_break(Duration::from_secs(60)),
        )
        .await;

        assert!(result.is_err(), "the break should have timed out");
        assert_eq!(
            backend.control_calls(),
            vec![ControlCall::Break(true), ControlCall::Break(false)]
        );
    }

    #[tokio::test]
    async fn resize_is_a_noop() {
        let backend = FakeBackend::new();
        let mut transport = connected(&backend, "COM3").await;

        transport.resize(200, 50).await.unwrap();

        assert_eq!(transport.state(), TransportState::Connected);
        assert!(backend.control_calls().is_empty());
    }

    #[tokio::test]
    async fn close_releases_the_port_and_is_idempotent() {
        let backend = FakeBackend::new();
        let mut transport = connected(&backend, "COM3").await;
        let control = transport.control();
        let TransportHalves { mut writer, .. } = transport.split();

        transport.close().await.unwrap();
        transport.close().await.unwrap();

        assert_eq!(transport.state(), TransportState::Closed);
        assert!(matches!(
            control.set_dtr(true),
            Err(SerialError::NotConnected)
        ));
        let err = writer.write_all(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

    #[tokio::test]
    async fn unplug_is_reported_once_and_resolves_to_failed_not_closed() {
        let backend = FakeBackend::new();
        let mut transport = connected(&backend, "COM3").await;
        let mut events = transport.subscribe_events();
        let TransportHalves {
            mut reader,
            mut writer,
        } = transport.split();
        let mut buf = [0u8; 8];

        let pending_read = tokio::spawn(async move { reader.read(&mut buf).await });
        tokio::task::yield_now().await;
        backend.unplug("COM3");

        let err = timeout(WAIT, pending_read)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert!(err.to_string().contains("disconnected"));
        // The writer noticing the same unplug must not report it twice.
        assert!(writer.write_all(b"x").await.is_err());

        assert_eq!(transport.state(), TransportState::Failed(ErrorKind::Io));
        assert_eq!(
            events.recv().await.unwrap(),
            TransportEvent::StateChanged(TransportState::Failed(ErrorKind::Io))
        );
        assert_eq!(events.recv().await.unwrap(), TransportEvent::Disconnected);
        assert!(events.try_recv().is_err(), "unplug must be reported once");
    }

    #[tokio::test]
    async fn eof_on_the_read_side_counts_as_a_disconnect() {
        let backend = FakeBackend::new();
        let mut transport = connected(&backend, "COM3").await;
        let peer = backend.take_peer("COM3").unwrap();
        let TransportHalves { mut reader, .. } = transport.split();

        drop(peer);
        let mut buf = [0u8; 8];
        let read = timeout(WAIT, reader.read(&mut buf)).await.unwrap().unwrap();

        assert_eq!(read, 0);
        assert_eq!(transport.state(), TransportState::Failed(ErrorKind::Io));
    }

    #[tokio::test]
    async fn explicit_close_is_not_reported_as_a_disconnect() {
        let backend = FakeBackend::new();
        let mut transport = connected(&backend, "COM3").await;
        let mut events = transport.subscribe_events();
        let TransportHalves { mut reader, .. } = transport.split();

        transport.close().await.unwrap();
        let mut buf = [0u8; 8];
        assert!(reader.read(&mut buf).await.is_err());

        assert_eq!(
            events.recv().await.unwrap(),
            TransportEvent::StateChanged(TransportState::Closed)
        );
        assert!(events.try_recv().is_err());
    }

    async fn wait_for_state(lifecycle: &ConnectionLifecycle, wanted: TransportState) {
        timeout(WAIT, async {
            while lifecycle.state() != wanted {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "timed out waiting for {wanted:?}, at {:?}",
                lifecycle.state()
            )
        });
    }

    #[tokio::test]
    async fn unplug_triggers_reconnecting_and_recovers_when_replugged() {
        let backend = FakeBackend::new();
        backend.plug("COM3");
        let lifecycle = ConnectionLifecycle::spawn(
            transport(&backend),
            ConnectTarget::new("COM3"),
            reconnect_policy(Duration::from_millis(10)),
            None,
        );
        wait_for_state(&lifecycle, TransportState::Connected).await;
        let mut events = lifecycle.subscribe_events();
        let mut data = lifecycle.take_data_rx().unwrap();

        backend.unplug("COM3");

        let mut seen = Vec::new();
        timeout(WAIT, async {
            while !seen.contains(&TransportEvent::StateChanged(TransportState::Reconnecting)) {
                seen.push(events.recv().await.unwrap());
            }
        })
        .await
        .expect("the lifecycle must surface Reconnecting after an unplug");
        assert!(seen.contains(&TransportEvent::Disconnected), "{seen:?}");

        // Still gone: it keeps trying rather than giving up. Wait for an actual
        // failed retry (initial open + one more) instead of a fixed sleep, which
        // a starved runtime can outlast before any retry runs.
        let com3_opens = || {
            backend
                .opens()
                .iter()
                .filter(|(path, _)| path == "COM3")
                .count()
        };
        timeout(WAIT, async {
            while com3_opens() < 2 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("the lifecycle must retry the open while the port is unplugged");
        assert_ne!(lifecycle.state(), TransportState::Connected);
        assert!(!matches!(lifecycle.state(), TransportState::Failed(_)));

        backend.plug("COM3");
        wait_for_state(&lifecycle, TransportState::Connected).await;

        let mut peer = backend.take_peer("COM3").expect("reopened the same path");
        peer.write_all(b"login: ").await.unwrap();
        let chunk = timeout(WAIT, data.recv()).await.unwrap().unwrap();
        assert_eq!(chunk, b"login: ");
        assert!(
            com3_opens() >= 3,
            "initial open, at least one failed retry, then the successful reopen"
        );
    }

    #[tokio::test]
    async fn without_a_reconnect_policy_an_unplug_ends_in_failed() {
        let backend = FakeBackend::new();
        backend.plug("COM3");
        let lifecycle = ConnectionLifecycle::spawn(
            transport(&backend),
            ConnectTarget::new("COM3"),
            ReconnectPolicy::default(),
            None,
        );
        wait_for_state(&lifecycle, TransportState::Connected).await;

        backend.unplug("COM3");

        wait_for_state(&lifecycle, TransportState::Failed(ErrorKind::Io)).await;
    }

    #[test]
    fn list_ports_reports_backend_failures_and_paths() {
        let backend = FakeBackend::new();
        assert!(backend.list().unwrap().is_empty());
        backend.plug("COM1");
        backend.plug("COM2");
        let paths: Vec<_> = backend
            .list()
            .unwrap()
            .into_iter()
            .map(|p| p.path)
            .collect();
        assert_eq!(paths, ["COM1", "COM2"]);
        backend.fail_listing(true);
        assert!(backend.list().is_err());
    }
}
