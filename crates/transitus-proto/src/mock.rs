//! In-memory [`MockTransport`] implementing
//! [`Transport`](crate::transport::Transport) over a [`tokio::io::duplex`]
//! pair, reusable by every protocol crate's own test suite (SSH, Telnet support
//! Telnet, Serial), not just this crate's.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncWrite, DuplexStream};
use tokio::sync::broadcast;

use transitus_core::model::KeepaliveSequence;

use crate::keepalive::{CustomKeepaliveHook, ProtocolKeepaliveHook};
use crate::transport::{
    ConnectTarget, EVENTS_CAPACITY, Transport, TransportError, TransportEvent, TransportHalves,
    TransportState,
};

/// Configures a [`MockTransport`] instance's simulated behavior.
#[derive(Clone, Debug)]
pub struct MockTransportConfig {
    /// Delay before `connect` resolves, simulating network latency.
    pub connect_delay: Duration,
    /// If set, the connection is dropped (the reader sees EOF) this long
    /// after a successful connect, simulating a forced disconnect.
    pub force_disconnect_after: Option<Duration>,
    /// `tokio::io::duplex` buffer capacity backing the connection.
    pub buffer_capacity: usize,
}

impl Default for MockTransportConfig {
    fn default() -> Self {
        Self {
            connect_delay: Duration::ZERO,
            force_disconnect_after: None,
            buffer_capacity: 8192,
        }
    }
}

/// An in-memory [`Transport`] backed by a [`tokio::io::duplex`] pair: bytes
/// written to the writer half returned by [`Transport::split`] arrive
/// readable on the peer half returned by [`MockTransport::take_peer`], and
/// vice versa.
pub struct MockTransport {
    config: MockTransportConfig,
    connect_calls: Arc<AtomicUsize>,
    targets: Arc<Mutex<Vec<ConnectTarget>>>,
    writes: Arc<Mutex<Vec<Vec<u8>>>>,
    keepalive_calls: Arc<AtomicUsize>,
    state: TransportState,
    events: broadcast::Sender<TransportEvent>,
    client_half: Option<DuplexStream>,
    peer_half: Option<DuplexStream>,
}

impl MockTransport {
    pub fn new(config: MockTransportConfig) -> Self {
        let (events, _) = broadcast::channel(EVENTS_CAPACITY);
        Self {
            config,
            connect_calls: Arc::new(AtomicUsize::new(0)),
            targets: Arc::default(),
            writes: Arc::new(Mutex::new(Vec::new())),
            keepalive_calls: Arc::new(AtomicUsize::new(0)),
            state: TransportState::Closed,
            events,
            client_half: None,
            peer_half: None,
        }
    }

    /// Number of times `connect` has been called.
    pub fn connect_call_count(&self) -> usize {
        self.connect_calls.load(Ordering::SeqCst)
    }

    /// A live handle to the connect-call counter, for tests that need to
    /// inspect it after this `MockTransport` has been moved elsewhere (for
    /// example into [`ConnectionLifecycle::spawn`](crate::lifecycle::ConnectionLifecycle::spawn)).
    pub fn connect_counter(&self) -> Arc<AtomicUsize> {
        self.connect_calls.clone()
    }

    /// A live handle to the targets `connect` was called with, in order, readable after this
    /// `MockTransport` has been moved into a lifecycle.
    pub fn target_log(&self) -> Arc<Mutex<Vec<ConnectTarget>>> {
        self.targets.clone()
    }

    /// Every chunk written through [`Transport::split`]'s writer half or a
    /// [`custom_keepalive_hook`](Self::custom_keepalive_hook) call, in
    /// order.
    pub fn write_log(&self) -> Vec<Vec<u8>> {
        self.writes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Number of times a hook from
    /// [`protocol_keepalive_hook`](Self::protocol_keepalive_hook) has been
    /// invoked.
    pub fn keepalive_call_count(&self) -> usize {
        self.keepalive_calls.load(Ordering::SeqCst)
    }

    /// Takes the peer half of the duplex pair created by the most recent
    /// `connect`, letting a test read bytes the transport wrote or write
    /// bytes for the transport to read. `None` before the first connect, or
    /// if already taken, or if `force_disconnect_after` claimed it.
    pub fn take_peer(&mut self) -> Option<DuplexStream> {
        self.peer_half.take()
    }

    /// A [`ProtocolKeepaliveHook`] that counts its invocations (see
    /// [`keepalive_call_count`](Self::keepalive_call_count)) and always
    /// succeeds.
    pub fn protocol_keepalive_hook(&self) -> ProtocolKeepaliveHook {
        let calls = self.keepalive_calls.clone();
        ProtocolKeepaliveHook::new(move || {
            let calls = calls.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })
    }

    /// A [`CustomKeepaliveHook`] that records its payload into
    /// [`write_log`](Self::write_log) as bytes, without needing a live
    /// connection.
    pub fn custom_keepalive_hook(&self) -> CustomKeepaliveHook {
        let writes = self.writes.clone();
        CustomKeepaliveHook::new(move |payload| {
            let writes = writes.clone();
            async move {
                writes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(sequence_to_bytes(&payload));
                Ok(())
            }
        })
    }
}

fn sequence_to_bytes(payload: &KeepaliveSequence) -> Vec<u8> {
    match payload {
        KeepaliveSequence::Text(text) => text.clone().into_bytes(),
        KeepaliveSequence::Keys(keys) => keys.join("+").into_bytes(),
    }
}

impl Transport for MockTransport {
    async fn connect(&mut self, target: ConnectTarget) -> Result<(), TransportError> {
        self.connect_calls.fetch_add(1, Ordering::SeqCst);
        self.targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(target);
        if !self.config.connect_delay.is_zero() {
            tokio::time::sleep(self.config.connect_delay).await;
        }

        let (client, peer) = tokio::io::duplex(self.config.buffer_capacity);
        self.client_half = Some(client);
        self.peer_half = Some(peer);
        self.state = TransportState::Connected;
        let _ = self
            .events
            .send(TransportEvent::StateChanged(TransportState::Connected));

        if let Some(delay) = self.config.force_disconnect_after
            && let Some(peer) = self.peer_half.take()
        {
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                drop(peer);
            });
        }
        Ok(())
    }

    #[expect(
        clippy::expect_used,
        reason = "Transport::split documents a panic when called before connect or twice"
    )]
    fn split(&mut self) -> TransportHalves {
        let half = self
            .client_half
            .take()
            .expect("split called before connect, or more than once");
        let (reader, writer) = tokio::io::split(half);
        let writer = LoggingWriter::new(writer, self.writes.clone());
        TransportHalves {
            reader: Box::new(reader),
            writer: Box::new(writer),
        }
    }

    async fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), TransportError> {
        Ok(())
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        self.client_half = None;
        self.peer_half = None;
        self.state = TransportState::Closed;
        let _ = self
            .events
            .send(TransportEvent::StateChanged(TransportState::Closed));
        Ok(())
    }

    fn state(&self) -> TransportState {
        self.state
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.events.subscribe()
    }
}

/// Wraps an [`AsyncWrite`] to record every successfully written chunk into
/// a shared log, backing [`MockTransport::write_log`].
struct LoggingWriter<W> {
    inner: W,
    log: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl<W> LoggingWriter<W> {
    fn new(inner: W, log: Arc<Mutex<Vec<Vec<u8>>>>) -> Self {
        Self { inner, log }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for LoggingWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            this.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(buf[..*n].to_vec());
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_write_log_stays_readable_after_a_holder_panicked() {
        let transport = MockTransport::new(MockTransportConfig::default());
        let writes = transport.writes.clone();
        let poisoner = std::thread::spawn(move || {
            let _held = writes.lock().unwrap();
            panic!("poison the write log");
        });
        assert!(poisoner.join().is_err());
        assert!(transport.writes.is_poisoned());
        assert!(transport.write_log().is_empty());
    }
}
