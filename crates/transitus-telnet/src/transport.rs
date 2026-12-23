//! [`TelnetTransport`]: the Telnet implementation of
//! [`Transport`](transitus_proto::transport::Transport).
//!
//! ## Shape
//! `Transport::split` must hand out plain `AsyncRead`/`AsyncWrite` halves,
//! but Telnet is not a plain byte pipe: the read side has to answer
//! negotiation, the write side has to escape `IAC`, and `resize` and
//! keepalive must write to the same socket without interleaving inside a
//! user write. So each connection runs two tasks:
//!
//! - a **write task** owns the socket's write half and drains a bounded
//!   queue of whole frames (user input, negotiation replies, `NAWS`
//!   reports, `NOP` keepalives), so frames never interleave;
//! - a **read task** owns the read half, runs the [`TelnetSession`] and
//!   pushes decoded terminal data through a bounded in-memory pipe that
//!   backs the reader half, queueing protocol replies on the write queue.
//!
//! The writer half escapes user bytes and enqueues them. Both queues are
//! bounded, so a slow consumer or a stalled peer applies backpressure and
//! nothing grows without limit.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::{CancellationToken, PollSender};

use transitus_core::sync::MutexExt;
use transitus_proto::keepalive::{
    CustomKeepaliveHook, ProtocolKeepaliveHook, tune_interactive_socket,
};
use transitus_proto::transport::{
    ConnectTarget, ErrorKind, StateCell, Transport, TransportError, TransportEvent,
    TransportHalves, TransportState,
};

use crate::config::{DEFAULT_PORT, TelnetConfig};
use crate::iac::{IAC, NOP};
use crate::login::{AutoLogin, LoginSource, TelnetLogin};
use crate::negotiate::NegotiatedOptions;
use crate::session::TelnetSession;

/// Frames queued between producers and the write task.
const WRITE_QUEUE: usize = 32;
/// Decoded-data pipe between the read task and the reader half.
const DATA_PIPE_BYTES: usize = 16 * 1024;
const READ_BUFFER: usize = 8 * 1024;
/// Most user bytes turned into one frame, bounding a frame at twice this.
const MAX_WRITE_CHUNK: usize = 8 * 1024;
/// How long teardown waits for a task or the socket shutdown.
const TEARDOWN_GRACE: Duration = Duration::from_secs(1);

/// A warning a UI must show for the whole life of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityWarning {
    /// Stable identifier for the UI to key on.
    pub code: &'static str,
    pub message: &'static str,
    /// Always `false` for the warnings this crate raises: a persistent
    /// indicator, not a one-time dialog.
    pub dismissible: bool,
}

/// Telnet sends credentials and session data in cleartext.
pub const UNENCRYPTED_WARNING: SecurityWarning = SecurityWarning {
    code: "telnet.unencrypted",
    message: "Unencrypted connection: Telnet sends your username, password and all session data \
              in cleartext. Use SSH where possible.",
    dismissible: false,
};

enum WriteCommand {
    Frame(Vec<u8>),
    Shutdown,
}

/// State shared between the transport handle, the keepalive hook, the
/// writer half and both tasks.
struct Shared {
    cell: StateCell,
    /// Bumped on every connect attempt so a task from a torn-down
    /// connection can never change the state of its successor. Held across
    /// every state change, so checking it and changing the state are one step.
    generation: Mutex<u64>,
    session: Mutex<TelnetSession>,
    writer: Mutex<Option<mpsc::Sender<WriteCommand>>>,
    options: watch::Sender<NegotiatedOptions>,
    /// The prompts of this connection still to answer with the chosen credential.
    login: Mutex<Option<AutoLogin>>,
}

impl Shared {
    fn emit(&self, event: TransportEvent) {
        self.cell.emit(event);
    }

    fn state(&self) -> TransportState {
        self.cell.get()
    }

    fn sender(&self) -> Option<mpsc::Sender<WriteCommand>> {
        self.writer.lock_recover().clone()
    }

    /// Queues `frame` as one write; a miss when not connected or the queue is full.
    fn send_keepalive(&self, frame: Vec<u8>) -> Result<(), TransportError> {
        let sender = self
            .sender()
            .ok_or_else(|| TransportError::Keepalive("not connected".into()))?;
        sender
            .try_send(WriteCommand::Frame(frame))
            .map_err(|error| TransportError::Keepalive(error.to_string()))
    }

    /// Enters `Connecting` for a new attempt and returns its generation.
    fn begin_connect(&self) -> u64 {
        let generation = {
            let mut generation = self.generation.lock_recover();
            *generation += 1;
            self.cell.replace(TransportState::Connecting);
            *generation
        };
        self.emit(TransportEvent::StateChanged(TransportState::Connecting));
        generation
    }

    fn set_state(&self, generation: u64, new_state: TransportState) -> bool {
        {
            let current = self.generation.lock_recover();
            if *current != generation {
                return false;
            }
            self.cell.replace(new_state);
        }
        self.emit(TransportEvent::StateChanged(new_state));
        true
    }

    /// The connection of `generation` dropped without an explicit close:
    /// `Failed`, never `Closed`, per the transport contract.
    fn fail(&self, generation: u64) {
        {
            let current = self.generation.lock_recover();
            if *current != generation || self.cell.get() != TransportState::Connected {
                return;
            }
            self.cell.replace(TransportState::Failed(ErrorKind::Io));
        }
        self.emit(TransportEvent::Disconnected);
        self.emit(TransportEvent::StateChanged(TransportState::Failed(
            ErrorKind::Io,
        )));
    }

    fn publish_options(&self, options: NegotiatedOptions) {
        self.options.send_if_modified(|current| {
            let changed = *current != options;
            *current = options;
            changed
        });
    }
}

/// Everything belonging to one live connection.
struct Connection {
    cancel: CancellationToken,
    halves: Option<TransportHalves>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        // Dropping the transport (or replacing a connection) stops both
        // tasks; nothing is left running against a dead handle.
        self.cancel.cancel();
    }
}

/// Telnet [`Transport`]: plain TCP, IAC negotiation for `ECHO`, `SGA`,
/// `BINARY`, `NAWS` and `TTYPE`, transparent `IAC` escaping.
pub struct TelnetTransport {
    config: TelnetConfig,
    window: (u16, u16),
    shared: Arc<Shared>,
    login: Option<Arc<dyn LoginSource>>,
    /// The credential read for the current connection.
    armed: Option<TelnetLogin>,
    connection: Option<Connection>,
}

impl TelnetTransport {
    pub fn new(config: TelnetConfig) -> Self {
        let window = (config.cols, config.rows);
        let (options, _) = watch::channel(NegotiatedOptions::default());
        let shared = Shared {
            cell: StateCell::new(),
            generation: Mutex::new(0),
            session: Mutex::new(TelnetSession::new(&config, window)),
            writer: Mutex::new(None),
            options,
            login: Mutex::new(None),
        };
        Self {
            config,
            window,
            shared: Arc::new(shared),
            login: None,
            armed: None,
            connection: None,
        }
    }

    /// Signs in with the credential `source` gives on every connect: the server's login and
    /// password prompts are answered once each as the text arrives ([`AutoLogin`]). Without a
    /// source nothing is sent, and a source that fails ends the connect before anything is dialled.
    pub fn set_login(&mut self, source: impl LoginSource + 'static) {
        self.login = Some(Arc::new(source));
    }

    async fn read_login(&mut self) -> Result<(), TransportError> {
        self.armed = match &self.login {
            Some(source) => Some(source.login().await.map_err(TransportError::Auth)?),
            None => None,
        };
        Ok(())
    }

    /// The warning the session UI must display for the whole session
    /// lifetime, in every connection state. Telnet is cleartext by design;
    /// there is no encrypted variant to switch to.
    pub fn security_warning(&self) -> SecurityWarning {
        UNENCRYPTED_WARNING
    }

    /// The options currently in effect (for example whether the server
    /// echoes, so the UI must not).
    pub fn options(&self) -> NegotiatedOptions {
        *self.shared.options.borrow()
    }

    /// Subscribes to option changes; `TransportEvent` has no variant for
    /// them (for example a server toggling `ECHO` around a password
    /// prompt).
    pub fn subscribe_options(&self) -> watch::Receiver<NegotiatedOptions> {
        self.shared.options.subscribe()
    }

    /// A keepalive hook for the
    /// [`KeepaliveScheduler`](transitus_proto::keepalive::KeepaliveScheduler):
    /// each call queues `IAC NOP`. Telnet's `NOP` has no reply, so a miss
    /// means the frame could not be queued (not connected, or the write
    /// queue is full because the peer stopped reading); dead-peer detection
    /// beyond that is the job of TCP keepalive
    /// ([`TelnetConfig::tcp_keepalive`]). May be created before `connect`.
    pub fn keepalive_hook(&self) -> ProtocolKeepaliveHook {
        let shared = self.shared.clone();
        ProtocolKeepaliveHook::new(move || {
            let shared = shared.clone();
            async move { shared.send_keepalive(vec![IAC, NOP]) }
        })
    }

    /// A hook writing a profile's custom keepalive payload as user input: encoded like typed
    /// bytes (`IAC` doubled, `CR` per the negotiated mode) and queued as one frame, so it never
    /// interleaves inside another write. An unknown key name is a miss, as is a queue that is
    /// not connected or full. May be created before `connect`.
    pub fn custom_keepalive_hook(&self) -> CustomKeepaliveHook {
        let shared = self.shared.clone();
        CustomKeepaliveHook::new(move |payload| {
            let shared = shared.clone();
            async move {
                let bytes = payload
                    .to_bytes()
                    .map_err(|error| TransportError::Keepalive(error.to_string()))?;
                let mut frame = Vec::with_capacity(bytes.len() + bytes.len() / 8);
                shared
                    .session
                    .lock_recover()
                    .encode_input(&bytes, &mut frame);
                shared.send_keepalive(frame)
            }
        })
    }

    /// Runs the protocol over an already-established byte stream instead of
    /// dialling TCP - for a stream that arrives through a proxy or tunnel,
    /// and for tests. [`connect`](Transport::connect) is this plus the dial.
    pub async fn attach_stream<S>(&mut self, stream: S) -> Result<(), TransportError>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        self.teardown().await;
        let generation = self.shared.begin_connect();
        if let Err(error) = self.read_login().await {
            self.shared
                .set_state(generation, TransportState::Failed(error.kind()));
            return Err(error);
        }
        self.start(stream, generation);
        Ok(())
    }

    fn start<S>(&mut self, stream: S, generation: u64)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (read_half, write_half) = tokio::io::split(stream);
        let cancel = CancellationToken::new();
        let (write_tx, write_rx) = mpsc::channel(WRITE_QUEUE);
        let (sink, source) = tokio::io::duplex(DATA_PIPE_BYTES);

        let opening = {
            let mut session = self.shared.session.lock_recover();
            *session = TelnetSession::new(&self.config, self.window);
            let opening = session.start();
            self.shared.publish_options(session.options());
            opening
        };
        *self.shared.login.lock_recover() = self
            .armed
            .take()
            .map(|login| AutoLogin::new(login, Instant::now()));
        // The queue is fresh and empty, so this cannot fail.
        let _ = write_tx.try_send(WriteCommand::Frame(opening));
        *self.shared.writer.lock_recover() = Some(write_tx.clone());

        let tasks = vec![
            tokio::spawn(write_task(
                write_half,
                write_rx,
                self.shared.clone(),
                cancel.clone(),
                generation,
            )),
            tokio::spawn(read_task(
                read_half,
                sink,
                write_tx.clone(),
                self.shared.clone(),
                cancel.clone(),
                generation,
            )),
        ];

        let halves = TransportHalves {
            reader: Box::new(source),
            writer: Box::new(TelnetWriter {
                shared: self.shared.clone(),
                queue: PollSender::new(write_tx),
            }),
        };
        self.connection = Some(Connection {
            cancel,
            halves: Some(halves),
            tasks,
        });
        self.shared.set_state(generation, TransportState::Connected);
    }

    /// Stops the current connection's tasks, if any.
    async fn teardown(&mut self) {
        let Some(mut connection) = self.connection.take() else {
            return;
        };
        connection.cancel.cancel();
        *self.shared.writer.lock_recover() = None;
        for task in std::mem::take(&mut connection.tasks) {
            let _ = tokio::time::timeout(TEARDOWN_GRACE, task).await;
        }
    }
}

impl Transport for TelnetTransport {
    async fn connect(&mut self, target: ConnectTarget) -> Result<(), TransportError> {
        self.teardown().await;
        let generation = self.shared.begin_connect();
        if let Err(error) = self.read_login().await {
            self.shared
                .set_state(generation, TransportState::Failed(error.kind()));
            return Err(error);
        }
        match dial(&target, &self.config).await {
            Ok(stream) => {
                self.start(stream, generation);
                Ok(())
            }
            Err(error) => {
                self.shared
                    .set_state(generation, TransportState::Failed(error.kind()));
                Err(error)
            }
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "Transport::split documents a panic when called before connect or twice"
    )]
    fn split(&mut self) -> TransportHalves {
        self.connection
            .as_mut()
            .and_then(|connection| connection.halves.take())
            .expect("split called before connect, or more than once")
    }

    async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), TransportError> {
        self.window = (cols, rows);
        let report = self.shared.session.lock_recover().set_window(cols, rows);
        if report.is_empty() {
            // NAWS not negotiated (yet): the new size is reported if and
            // when the server asks for it.
            return Ok(());
        }
        let sender = self.shared.sender().ok_or(TransportError::Closed)?;
        sender
            .send(WriteCommand::Frame(report))
            .await
            .map_err(|_| TransportError::Closed)
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        let changed = {
            let mut generation = self.shared.generation.lock_recover();
            let changed =
                self.shared.cell.replace(TransportState::Closed) != TransportState::Closed;
            // Retire the connection's tasks so none can report a failure
            // for a session that was closed on purpose.
            *generation += 1;
            changed
        };
        self.teardown().await;
        if changed {
            self.shared
                .emit(TransportEvent::StateChanged(TransportState::Closed));
        }
        Ok(())
    }

    fn state(&self) -> TransportState {
        self.shared.state()
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.shared.cell.subscribe()
    }
}

/// Opens the TCP connection. A free function rather than a `&self` method:
/// `TelnetTransport` holds boxed non-`Sync` halves, so a future borrowing it
/// across an await would not be `Send`, which `Transport::connect` requires.
async fn dial(target: &ConnectTarget, config: &TelnetConfig) -> Result<TcpStream, TransportError> {
    let (host, port) = parse_target(&target.0)?;
    let attempt = TcpStream::connect((host.as_str(), port));
    let stream = match tokio::time::timeout(config.connect_timeout, attempt).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            return Err(TransportError::unreachable(
                &format!("{host}:{port}"),
                &error,
            ));
        }
        Err(_) => {
            return Err(TransportError::timed_out(
                &format!("{host}:{port}"),
                config.connect_timeout,
            ));
        }
    };
    tune_interactive_socket(&stream, config.tcp_keepalive)?;
    Ok(stream)
}

/// Owns the socket's write half; the only place bytes reach the wire.
async fn write_task<W>(
    mut socket: W,
    mut queue: mpsc::Receiver<WriteCommand>,
    shared: Arc<Shared>,
    cancel: CancellationToken,
    generation: u64,
) where
    W: AsyncWrite + Unpin,
{
    loop {
        let command = tokio::select! {
            () = cancel.cancelled() => break,
            command = queue.recv() => command,
        };
        let Some(WriteCommand::Frame(frame)) = command else {
            break; // Shutdown requested or every sender gone.
        };
        let written = tokio::select! {
            () = cancel.cancelled() => break,
            written = socket.write_all(&frame) => written,
        };
        if written.is_err() {
            shared.fail(generation);
            cancel.cancel();
            break;
        }
    }
    let _ = tokio::time::timeout(TEARDOWN_GRACE, socket.shutdown()).await;
}

/// Owns the socket's read half: parses, answers negotiation and forwards
/// terminal data. Ends the reader half (EOF) by dropping `sink`.
async fn read_task<R>(
    mut socket: R,
    mut sink: DuplexStream,
    replies_out: mpsc::Sender<WriteCommand>,
    shared: Arc<Shared>,
    cancel: CancellationToken,
    generation: u64,
) where
    R: AsyncRead + Unpin,
{
    let mut buffer = vec![0u8; READ_BUFFER];
    let mut data = Vec::new();
    let mut replies = Vec::new();
    let dropped = loop {
        let read = tokio::select! {
            () = cancel.cancelled() => break false,
            read = socket.read(&mut buffer) => read,
        };
        let count = match read {
            Ok(0) | Err(_) => break true,
            Ok(count) => count,
        };

        data.clear();
        let options = {
            let mut session = shared.session.lock_recover();
            session.receive(&buffer[..count], &mut data, &mut replies);
            session.options()
        };
        shared.publish_options(options);
        if !data.is_empty()
            && let Some(line) = shared
                .login
                .lock_recover()
                .as_mut()
                .and_then(|login| login.feed(&data, Instant::now()))
        {
            shared
                .session
                .lock_recover()
                .encode_input(&line, &mut replies);
        }

        if !replies.is_empty() {
            let reply = WriteCommand::Frame(std::mem::take(&mut replies));
            // The queue stays full while the peer is not reading.
            let queued = tokio::select! {
                () = cancel.cancelled() => break false,
                queued = replies_out.send(reply) => queued,
            };
            if queued.is_err() {
                break false;
            }
        }
        if !data.is_empty() {
            let delivered = tokio::select! {
                () = cancel.cancelled() => break false,
                delivered = sink.write_all(&data) => delivered,
            };
            if delivered.is_err() {
                // The reader half was dropped: the session is over locally.
                break false;
            }
        }
    };
    if dropped {
        shared.fail(generation);
        cancel.cancel(); // stop the write task too
    }
}

/// The writer half handed out by [`Transport::split`]: escapes user bytes
/// and queues them as whole frames.
struct TelnetWriter {
    shared: Arc<Shared>,
    queue: PollSender<WriteCommand>,
}

fn broken_pipe() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "telnet connection closed")
}

impl AsyncWrite for TelnetWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if ready!(this.queue.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(broken_pipe()));
        }
        let mut take = buf.len().min(MAX_WRITE_CHUNK);
        // Keep a CR and the LF that follows it in one frame.
        if take < buf.len() && take > 1 && buf[take - 1] == b'\r' {
            take -= 1;
        }
        let mut frame = Vec::with_capacity(take + take / 8);
        this.shared
            .session
            .lock_recover()
            .encode_input(&buf[..take], &mut frame);
        match this.queue.send_item(WriteCommand::Frame(frame)) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(_) => Poll::Ready(Err(broken_pipe())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Frames are handed to the write task as they are produced.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if ready!(this.queue.poll_reserve(cx)).is_ok() {
            let _ = this.queue.send_item(WriteCommand::Shutdown);
        }
        Poll::Ready(Ok(()))
    }
}

/// Parses `host`, `host:port`, `[v6]` or `[v6]:port` (a bare IPv6 literal
/// with several colons is taken as a host); the port defaults to
/// [`DEFAULT_PORT`].
pub fn parse_target(target: &str) -> Result<(String, u16), TransportError> {
    let invalid =
        |why: &str| TransportError::Connect(format!("invalid telnet target {target:?}: {why}"));
    let target = target.trim();
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| invalid("missing ']'"))?;
        match after {
            "" => (host, None),
            after => (
                host,
                Some(
                    after
                        .strip_prefix(':')
                        .ok_or_else(|| invalid("expected ':port'"))?,
                ),
            ),
        }
    } else if target.matches(':').count() > 1 {
        (target, None)
    } else {
        match target.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (target, None),
        }
    };
    if host.is_empty() {
        return Err(invalid("empty host"));
    }
    let port = match port {
        None => DEFAULT_PORT,
        Some(text) => match text.parse::<u16>() {
            Ok(port) if port != 0 => port,
            _ => return Err(invalid("bad port")),
        },
    };
    Ok((host.to_owned(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(target: &str) -> (String, u16) {
        parse_target(target).unwrap()
    }

    #[test]
    fn target_forms() {
        assert_eq!(parsed("router"), ("router".into(), 23));
        assert_eq!(parsed("router:2323"), ("router".into(), 2323));
        assert_eq!(parsed(" 10.0.0.1:23 "), ("10.0.0.1".into(), 23));
        assert_eq!(parsed("[fe80::1]"), ("fe80::1".into(), 23));
        assert_eq!(parsed("[fe80::1]:99"), ("fe80::1".into(), 99));
        assert_eq!(parsed("fe80::1"), ("fe80::1".into(), 23));
    }

    #[tokio::test(start_paused = true)]
    async fn the_read_task_stops_on_cancel_while_the_write_queue_is_full() {
        use crate::iac::DO;

        let transport = TelnetTransport::new(TelnetConfig::default());
        let (socket, mut server) = tokio::io::duplex(1024);
        let (sink, _source) = tokio::io::duplex(1024);
        // A write task that stopped taking frames: one frame fills the queue.
        let (replies_out, _queue) = mpsc::channel(1);
        replies_out
            .try_send(WriteCommand::Frame(vec![IAC, NOP]))
            .unwrap();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(read_task(
            socket,
            sink,
            replies_out,
            transport.shared.clone(),
            cancel.clone(),
            1,
        ));

        // An unknown option always gets a refusal to queue.
        server.write_all(&[IAC, DO, 99]).await.unwrap();
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!task.is_finished(), "waiting for room in the queue");

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the full queue held the read task")
            .unwrap();
    }

    #[test]
    fn bad_targets_are_connect_errors() {
        for target in [
            "",
            ":23",
            "host:",
            "host:0",
            "host:70000",
            "host:x",
            "[::1",
            "[::1]x",
            "[]:5",
        ] {
            assert!(
                matches!(parse_target(target), Err(TransportError::Connect(_))),
                "{target:?} should be rejected"
            );
        }
    }
}
