//! Test doubles for the session integration: a recording in-memory transport, an in-process
//! SSH server (russh) and Telnet server, and a harness that drives [`Sessions`] with real
//! `WindowModes` and delivers pump events without iced.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use transitus_core::logging::Secret;
use transitus_core::settings::{EffectiveSettings, LockedFields, WindowMode};
use transitus_proto::transport::{
    ConnectTarget, Transport, TransportError, TransportEvent, TransportHalves, TransportState,
};
use transitus_ssh::prompt::{PromptRequest, PromptResponse, TrustedX11Request};
use transitus_ssh::russh;
use transitus_ssh::russh::keys::ssh_key::Algorithm;
use transitus_ssh::russh::keys::{PrivateKey, PublicKey};
use transitus_ssh::russh::server::{Auth, Msg, Session, VerifiedPublicKey};
use transitus_ssh::russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

use super::Sessions;
use super::prompt::{HubEvent, PromptHub, Showing};
use super::transports::Connector;
use crate::window_modes::WindowModes;
use crate::workspace::TabId;

/// The in-memory SFTP server (shared with `transitus-ssh`'s tests), for the `sftp` subsystem
/// of [`SshServer::start_with_sftp`].
#[path = "../../../transitus-ssh/tests/common/sftp_server.rs"]
#[allow(
    dead_code,
    reason = "the fixture serves transitus-ssh's tests too; this crate uses part of it"
)]
mod sftp_server;
pub use self::sftp_server::SftpFiles;

/// The legacy SCP sink and source (shared with `transitus-ssh`'s tests) behind the `exec`
/// requests of [`SshServer`].
#[path = "../../../transitus-ssh/tests/common/scp_server.rs"]
mod scp_server;
pub use self::scp_server::{FakeShell, FakeTools, ScpServer};

/// Upper bound for one awaited test step.
pub async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("test step timed out")
}

/// A local port nothing listens on, for the whole life of the value. The socket stays bound but
/// is never put into the listening state, so connects are refused and no parallel test can be
/// handed the port (a dropped listener frees it for any other test server).
pub struct ClosedPort {
    port: u16,
    _socket: tokio::net::TcpSocket,
}

impl ClosedPort {
    pub fn reserve() -> Self {
        let socket = tokio::net::TcpSocket::new_v4().expect("socket");
        socket
            .bind("127.0.0.1:0".parse().expect("address"))
            .expect("bind");
        let port = socket.local_addr().expect("local address").port();
        Self {
            port,
            _socket: socket,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Polls `condition` until it holds (at most 30 s, the [`bounded`] limit).
pub async fn wait_until(mut condition: impl FnMut() -> bool) {
    bounded(async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

pub fn policy() -> SharedEscapePolicy {
    SharedEscapePolicy::new(EscapePolicy::default())
}

#[derive(Default)]
struct Recording {
    resizes: Mutex<Vec<(u16, u16)>>,
    written: Mutex<Vec<u8>>,
    far: Mutex<Option<DuplexStream>>,
    accepted: AtomicUsize,
    connects: AtomicUsize,
}

/// An in-memory transport that records resizes and written bytes; its [`TestPeer`] plays the
/// remote side. Clones share the recording (the lifecycle owns one, the test keeps one).
pub struct RecordingTransport {
    shared: Arc<Recording>,
    near: Option<DuplexStream>,
    events: broadcast::Sender<TransportEvent>,
    state: TransportState,
}

impl Clone for RecordingTransport {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            near: None,
            events: self.events.clone(),
            state: TransportState::Closed,
        }
    }
}

impl RecordingTransport {
    pub fn new() -> Self {
        Self {
            shared: Arc::default(),
            near: None,
            events: broadcast::channel(8).0,
            state: TransportState::Closed,
        }
    }

    pub fn peer(&self) -> TestPeer {
        TestPeer(self.shared.clone())
    }

    pub fn resizes(&self) -> Vec<(u16, u16)> {
        self.shared.resizes.lock().unwrap().clone()
    }

    pub fn written(&self) -> Vec<u8> {
        self.shared.written.lock().unwrap().clone()
    }

    pub fn connects(&self) -> usize {
        self.shared.connects.load(Ordering::SeqCst)
    }

    /// Plays a [`ScriptedShell`] as the remote side until the task is aborted: greets with
    /// `welcome` and its prompt, then answers what the client writes from now on.
    pub fn serve_shell(&self) -> tokio::task::JoinHandle<()> {
        let transport = self.clone();
        tokio::spawn(async move {
            let peer = transport.peer();
            let mut shell = ScriptedShell::default();
            let mut seen = transport.written().len();
            peer.send(&[b"welcome\r\n".as_slice(), ScriptedShell::PROMPT].concat())
                .await;
            loop {
                let written = transport.written();
                if written.len() > seen {
                    let reply = shell.input(&written[seen..]);
                    seen = written.len();
                    if !reply.is_empty() {
                        peer.send(&reply).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
    }
}

/// The remote end of a [`RecordingTransport`].
#[derive(Clone)]
pub struct TestPeer(Arc<Recording>);

impl TestPeer {
    /// Writes `bytes` towards the client in small pieces, as the transport accepts them.
    pub async fn send(&self, bytes: &[u8]) {
        let mut far = loop {
            if let Some(far) = self.0.far.lock().unwrap().take() {
                break far;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        };
        for piece in bytes.chunks(4096) {
            if far.write_all(piece).await.is_err() {
                break;
            }
            self.0.accepted.fetch_add(piece.len(), Ordering::SeqCst);
        }
        *self.0.far.lock().unwrap() = Some(far);
    }

    /// Bytes the transport has taken so far.
    pub fn accepted(&self) -> usize {
        self.0.accepted.load(Ordering::SeqCst)
    }

    /// Drops the remote end: the client reads EOF.
    pub fn hang_up(&self) {
        self.0.far.lock().unwrap().take();
    }
}

struct RecordWriter(Arc<Recording>);

impl AsyncWrite for RecordWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.written.lock().unwrap().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Transport for RecordingTransport {
    async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
        self.shared.connects.fetch_add(1, Ordering::SeqCst);
        let (near, far) = tokio::io::duplex(8192);
        *self.shared.far.lock().unwrap() = Some(far);
        self.near = Some(near);
        self.state = TransportState::Connected;
        Ok(())
    }

    fn split(&mut self) -> TransportHalves {
        let near = self.near.take().expect("connected");
        let (reader, _writer) = tokio::io::split(near);
        TransportHalves {
            reader: Box::new(reader),
            writer: Box::new(RecordWriter(self.shared.clone())),
        }
    }

    async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), TransportError> {
        self.shared.resizes.lock().unwrap().push((cols, rows));
        Ok(())
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        self.near = None;
        self.state = TransportState::Closed;
        Ok(())
    }

    fn state(&self) -> TransportState {
        self.state
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.events.subscribe()
    }
}

/// The password the test SSH server accepts.
pub const SSH_PASSWORD: &str = "correct horse";

type Log = Arc<Mutex<Vec<String>>>;

/// A prompt hub whose authentication prompts a task answers with [`SSH_PASSWORD`], recording
/// the tab each was asked for; other questions go unanswered (refused).
pub struct PasswordDesk {
    pub hub: PromptHub,
    asked: Arc<Mutex<Vec<Option<TabId>>>>,
}

impl PasswordDesk {
    /// Starts answering; needs a tokio runtime. Answering stops once every clone of the hub
    /// is gone.
    pub fn start() -> Self {
        let (hub, mut rx) = PromptHub::new();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let record = asked.clone();
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                if let HubEvent::Auth { tab, reply, .. } = event {
                    record.lock().expect("asked").push(tab);
                    reply.send(PromptResponse::Answers(vec![Secret::new(
                        SSH_PASSWORD.to_owned(),
                    )]));
                }
            }
        });
        Self { hub, asked }
    }

    /// The tab of every authentication prompt answered so far, in order.
    pub fn asked(&self) -> Vec<Option<TabId>> {
        self.asked.lock().expect("asked").clone()
    }
}

/// An SSH server on 127.0.0.1 accepting password [`SSH_PASSWORD`], echoing shell input and
/// logging `pty-req`/`window-change`/`exec`. It serves `scp -t` and `scp -f` from
/// [`scp_root`](Self::scp_root). [`kill`](Self::kill) drops every connection abruptly.
///
/// Exec runs a few scripted commands for `tabs.run_command`: `echo TEXT` (stdout), `stderr TEXT`,
/// `exit N`, `both` (`out` on stdout, `err` on stderr, status 3), `hang` (never ends) and
/// `readline` (prints the first chunk of stdin back); any other command is refused.
///
/// russh pushes every message for a channel into a bounded queue (100 messages) and the whole
/// connection waits while it is full, so a channel the handler keeps without reading stalls the
/// server after about 98 echoed writes; the shell channel is drained for that reason.
pub struct SshServer {
    pub addr: SocketAddr,
    pub host_key: PublicKey,
    log: Log,
    scp_root: tempfile::TempDir,
    kill: watch::Sender<bool>,
    /// Counts [`cut`](Self::cut)s; a connection ends when it changes.
    cuts: watch::Sender<u64>,
    /// TCP connections whose relay is still running.
    open: Arc<AtomicUsize>,
    accept: tokio::task::JoinHandle<()>,
}

/// Counts one relayed connection in [`SshServer::connections`] until dropped.
struct OpenConnection(Arc<AtomicUsize>);

impl OpenConnection {
    fn new(open: &Arc<AtomicUsize>) -> Self {
        open.fetch_add(1, Ordering::SeqCst);
        Self(open.clone())
    }
}

impl Drop for OpenConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl SshServer {
    pub async fn start() -> Self {
        Self::start_with(None, None, false, |scp| scp).await
    }

    /// Like [`start`](Self::start), and serves the `sftp` subsystem over `files`.
    pub async fn start_with_sftp(files: SftpFiles) -> Self {
        Self::start_with(Some(files), None, false, |scp| scp).await
    }

    /// Like [`start`](Self::start), but offering only `publickey` and accepting only `key`.
    pub async fn start_accepting_key(key: PublicKey) -> Self {
        Self::start_with(None, Some(key), false, |scp| scp).await
    }

    /// Like [`start`](Self::start), but its shells are a [`ScriptedShell`] each.
    pub async fn start_scripted() -> Self {
        Self::start_with(None, None, true, |scp| scp).await
    }

    /// Like [`start`](Self::start), with its SCP server set up by `scp` (a POSIX shell for the
    /// shell file system, another login shell).
    pub async fn start_with_scp(scp: impl FnOnce(ScpServer) -> ScpServer) -> Self {
        Self::start_with(None, None, false, scp).await
    }

    async fn start_with(
        sftp: Option<SftpFiles>,
        user_key: Option<PublicKey>,
        scripted: bool,
        configure_scp: impl FnOnce(ScpServer) -> ScpServer,
    ) -> Self {
        let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
        let host_key = host.public_key().clone();
        let method = if user_key.is_some() {
            MethodKind::PublicKey
        } else {
            MethodKind::Password
        };
        let mut config = russh::server::Config::default();
        config.methods = MethodSet::from(&[method][..]);
        config.auth_rejection_time = Duration::ZERO;
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        config.keys = vec![host];
        config.inactivity_timeout = None;
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let log: Log = Arc::default();
        let (kill, _) = watch::channel(false);
        let (cuts, _) = watch::channel(0_u64);
        let scp_root = tempfile::tempdir().expect("scp root");
        let scp = configure_scp(ScpServer::new(scp_root.path()));
        let accept_log = log.clone();
        let accept_kill = kill.clone();
        let accept_cuts = cuts.clone();
        let open: Arc<AtomicUsize> = Arc::default();
        let accept_open = open.clone();
        let accept = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    return;
                };
                let (mut relay, server_end) = tokio::io::duplex(64 * 1024);
                let mut killed = accept_kill.subscribe();
                let mut cut = accept_cuts.subscribe();
                let counted = OpenConnection::new(&accept_open);
                tokio::spawn(async move {
                    let _counted = counted;
                    tokio::select! {
                        _ = killed.wait_for(|k| *k) => {}
                        _ = cut.changed() => {}
                        _ = tokio::io::copy_bidirectional(&mut tcp, &mut relay) => {}
                    }
                });
                let handler = ServerHandler {
                    log: accept_log.clone(),
                    shells: Vec::new(),
                    sftp: sftp.clone(),
                    scp: scp.clone(),
                    user_key: user_key.clone(),
                    channels: HashMap::new(),
                    scripted: scripted.then(HashMap::new),
                    readers: Vec::new(),
                };
                if let Ok(running) =
                    russh::server::run_stream(config.clone(), server_end, handler).await
                {
                    tokio::spawn(async move {
                        let _ = running.await;
                    });
                }
            }
        });
        Self {
            addr,
            host_key,
            log,
            scp_root,
            kill,
            cuts,
            open,
            accept,
        }
    }

    /// Drops every open connection abruptly, like a network failure; new ones are accepted.
    pub fn cut(&self) {
        self.cuts.send_modify(|cuts| *cuts += 1);
    }

    /// How many client connections are open now.
    pub fn connections(&self) -> usize {
        self.open.load(Ordering::SeqCst)
    }

    /// The directory the absolute remote paths of `scp` resolve below.
    pub fn scp_root(&self) -> &Path {
        self.scp_root.path()
    }

    pub fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    pub fn kill(&self) {
        self.kill.send_replace(true);
    }
}

impl Drop for SshServer {
    fn drop(&mut self) {
        self.kill.send_replace(true);
        self.accept.abort();
    }
}

struct ServerHandler {
    log: Log,
    shells: Vec<ChannelId>,
    /// Served over the `sftp` subsystem; refused when `None`.
    sftp: Option<SftpFiles>,
    /// Serves the `scp` exec requests.
    scp: ScpServer,
    /// The only user key accepted, when the server offers `publickey`.
    user_key: Option<PublicKey>,
    /// Session channels not yet claimed by a subsystem.
    channels: HashMap<ChannelId, Channel<Msg>>,
    /// The scripted shell of each shell channel, when the server runs them.
    scripted: Option<HashMap<ChannelId, ScriptedShell>>,
    /// Exec channels running `readline`, which answer with the first chunk of stdin.
    readers: Vec<ChannelId>,
}

impl ServerHandler {
    fn log(&self, entry: impl Into<String>) {
        self.log.lock().unwrap().push(entry.into());
    }

    /// Runs a scripted exec command (see [`SshServer`]); false for a command it does not know.
    fn exec_script(
        &mut self,
        channel: ChannelId,
        command: &str,
        session: &mut Session,
    ) -> Result<bool, russh::Error> {
        let known = matches!(command, "hang" | "readline" | "both")
            || ["echo ", "stderr ", "exit "]
                .iter()
                .any(|prefix| command.starts_with(prefix));
        if !known {
            return Ok(false);
        }
        session.channel_success(channel)?;
        let status = match command.split_once(' ') {
            _ if command == "hang" => None,
            _ if command == "readline" => {
                self.readers.push(channel);
                None
            }
            _ if command == "both" => {
                session.data(channel, b"out\n".to_vec())?;
                session.extended_data(channel, 1, b"err\n".to_vec())?;
                Some(3)
            }
            Some(("echo", text)) => {
                session.data(channel, format!("{text}\n").into_bytes())?;
                Some(0)
            }
            Some(("stderr", text)) => {
                session.extended_data(channel, 1, format!("{text}\n").into_bytes())?;
                Some(0)
            }
            Some(("exit", code)) => Some(code.parse().unwrap_or(255)),
            _ => Some(127),
        };
        if let Some(status) = status {
            session.exit_status_request(channel, status)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(true)
    }
}

impl russh::server::Handler for ServerHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.log(format!("auth:{user}"));
        Ok(if password == SSH_PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let key = key.public_key;
        self.log(format!("auth:{user}"));
        let accepted = self.user_key.as_ref();
        Ok(
            if accepted.is_some_and(|accepted| accepted.key_data() == key.key_data()) {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        self.log("channel:session");
        self.channels.insert(channel.id(), channel);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    /// Serves the `sftp` subsystem from the configured files; anything else is refused.
    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("subsystem:{name}"));
        let files = match (&self.sftp, name) {
            (Some(files), "sftp") => files.clone(),
            _ => {
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        let Some(stream) = self.channels.remove(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        session.channel_success(channel)?;
        russh_sftp::server::run(stream.into_stream(), sftp_server::SftpHandler::new(files)).await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        cols: u32,
        rows: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("pty-req:{cols}x{rows}"));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shells.push(channel);
        if let Some(mut stream) = self.channels.remove(&channel) {
            tokio::spawn(async move { while stream.wait().await.is_some() {} });
        }
        session.channel_success(channel)?;
        let mut greeting = b"welcome\r\n".to_vec();
        if let Some(scripted) = &mut self.scripted {
            scripted.insert(channel, ScriptedShell::default());
            greeting.extend_from_slice(ScriptedShell::PROMPT);
        }
        session.data(channel, greeting)?;
        Ok(())
    }

    /// Runs `scp -t` / `scp -f` (and the client's shell check, as a POSIX shell) against the
    /// SCP root, and the scripted commands (see [`SshServer`]); any other command is refused.
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.log(format!("exec:{command}"));
        if !ScpServer::handles(&command) {
            let stream = self.channels.remove(&channel);
            if !self.exec_script(channel, &command, session)? {
                session.channel_failure(channel)?;
            } else if let Some(mut stream) = stream {
                tokio::spawn(async move { while stream.wait().await.is_some() {} });
            }
            return Ok(());
        }
        let Some(stream) = self.channels.remove(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        session.channel_success(channel)?;
        let handle = session.handle();
        let scp = self.scp.clone();
        tokio::spawn(async move {
            // Dropping the stream closes the channel, which could overtake the exit status.
            let mut stream = stream.into_stream();
            let run = scp.serve(&mut stream, &command).await;
            if let Some(text) = run.stderr {
                let _ = handle.extended_data(channel, 1, text.into_bytes()).await;
            }
            let _ = handle.exit_status_request(channel, run.status).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(shell) = self
            .scripted
            .as_mut()
            .and_then(|scripted| scripted.get_mut(&channel))
        {
            let reply = shell.input(data);
            if !reply.is_empty() {
                session.data(channel, reply)?;
            }
        } else if self.shells.contains(&channel) {
            session.data(channel, data.to_vec())?;
        }
        if let Some(at) = self.readers.iter().position(|id| *id == channel) {
            self.readers.remove(at);
            session.data(channel, data.to_vec())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        cols: u32,
        rows: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("window-change:{cols}x{rows}"));
        Ok(())
    }

    /// Logs `x11-req:<protocol>:<cookie>:<screen>` and grants it.
    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        x11_auth_protocol: &str,
        x11_auth_cookie: &str,
        x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!(
            "x11-req:{x11_auth_protocol}:{x11_auth_cookie}:{x11_screen_number}"
        ));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.log("agent-req");
        Ok(true)
    }

    /// Grants every remote forward (logged as `tcpip-forward:<address>:<port>`), giving port 0
    /// a fixed stand-in; nothing listens on it.
    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.log(format!("tcpip-forward:{address}:{port}"));
        if *port == 0 {
            *port = 40_000;
        }
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.log(format!("cancel-tcpip-forward:{address}:{port}"));
        Ok(true)
    }

    /// Relays `direct-tcpip` like `sshd` does for a jump host.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("direct-tcpip:{host}:{port}"));
        let port = u16::try_from(port).unwrap_or(0);
        match tokio::net::TcpStream::connect((host, port)).await {
            Ok(mut target) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                });
            }
            Err(_) => reply.reject(russh::ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}

/// A line shell for command capture tests behind the scripted SSH and Telnet servers. It echoes
/// what is typed, ends each line with `\r\n`, prints [`PROMPT`](Self::PROMPT) when a command is
/// done and knows a few commands:
///
/// - `echo TEXT` prints `TEXT`; `exit N` prints nothing and ends with status `N`;
/// - `ask` prints `Password: `, reads one line without echo and prints `got N bytes`;
///   `ask-echo` does the same with echo on, as a careless remote would;
/// - `hold` prints `partial` and no prompt (for the idle completion);
/// - anything else prints `NAME: not found` (status 127).
///
/// A line ending in the marker `; printf '%s%s\n' 'A' 'B'"$?"` prints `AB<status>` after the
/// command, as a POSIX shell does.
#[derive(Debug, Default)]
pub struct ScriptedShell {
    line: Vec<u8>,
    /// Set while a password question waits for its line: whether the line is echoed.
    asking: Option<bool>,
    /// The password question comes back after every line, as for a wrong password.
    refusing: bool,
}

impl ScriptedShell {
    pub const PROMPT: &'static [u8] = b"$ ";
    const MARKER: &'static str = "; printf '%s%s\\n' '";

    /// What the shell prints for typed `bytes`. Ctrl-C ends a pending question or line; other
    /// control characters than CR are ignored.
    pub fn input(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for &byte in bytes {
            match byte {
                b'\r' => {
                    out.extend_from_slice(b"\r\n");
                    let line =
                        String::from_utf8_lossy(&std::mem::take(&mut self.line)).into_owned();
                    self.run(&line, &mut out);
                }
                0x03 => {
                    self.line.clear();
                    self.asking = None;
                    self.refusing = false;
                    out.extend_from_slice(b"^C\r\n");
                    out.extend_from_slice(Self::PROMPT);
                }
                0..0x20 | 0x7f => {}
                _ => {
                    if self.asking != Some(false) {
                        out.push(byte);
                    }
                    self.line.push(byte);
                }
            }
        }
        out
    }

    fn run(&mut self, line: &str, out: &mut Vec<u8>) {
        if self.refusing {
            out.extend_from_slice(b"Sorry, try again.\r\nPassword: ");
            return;
        }
        if self.asking.take().is_some() {
            out.extend_from_slice(format!("got {} bytes\r\n", line.len()).as_bytes());
            out.extend_from_slice(Self::PROMPT);
            return;
        }
        let (command, marker) = match line.split_once(Self::MARKER) {
            Some((command, rest)) => (
                command,
                rest.strip_suffix("'\"$?\"")
                    .map(|marker| marker.replace("' '", "")),
            ),
            None => (line, None),
        };
        let Some(status) = self.command(command, out) else {
            return;
        };
        if let Some(marker) = marker {
            out.extend_from_slice(format!("{marker}{status}\r\n").as_bytes());
        }
        out.extend_from_slice(Self::PROMPT);
    }

    /// Runs `command`; its status, or `None` when it does not return to the prompt.
    fn command(&mut self, command: &str, out: &mut Vec<u8>) -> Option<u8> {
        match command.split_once(' ') {
            _ if command == "ask" || command == "ask-echo" => {
                self.asking = Some(command == "ask-echo");
                out.extend_from_slice(b"Password: ");
                None
            }
            _ if command == "ask-refuse" => {
                self.asking = Some(false);
                self.refusing = true;
                out.extend_from_slice(b"Password: ");
                None
            }
            _ if command == "hold" => {
                out.extend_from_slice(b"partial\r\n");
                None
            }
            Some(("echo", text)) => {
                out.extend_from_slice(format!("{text}\r\n").as_bytes());
                Some(0)
            }
            Some(("exit", code)) => Some(code.parse().unwrap_or(255)),
            _ => {
                out.extend_from_slice(format!("{command}: not found\r\n").as_bytes());
                Some(127)
            }
        }
    }
}

/// Major opcode the fake X server gives its SECURITY extension.
const X_SECURITY_OPCODE: u8 = 130;

/// A local X server on 127.0.0.1 that accepts any connection, offers the SECURITY extension and
/// records the trust level of every authorization it generates (1 is untrusted).
pub struct FakeXServer {
    pub port: u16,
    trust_levels: Arc<Mutex<Vec<u32>>>,
    accept: tokio::task::JoinHandle<()>,
}

impl FakeXServer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let trust_levels: Arc<Mutex<Vec<u32>>> = Arc::default();
        let recorded = trust_levels.clone();
        let accept = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve_x(stream, recorded.clone()));
            }
        });
        Self {
            port,
            trust_levels,
            accept,
        }
    }

    /// The trust level of each authorization generated so far.
    pub fn trust_levels(&self) -> Vec<u32> {
        self.trust_levels.lock().unwrap().clone()
    }
}

impl Drop for FakeXServer {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

/// Little-endian replies to QueryExtension (98) and SECURITY GenerateAuthorization; other
/// requests are ignored.
async fn serve_x(mut stream: tokio::net::TcpStream, trust_levels: Arc<Mutex<Vec<u32>>>) {
    use tokio::io::AsyncReadExt;
    use transitus_ssh::x11::proto;

    if proto::read_setup_request(&mut stream).await.is_err()
        || stream.write_all(&[1, 0, 11, 0, 0, 0, 0, 0]).await.is_err()
    {
        return;
    }
    let mut sequence = 0u16;
    let mut buffer = [0u8; 4096];
    loop {
        let request = match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(n) => &buffer[..n],
        };
        let mut reply = match (request[0], request[1]) {
            (98, _) => {
                sequence += 1;
                let mut reply = vec![0u8; 32];
                reply[8] = 1;
                reply[9] = X_SECURITY_OPCODE;
                reply
            }
            (X_SECURITY_OPCODE, 1) => {
                sequence += 1;
                let name_len = usize::from(u16::from_le_bytes([request[4], request[5]]));
                let data_len = usize::from(u16::from_le_bytes([request[6], request[7]]));
                let values = 12 + proto::pad4(name_len) + proto::pad4(data_len);
                let trust = u32::from_le_bytes(
                    request[values + 4..values + 8]
                        .try_into()
                        .expect("trust level"),
                );
                trust_levels.lock().unwrap().push(trust);
                let mut reply = vec![0u8; 48];
                reply[4..8].copy_from_slice(&4u32.to_le_bytes());
                reply[8..12].copy_from_slice(&1u32.to_le_bytes());
                reply[12..14].copy_from_slice(&16u16.to_le_bytes());
                reply[32..48].copy_from_slice(&[0x5a; 16]);
                reply
            }
            _ => continue,
        };
        reply[0] = 1;
        reply[2..4].copy_from_slice(&sequence.to_le_bytes());
        if stream.write_all(&reply).await.is_err() {
            return;
        }
    }
}

/// A Telnet server on 127.0.0.1 that offers `WILL ECHO` and `WILL SGA`, sends a greeting and
/// echoes what it reads. [`kill`](Self::kill) drops every connection.
pub struct TelnetServer {
    pub addr: SocketAddr,
    kill: watch::Sender<bool>,
    accept: tokio::task::JoinHandle<()>,
}

impl TelnetServer {
    pub async fn start() -> Self {
        Self::start_on(0).await
    }

    /// On a fixed local port (0 picks a free one).
    pub async fn start_on(port: u16) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (kill, _) = watch::channel(false);
        let accept_kill = kill.clone();
        let accept = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    return;
                };
                let mut killed = accept_kill.subscribe();
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    // IAC WILL ECHO, IAC WILL SGA, then the greeting.
                    let _ = tcp.write_all(&[255, 251, 1, 255, 251, 3]).await;
                    let _ = tcp.write_all(b"router login: ").await;
                    let mut buf = [0u8; 1024];
                    let mut negotiation = NegotiationFilter::default();
                    loop {
                        tokio::select! {
                            () = until_killed(&mut killed) => return,
                            read = tcp.read(&mut buf) => match read {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    // Echo user data; the client's negotiation (IAC ...) is
                                    // dropped whole, so none of its option bytes reach the
                                    // screen behind the prompt.
                                    let data = negotiation.user_data(&buf[..n]);
                                    if tcp.write_all(&data).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });
        Self { addr, kill, accept }
    }

    pub fn kill(&self) {
        self.kill.send_replace(true);
    }
}

/// Removes Telnet commands from what a client sends, across reads: `IAC cmd`, `IAC WILL/WONT/DO/DONT
/// option` and `IAC SB ... IAC SE`.
#[derive(Default)]
struct NegotiationFilter {
    state: FilterState,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum FilterState {
    #[default]
    Data,
    Iac,
    Option,
    Subnegotiation,
    SubnegotiationIac,
}

impl NegotiationFilter {
    const IAC: u8 = 255;
    const SB: u8 = 250;
    const SE: u8 = 240;

    fn user_data(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        for &byte in bytes {
            self.state = match (self.state, byte) {
                (FilterState::Data, Self::IAC) => FilterState::Iac,
                (FilterState::Data, _) => {
                    data.push(byte);
                    FilterState::Data
                }
                (FilterState::Iac, Self::IAC) => {
                    data.push(byte);
                    FilterState::Data
                }
                (FilterState::Iac, Self::SB) => FilterState::Subnegotiation,
                (FilterState::Iac, 251..=254) => FilterState::Option,
                (FilterState::Iac | FilterState::Option, _) => FilterState::Data,
                (FilterState::Subnegotiation, Self::IAC) => FilterState::SubnegotiationIac,
                (FilterState::Subnegotiation, _) => FilterState::Subnegotiation,
                (FilterState::SubnegotiationIac, Self::SE) => FilterState::Data,
                (FilterState::SubnegotiationIac, _) => FilterState::Subnegotiation,
            };
        }
        data
    }
}

async fn until_killed(killed: &mut watch::Receiver<bool>) {
    loop {
        if *killed.borrow_and_update() {
            return;
        }
        if killed.changed().await.is_err() {
            return;
        }
    }
}

impl Drop for TelnetServer {
    fn drop(&mut self) {
        self.kill.send_replace(true);
        self.accept.abort();
    }
}

/// [`Sessions`] with real Central-mode `WindowModes`, default settings, and pump events
/// collected for [`pump`](Self::pump) instead of iced tasks.
pub struct Harness {
    pub sessions: Sessions,
    pub windows: WindowModes,
    pub effective: EffectiveSettings,
    pub locked: LockedFields,
    /// Prompts from the connection tasks, answered by [`pump`](Self::pump) through the
    /// dialog messages: `password` for auth prompts (cancel without one), "accept once" for
    /// host keys.
    hub: Option<mpsc::UnboundedReceiver<HubEvent>>,
    password: Option<String>,
    /// How the trusted X11 question is answered: `Some(allow)` presses that button, `None`
    /// leaves the dialog open.
    pub x11_answer: Option<bool>,
    /// Every trusted X11 question asked so far.
    pub x11_asked: Vec<TrustedX11Request>,
    /// How an FTPS certificate question is answered: `Some(decision)` presses that button,
    /// `None` leaves the dialog open.
    pub certificate_answer: Option<transitus_ftp::TrustDecision>,
    /// FTPS certificate questions answered so far.
    pub certificates_answered: usize,
    /// Answers for the next auth prompts, one field each, used before `password`.
    pub auth_answers: VecDeque<Vec<String>>,
    /// A saved credential the next auth prompts pick instead of typing, used before `auth_answers`.
    pub credential_answer: Option<transitus_core::model::CredentialRef>,
    /// Auth prompts answered so far.
    pub prompts_answered: usize,
    /// Every auth prompt request asked so far.
    pub auth_asked: Vec<PromptRequest>,
    /// Every FTPS certificate question asked so far.
    pub certificates_asked: Vec<super::prompt::CertificateRequest>,
    /// The sign-in line of every host key question asked so far.
    pub host_keys_asked: Vec<Option<String>>,
    /// Every notice a connection sent through the hub, kept here instead of shown so it does
    /// not hold up the questions behind it.
    pub notices: Vec<String>,
    pub dir: tempfile::TempDir,
}

impl Harness {
    pub fn new(connector: impl Connector + 'static) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let (effective, locked, _) =
            transitus_core::settings::load_effective(dir.path()).expect("default settings");
        let (mut windows, _) = WindowModes::new(WindowMode::Central, policy());
        if let Some(workspace) = windows.workspace_mut(windows.main_window()) {
            workspace.close_all();
            workspace.take_events();
        }
        windows.take_events();
        let mut sessions = Sessions::new(policy()).with_connector(Box::new(connector), None);
        sessions.set_tracker(windows.live_tracker().clone());
        sessions.collect_pumps();
        Self {
            sessions,
            windows,
            effective,
            locked,
            hub: None,
            password: None,
            x11_answer: None,
            x11_asked: Vec::new(),
            certificate_answer: None,
            certificates_answered: 0,
            auth_answers: VecDeque::new(),
            credential_answer: None,
            prompts_answered: 0,
            auth_asked: Vec::new(),
            certificates_asked: Vec::new(),
            host_keys_asked: Vec::new(),
            notices: Vec::new(),
            dir,
        }
    }

    /// A harness connecting for real with the system connector: SSH to `server` (its host key
    /// pinned, the password prompt answered with [`SSH_PASSWORD`]), Telnet and a fake serial
    /// backend.
    pub fn system(server: &SshServer) -> Self {
        Self::with_system_connector(
            Some(server.host_key.clone()),
            super::transports::LocalShells::System,
        )
    }

    /// [`Harness::system`] without an SSH server, its local shell tabs running on `pty`.
    pub fn local_shell(pty: &transitus_local::fake::FakePty) -> Self {
        Self::with_system_connector(None, super::transports::LocalShells::Fake(pty.clone()))
    }

    fn with_system_connector(
        host_key: Option<PublicKey>,
        local_shells: super::transports::LocalShells,
    ) -> Self {
        use super::transports::{
            AuthFactory, AuthSources, ConnectEnv, SerialPorts, Shared, SystemConnector,
        };
        use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};

        let (hub, rx) = PromptHub::new();
        let verifier: Arc<dyn HostKeyVerifier> = Arc::new(PinnedHostKeys::new(host_key));
        let connector = SystemConnector {
            env: ConnectEnv {
                data_dir: None,
                verifier,
                prompter: Arc::new(hub),
                auth: AuthFactory {
                    sources: AuthSources::prompts_only(),
                    vault: crate::session_lock::VaultSlot::default(),
                    unlock: None,
                    counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
                    pkcs11_module: Shared::default(),
                },
                serial_ports: SerialPorts::Fake(transitus_serial::fake::FakeBackend::new()),
                local_shells,
                chain_probe: transitus_ssh::resources::ResourceProbe::new(),
                rules: super::transports::AlgorithmRules::default().into(),
                knock_forbidden: Shared::default(),
                x11_prompt_timeout: transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT,
                tunnel_warnings: Default::default(),
            },
        };
        Self::new(connector).answering(rx, Some(SSH_PASSWORD))
    }

    /// Answers the prompts arriving on `hub` (see the field docs).
    pub fn answering(
        mut self,
        hub: mpsc::UnboundedReceiver<HubEvent>,
        password: Option<&str>,
    ) -> Self {
        self.hub = Some(hub);
        self.password = password.map(str::to_owned);
        self
    }

    /// Presses a button of the dialog on screen.
    pub fn prompt(&mut self, message: super::prompt::Message) {
        let _ = self.sessions.update(
            super::Message::Prompt(message),
            &self.effective,
            &self.locked,
            &mut self.windows,
        );
    }

    fn answer_prompts(&mut self) {
        use super::prompt::{EntryMessage, EntryMethod, Message as Prompt};
        let mut events = Vec::new();
        if let Some(hub) = &mut self.hub {
            while let Ok(event) = hub.try_recv() {
                events.push(event);
            }
        }
        for event in events {
            match &event {
                HubEvent::TrustedX11 { request, .. } => self.x11_asked.push((**request).clone()),
                HubEvent::Auth { request, .. } => self.auth_asked.push((**request).clone()),
                HubEvent::Certificate { request, .. } => {
                    self.certificates_asked.push((**request).clone());
                }
                HubEvent::HostKey { sign_in, .. } => self.host_keys_asked.push(sign_in.clone()),
                HubEvent::Notice(text) => {
                    self.notices.push(text.clone());
                    continue;
                }
                HubEvent::HostKeyChanged(_) | HubEvent::Withdrawn(_) => {}
            }
            self.hub(event);
        }
        // Like a user, answers only the dialog on screen: one queued behind a dialog left
        // open waits its turn.
        loop {
            match self.sessions.prompts.showing() {
                Some(Showing::Auth) => {
                    if let Some(credential) = self.credential_answer.take() {
                        self.prompt(Prompt::Entry(EntryMessage::Method(EntryMethod::Saved)));
                        self.prompt(Prompt::Entry(EntryMessage::Saved(credential)));
                        self.prompt(Prompt::Submit);
                        self.prompts_answered += 1;
                        continue;
                    }
                    let answers = self
                        .auth_answers
                        .pop_front()
                        .or_else(|| self.password.clone().map(|password| vec![password]));
                    match answers {
                        Some(answers) => {
                            // A sign-in or account prompt takes what is typed through the
                            // credential entry: the password is the last answer, a user name
                            // the first of two.
                            if let [user, .., password] = answers.as_slice() {
                                self.prompt(Prompt::Entry(EntryMessage::Username(user.clone())));
                                self.prompt(Prompt::Entry(EntryMessage::Password(
                                    password.clone(),
                                )));
                            } else if let [password] = answers.as_slice() {
                                self.prompt(Prompt::Entry(EntryMessage::Password(
                                    password.clone(),
                                )));
                            }
                            for (index, answer) in answers.into_iter().enumerate() {
                                self.prompt(Prompt::Input(index, answer));
                            }
                            self.prompt(Prompt::Submit);
                            self.prompts_answered += 1;
                        }
                        None => self.prompt(Prompt::Cancel),
                    }
                }
                Some(Showing::HostKey) => self.prompt(Prompt::HostKey(
                    transitus_ssh::hostkey::HostKeyPromptResponse::AcceptOnce,
                )),
                Some(Showing::TrustedX11) => match self.x11_answer {
                    Some(allow) => self.prompt(Prompt::TrustedX11(allow)),
                    None => break,
                },
                Some(Showing::Certificate) => match self.certificate_answer {
                    Some(decision) => {
                        self.prompt(Prompt::Certificate(decision));
                        self.certificates_answered += 1;
                    }
                    None => break,
                },
                Some(Showing::Other) | None => break,
            }
        }
    }

    /// Delivers every pump event that is ready (and answers prompts); returns how many.
    pub fn pump(&mut self) -> usize {
        self.pump_each(|_| {})
    }

    /// [`pump`](Self::pump), calling `after_each` once the sessions have taken each event, so a
    /// caller sees every state a burst of events passes through.
    pub fn pump_each(&mut self, mut after_each: impl FnMut(&mut Sessions)) -> usize {
        self.answer_prompts();
        let events = self.sessions.take_ready_pump_events();
        let count = events.len();
        for message in events {
            let _ = self
                .sessions
                .update(message, &self.effective, &self.locked, &mut self.windows);
            after_each(&mut self.sessions);
        }
        count
    }

    /// Pumps until `condition` holds.
    pub async fn pump_until(&mut self, mut condition: impl FnMut(&Self) -> bool) {
        bounded(async {
            loop {
                self.pump();
                if condition(self) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    /// Hands the workspace events to the sessions, as `App::after_windows_changed` does.
    pub fn workspace_events(&mut self) {
        for (window, event) in self.windows.take_events() {
            let _ = self.sessions.on_workspace_event(
                window,
                event,
                &self.effective,
                &self.locked,
                &mut self.windows,
            );
        }
    }

    /// Feeds a prompt event to the sessions.
    pub fn hub(&mut self, event: HubEvent) {
        let _ = self.sessions.update(
            super::Message::Hub(event),
            &self.effective,
            &self.locked,
            &mut self.windows,
        );
    }
}

/// A locked vault holding one password credential, and the unlock requests connections raise
/// for it: the test plays the user by answering them.
pub struct LockedLogin {
    pub id: transitus_core::model::CredentialRef,
    vault: Arc<Mutex<transitus_vault::Vault>>,
    kek: transitus_vault::MasterPasswordKek,
    pub hub: crate::session_lock::UnlockHub,
    requests: mpsc::UnboundedReceiver<()>,
    _dir: tempfile::TempDir,
}

impl LockedLogin {
    pub fn new(username: Option<&str>, password: &str) -> Self {
        let dir = tempfile::tempdir().expect("vault folder");
        let kek = transitus_vault::MasterPasswordKek::for_tests(Secret::new("pw".to_owned()))
            .expect("kek");
        let mut vault = transitus_vault::Vault::create(dir.path(), &kek).expect("vault");
        let mut entry = transitus_vault::VaultEntry::new(transitus_vault::EntryKind::Password(
            Secret::new(password.to_owned()),
        ));
        if let Some(name) = username {
            entry = entry.with_username(name).expect("valid username");
        }
        vault.put_entry(&entry).expect("credential");
        vault.lock();
        let (hub, requests) = crate::session_lock::UnlockHub::new();
        Self {
            id: entry.id,
            vault: Arc::new(Mutex::new(vault)),
            kek,
            hub,
            requests,
            _dir: dir,
        }
    }

    pub fn vault(&self) -> Arc<Mutex<transitus_vault::Vault>> {
        self.vault.clone()
    }

    pub fn slot(&self) -> crate::session_lock::VaultSlot {
        crate::session_lock::VaultSlot::filled(self.vault.clone())
    }

    /// Waits for the next unlock request a connection raised.
    pub async fn request(&mut self) {
        bounded(self.requests.recv())
            .await
            .expect("an unlock request");
    }

    /// Whether an unlock request is waiting to be read.
    pub fn has_request(&mut self) -> bool {
        self.requests.try_recv().is_ok()
    }

    /// Stores `password` (and `username`) in the credential, as editing it does; the vault must
    /// be unlocked.
    pub fn store(&self, username: Option<&str>, password: &str) {
        let mut entry = transitus_vault::VaultEntry::new(transitus_vault::EntryKind::Password(
            Secret::new(password.to_owned()),
        ));
        if let Some(name) = username {
            entry = entry.with_username(name).expect("valid username");
        }
        entry.id = self.id;
        self.vault
            .lock()
            .expect("vault")
            .put_entry(&entry)
            .expect("credential");
    }

    /// Locks the vault again, as the idle lock does.
    pub fn lock(&self) {
        self.vault.lock().expect("vault").lock();
    }

    /// Answers the waiting requests at `now`: unlocks the vault first when `unlock`, else this
    /// is a Skip.
    pub fn answer_at(&self, unlock: bool, now: std::time::Instant) {
        if unlock {
            self.vault
                .lock()
                .expect("vault")
                .unlock(&self.kek)
                .expect("unlock");
        }
        self.hub.answer_at(unlock, now);
    }
}

/// A chain environment that opens nothing: for tests that only need a chain connector to exist.
pub struct NoHops;

impl transitus_ssh::jump::ChainEnvironment for NoHops {
    fn ssh_hop<'a>(
        &'a self,
        _hop: &'a transitus_ssh::jump::SshHop,
    ) -> transitus_ssh::BoxFuture<
        'a,
        Result<transitus_ssh::jump::SshHopSetup, transitus_ssh::jump::HopSetupError>,
    > {
        Box::pin(async { Err(transitus_ssh::jump::HopSetupError("no hops".into())) })
    }
}

/// A host key verifier that accepts every key and reports one degraded-condition warning from
/// `verify_noted`, to check that a wrapping verifier forwards the warnings.
pub struct WarningVerifier;

impl WarningVerifier {
    pub fn warning() -> transitus_ssh::events::SshWarning {
        transitus_ssh::events::SshWarning::KnownHostsUnreadable("unreadable".into())
    }
}

impl transitus_ssh::verifier::HostKeyVerifier for WarningVerifier {
    fn verify<'a>(
        &'a self,
        _context: &'a transitus_ssh::verifier::HostKeyContext,
        _key: &'a russh::keys::PublicKeyOrCertificate,
    ) -> transitus_ssh::BoxFuture<'a, transitus_ssh::verifier::HostKeyDecision> {
        Box::pin(async { transitus_ssh::verifier::HostKeyDecision::Accept })
    }

    fn verify_noted<'a>(
        &'a self,
        _context: &'a transitus_ssh::verifier::HostKeyContext,
        _key: &'a russh::keys::PublicKeyOrCertificate,
    ) -> transitus_ssh::BoxFuture<
        'a,
        (
            transitus_ssh::verifier::HostKeyDecision,
            Vec<transitus_ssh::events::SshWarning>,
        ),
    > {
        Box::pin(async {
            (
                transitus_ssh::verifier::HostKeyDecision::Accept,
                vec![Self::warning()],
            )
        })
    }
}
