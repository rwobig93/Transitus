//! Shared fixtures for the transitus-ssh integration tests: an in-process russh SSH server
//! with scripted auth/channel behavior and an abrupt kill switch, scripted prompters, an
//! in-memory SSH agent, and test-time key generation (including a PuTTY PPK encoder), so no
//! private key material is committed to the repository.

#![allow(dead_code)]

// The in-memory SFTP server behind `Behavior::sftp`.
pub mod sftp_server;
// The legacy SCP server behind `Behavior::scp`.
pub mod scp_server;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::ssh_key::{self, Algorithm, Cipher};
use russh::keys::{Certificate, PrivateKey, PublicKey};
use russh::server::{Auth, Msg, PublicKeyOffer, Response, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use tokio::net::TcpListener;
use tokio::sync::watch;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_ssh::BoxFuture;
use transitus_ssh::agent::{AgentError, DynAgentClient, SshAgentClient};
use transitus_ssh::auth::{AuthOrder, AuthRegistry, PasswordSource};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::credentials::{CredentialError, CredentialProvider};
use transitus_ssh::prompt::{
    AuthPrompter, KeyFileAnswer, NoPrompter, PromptKind, PromptRequest, PromptResponse,
};
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::verifier::PinnedHostKeys;
use transitus_vault::EntryKind;

pub fn rng() -> rand::rngs::ThreadRng {
    rand::rng()
}

pub fn ed25519_key() -> PrivateKey {
    PrivateKey::random(&mut rng(), Algorithm::Ed25519).expect("generate ed25519 key")
}

/// An Ed25519 key whose seed does not start with 0x00. ssh-key 0.7.0-rc.11 decodes PuTTY's
/// Ed25519 private string as an `mpint`, so a seed of `00 <0x80..>` (about 1 in 512 keys,
/// also for real puttygen output) fails with `MpintEncoding` - an upstream bug tracked in the
/// Report; avoided here so the tests are deterministic.
pub fn ed25519_key_for_ppk() -> PrivateKey {
    loop {
        let key = ed25519_key();
        if key
            .key_data()
            .ed25519()
            .expect("ed25519")
            .private
            .to_bytes()[0]
            != 0
        {
            return key;
        }
    }
}

pub fn ecdsa_p256_key() -> PrivateKey {
    PrivateKey::random(
        &mut rng(),
        Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        },
    )
    .expect("generate ecdsa key")
}

/// Runs `future` with a generous upper bound so a hung test fails instead of blocking CI.
pub async fn bounded<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("test step timed out")
}

/// Lets a ticker run for `ticks` x 10 ms while `future` stays pending, on the test's runtime.
/// Panics if `future` finishes first: it waits on a lock the test holds, so it only finishes
/// early when it blocked the runtime thread until its own lock timeout.
pub async fn assert_pending_while_ticking<F: std::future::Future + Unpin>(
    future: &mut F,
    ticks: u32,
) {
    for _ in 0..ticks {
        tokio::select! {
            _ = &mut *future => panic!("the operation finished while its lock was still held"),
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }
}

/// A local port nothing listens on, for the whole life of the value. The socket stays bound but
/// is never put into the listening state, so connects are refused and no other test can be
/// handed the port (a dropped listener frees it for any parallel test server).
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

/// What the fixture server accepts and how it answers channel requests.
#[derive(Clone)]
pub struct Behavior {
    /// Methods the server offers (its `none` failure lists these).
    pub methods: Vec<MethodKind>,
    /// Accepted password, if `password` should ever succeed.
    pub password: Option<String>,
    /// Keyboard-interactive prompts `(text, echo)` and the answers that succeed; `None`
    /// rejects keyboard-interactive outright.
    pub keyboard_interactive: Option<KeyboardInteractiveScript>,
    /// Accepted user public keys (certificates are accepted when their key is listed).
    pub keys: Vec<PublicKey>,
    /// Reject bare keys and accept only certificates for keys in `keys`.
    pub certificates_only: bool,
    pub banner: Option<String>,
    pub refuse_pty: bool,
    /// Grant `tcpip-forward` (remote forward) requests and cancellations; otherwise they are
    /// refused.
    pub forwarding: bool,
    /// Never answer `tcpip-forward`.
    pub silent_forward: bool,
    /// Never answer `cancel-tcpip-forward`.
    pub silent_cancel_forward: bool,
    /// Refuse `direct-tcpip` channels with `AdministrativelyProhibited` (they are relayed to
    /// the requested target otherwise, as jump chains and local forwards need).
    pub refuse_direct_tcpip: bool,
    /// Answer `x11-req` with failure (like `X11Forwarding no`).
    pub refuse_x11: bool,
    /// Serve the `sftp` subsystem over these files; refused when `None`.
    pub sftp: Option<sftp_server::SftpFiles>,
    /// Answer `exec` requests for `scp -t`/`scp -f` from this server; such commands get
    /// exit status 127 when `None`, like any unknown command.
    pub scp: Option<scp_server::ScpServer>,
    /// Answer every `exec` request with failure (a forced command or a device without exec
    /// support).
    pub refuse_exec: bool,
    /// Start a new key exchange after the server wrote this many bytes.
    pub rekey_write_limit: Option<usize>,
}

impl Default for Behavior {
    fn default() -> Self {
        Self {
            methods: vec![MethodKind::Password],
            password: None,
            keyboard_interactive: None,
            keys: Vec::new(),
            certificates_only: false,
            banner: None,
            refuse_pty: false,
            forwarding: false,
            silent_forward: false,
            silent_cancel_forward: false,
            refuse_direct_tcpip: false,
            refuse_x11: false,
            sftp: None,
            scp: None,
            refuse_exec: false,
            rekey_write_limit: None,
        }
    }
}

type Log = Arc<Mutex<Vec<String>>>;

/// Keyboard-interactive prompts `(text, echo)` and the answers that succeed.
pub type KeyboardInteractiveScript = (Vec<(String, bool)>, Vec<String>);

/// In-process SSH server on 127.0.0.1. Every accepted TCP connection is relayed to a russh
/// server session through an in-memory pipe, so [`TestServer::kill`] can drop the socket
/// abruptly (no SSH_MSG_DISCONNECT), like a crashed server or a pulled cable.
pub struct TestServer {
    pub addr: SocketAddr,
    pub host_key: PublicKey,
    log: Log,
    kill: watch::Sender<bool>,
    handles: Arc<Mutex<Vec<russh::server::Handle>>>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    pub async fn start(behavior: Behavior) -> Self {
        let host = ed25519_key();
        let host_key = host.public_key().clone();
        let mut config = russh::server::Config::default();
        config.methods = MethodSet::from(&behavior.methods[..]);
        config.auth_rejection_time = Duration::ZERO;
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        config.keys = vec![host];
        config.inactivity_timeout = None;
        config.max_auth_attempts = 50;
        if let Some(limit) = behavior.rekey_write_limit {
            config.limits.rekey_write_limit = limit;
        }
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let log: Log = Arc::default();
        let (kill, _) = watch::channel(false);
        let handles: Arc<Mutex<Vec<russh::server::Handle>>> = Arc::default();
        let behavior = Arc::new(behavior);

        let accept_log = log.clone();
        let accept_kill = kill.clone();
        let accept_handles = handles.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    return;
                };
                let (mut relay_end, server_end) = tokio::io::duplex(64 * 1024);
                let mut killed = accept_kill.subscribe();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = killed.wait_for(|k| *k) => {}
                        _ = tokio::io::copy_bidirectional(&mut tcp, &mut relay_end) => {}
                    }
                    // Dropping both ends here resets the client's socket and gives the
                    // server session EOF.
                });
                let handler = FixtureHandler {
                    behavior: behavior.clone(),
                    log: accept_log.clone(),
                    channels: HashMap::new(),
                    logged: HashSet::new(),
                    shells: Vec::new(),
                    readers: Vec::new(),
                    forwarded: 0,
                };
                if let Ok(running) =
                    russh::server::run_stream(config.clone(), server_end, handler).await
                {
                    accept_handles.lock().unwrap().push(running.handle());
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
            kill,
            handles,
            accept_task,
        }
    }

    pub fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    /// Log entries starting with `prefix`.
    pub fn log_with(&self, prefix: &str) -> Vec<String> {
        self.log()
            .into_iter()
            .filter(|entry| entry.starts_with(prefix))
            .collect()
    }

    /// Waits until the log contains `entry`.
    pub async fn wait_for_log(&self, entry: &str) {
        bounded(async {
            while !self.log().iter().any(|e| e == entry) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// Drops every live connection abruptly.
    pub fn kill(&self) {
        self.kill.send_replace(true);
    }

    /// Server-side handle of the most recent connection.
    pub fn last_handle(&self) -> russh::server::Handle {
        self.handles
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("no server session yet")
    }

    pub fn verifier(&self) -> Arc<PinnedHostKeys> {
        Arc::new(PinnedHostKeys::new([self.host_key.clone()]))
    }

    pub fn config(&self, username: &str) -> SshConnectConfig {
        let mut config = SshConnectConfig::new("127.0.0.1", self.addr.port(), username);
        config.connect_timeout = Duration::from_secs(10);
        config.channel_request_timeout = Duration::from_secs(10);
        config
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.kill.send_replace(true);
        self.accept_task.abort();
    }
}

impl scp_server::Finish {
    /// Sends the end of a run on `channel`; stderr goes first, as it does for sshd.
    async fn send(
        self,
        handle: &russh::server::Handle,
        channel: ChannelId,
        run: scp_server::ScpRun,
    ) {
        use scp_server::Finish;
        if let Some(text) = run.stderr {
            let _ = handle.extended_data(channel, 1, text.into_bytes()).await;
        }
        match self {
            Finish::InOrder => {
                let _ = handle.exit_status_request(channel, run.status).await;
                let _ = handle.eof(channel).await;
            }
            Finish::StatusAfterEof(delay) => {
                let _ = handle.eof(channel).await;
                tokio::time::sleep(delay).await;
                let _ = handle.exit_status_request(channel, run.status).await;
            }
            Finish::NeverClose => {
                let _ = handle.exit_status_request(channel, run.status).await;
                let _ = handle.eof(channel).await;
                return;
            }
            Finish::CloseBeforeStatus => {
                let _ = handle.close(channel).await;
                let _ = handle.exit_status_request(channel, run.status).await;
                return;
            }
        }
        let _ = handle.close(channel).await;
    }
}

struct FixtureHandler {
    behavior: Arc<Behavior>,
    log: Log,
    /// Session channels no request has taken over yet.
    channels: HashMap<ChannelId, Channel<Msg>>,
    /// Session channels whose data is logged.
    logged: HashSet<ChannelId>,
    shells: Vec<ChannelId>,
    /// Exec channels running `readline`, which answer with the first chunk of stdin.
    readers: Vec<ChannelId>,
    /// Ports handed out for `tcpip-forward` requests with port 0.
    forwarded: u32,
}

impl FixtureHandler {
    fn log(&self, entry: impl Into<String>) {
        self.log.lock().unwrap().push(entry.into());
    }

    /// Takes the channel over as a raw stream, whose bulk data nobody wants logged.
    fn take_stream(&mut self, channel: ChannelId) -> Option<Channel<Msg>> {
        self.logged.remove(&channel);
        self.channels.remove(&channel)
    }

    /// Reads the channel's own copy of the data [`Handler::data`](russh::server::Handler::data)
    /// answers: russh returns the receive window to the client only as the channel is read.
    fn drain(&mut self, channel: ChannelId) {
        if let Some(mut stream) = self.channels.remove(&channel) {
            tokio::spawn(async move { while stream.wait().await.is_some() {} });
        }
    }

    fn accepts_key(&self, key: &PublicKey) -> bool {
        self.behavior
            .keys
            .iter()
            .any(|accepted| accepted.key_data() == key.key_data())
    }
}

fn accept_if(ok: bool) -> Auth {
    if ok { Auth::Accept } else { Auth::reject() }
}

impl russh::server::Handler for FixtureHandler {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        self.log("auth:none");
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.log("auth:password");
        Ok(accept_if(
            self.behavior.password.as_deref() == Some(password),
        ))
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let key = offer.public_key;
        // russh also calls this for certificates (with the certified key), so the
        // certificates-only policy is enforced in `auth_publickey` instead.
        self.log(format!("auth:publickey-offered:{}", key.algorithm()));
        Ok(accept_if(self.accepts_key(key)))
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let key = key.public_key;
        self.log(format!("auth:publickey:{}", key.algorithm()));
        Ok(accept_if(
            !self.behavior.certificates_only && self.accepts_key(key),
        ))
    }

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        certificate: &Certificate,
    ) -> Result<Auth, Self::Error> {
        self.log("auth:certificate");
        let key = PublicKey::from(certificate.public_key().clone());
        Ok(accept_if(self.accepts_key(&key)))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some((prompts, answers)) = self.behavior.keyboard_interactive.clone() else {
            self.log("auth:keyboard-interactive");
            return Ok(Auth::reject());
        };
        match response {
            None => {
                self.log("auth:keyboard-interactive");
                Ok(Auth::Partial {
                    name: "Fixture MFA".into(),
                    instructions: "Enter the codes".into(),
                    prompts: prompts
                        .into_iter()
                        .map(|(text, echo)| (text.into(), echo))
                        .collect::<Vec<_>>()
                        .into(),
                })
            }
            Some(response) => {
                let got: Vec<String> = response
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .collect();
                self.log("auth:keyboard-interactive-response");
                Ok(accept_if(got == answers))
            }
        }
    }

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(self.behavior.banner.clone())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if (self.behavior.scp.as_ref()).is_some_and(|scp| scp.refuses_channel(self.channels.len()))
        {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        }
        reply.accept().await;
        self.log("channel:session");
        self.logged.insert(channel.id());
        self.channels.insert(channel.id(), channel);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("pty-req:{term}:{col_width}x{row_height}"));
        if self.behavior.refuse_pty {
            session.channel_failure(channel)?;
        } else {
            session.channel_success(channel)?;
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        _channel: ChannelId,
        name: &str,
        value: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("env:{name}={value}"));
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log("shell");
        self.shells.push(channel);
        self.drain(channel);
        session.channel_success(channel)?;
        session.data(channel, b"welcome\r\n".to_vec())?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.log(format!("exec:{command}"));
        if self.behavior.refuse_exec {
            session.channel_failure(channel)?;
            return Ok(());
        }
        if scp_server::ScpServer::handles(&command)
            && let Some(server) = self.behavior.scp.clone()
        {
            let refused = server.refuses(&command);
            let Some(stream) = (!refused).then(|| self.take_stream(channel)).flatten() else {
                session.channel_failure(channel)?;
                return Ok(());
            };
            session.channel_success(channel)?;
            let handle = session.handle();
            tokio::spawn(async move {
                // The stream closes the channel when dropped, so it outlives the exit report.
                let mut stream = stream.into_stream();
                let run = server.serve(&mut stream, &command).await;
                server.finish.send(&handle, channel, run).await;
                if server.finish == scp_server::Finish::NeverClose {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
            return Ok(());
        }
        self.drain(channel);
        session.channel_success(channel)?;
        // Scripted endings for the exec capture tests: `hang` never ends, `readline` waits for
        // stdin, `noclose` ends its output without a status or a close, `nostatus` also closes,
        // `signal` ends with an exit-signal and `big N` writes N bytes.
        match command.as_str() {
            "hang" => return Ok(()),
            "readline" => {
                self.readers.push(channel);
                return Ok(());
            }
            "noclose" => {
                session.eof(channel)?;
                return Ok(());
            }
            "nostatus" => {
                session.eof(channel)?;
                session.close(channel)?;
                return Ok(());
            }
            "signal" => {
                session.exit_signal_request(channel, russh::Sig::TERM, false, "", "")?;
                session.eof(channel)?;
                session.close(channel)?;
                return Ok(());
            }
            _ => {}
        }
        if let Some(count) = command
            .strip_prefix("big ")
            .and_then(|count| count.parse::<usize>().ok())
        {
            let handle = session.handle();
            tokio::spawn(async move {
                let mut left = count;
                while left > 0 {
                    let chunk = left.min(32 * 1024);
                    if handle.data(channel, vec![b'x'; chunk]).await.is_err() {
                        return;
                    }
                    left -= chunk;
                }
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
            return Ok(());
        }
        let status = if let Some(text) = command.strip_prefix("echo ") {
            session.data(channel, format!("{text}\n").into_bytes())?;
            0
        } else if let Some(text) = command.strip_prefix("stderr ") {
            session.extended_data(channel, 1, format!("{text}\n").into_bytes())?;
            0
        } else if let Some(code) = command.strip_prefix("exit ") {
            code.parse().unwrap_or(255)
        } else {
            127
        };
        session.exit_status_request(channel, status)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.logged.contains(&channel) {
            self.log(format!("data:{}", String::from_utf8_lossy(data)));
        }
        if self.shells.contains(&channel) {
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
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("window-change:{col_width}x{row_height}"));
        Ok(())
    }

    /// Logs `x11-req:<protocol>:<cookie>:<screen>:<single-connection>`.
    async fn x11_request(
        &mut self,
        channel: ChannelId,
        single_connection: bool,
        x11_auth_protocol: &str,
        x11_auth_cookie: &str,
        x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!(
            "x11-req:{x11_auth_protocol}:{x11_auth_cookie}:{x11_screen_number}:{single_connection}"
        ));
        if self.behavior.refuse_x11 {
            session.channel_failure(channel)?;
        } else {
            session.channel_success(channel)?;
        }
        Ok(())
    }

    /// Serves the `sftp` subsystem from `Behavior::sftp`; anything else is refused.
    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("subsystem:{name}"));
        let files = match (&self.behavior.sftp, name) {
            (Some(files), "sftp") => files.clone(),
            _ => {
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        let Some(stream) = self.take_stream(channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        session.channel_success(channel)?;
        russh_sftp::server::run(stream.into_stream(), sftp_server::SftpHandler::new(files)).await;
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

    /// Relays `direct-tcpip` channels to a real TCP connection, like `sshd` does for jump
    /// hosts; an unreachable target is refused with `ConnectFailed`.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("direct-tcpip:{host_to_connect}:{port_to_connect}"));
        if self.behavior.refuse_direct_tcpip {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let port = u16::try_from(port_to_connect).unwrap_or(0);
        match tokio::net::TcpStream::connect((host_to_connect, port)).await {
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

    async fn channel_eof(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log("eof");
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log("close");
        self.channels.remove(&channel);
        self.logged.remove(&channel);
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.log(format!("tcpip-forward:{address}:{port}"));
        if self.behavior.silent_forward {
            std::future::pending::<()>().await;
        }
        if !self.behavior.forwarding {
            return Ok(false);
        }
        if *port == 0 {
            self.forwarded += 1;
            *port = 40_000 + self.forwarded;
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
        if self.behavior.silent_cancel_forward {
            std::future::pending::<()>().await;
        }
        Ok(self.behavior.forwarding)
    }
}

/// Prompter answering from a script and recording every request it saw.
#[derive(Default)]
pub struct ScriptedPrompter {
    responses: Mutex<VecDeque<ScriptedResponse>>,
    pub seen: Mutex<Vec<PromptRequest>>,
}

pub enum ScriptedResponse {
    Answers(Vec<&'static str>),
    /// A key file (and the passphrase typed with it) chosen at a sign-in prompt.
    KeyFile(PathBuf, Option<&'static str>),
    /// A saved credential chosen at a sign-in prompt.
    Credential(CredentialRef),
    Cancel,
    Unavailable,
}

impl ScriptedPrompter {
    pub fn new(responses: Vec<ScriptedResponse>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into()),
            seen: Mutex::default(),
        })
    }

    pub fn kinds(&self) -> Vec<PromptKind> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|request| request.kind.clone())
            .collect()
    }
}

impl AuthPrompter for ScriptedPrompter {
    fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        self.seen.lock().unwrap().push(request.clone());
        let next = self.responses.lock().unwrap().pop_front();
        let response = match next {
            Some(ScriptedResponse::Answers(answers)) => PromptResponse::Answers(
                answers
                    .into_iter()
                    .map(|answer| Secret::new(answer.to_owned()))
                    .collect(),
            ),
            Some(ScriptedResponse::KeyFile(path, passphrase)) => {
                PromptResponse::KeyFile(KeyFileAnswer {
                    path,
                    passphrase: passphrase.map(|passphrase| Secret::new(passphrase.to_owned())),
                })
            }
            Some(ScriptedResponse::Credential(credential)) => {
                PromptResponse::Credential(credential)
            }
            Some(ScriptedResponse::Cancel) => PromptResponse::Cancelled,
            Some(ScriptedResponse::Unavailable) | None => PromptResponse::Unavailable,
        };
        Box::pin(async move { response })
    }
}

/// An SSH agent served in-process by russh's agent server over in-memory pipes.
pub struct InMemoryAgent {
    connections: tokio::sync::mpsc::UnboundedSender<tokio::io::DuplexStream>,
}

impl InMemoryAgent {
    pub fn start() -> Arc<Self> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<tokio::io::DuplexStream>();
        let listener = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|stream| (Ok(stream), rx))
        });
        tokio::spawn(async move {
            let _ = russh::keys::agent::server::serve(Box::pin(listener), ()).await;
        });
        Arc::new(Self { connections: tx })
    }

    /// Opens a raw client connection (for adding keys or locking in tests).
    pub fn client(&self) -> DynAgentClient {
        let (client, server) = tokio::io::duplex(64 * 1024);
        self.connections.send(server).expect("agent server running");
        russh::keys::agent::client::AgentClient::connect(client).dynamic()
    }

    pub async fn add(&self, key: &PrivateKey) {
        self.client()
            .add_identity(key, &[])
            .await
            .expect("add identity");
    }
}

impl SshAgentClient for InMemoryAgent {
    fn describe(&self) -> String {
        "in-memory test agent".into()
    }

    fn connect(&self) -> BoxFuture<'_, Result<DynAgentClient, AgentError>> {
        let client = self.client();
        Box::pin(async move { Ok(client) })
    }
}

// PuTTY PPK encoding (test-only), per the PuTTY manual appendix C "PPK file format".
fn b64_lines(bytes: &[u8]) -> Vec<String> {
    use base64ct::Encoding;
    let encoded = base64ct::Base64::encode_string(bytes);
    encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| String::from_utf8(chunk.to_vec()).unwrap())
        .collect()
}

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn aes256_cbc_encrypt(key: &[u8], iv: &[u8], data: &mut [u8]) {
    use aes::cipher::{BlockCipherEncrypt, KeyInit};
    assert_eq!(data.len() % 16, 0);
    let cipher = aes::Aes256::new_from_slice(key).unwrap();
    let mut previous = [0u8; 16];
    previous.copy_from_slice(iv);
    for chunk in data.chunks_mut(16) {
        for (byte, prev) in chunk.iter_mut().zip(previous.iter()) {
            *byte ^= prev;
        }
        let mut block = aes::Block::try_from(&*chunk).unwrap();
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        previous.copy_from_slice(chunk);
    }
}

/// PPK encryption to apply.
pub enum PpkEncryption<'a> {
    None,
    /// PPK v2 `aes256-cbc` with the SHA-1 based key derivation.
    V2(&'a str),
    /// PPK v3 `aes256-cbc` with Argon2id (small parameters to keep tests fast).
    V3Argon2id(&'a str),
}

/// Encodes an Ed25519 `key` as a PuTTY PPK file (v3 unless `V2` encryption is requested).
pub fn ed25519_to_ppk(key: &PrivateKey, comment: &str, encryption: PpkEncryption<'_>) -> String {
    use hmac::{KeyInit, Mac};
    use sha1::Digest;

    let keypair = key.key_data().ed25519().expect("ed25519 key");
    let public_blob = key.public_key().to_bytes().unwrap();
    // PuTTY writes the Ed25519 private key as `put_mp_le_fixedlen(privateKey, 32)`: an SSH
    // string holding the 32 seed bytes (sshecc.c `eddsa_private_blob`).
    let seed = keypair.private.to_bytes();
    assert_ne!(
        seed[0], 0,
        "use ed25519_key_for_ppk(): ssh-key rejects a PPK Ed25519 seed starting with 0x00"
    );
    let mut private_blob = Vec::new();
    ssh_string(&mut private_blob, &seed);

    let version = match encryption {
        PpkEncryption::V2(_) => 2,
        _ => 3,
    };
    let algorithm = "ssh-ed25519";
    let encryption_name = match encryption {
        PpkEncryption::None => "none",
        _ => "aes256-cbc",
    };
    let mut kdf_lines = Vec::new();
    let (cipher_key, iv, mac_key): (Vec<u8>, Vec<u8>, Vec<u8>) = match encryption {
        PpkEncryption::None => (Vec::new(), Vec::new(), Vec::new()),
        PpkEncryption::V2(passphrase) => {
            let mut key = sha1::Sha1::new()
                .chain_update([0, 0, 0, 0])
                .chain_update(passphrase)
                .finalize()
                .to_vec();
            key.extend_from_slice(
                &sha1::Sha1::new()
                    .chain_update([0, 0, 0, 1])
                    .chain_update(passphrase)
                    .finalize(),
            );
            key.truncate(32);
            let mac_key = sha1::Sha1::new()
                .chain_update("putty-private-key-file-mac-key")
                .chain_update(passphrase)
                .finalize()
                .to_vec();
            (key, vec![0u8; 16], mac_key)
        }
        PpkEncryption::V3Argon2id(passphrase) => {
            let salt = [7u8; 16];
            let (memory, passes, parallelism) = (256u32, 1u32, 1u32);
            let argon = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                argon2::Params::new(memory, passes, parallelism, Some(80)).unwrap(),
            );
            let mut out = [0u8; 80];
            argon
                .hash_password_into(passphrase.as_bytes(), &salt, &mut out)
                .unwrap();
            kdf_lines.push("Key-Derivation: Argon2id".to_owned());
            kdf_lines.push(format!("Argon2-Memory: {memory}"));
            kdf_lines.push(format!("Argon2-Passes: {passes}"));
            kdf_lines.push(format!("Argon2-Parallelism: {parallelism}"));
            kdf_lines.push(format!("Argon2-Salt: {}", hex::encode(salt)));
            (
                out[..32].to_vec(),
                out[32..48].to_vec(),
                out[48..80].to_vec(),
            )
        }
    };
    if !matches!(encryption, PpkEncryption::None) {
        // Pad to the cipher block size; the MAC covers the padded plaintext.
        let pad = (16 - private_blob.len() % 16) % 16;
        private_blob.extend(std::iter::repeat_n(0x5a, pad));
    }

    let mut mac_input = Vec::new();
    ssh_string(&mut mac_input, algorithm.as_bytes());
    ssh_string(&mut mac_input, encryption_name.as_bytes());
    ssh_string(&mut mac_input, comment.as_bytes());
    ssh_string(&mut mac_input, &public_blob);
    ssh_string(&mut mac_input, &private_blob);
    let mac = if version == 3 {
        let mut hmac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&mac_key).unwrap();
        hmac.update(&mac_input);
        hmac.finalize().into_bytes().to_vec()
    } else {
        let mac_key = if matches!(encryption, PpkEncryption::None) {
            sha1::Sha1::digest("putty-private-key-file-mac-key").to_vec()
        } else {
            mac_key
        };
        let mut hmac = hmac::Hmac::<sha1::Sha1>::new_from_slice(&mac_key).unwrap();
        hmac.update(&mac_input);
        hmac.finalize().into_bytes().to_vec()
    };

    if !matches!(encryption, PpkEncryption::None) {
        aes256_cbc_encrypt(&cipher_key, &iv, &mut private_blob);
    }

    let public_lines = b64_lines(&public_blob);
    let private_lines = b64_lines(&private_blob);
    let mut out = vec![
        format!("PuTTY-User-Key-File-{version}: {algorithm}"),
        format!("Encryption: {encryption_name}"),
        format!("Comment: {comment}"),
        format!("Public-Lines: {}", public_lines.len()),
    ];
    out.extend(public_lines);
    out.extend(kdf_lines);
    out.push(format!("Private-Lines: {}", private_lines.len()));
    out.extend(private_lines);
    out.push(format!("Private-MAC: {}", hex::encode(&mac)));
    out.join("\n") + "\n"
}

/// OpenSSH `openssh-key-v1` text for `key`, optionally encrypted with bcrypt-pbkdf (few rounds
/// to keep debug-build tests fast).
pub fn to_openssh(key: &PrivateKey, passphrase: Option<&str>) -> String {
    let key = match passphrase {
        None => key.clone(),
        Some(passphrase) => key
            .encrypt_with(
                Cipher::Aes256Ctr,
                ssh_key::Kdf::Bcrypt {
                    salt: vec![3u8; 16],
                    rounds: 2,
                },
                0x1234_5678,
                passphrase,
            )
            .expect("encrypt key"),
    };
    key.to_openssh(ssh_key::LineEnding::LF)
        .expect("encode key")
        .to_string()
}

/// A user certificate for `key`, signed by a throwaway CA.
pub fn user_certificate(key: &PrivateKey, principal: &str) -> Certificate {
    let ca = ed25519_key();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rng(),
        key.public_key().key_data().clone(),
        now - 60,
        now + 3600,
    )
    .unwrap();
    builder
        .cert_type(ssh_key::certificate::CertType::User)
        .unwrap()
        .valid_principal(principal)
        .unwrap();
    builder.sign(&ca).unwrap()
}

/// In-memory [`CredentialProvider`] for tests that do not need a real vault.
#[derive(Default)]
pub struct MemoryCredentials {
    entries: Mutex<HashMap<CredentialRef, Arc<dyn Fn() -> EntryKind + Send + Sync>>>,
}

impl MemoryCredentials {
    pub fn password(value: &'static str) -> (Arc<Self>, CredentialRef) {
        let credentials = Arc::new(Self::default());
        let credential = CredentialRef::random();
        credentials.entries.lock().unwrap().insert(
            credential,
            Arc::new(move || EntryKind::Password(Secret::new(value.to_owned()))),
        );
        (credentials, credential)
    }
}

impl MemoryCredentials {
    /// A provider holding the unencrypted key `key`.
    pub fn key(key: &PrivateKey) -> (Arc<Self>, CredentialRef) {
        let credentials = Arc::new(Self::default());
        let credential = CredentialRef::random();
        let pem = to_openssh(key, None).into_bytes();
        credentials.entries.lock().unwrap().insert(
            credential,
            Arc::new(move || EntryKind::SshKey {
                private_key: Secret::new(pem.clone()),
                passphrase: None,
            }),
        );
        (credentials, credential)
    }
}

impl CredentialProvider for MemoryCredentials {
    fn resolve(
        &self,
        credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>> {
        let entry = self.entries.lock().unwrap().get(&credential).cloned();
        Box::pin(async move { entry.map(|make| make()).ok_or(CredentialError::NotFound) })
    }
}

/// Registry with `none`, `keyboard-interactive` and a stored password.
pub fn password_registry(password: &'static str) -> AuthRegistry {
    let (credentials, credential) = MemoryCredentials::password(password);
    let mut registry = AuthRegistry::standard(AuthOrder::default());
    registry.register_password(PasswordSource::Credential {
        provider: credentials,
        credential,
    });
    registry
}

/// A server accepting password `hunter2`.
pub fn password_behavior() -> Behavior {
    Behavior {
        methods: vec![MethodKind::Password],
        password: Some("hunter2".into()),
        ..Behavior::default()
    }
}

/// Connects and authenticates with password `hunter2`.
pub async fn connect_with_password(server: &TestServer, config: SshConnectConfig) -> SshClient {
    let mut client = bounded(SshClient::connect(config, server.verifier()))
        .await
        .expect("connect");
    bounded(client.authenticate(&password_registry("hunter2"), Arc::new(NoPrompter)))
        .await
        .expect("authenticate");
    client
}

/// Collects events currently queued on `rx`.
pub fn drain<T: Clone>(rx: &mut tokio::sync::broadcast::Receiver<T>) -> Vec<T> {
    let mut out = Vec::new();
    while let Ok(event) = rx.try_recv() {
        out.push(event);
    }
    out
}

/// Waits until `probe` reports no live resources.
pub async fn wait_idle(probe: &ResourceProbe) {
    bounded(async {
        while !probe.is_idle() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}
