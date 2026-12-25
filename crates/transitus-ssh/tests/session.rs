//! Connection, session channel and transport behavior: PTY/shell/exec, resize, teardown
//! after a server kill, keepalive scheduling, host key rejection, connect timeout, agent
//! forwarding policy and server-initiated channel rejection.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transitus_core::model::{
    CustomKeepalive, KeepaliveProfile, KeepaliveProfileId, KeepaliveSequence,
};
use transitus_proto::lifecycle::{ConnectionLifecycle, ReconnectPolicy};
use transitus_proto::restriction::{RestrictedSetting, Restriction};
use transitus_proto::transport::{
    ConnectTarget, ErrorKind, Transport, TransportEvent, TransportState,
};
use transitus_ssh::client::{SessionEnd, SshClient};
use transitus_ssh::error::{ConnectPhase, SshError};
use transitus_ssh::events::{SshEvent, SshWarning};
use transitus_ssh::hostkey::HostKeyFingerprint;
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::pty::{PtyRequest, SessionRequest, SshChannelReader};
use transitus_ssh::resources::Resource;
use transitus_ssh::transport::SshTransport;
use transitus_ssh::verifier::{PinnedHostKeys, RejectAllHostKeys};

async fn read_until(reader: &mut SshChannelReader, needle: &str) -> String {
    let mut collected = Vec::new();
    bounded(async {
        let mut buf = [0u8; 1024];
        while !String::from_utf8_lossy(&collected).contains(needle) {
            let n = reader.read(&mut buf).await.expect("read");
            assert!(
                n > 0,
                "EOF before {needle:?}; got {:?}",
                String::from_utf8_lossy(&collected)
            );
            collected.extend_from_slice(&buf[..n]);
        }
    })
    .await;
    String::from_utf8(collected).unwrap()
}

fn shell_request() -> SessionRequest {
    SessionRequest::shell(PtyRequest {
        term: "xterm-256color".into(),
        cols: 100,
        rows: 30,
        ..PtyRequest::default()
    })
    .with_env("TRANSITUS_TEST", "1")
}

fn transport_for(
    server: &TestServer,
    config: transitus_ssh::client::SshConnectConfig,
) -> SshTransport {
    SshTransport::new(
        config,
        server.verifier(),
        password_registry("hunter2"),
        Arc::new(NoPrompter),
        shell_request(),
    )
}

#[tokio::test]
async fn shell_session_requests_pty_env_and_resizes() {
    let server = TestServer::start(password_behavior()).await;
    let client = connect_with_password(&server, server.config("alice")).await;
    let mut session = bounded(client.open_session(&shell_request()))
        .await
        .unwrap();
    let (mut reader, mut writer) = session.take_io().unwrap();

    assert!(read_until(&mut reader, "welcome").await.contains("welcome"));
    writer.write_all(b"uptime\n").await.unwrap();
    writer.flush().await.unwrap();
    assert!(read_until(&mut reader, "uptime").await.contains("uptime"));

    session.resize(132, 43).await.unwrap();
    server.wait_for_log("window-change:132x43").await;

    let log = server.log();
    let pty = log
        .iter()
        .position(|e| e == "pty-req:xterm-256color:100x30");
    let env = log.iter().position(|e| e == "env:TRANSITUS_TEST=1");
    let shell = log.iter().position(|e| e == "shell");
    assert!(env.is_some() && pty.is_some() && shell.is_some(), "{log:?}");
    assert!(
        env < shell && pty < shell,
        "env and pty precede the shell: {log:?}"
    );
    assert!(
        !log.contains(&"agent-req".to_owned()),
        "agent forwarding must not be requested by default"
    );

    session.close().await;
    server.wait_for_log("close").await;
}

#[tokio::test]
async fn exec_output_stderr_and_exit_status_are_captured() {
    let server = TestServer::start(password_behavior()).await;
    let client = connect_with_password(&server, server.config("alice")).await;
    let mut events = client.subscribe();

    for (command, expected_output, status) in [
        ("echo hello", "hello\n", 0),
        ("stderr oops", "oops\n", 0),
        ("exit 3", "", 3),
    ] {
        let mut session = bounded(client.open_session(&SessionRequest::exec(command)))
            .await
            .unwrap();
        let (mut reader, _writer) = session.take_io().unwrap();
        let mut output = String::new();
        bounded(reader.read_to_string(&mut output)).await.unwrap();
        assert_eq!(output, expected_output, "{command}");
        assert_eq!(session.exit_info().status, Some(status), "{command}");
    }
    assert!(drain(&mut events).contains(&SshEvent::ExitStatus(3)));
}

#[tokio::test]
async fn refused_pty_request_is_reported() {
    let server = TestServer::start(Behavior {
        refuse_pty: true,
        ..password_behavior()
    })
    .await;
    let client = connect_with_password(&server, server.config("alice")).await;
    let err = bounded(client.open_session(&shell_request()))
        .await
        .unwrap_err();
    assert!(
        matches!(err, SshError::ChannelRequestRefused("pty-req")),
        "{err}"
    );
}

#[tokio::test]
async fn session_requires_authentication() {
    let server = TestServer::start(password_behavior()).await;
    let client = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    assert!(matches!(
        client.open_session(&shell_request()).await,
        Err(SshError::NotAuthenticated)
    ));
}

#[tokio::test]
async fn transport_connects_splits_resizes_and_closes_cleanly() {
    let server = TestServer::start(password_behavior()).await;
    // Host/port come from the target; the config's are placeholders.
    let mut config = server.config("nobody");
    config.host = "invalid.invalid".into();
    let mut transport = transport_for(&server, config);
    let probe = transport.resource_probe();
    let mut events = transport.subscribe_events();

    let target = ConnectTarget::new(format!("alice@127.0.0.1:{}", server.addr.port()));
    bounded(transport.connect(target)).await.unwrap();
    assert_eq!(transport.state(), TransportState::Connected);
    assert_eq!(
        transport.authenticated().map(|a| a.method),
        Some(transitus_ssh::auth::AuthMethodKind::Password)
    );

    let halves = transport.split();
    let (mut reader, mut writer) = (halves.reader, halves.writer);
    let mut buf = [0u8; 64];
    let n = bounded(reader.read(&mut buf)).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("welcome"));
    writer.write_all(b"ping").await.unwrap();
    writer.flush().await.unwrap();
    server.wait_for_log("data:ping").await;

    transport.resize(90, 20).await.unwrap();
    server.wait_for_log("window-change:90x20").await;

    transport.close().await.unwrap();
    transport.close().await.unwrap(); // idempotent
    assert_eq!(transport.state(), TransportState::Closed);
    let seen = drain(&mut events);
    assert_eq!(
        seen,
        vec![
            TransportEvent::StateChanged(TransportState::Connecting),
            TransportEvent::StateChanged(TransportState::Connected),
            TransportEvent::StateChanged(TransportState::Closed),
        ],
        "an explicit close is not a disconnect"
    );
    assert!(transport.resize(1, 1).await.is_err());

    // The session task ends even while the caller still holds the halves ...
    bounded(async {
        while probe.count(Resource::Session) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // Already-received output (the "ping" echo) may still be buffered; then EOF.
    let mut rest = Vec::new();
    bounded(reader.read_to_end(&mut rest)).await.unwrap();
    assert!(
        rest.len() <= b"ping".len(),
        "reader reports EOF after close"
    );
    // ... and nothing is left once they are dropped.
    drop((reader, writer));
    drop(transport);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn killing_the_server_mid_session_leaves_no_open_handles() {
    let server = TestServer::start(password_behavior()).await;
    let mut transport = transport_for(&server, server.config("alice"));
    let probe = transport.resource_probe();
    let mut events = transport.subscribe_events();
    let mut ssh_events = transport.subscribe_ssh_events();
    bounded(transport.connect(ConnectTarget::new("")))
        .await
        .unwrap();
    let halves = transport.split();
    let (mut reader, mut writer) = (halves.reader, halves.writer);
    let mut buf = [0u8; 64];
    bounded(reader.read(&mut buf)).await.unwrap();
    assert_eq!(probe.count(Resource::Session), 1);
    assert_eq!(probe.count(Resource::Channel), 1);

    server.kill();

    // Reader sees EOF, the transport reports an unsolicited failure (not Closed) ...
    let n = bounded(async {
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => return 0,
                Ok(_) => continue,
            }
        }
    })
    .await;
    assert_eq!(n, 0);
    bounded(async {
        while transport.state() != TransportState::Failed(ErrorKind::Io) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let seen = drain(&mut events);
    assert!(seen.contains(&TransportEvent::Disconnected), "{seen:?}");
    assert!(drain(&mut ssh_events).iter().any(|e| matches!(
        e,
        SshEvent::SessionEnded { end: SessionEnd::Failed { cause, .. } } if cause.hung_up()
    )));

    // ... the russh session task is gone although the halves are still held ...
    assert_eq!(probe.count(Resource::Session), 0);
    let write = async {
        writer.write_all(b"after kill").await?;
        writer.flush().await
    };
    assert!(
        bounded(write).await.is_err(),
        "writes fail on a dead session"
    );

    // ... and after close + dropping the halves nothing is left open.
    transport.close().await.unwrap();
    drop((reader, writer));
    drop(transport);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn lifecycle_drives_the_ssh_transport_and_keepalive_scheduler() {
    let server = TestServer::start(password_behavior()).await;
    let mut config = server.config("alice");
    config.keepalive = Some(KeepaliveProfile {
        id: KeepaliveProfileId::random(),
        name: "fast".into(),
        protocol_keepalive: Some(Duration::from_millis(50)),
        protocol_keepalive_count_max: Some(2),
        tcp_keepalive: Some(Duration::from_secs(30)),
        custom: Some(CustomKeepalive {
            payload: KeepaliveSequence::Text("~".into()),
            interval: Duration::from_millis(100),
            idle_threshold: Duration::from_millis(100),
        }),
        schema_version: KeepaliveProfile::SCHEMA_VERSION,
    });
    config.keepalive_reply_timeout = Duration::from_millis(200);
    let transport = transport_for(&server, config);
    let keepalive = transport.keepalive();
    assert!(keepalive.is_some());
    let probe = transport.resource_probe();

    let lifecycle = ConnectionLifecycle::spawn(
        transport,
        ConnectTarget::new(""),
        ReconnectPolicy::default(),
        keepalive,
    );
    let mut events = lifecycle.subscribe_events();
    let mut data = lifecycle.take_data_rx().unwrap();
    let first = bounded(data.recv()).await.unwrap();
    assert!(String::from_utf8_lossy(&first).contains("welcome"));

    // The custom keepalive goes through the channel like typed input.
    server.wait_for_log("data:~").await;
    lifecycle.resize(70, 25).await.unwrap();
    server.wait_for_log("window-change:70x25").await;

    // While the server answers keepalive@openssh.com, no timeout is reported.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !drain(&mut events)
            .iter()
            .any(|event| matches!(event, TransportEvent::KeepaliveTimeout { .. })),
        "live server must answer keepalives"
    );

    server.kill();
    bounded(async {
        loop {
            if let Ok(TransportEvent::StateChanged(TransportState::Failed(ErrorKind::Io))) =
                events.recv().await
            {
                return;
            }
        }
    })
    .await;
    drop(data);
    drop(lifecycle);
    wait_idle(&probe).await;
}

#[tokio::test]
async fn keepalive_ping_fails_once_the_server_is_gone() {
    let server = TestServer::start(password_behavior()).await;
    let client = connect_with_password(&server, server.config("alice")).await;
    bounded(client.ping(Duration::from_secs(5))).await.unwrap();
    server.kill();
    bounded(client.closed()).await;
    assert!(client.ping(Duration::from_secs(1)).await.is_err());
    assert!(client.is_closed());
}

#[tokio::test]
async fn a_refused_sign_in_reaches_the_transport_as_an_auth_failure() {
    let server = TestServer::start(password_behavior()).await;
    let mut transport = SshTransport::new(
        server.config("alice"),
        server.verifier(),
        password_registry("wrong"),
        Arc::new(NoPrompter),
        shell_request(),
    );
    let err = bounded(transport.connect(ConnectTarget::new("")))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Auth);
    assert!(!err.retryable());
    assert_eq!(transport.state(), TransportState::Failed(ErrorKind::Auth));
}

#[tokio::test]
async fn a_refused_port_is_a_retryable_connect_failure() {
    // Bound but never listening: connects are refused and no other test is handed the port.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = socket.local_addr().unwrap().port();
    let config = transitus_ssh::client::SshConnectConfig::new("127.0.0.1", port, "alice");
    let mut transport = SshTransport::new(
        config,
        Arc::new(RejectAllHostKeys),
        password_registry("hunter2"),
        Arc::new(NoPrompter),
        shell_request(),
    );
    let err = bounded(transport.connect(ConnectTarget::new("")))
        .await
        .unwrap_err();
    assert!(err.retryable(), "{err}");
    // The reserved port stays bound until here.
    drop(socket);
}

#[tokio::test]
async fn host_keys_are_rejected_unless_trusted() {
    let server = TestServer::start(password_behavior()).await;

    let err = bounded(SshClient::connect(
        server.config("alice"),
        Arc::new(RejectAllHostKeys),
    ))
    .await
    .unwrap_err();
    assert!(matches!(err, SshError::HostKeyRejected(_)), "{err}");

    let other = PinnedHostKeys::new([ed25519_key().public_key().clone()]);
    let err = bounded(SshClient::connect(server.config("alice"), Arc::new(other)))
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::HostKeyRejected(_)), "{err}");

    let mut transport = SshTransport::new(
        server.config("alice"),
        Arc::new(RejectAllHostKeys),
        password_registry("hunter2"),
        Arc::new(NoPrompter),
        shell_request(),
    );
    let err = bounded(transport.connect(ConnectTarget::new("")))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Untrusted);
    assert_eq!(
        transport.state(),
        TransportState::Failed(ErrorKind::Untrusted)
    );
}

#[tokio::test]
async fn connect_timeout_bounds_a_silent_server() {
    // Accepts TCP but never sends an SSH version line.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let mut config = transitus_ssh::client::SshConnectConfig::new("127.0.0.1", port, "alice");
    config.connect_timeout = Duration::from_millis(300);
    let started = std::time::Instant::now();
    let err = SshClient::connect(config, Arc::new(RejectAllHostKeys))
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SshError::Timeout {
                phase: Some(ConnectPhase::Handshake),
                ..
            }
        ),
        "{err}"
    );
    assert!(err.to_string().contains("timed out after"), "{err}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Stands in for a TOFU prompt: takes longer than the whole connect timeout to decide.
struct SlowVerifier {
    inner: Arc<PinnedHostKeys>,
    delay: Duration,
}

impl transitus_ssh::verifier::HostKeyVerifier for SlowVerifier {
    fn verify<'a>(
        &'a self,
        context: &'a transitus_ssh::verifier::HostKeyContext,
        key: &'a russh::keys::PublicKeyOrCertificate,
    ) -> transitus_ssh::BoxFuture<'a, transitus_ssh::verifier::HostKeyDecision> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            self.inner.verify(context, key).await
        })
    }

    fn verify_noted<'a>(
        &'a self,
        context: &'a transitus_ssh::verifier::HostKeyContext,
        key: &'a russh::keys::PublicKeyOrCertificate,
    ) -> transitus_ssh::BoxFuture<
        'a,
        (
            transitus_ssh::verifier::HostKeyDecision,
            Vec<transitus_ssh::events::SshWarning>,
        ),
    > {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            self.inner.verify_noted(context, key).await
        })
    }
}

#[tokio::test]
async fn time_spent_in_the_host_key_verifier_does_not_count_against_the_connect_timeout() {
    let server = TestServer::start(password_behavior()).await;
    let mut config = server.config("alice");
    config.connect_timeout = Duration::from_millis(400);
    let verifier = Arc::new(SlowVerifier {
        inner: server.verifier(),
        delay: Duration::from_millis(1200),
    });
    let client = bounded(SshClient::connect(config, verifier)).await;
    assert!(client.is_ok(), "{:?}", client.err());
}

#[tokio::test]
async fn banner_and_negotiated_algorithms_are_published() {
    let server = TestServer::start(Behavior {
        banner: Some("Authorized use only\r\n".into()),
        ..password_behavior()
    })
    .await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let client = connect_with_password(&server, config).await;
    let seen = drain(&mut events);
    assert!(seen.contains(&SshEvent::Banner("Authorized use only\r\n".into())));
    let negotiated = client.negotiated().expect("kex done");
    assert!(
        !negotiated.kex.is_empty()
            && !negotiated.client_cipher.is_empty()
            && !negotiated.server_cipher.is_empty()
    );
    assert!(
        negotiated.strict_kex,
        "russh server and client both support strict kex"
    );
    assert!(seen.contains(&SshEvent::Negotiated(negotiated)));
}

#[tokio::test]
async fn negotiated_algorithms_carry_the_verified_host_key_fingerprint() {
    let server = TestServer::start(password_behavior()).await;
    let client = connect_with_password(&server, server.config("alice")).await;
    let expected = HostKeyFingerprint::from_key(&server.host_key).to_string();
    let negotiated = client.negotiated().expect("kex done");
    assert_eq!(
        negotiated.host_key_fingerprint.as_deref(),
        Some(expected.as_str())
    );
}

#[tokio::test]
async fn agent_forwarding_is_off_by_default_and_server_agent_channels_are_rejected() {
    let server = TestServer::start(password_behavior()).await;
    let mut config = server.config("alice");
    assert!(!config.agent_forwarding);
    let off_by = Restriction::session(RestrictedSetting::AgentForwarding);
    config.agent_forwarding_off_by = Some(off_by);
    let mut events = config.events.subscribe();
    let client = connect_with_password(&server, config).await;
    let _session = bounded(client.open_session(&shell_request()))
        .await
        .unwrap();
    server.wait_for_log("shell").await;
    assert!(!server.log().contains(&"agent-req".to_owned()));

    let opened = bounded(server.last_handle().channel_open_agent()).await;
    assert!(
        opened.is_err(),
        "client must refuse agent channels when forwarding is off"
    );
    let seen = drain(&mut events);
    assert!(seen.contains(&SshEvent::Warning(
        SshWarning::AgentForwardingChannelRejected {
            off_by: Some(off_by)
        }
    )));
    assert!(!seen.contains(&SshEvent::Warning(SshWarning::AgentForwardingEnabled)));
}

#[tokio::test]
async fn explicitly_enabled_agent_forwarding_warns_and_relays_to_the_local_agent() {
    let server = TestServer::start(password_behavior()).await;
    let agent = InMemoryAgent::start();
    let key = ed25519_key();
    agent.add(&key).await;
    let mut config = server.config("alice");
    config.agent_forwarding = true;
    config.forwarding_agent = Some(agent);
    let probe = config.probe.clone();
    let mut events = config.events.subscribe();
    let client = connect_with_password(&server, config).await;
    let _session = bounded(client.open_session(&shell_request()))
        .await
        .unwrap();
    server.wait_for_log("agent-req").await;
    assert!(drain(&mut events).contains(&SshEvent::Warning(SshWarning::AgentForwardingEnabled)));

    // The server side uses the forwarded agent like a remote `ssh-add -L` would.
    let channel = bounded(server.last_handle().channel_open_agent())
        .await
        .unwrap();
    let mut remote_agent = russh::keys::agent::client::AgentClient::connect(channel.into_stream());
    let identities = bounded(remote_agent.request_identities()).await.unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(
        identities[0].public_key().key_data(),
        key.public_key().key_data()
    );
    assert_eq!(
        probe.count(Resource::Task),
        1,
        "one relay task per agent channel"
    );
    drop(remote_agent);
    bounded(async {
        while probe.count(Resource::Task) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn unrequested_server_channels_are_rejected() {
    let server = TestServer::start(password_behavior()).await;
    let config = server.config("alice");
    let mut events = config.events.subscribe();
    let _client = connect_with_password(&server, config).await;
    let opened = bounded(server.last_handle().channel_open_forwarded_tcpip(
        "127.0.0.1",
        8080,
        "10.0.0.1",
        5555,
    ))
    .await;
    assert!(opened.is_err());
    assert!(drain(&mut events).contains(&SshEvent::Warning(
        SshWarning::UnexpectedChannelRejected("forwarded-tcpip".into())
    )));
}

/// russh returns the receive window only as a channel is read, on both sides, so a shell that
/// moves more than one window works only while both ends keep reading.
#[tokio::test]
async fn a_shell_echo_larger_than_the_window_completes() {
    let server = TestServer::start(password_behavior()).await;
    let client = connect_with_password(&server, server.config("alice")).await;
    let mut session = bounded(client.open_session(&shell_request()))
        .await
        .unwrap();
    let (mut reader, mut writer) = session.take_io().unwrap();
    read_until(&mut reader, "welcome\r\n").await;

    // In steps: two russh ends that both have a full socket to write to wait for each other.
    let line: Vec<u8> = (0..32 * 1024u32).map(|i| (i % 251) as u8).collect();
    let mut echoed = vec![0u8; line.len()];
    for step in 0..80 {
        bounded(async {
            writer.write_all(&line).await.expect("write");
            writer.flush().await.expect("flush");
            reader.read_exact(&mut echoed).await.expect("read");
        })
        .await;
        assert!(echoed == line, "step {step} came back different");
    }
}
