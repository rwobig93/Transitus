//! `TelnetTransport` against a scripted fake Telnet server over loopback TCP
//! (plus an in-memory stream for the keepalive/attach cases), through the
//! public API only.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

use transitus_core::model::{
    CustomKeepalive, KeepaliveProfile, KeepaliveProfileId, KeepaliveSequence,
};
use transitus_proto::keepalive::{ActivityTracker, KeepaliveHooks, KeepaliveScheduler};
use transitus_proto::lifecycle::TaskProbe;
use transitus_proto::transport::{
    ConnectTarget, ErrorKind, Transport, TransportError, TransportEvent, TransportHalves,
    TransportState,
};
use transitus_telnet::iac::{DO, DONT, IAC, NOP, SB, SE, WILL, WONT};
use transitus_telnet::negotiate::{
    NegotiatedOptions, OPT_BINARY, OPT_ECHO, OPT_NAWS, OPT_SGA, OPT_TTYPE,
};
use transitus_telnet::{TelnetConfig, TelnetTransport, UNENCRYPTED_WARNING};

const WAIT: Duration = Duration::from_secs(10);

/// The bytes a client opens with: `DO SGA`, `WILL TTYPE`, `WILL NAWS`.
const OPENING: [u8; 9] = [IAC, DO, OPT_SGA, IAC, WILL, OPT_TTYPE, IAC, WILL, OPT_NAWS];

fn config() -> TelnetConfig {
    TelnetConfig {
        terminal_type: "vt100".into(),
        cols: 80,
        rows: 24,
        ..TelnetConfig::default()
    }
}

struct Session {
    transport: TelnetTransport,
    halves: TransportHalves,
    server: TcpStream,
}

async fn bind() -> (TcpListener, ConnectTarget) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = ConnectTarget::new(format!(
        "127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    ));
    (listener, target)
}

/// Connects and consumes the client's opening offer, so each test starts
/// from a known point of the conversation.
async fn connect_with(config: TelnetConfig) -> Session {
    let (listener, target) = bind().await;
    let mut transport = TelnetTransport::new(config);
    let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    transport.connect(target).await.unwrap();
    let mut server = accept.await.unwrap();
    server.set_nodelay(true).unwrap();
    let halves = transport.split();
    assert_eq!(read_exact(&mut server, OPENING.len()).await, OPENING);
    Session {
        transport,
        halves,
        server,
    }
}

async fn connect() -> Session {
    connect_with(config()).await
}

async fn read_exact<R: AsyncReadExt + Unpin>(from: &mut R, count: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; count];
    tokio::time::timeout(WAIT, from.read_exact(&mut buffer))
        .await
        .expect("timed out waiting for bytes")
        .expect("read failed");
    buffer
}

async fn expect_event(events: &mut broadcast::Receiver<TransportEvent>, wanted: TransportEvent) {
    tokio::time::timeout(WAIT, async {
        loop {
            match events.recv().await {
                Ok(event) if event == wanted => return,
                Ok(_) => {}
                Err(error) => panic!("event stream ended before {wanted:?}: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {wanted:?}"));
}

/// Sends the full option exchange a typical server opens with and returns
/// once every expected reply has been read.
async fn negotiate_everything(session: &mut Session) {
    let server_script = [
        IAC, WILL, OPT_ECHO, // -> DO ECHO
        IAC, WILL, OPT_SGA, // answers our DO SGA: silent
        IAC, DO, OPT_SGA, // -> WILL SGA
        IAC, WILL, OPT_BINARY, // -> DO BINARY
        IAC, DO, OPT_BINARY, // -> WILL BINARY
        IAC, DO, OPT_NAWS, // answers our WILL NAWS: silent, then NAWS report
        IAC, DO, OPT_TTYPE, // answers our WILL TTYPE: silent
        IAC, DO, OPT_ECHO, // we never echo for the server -> WONT ECHO
        IAC, WILL, OPT_NAWS, // server-side NAWS makes no sense -> DONT NAWS
        IAC, DO, 39, // unknown option -> WONT
    ];
    session.server.write_all(&server_script).await.unwrap();

    let expected = [
        IAC, DO, OPT_ECHO, //
        IAC, WILL, OPT_SGA, //
        IAC, DO, OPT_BINARY, //
        IAC, WILL, OPT_BINARY, //
        IAC, SB, OPT_NAWS, 0, 80, 0, 24, IAC, SE, //
        IAC, WONT, OPT_ECHO, //
        IAC, DONT, OPT_NAWS, //
        IAC, WONT, 39,
    ];
    assert_eq!(
        read_exact(&mut session.server, expected.len()).await,
        expected
    );
}

#[tokio::test]
async fn option_negotiation_gets_the_expected_replies_and_is_reported() {
    let mut session = connect().await;
    let mut options = session.transport.subscribe_options();
    negotiate_everything(&mut session).await;

    tokio::time::timeout(WAIT, options.wait_for(|o| o.terminal_type && o.naws))
        .await
        .expect("timed out")
        .unwrap();
    assert_eq!(
        session.transport.options(),
        NegotiatedOptions {
            remote_echo: true,
            sga_remote: true,
            sga_local: true,
            binary_remote: true,
            binary_local: true,
            naws: true,
            terminal_type: true,
        }
    );
}

#[tokio::test]
async fn ttype_request_is_answered_with_the_configured_terminal_type() {
    let mut session = connect().await;
    negotiate_everything(&mut session).await;

    session
        .server
        .write_all(&[IAC, SB, OPT_TTYPE, 1, IAC, SE])
        .await
        .unwrap();
    let mut expected = vec![IAC, SB, OPT_TTYPE, 0];
    expected.extend_from_slice(b"vt100");
    expected.extend_from_slice(&[IAC, SE]);
    assert_eq!(
        read_exact(&mut session.server, expected.len()).await,
        expected
    );
}

#[tokio::test]
async fn configured_terminal_type_is_what_gets_reported() {
    let mut session = connect_with(TelnetConfig {
        terminal_type: "linux".into(),
        ..config()
    })
    .await;
    session
        .server
        .write_all(&[IAC, DO, OPT_TTYPE, IAC, SB, OPT_TTYPE, 1, IAC, SE])
        .await
        .unwrap();
    let mut expected = vec![IAC, SB, OPT_TTYPE, 0];
    expected.extend_from_slice(b"linux");
    expected.extend_from_slice(&[IAC, SE]);
    assert_eq!(
        read_exact(&mut session.server, expected.len()).await,
        expected
    );
}

#[tokio::test]
async fn resize_mid_session_sends_updated_naws() {
    let mut session = connect().await;
    negotiate_everything(&mut session).await;

    session.transport.resize(132, 43).await.unwrap();
    assert_eq!(
        read_exact(&mut session.server, 9).await,
        [IAC, SB, OPT_NAWS, 0, 132, 0, 43, IAC, SE]
    );

    // 255 in a dimension must be escaped on the wire.
    session.transport.resize(255, 24).await.unwrap();
    assert_eq!(
        read_exact(&mut session.server, 10).await,
        [IAC, SB, OPT_NAWS, 0, IAC, IAC, 0, 24, IAC, SE]
    );
}

#[tokio::test]
async fn resize_before_naws_is_negotiated_is_reported_when_the_server_asks() {
    let mut session = connect().await;
    session.transport.resize(100, 30).await.unwrap();

    session
        .server
        .write_all(&[IAC, DO, OPT_NAWS])
        .await
        .unwrap();
    // Our WILL NAWS was already on the wire, so only the report follows,
    // and it carries the size set by `resize`, not the initial 80x24.
    assert_eq!(
        read_exact(&mut session.server, 9).await,
        [IAC, SB, OPT_NAWS, 0, 100, 0, 30, IAC, SE]
    );
}

#[tokio::test]
async fn server_data_and_split_iac_sequences_reach_the_reader_intact() {
    let mut session = connect().await;
    // Every write is its own TCP segment boundary as far as the parser can
    // tell: IAC, then IAC IAC, then IAC WILL, then the option byte.
    for part in [
        &b"he"[..],
        &[IAC],
        &[IAC],
        b"llo",
        &[IAC, WILL],
        &[OPT_ECHO],
        b"!",
    ] {
        session.server.write_all(part).await.unwrap();
        session.server.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    assert_eq!(
        read_exact(&mut session.halves.reader, 7).await,
        [b'h', b'e', IAC, b'l', b'l', b'o', b'!']
    );
    assert_eq!(
        read_exact(&mut session.server, 3).await,
        [IAC, DO, OPT_ECHO],
        "the negotiation must be answered exactly once"
    );
}

#[tokio::test]
async fn truncated_subnegotiation_completes_across_reads() {
    let mut session = connect().await;
    session
        .server
        .write_all(&[IAC, DO, OPT_TTYPE, IAC, SB, OPT_TTYPE, 1])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    session.server.write_all(&[IAC]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    session.server.write_all(&[SE, b'x']).await.unwrap();

    let mut expected = vec![IAC, SB, OPT_TTYPE, 0];
    expected.extend_from_slice(b"vt100");
    expected.extend_from_slice(&[IAC, SE]);
    assert_eq!(
        read_exact(&mut session.server, expected.len()).await,
        expected
    );
    assert_eq!(read_exact(&mut session.halves.reader, 1).await, b"x");
}

#[tokio::test]
async fn malformed_and_oversized_sequences_do_not_break_the_stream() {
    let mut session = connect().await;
    let mut hostile = vec![IAC, IAC, IAC, SB, IAC, SE, IAC, SE, IAC, 0x99];
    hostile.extend_from_slice(&[IAC, SB, OPT_TTYPE]);
    hostile.extend(std::iter::repeat_n(b'Z', 5000)); // never terminated
    hostile.extend_from_slice(b"\r\nlogin: ");
    session.server.write_all(&hostile).await.unwrap();
    // Marker after the garbage proves the reader is still alive and in sync.
    session.server.write_all(b"END").await.unwrap();

    let mut seen = Vec::new();
    tokio::time::timeout(WAIT, async {
        let mut chunk = [0u8; 256];
        while !seen.ends_with(b"login: END") {
            let n = session.halves.reader.read(&mut chunk).await.unwrap();
            assert!(n > 0, "reader hit EOF");
            seen.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .expect("stream lost sync");
    assert_eq!(seen[0], IAC, "the leading IAC IAC is one literal 0xFF");
    assert_eq!(
        session.transport.state(),
        TransportState::Connected,
        "malformed input must not tear the session down"
    );
}

#[tokio::test]
async fn writer_escapes_iac_and_pads_bare_cr_until_binary_is_agreed() {
    let mut session = connect().await;
    session.halves.writer.write_all(b"a\xffb\r").await.unwrap();
    assert_eq!(
        read_exact(&mut session.server, 6).await,
        [b'a', IAC, IAC, b'b', b'\r', 0]
    );
    session.halves.writer.write_all(b"x\r\ny").await.unwrap();
    assert_eq!(read_exact(&mut session.server, 4).await, b"x\r\ny");

    session
        .server
        .write_all(&[IAC, DO, OPT_BINARY])
        .await
        .unwrap();
    assert_eq!(
        read_exact(&mut session.server, 3).await,
        [IAC, WILL, OPT_BINARY]
    );

    session.halves.writer.write_all(b"\r\xff").await.unwrap();
    assert_eq!(read_exact(&mut session.server, 3).await, [b'\r', IAC, IAC]);
}

#[tokio::test]
async fn large_writes_are_delivered_completely_and_in_order() {
    let mut session = connect().await;
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 200) as u8 + 32).collect();
    let expected = payload.clone();
    let mut writer = session.halves.writer;
    let sender = tokio::spawn(async move {
        writer.write_all(&payload).await.unwrap();
        writer
    });
    assert_eq!(
        read_exact(&mut session.server, expected.len()).await,
        expected
    );
    sender.await.unwrap();
}

#[tokio::test]
async fn server_sends_arbitrary_binary_data_after_binary_negotiation() {
    let mut session = connect().await;
    let payload: Vec<u8> = (0..=254u8).collect();
    session.server.write_all(&payload).await.unwrap();
    assert_eq!(
        read_exact(&mut session.halves.reader, payload.len()).await,
        payload
    );
}

#[tokio::test]
async fn keepalive_scheduler_sends_iac_nop_on_the_configured_interval() {
    let mut session = connect().await;
    let profile = KeepaliveProfile {
        id: KeepaliveProfileId::random(),
        name: "telnet".into(),
        protocol_keepalive: Some(Duration::from_millis(40)),
        protocol_keepalive_count_max: Some(3),
        tcp_keepalive: None,
        custom: None,
        schema_version: KeepaliveProfile::SCHEMA_VERSION,
    };
    let hooks = KeepaliveHooks {
        protocol: Some(session.transport.keepalive_hook()),
        custom_write: None,
    };
    let (events, _rx) = broadcast::channel(8);
    let scheduler = KeepaliveScheduler::spawn(
        profile,
        hooks,
        Arc::new(ActivityTracker::new()),
        events,
        TaskProbe::new(),
    );

    assert_eq!(read_exact(&mut session.server, 2).await, [IAC, NOP]);
    assert_eq!(read_exact(&mut session.server, 2).await, [IAC, NOP]);
    drop(scheduler);
}

fn custom_keepalive_profile(payload: KeepaliveSequence) -> KeepaliveProfile {
    KeepaliveProfile {
        id: KeepaliveProfileId::random(),
        name: "telnet custom".into(),
        protocol_keepalive: None,
        protocol_keepalive_count_max: None,
        tcp_keepalive: None,
        custom: Some(CustomKeepalive {
            payload,
            interval: Duration::from_millis(100),
            idle_threshold: Duration::from_millis(100),
        }),
        schema_version: KeepaliveProfile::SCHEMA_VERSION,
    }
}

fn custom_keepalive_scheduler(
    transport: &TelnetTransport,
    payload: KeepaliveSequence,
) -> KeepaliveScheduler {
    let hooks = KeepaliveHooks {
        protocol: None,
        custom_write: Some(transport.custom_keepalive_hook()),
    };
    KeepaliveScheduler::spawn(
        custom_keepalive_profile(payload),
        hooks,
        Arc::new(ActivityTracker::new()),
        broadcast::channel(8).0,
        TaskProbe::new(),
    )
}

#[tokio::test]
async fn custom_keepalive_is_sent_as_user_input_after_the_idle_period() {
    let mut session = connect().await;
    let scheduler =
        custom_keepalive_scheduler(&session.transport, KeepaliveSequence::Text("ka\r".into()));

    // Outside BINARY mode a bare CR is followed by NUL, as for typed input.
    assert_eq!(read_exact(&mut session.server, 4).await, b"ka\r\0");
    assert_eq!(read_exact(&mut session.server, 4).await, b"ka\r\0");
    drop(scheduler);
}

#[tokio::test]
async fn custom_keepalive_follows_the_negotiated_binary_mode() {
    let mut session = connect().await;
    negotiate_everything(&mut session).await;
    let scheduler = custom_keepalive_scheduler(
        &session.transport,
        KeepaliveSequence::Keys(vec!["Ctrl+C".into(), "Enter".into()]),
    );

    assert_eq!(read_exact(&mut session.server, 2).await, b"\x03\r");
    drop(scheduler);
}

#[tokio::test]
async fn custom_keepalive_with_an_unknown_key_sends_nothing_and_keeps_the_session() {
    let mut session = connect().await;
    let scheduler = custom_keepalive_scheduler(
        &session.transport,
        KeepaliveSequence::Keys(vec!["Hyper".into()]),
    );

    tokio::time::sleep(Duration::from_millis(350)).await;
    session.halves.writer.write_all(b"hi").await.unwrap();

    assert_eq!(read_exact(&mut session.server, 2).await, b"hi");
    assert_eq!(session.transport.state(), TransportState::Connected);
    drop(scheduler);
}

#[tokio::test]
async fn custom_keepalive_hook_reports_an_unknown_key_as_a_keepalive_error() {
    let session = connect().await;
    let error = session
        .transport
        .custom_keepalive_hook()
        .call(KeepaliveSequence::Keys(vec!["Hyper".into()]))
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::Keepalive(message) if message.contains("Hyper")));
}

#[tokio::test(start_paused = true)]
async fn keepalive_without_a_connection_counts_as_a_miss() {
    let transport = TelnetTransport::new(config());
    let profile = KeepaliveProfile {
        id: KeepaliveProfileId::random(),
        name: "telnet".into(),
        protocol_keepalive: Some(Duration::from_secs(10)),
        protocol_keepalive_count_max: Some(1),
        tcp_keepalive: None,
        custom: None,
        schema_version: KeepaliveProfile::SCHEMA_VERSION,
    };
    let hooks = KeepaliveHooks {
        protocol: Some(transport.keepalive_hook()),
        custom_write: None,
    };
    let (events, mut rx) = broadcast::channel(8);
    let scheduler = KeepaliveScheduler::spawn(
        profile,
        hooks,
        Arc::new(ActivityTracker::new()),
        events,
        TaskProbe::new(),
    );

    assert_eq!(
        rx.recv().await.unwrap(),
        TransportEvent::KeepaliveTimeout { missed: 1 }
    );
    drop(scheduler);
}

#[tokio::test]
async fn unsolicited_disconnect_is_failed_not_closed() {
    let session = connect().await;
    let Session {
        transport,
        mut halves,
        server,
    } = session;
    let mut events = transport.subscribe_events();

    drop(server);

    expect_event(&mut events, TransportEvent::Disconnected).await;
    expect_event(
        &mut events,
        TransportEvent::StateChanged(TransportState::Failed(ErrorKind::Io)),
    )
    .await;
    assert_eq!(transport.state(), TransportState::Failed(ErrorKind::Io));

    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, halves.reader.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty(), "reader must see EOF");
}

#[tokio::test]
async fn explicit_close_is_closed_idempotent_and_ends_the_socket() {
    let mut session = connect().await;
    let mut events = session.transport.subscribe_events();

    session.transport.close().await.unwrap();
    assert_eq!(session.transport.state(), TransportState::Closed);
    session.transport.close().await.unwrap();

    let mut rest = Vec::new();
    tokio::time::timeout(WAIT, session.server.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty(), "server must see a clean EOF");

    assert_eq!(
        events.recv().await.unwrap(),
        TransportEvent::StateChanged(TransportState::Closed)
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        events.try_recv().is_err(),
        "no Disconnected/Failed after an explicit close, and no duplicate Closed"
    );
    assert!(
        session.halves.writer.write_all(b"x").await.is_err(),
        "writing after close must fail, not queue"
    );
}

#[tokio::test]
async fn refused_connection_is_a_retryable_connect_error_and_failed_state() {
    // Bound but never listening, so no parallel test can be handed the port.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let target_text = format!("127.0.0.1:{}", socket.local_addr().unwrap().port());
    let target = ConnectTarget::new(target_text.clone());
    let mut transport = TelnetTransport::new(config());
    let error = transport.connect(target).await.unwrap_err();
    assert!(
        matches!(
            error,
            TransportError::Network {
                kind: std::io::ErrorKind::ConnectionRefused,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.failed_at(), Some(target_text.as_str()));
    assert!(error.retryable());
    assert_eq!(
        transport.state(),
        TransportState::Failed(ErrorKind::Connect)
    );
    drop(socket);
}

#[tokio::test]
async fn invalid_target_is_a_connect_error() {
    let mut transport = TelnetTransport::new(config());
    let error = transport
        .connect(ConnectTarget::new("host:0"))
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::Connect(_)), "{error:?}");
    assert!(!error.retryable());
}

#[tokio::test]
async fn reconnect_starts_a_fresh_negotiation() {
    let mut session = connect().await;
    negotiate_everything(&mut session).await;
    assert!(session.transport.options().naws);

    let (listener, target) = bind().await;
    let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    session.transport.close().await.unwrap();
    session.transport.connect(target).await.unwrap();
    let mut second = accept.await.unwrap();

    assert_eq!(session.transport.state(), TransportState::Connected);
    assert_eq!(
        session.transport.options(),
        NegotiatedOptions::default(),
        "options must not carry over to the new connection"
    );
    assert_eq!(read_exact(&mut second, OPENING.len()).await, OPENING);
    let mut halves = session.transport.split();
    second.write_all(b"again").await.unwrap();
    assert_eq!(read_exact(&mut halves.reader, 5).await, b"again");
}

#[tokio::test]
async fn unencrypted_warning_is_present_and_non_dismissible_in_every_state() {
    let (listener, target) = bind().await;
    let mut transport = TelnetTransport::new(config());
    let mut states = vec![(transport.state(), transport.security_warning())];
    assert_eq!(states[0].0, TransportState::Closed);

    let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    transport.connect(target).await.unwrap();
    let server = accept.await.unwrap();
    states.push((transport.state(), transport.security_warning()));
    assert_eq!(states[1].0, TransportState::Connected);

    let mut events = transport.subscribe_events();
    drop(server);
    expect_event(
        &mut events,
        TransportEvent::StateChanged(TransportState::Failed(ErrorKind::Io)),
    )
    .await;
    states.push((transport.state(), transport.security_warning()));

    transport.close().await.unwrap();
    states.push((transport.state(), transport.security_warning()));
    assert_eq!(states[3].0, TransportState::Closed);

    for (state, warning) in states {
        assert_eq!(warning, UNENCRYPTED_WARNING, "missing while {state:?}");
        assert!(!warning.dismissible, "dismissible while {state:?}");
        assert!(warning.message.to_lowercase().contains("cleartext"));
    }
}

#[tokio::test]
async fn attach_stream_runs_the_protocol_over_any_byte_stream() {
    let (client, mut peer) = tokio::io::duplex(4096);
    let mut transport = TelnetTransport::new(config());
    transport.attach_stream(client).await.unwrap();
    assert_eq!(transport.state(), TransportState::Connected);
    let mut halves = transport.split();

    assert_eq!(read_exact(&mut peer, OPENING.len()).await, OPENING);
    peer.write_all(b"hi").await.unwrap();
    assert_eq!(read_exact(&mut halves.reader, 2).await, b"hi");
}

mod chosen_login {
    use transitus_telnet::TelnetLogin;
    use zeroize::Zeroizing;

    use super::*;

    async fn signed_in(username: Option<&str>) -> Session {
        let (listener, target) = bind().await;
        let mut transport = TelnetTransport::new(config());
        transport.set_login(TelnetLogin {
            username: username.map(str::to_owned),
            password: Zeroizing::new("s3cret".to_owned()),
        });
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        transport.connect(target).await.unwrap();
        let mut server = accept.await.unwrap();
        server.set_nodelay(true).unwrap();
        let halves = transport.split();
        assert_eq!(read_exact(&mut server, OPENING.len()).await, OPENING);
        Session {
            transport,
            halves,
            server,
        }
    }

    /// A plain line as the client puts it on the wire: the carriage return followed by NUL.
    fn wire(line: &str) -> Vec<u8> {
        let mut bytes = line.as_bytes().to_vec();
        bytes.extend_from_slice(b"\r\0");
        bytes
    }

    #[tokio::test]
    async fn the_login_and_password_prompts_are_answered_once_each() {
        let mut session = signed_in(Some("alice")).await;

        session
            .server
            .write_all(b"Debian GNU/Linux\r\nhost login: ")
            .await
            .unwrap();
        let sent = wire("alice");
        assert_eq!(read_exact(&mut session.server, sent.len()).await, sent);

        session
            .server
            .write_all(b"alice\r\nPassword: ")
            .await
            .unwrap();
        let sent = wire("s3cret");
        assert_eq!(read_exact(&mut session.server, sent.len()).await, sent);

        // A second prompt (a refused password) is not answered again.
        session
            .server
            .write_all(b"\r\nLogin incorrect\r\nhost login: ")
            .await
            .unwrap();
        let mut seen = [0u8; 1];
        let silent = tokio::time::timeout(
            Duration::from_millis(300),
            session.server.read_exact(&mut seen),
        )
        .await;
        assert!(silent.is_err(), "nothing more is sent");
        drop(session.halves);
    }

    #[tokio::test]
    async fn a_server_that_never_asks_is_sent_nothing() {
        let mut session = signed_in(Some("alice")).await;

        session
            .server
            .write_all(b"Last login: Mon\r\n$ ")
            .await
            .unwrap();
        let mut seen = [0u8; 1];
        let silent = tokio::time::timeout(
            Duration::from_millis(300),
            session.server.read_exact(&mut seen),
        )
        .await;
        assert!(silent.is_err(), "no prompt, no answer");
    }

    #[tokio::test]
    async fn a_credential_without_a_user_name_answers_only_the_password() {
        let mut session = signed_in(None).await;

        session.server.write_all(b"login: ").await.unwrap();
        session.server.write_all(b"Password: ").await.unwrap();
        let sent = wire("s3cret");
        assert_eq!(read_exact(&mut session.server, sent.len()).await, sent);
    }

    struct Refusing;

    impl transitus_telnet::LoginSource for Refusing {
        fn login(&self) -> transitus_telnet::LoginFuture<'_> {
            Box::pin(async { Err("no credential".to_owned()) })
        }
    }

    #[tokio::test]
    async fn a_login_that_cannot_be_read_fails_the_connect_before_dialling() {
        let (listener, target) = bind().await;
        let mut transport = TelnetTransport::new(config());
        transport.set_login(Refusing);

        let error = transport.connect(target).await.unwrap_err();

        assert!(matches!(error, TransportError::Auth(text) if text == "no credential"));
        assert!(matches!(transport.state(), TransportState::Failed(_)));
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "nothing was dialled");
    }

    #[tokio::test]
    async fn the_login_applies_again_after_a_reconnect() {
        let (listener, target) = bind().await;
        let mut transport = TelnetTransport::new(config());
        transport.set_login(TelnetLogin {
            username: Some("alice".into()),
            password: Zeroizing::new("s3cret".to_owned()),
        });
        for _ in 0..2 {
            let listener_ref = &listener;
            let accept = async { listener_ref.accept().await.unwrap().0 };
            let (connected, accepted) = tokio::join!(transport.connect(target.clone()), accept);
            connected.unwrap();
            let mut server = accepted;
            let _halves = transport.split();
            assert_eq!(read_exact(&mut server, OPENING.len()).await, OPENING);
            server.write_all(b"login: ").await.unwrap();
            let sent = wire("alice");
            assert_eq!(read_exact(&mut server, sent.len()).await, sent);
        }
    }
}
