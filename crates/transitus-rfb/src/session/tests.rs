use super::established::{DEFERRED_LIMIT, INPUT_LIMIT, latin1};
use super::*;
use crate::error::FailureKind;
use crate::multimonitor::{EXTENDED_DESKTOP_SIZE_ENCODING, LayoutReason, LayoutStatus, Screen};
use crate::pseudo::extended_clipboard::{
    ClipboardFormats, ClipboardItem, ExtendedClipboardMessage,
};
use crate::security::{
    BoxFuture, Credentials, SecurityNegotiator, SecurityType, VNC_AUTH_ID, vnc_auth_response,
};
use std::io;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// The pseudo-encodings, Extended Clipboard and the default compression-level hint every
/// list ends with.
const SESSION_TAIL: [i32; 10] = [
    -239,
    -240,
    -223,
    -308,
    -224,
    -313,
    -312,
    -258,
    crate::pseudo::extended_clipboard::EXTENDED_CLIPBOARD_ENCODING,
    -254,
];

fn offered(only_encoding: Option<ForcedEncoding>) -> Vec<i32> {
    SessionOptions {
        only_encoding,
        ..SessionOptions::default()
    }
    .encodings()
    .values()
    .to_vec()
}

#[test]
fn the_default_offer_lists_every_decoder_before_the_pseudo_encodings() {
    let mut expected = vec![7, 16, 5, 1, 0];
    expected.extend(SESSION_TAIL);
    assert_eq!(offered(None), expected);
}

#[test]
fn a_forced_encoding_is_offered_before_the_baseline_and_alone() {
    for (forced, wire) in [
        (ForcedEncoding::Zrle, 16),
        (ForcedEncoding::Hextile, 5),
        (ForcedEncoding::Tight, 7),
    ] {
        let mut expected = vec![wire, 0, 1];
        expected.extend(SESSION_TAIL);
        assert_eq!(offered(Some(forced)), expected);
    }
    let mut raw = vec![0, 1];
    raw.extend(SESSION_TAIL);
    assert_eq!(offered(Some(ForcedEncoding::Raw)), raw);
}

#[test]
fn forced_encodings_parse_by_name() {
    assert_eq!(
        ForcedEncoding::from_name("ZRLE"),
        Some(ForcedEncoding::Zrle)
    );
    assert_eq!(ForcedEncoding::from_name("raw"), Some(ForcedEncoding::Raw));
    assert_eq!(ForcedEncoding::from_name("copyrect"), None);
}

/// A hypothetical strong future security type (VeNCrypt's real id),
/// standing in for the not-yet-implemented registrations to prove the
/// weak-auth flag is derived from the framework, not a hardcoded list.
struct StrongFutureSecurity;

impl SecurityType for StrongFutureSecurity {
    fn id(&self) -> u8 {
        19
    }
    fn name(&self) -> &'static str {
        "VeNCrypt (stub)"
    }
    fn is_weak(&self) -> bool {
        false
    }
}

#[test]
fn none_and_vnc_auth_set_the_weak_auth_flag() {
    let registry = SecurityRegistry::with_baseline();
    for security_type in [1u8, 2u8] {
        let state = HandshakeState::Authenticated {
            version: ProtocolVersion::Rfb38,
            security_type,
        };
        let session = SessionState::from_handshake(state, &registry).unwrap();
        assert!(
            session.weak_auth,
            "security type {security_type} should be weak"
        );
    }
}

#[test]
fn a_framework_level_strong_security_type_leaves_the_flag_unset() {
    let mut registry = SecurityRegistry::with_baseline();
    registry.register(Arc::new(StrongFutureSecurity));

    let state = HandshakeState::Authenticated {
        version: ProtocolVersion::Rfb38,
        security_type: 19,
    };
    let session = SessionState::from_handshake(state, &registry).unwrap();
    assert!(!session.weak_auth);
}

#[test]
fn from_handshake_rejects_a_non_authenticated_state_without_panicking() {
    let registry = SecurityRegistry::with_baseline();
    let state = HandshakeState::AwaitingVersion;
    let err = SessionState::from_handshake(state, &registry).unwrap_err();
    assert!(matches!(err, RfbError::InvalidTransition(_)));
}

const PASSWORD: &[u8] = b"hunter2";
const CHALLENGE: [u8; 16] = [7; 16];

/// The server end of one connection, after ServerInit and the client's setup messages.
struct Server {
    io: DuplexStream,
    encodings: Vec<i32>,
}

impl Server {
    /// Runs the server side up to the client's first update request. `security` is 1
    /// (None) or 2 (VNC auth with [`PASSWORD`]).
    async fn accept(mut io: DuplexStream, security: u8, width: u16, height: u16) -> Self {
        io.write_all(b"RFB 003.008\n").await.unwrap();
        let mut greeting = [0u8; 12];
        io.read_exact(&mut greeting).await.unwrap();
        io.write_all(&[1, security]).await.unwrap();
        assert_eq!(io.read_u8().await.unwrap(), security);
        if security == VNC_AUTH_ID {
            io.write_all(&CHALLENGE).await.unwrap();
            let mut response = [0u8; 16];
            io.read_exact(&mut response).await.unwrap();
            let ok = response == vnc_auth_response(PASSWORD, &CHALLENGE);
            io.write_u32(u32::from(!ok)).await.unwrap();
            if !ok {
                io.write_u32(6).await.unwrap();
                io.write_all(b"denied").await.unwrap();
                return Self {
                    io,
                    encodings: Vec::new(),
                };
            }
        } else {
            io.write_u32(0).await.unwrap();
        }
        let _shared = io.read_u8().await.unwrap();
        let mut init = Vec::new();
        init.extend_from_slice(&width.to_be_bytes());
        init.extend_from_slice(&height.to_be_bytes());
        init.extend_from_slice(&PixelFormat::rgb_888().to_bytes());
        init.extend_from_slice(&4u32.to_be_bytes());
        init.extend_from_slice(b"test");
        io.write_all(&init).await.unwrap();

        let mut set_pixel_format = [0u8; 20];
        io.read_exact(&mut set_pixel_format).await.unwrap();
        assert_eq!(set_pixel_format[0], 0);
        let mut header = [0u8; 4];
        io.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 2);
        let count = u16::from_be_bytes([header[2], header[3]]);
        let mut encodings = Vec::new();
        for _ in 0..count {
            encodings.push(io.read_i32().await.unwrap());
        }
        let mut request = [0u8; 10];
        io.read_exact(&mut request).await.unwrap();
        assert_eq!(request[..2], [3, 0], "a full update request first");
        Self { io, encodings }
    }

    /// A one-rectangle Raw update of `rgba`-ish pixels (the client asked for R,G,B,X).
    async fn raw_update(&mut self, x: u16, y: u16, width: u16, height: u16, rgbx: [u8; 4]) {
        let bytes = raw_update_bytes(x, y, width, height, rgbx);
        self.io.write_all(&bytes).await.unwrap();
    }

    async fn extended_clipboard(&mut self, message: &ExtendedClipboardMessage) {
        let mut wire = Vec::new();
        message.send(&mut wire).await.unwrap();
        wire[0] = 3; // ServerCutText
        self.io.write_all(&wire).await.unwrap();
    }

    /// Reads one client message of a type this server expects, returning its bytes.
    async fn client_message(&mut self) -> Vec<u8> {
        let kind = self.io.read_u8().await.unwrap();
        let rest = match kind {
            3 => 9,
            4 => 7,
            5 => 5,
            6 => {
                let mut head = [0u8; 7];
                self.io.read_exact(&mut head).await.unwrap();
                let len = i32::from_be_bytes(head[3..7].try_into().unwrap());
                let mut body = vec![0u8; len.unsigned_abs() as usize];
                self.io.read_exact(&mut body).await.unwrap();
                let mut all = vec![kind];
                all.extend_from_slice(&head);
                all.extend_from_slice(&body);
                return all;
            }
            crate::multimonitor::SET_DESKTOP_SIZE_MESSAGE => {
                let mut head = [0u8; 7];
                self.io.read_exact(&mut head).await.unwrap();
                let mut body = vec![0u8; usize::from(head[5]) * 16];
                self.io.read_exact(&mut body).await.unwrap();
                let mut all = vec![kind];
                all.extend_from_slice(&head);
                all.extend_from_slice(&body);
                return all;
            }
            other => panic!("unexpected client message {other}"),
        };
        let mut body = vec![0u8; rest];
        self.io.read_exact(&mut body).await.unwrap();
        let mut all = vec![kind];
        all.extend_from_slice(&body);
        all
    }
}

fn raw_update_bytes(x: u16, y: u16, width: u16, height: u16, rgbx: [u8; 4]) -> Vec<u8> {
    let mut bytes = vec![0u8, 0, 0, 1];
    for value in [x, y, width, height] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&0i32.to_be_bytes());
    for _ in 0..usize::from(width) * usize::from(height) {
        bytes.extend_from_slice(&rgbx);
    }
    bytes
}

/// Records what reached the sink.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<DrawOp>>>);

impl FramebufferSink for Recorder {
    fn apply(&mut self, ops: &[DrawOp]) -> Result<(), String> {
        self.0.lock().unwrap().extend_from_slice(ops);
        Ok(())
    }
}

impl Recorder {
    fn pixels(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|op| matches!(op, DrawOp::Pixels { .. }))
            .count()
    }
}

type Accepted = mpsc::UnboundedReceiver<DuplexStream>;

/// A connect function handing out duplex pipes; the far ends arrive on the receiver.
fn pipes() -> (
    impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Send + Sync + 'static,
    Accepted,
    Arc<AtomicUsize>,
) {
    let (tx, rx) = mpsc::unbounded_channel();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let connect = move || {
        counter.fetch_add(1, Ordering::SeqCst);
        let (near, far) = tokio::io::duplex(1 << 16);
        let _ = tx.send(far);
        std::future::ready(Ok(near))
    };
    (connect, rx, count)
}

fn negotiator(password: Option<&[u8]>) -> SecurityNegotiator {
    let credentials = match password {
        Some(password) => Credentials::new().with_password(password),
        None => Credentials::new(),
    };
    SecurityNegotiator::new("vnc.test", 5900).with_credentials(credentials)
}

async fn next(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> SessionEvent {
    tokio::time::timeout(Duration::from_secs(10), events.recv())
        .await
        .expect("an event in time")
        .expect("the connection is alive")
}

async fn until(
    events: &mut mpsc::UnboundedReceiver<SessionEvent>,
    mut wanted: impl FnMut(&SessionEvent) -> bool,
) -> SessionEvent {
    loop {
        let event = next(events).await;
        if wanted(&event) {
            return event;
        }
    }
}

/// Five reconnects on the default backoff.
fn five_reconnects() -> ReconnectPolicy {
    ReconnectPolicy {
        max_attempts: 5,
        ..ReconnectPolicy::default()
    }
}

fn spawn(
    password: Option<&[u8]>,
    options: SessionOptions,
    policy: ReconnectPolicy,
) -> (RfbConnection, Accepted, Arc<AtomicUsize>, Recorder) {
    let (connect, accepted, count) = pipes();
    let recorder = Recorder::default();
    let connection = RfbConnection::spawn(
        connect,
        negotiator(password),
        options,
        policy,
        Box::new(recorder.clone()),
    );
    (connection, accepted, count, recorder)
}

#[tokio::test]
async fn vnc_auth_connects_decodes_rgba_and_keeps_the_weak_auth_flag() {
    let (mut connection, mut accepted, _, recorder) =
        spawn(Some(PASSWORD), SessionOptions::default(), five_reconnects());
    let far = accepted.recv().await.unwrap();
    let mut server = Server::accept(far, VNC_AUTH_ID, 64, 48).await;

    let SessionEvent::Connected(info) = until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await
    else {
        unreachable!()
    };
    assert_eq!(
        (info.width, info.height, info.name.as_str()),
        (64, 48, "test")
    );
    assert!(info.state.weak_auth);
    assert!(info.classification().is_unencrypted());
    assert!(
        server
            .encodings
            .contains(&crate::pseudo::extended_clipboard::EXTENDED_CLIPBOARD_ENCODING)
    );

    server.raw_update(1, 2, 2, 1, [10, 20, 30, 0]).await;
    until(&mut connection.events, |e| *e == SessionEvent::Redraw).await;
    let ops = recorder.0.lock().unwrap().clone();
    assert_eq!(
        ops[0],
        DrawOp::Resize {
            width: 64,
            height: 48
        }
    );
    assert_eq!(
        ops[1],
        DrawOp::Pixels {
            x: 1,
            y: 2,
            width: 2,
            height: 1,
            encoding: 0,
            rgba: vec![10, 20, 30, 255, 10, 20, 30, 255],
        }
    );
    // Polling: the next incremental request follows the update.
    assert_eq!(server.client_message().await[..2], [3, 1]);
}

#[tokio::test]
async fn a_wrong_password_fails_without_reconnecting_or_trying_again() {
    let (mut connection, mut accepted, count, _) = spawn(
        Some(b"wrong"),
        SessionOptions {
            connect: ConnectAttempts::new(5, Some(DEFAULT_CONNECT_TIMEOUT), CONNECT_PAUSE),
            ..SessionOptions::default()
        },
        five_reconnects(),
    );
    let far = accepted.recv().await.unwrap();
    let _server = Server::accept(far, VNC_AUTH_ID, 8, 8).await;
    let event = until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Link(LinkState::Closed { .. }))
    })
    .await;
    assert!(
        matches!(event, SessionEvent::Link(LinkState::Closed { error: Some(ref e) }) if e.detail.contains("denied"))
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn view_only_drops_every_outbound_event_but_still_applies_updates() {
    let options = SessionOptions {
        view_only: true,
        ..SessionOptions::default()
    };
    let (mut connection, mut accepted, _, recorder) = spawn(None, options, five_reconnects());
    let far = accepted.recv().await.unwrap();
    let mut server = Server::accept(far, 1, 16, 16).await;
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await;

    let handle = connection.handle.clone();
    assert!(handle.key(true, 0x61, Some(0x1E)));
    assert!(handle.key(false, 0x61, None));
    assert!(handle.pointer(1, 3, 3));
    let refused = handle.send_clipboard("secret".into()).await;
    assert!(refused.is_err(), "no clipboard leaves a view-only session");

    server.raw_update(0, 0, 1, 1, [1, 2, 3, 0]).await;
    until(&mut connection.events, |e| *e == SessionEvent::Redraw).await;
    assert_eq!(recorder.pixels(), 1, "the inbound update was applied");

    // Leaving view-only sends again; the first thing on the wire after the incremental
    // request is this key, so nothing from before was sent.
    assert!(handle.set_view_only(false));
    assert!(handle.key(true, 0x62, None));
    assert_eq!(server.client_message().await[..2], [3, 1]);
    assert_eq!(
        server.client_message().await,
        vec![4, 1, 0, 0, 0, 0, 0, 0x62]
    );
}

#[tokio::test(start_paused = true)]
async fn a_clipboard_request_the_server_never_answers_times_out_in_the_bridge_pattern() {
    // The ClipboardBridge pattern: the transfer future is bounded by a hard timeout.
    const TIMEOUT: Duration = Duration::from_secs(2);
    let (mut connection, mut accepted, _, _) =
        spawn(None, SessionOptions::default(), five_reconnects());
    let far = accepted.recv().await.unwrap();
    let mut server = Server::accept(far, 1, 8, 8).await;
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await;

    server
        .extended_clipboard(&ExtendedClipboardMessage::Caps {
            formats: ClipboardFormats::text(),
            max_sizes: vec![1 << 20],
        })
        .await;
    let caps = server.client_message().await;
    assert_eq!(caps[0], 6);
    let payload = ExtendedClipboardMessage::parse(&caps[8..]).unwrap();
    assert_eq!(
        payload,
        ExtendedClipboardMessage::Caps {
            formats: ClipboardFormats::text(),
            max_sizes: vec![0],
        }
    );
    server
        .extended_clipboard(&ExtendedClipboardMessage::Notify(ClipboardFormats::text()))
        .await;
    until(&mut connection.events, |e| {
        *e == SessionEvent::ClipboardOffered
    })
    .await;

    let started = tokio::time::Instant::now();
    let transfer = connection.handle.request_clipboard();
    let result = tokio::time::timeout(TIMEOUT, transfer).await;
    assert!(
        result.is_err(),
        "the unanswered request is cut off, not hung"
    );
    assert!(started.elapsed() >= TIMEOUT && started.elapsed() < TIMEOUT * 2);
    let request = server.client_message().await;
    assert_eq!(
        ExtendedClipboardMessage::parse(&request[8..]).unwrap(),
        ExtendedClipboardMessage::Request(ClipboardFormats::text())
    );

    // A late Provide is discarded, and the session lives on (the bell proves it was read).
    server
        .extended_clipboard(&ExtendedClipboardMessage::Provide(vec![
            ClipboardItem::from_text("late"),
        ]))
        .await;
    server.io.write_all(&[2]).await.unwrap();
    let after = until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Bell | SessionEvent::ClipboardText)
    })
    .await;
    assert_eq!(
        after,
        SessionEvent::Bell,
        "the late answer is not delivered"
    );
    assert_eq!(connection.handle.take_clipboard_text(), None);
    let answered = connection.handle.request_clipboard();
    let _ = server.client_message().await;
    server
        .extended_clipboard(&ExtendedClipboardMessage::Provide(vec![
            ClipboardItem::from_text("line\nnext"),
        ]))
        .await;
    assert_eq!(answered.await.unwrap(), "line\nnext");
}

#[tokio::test]
async fn local_text_is_announced_and_provided_on_request() {
    let (mut connection, mut accepted, _, _) =
        spawn(None, SessionOptions::default(), five_reconnects());
    let far = accepted.recv().await.unwrap();
    let mut server = Server::accept(far, 1, 8, 8).await;
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await;

    // Without Extended Clipboard: legacy Latin-1 cut text.
    connection.handle.send_clipboard("é€".into()).await.unwrap();
    assert_eq!(
        server.client_message().await,
        vec![6, 0, 0, 0, 0, 0, 0, 2, 0xE9, b'?']
    );

    server
        .extended_clipboard(&ExtendedClipboardMessage::Caps {
            formats: ClipboardFormats::text(),
            max_sizes: vec![0],
        })
        .await;
    let _caps = server.client_message().await;
    connection.handle.send_clipboard("hi".into()).await.unwrap();
    let notify = server.client_message().await;
    assert_eq!(
        ExtendedClipboardMessage::parse(&notify[8..]).unwrap(),
        ExtendedClipboardMessage::Notify(ClipboardFormats::text())
    );
    server
        .extended_clipboard(&ExtendedClipboardMessage::Request(ClipboardFormats::text()))
        .await;
    let provide = server.client_message().await;
    assert_eq!(
        ExtendedClipboardMessage::parse(&provide[8..]).unwrap(),
        ExtendedClipboardMessage::Provide(vec![ClipboardItem::from_text("hi")])
    );
}

#[tokio::test(start_paused = true)]
async fn a_lost_link_reconnects_with_backoff_up_to_the_retry_cap() {
    let policy = ReconnectPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_millis(250),
    };
    let (mut connection, mut accepted, count, _) = spawn(None, SessionOptions::default(), policy);
    let far = accepted.recv().await.unwrap();
    let server = Server::accept(far, 1, 8, 8).await;
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await;

    // Kill the link: every later attempt reaches a peer that hangs up at once.
    drop(server);
    let mut delays = Vec::new();
    let started = tokio::time::Instant::now();
    loop {
        match next(&mut connection.events).await {
            SessionEvent::Link(LinkState::Reconnecting {
                attempt,
                max_attempts,
                delay,
                ..
            }) => {
                assert_eq!(max_attempts, 3);
                assert_eq!(attempt as usize, delays.len() + 1);
                delays.push(delay);
                // The next attempt's peer is gone immediately.
                let far = accepted.recv().await.unwrap();
                drop(far);
            }
            SessionEvent::Link(LinkState::Closed { error }) => {
                assert!(error.unwrap().detail.contains("gave up after 3"));
                break;
            }
            _ => {}
        }
    }
    for (delay, base) in delays
        .iter()
        .zip([100, 200, 250].map(Duration::from_millis))
    {
        assert!(
            *delay >= base / 2 && *delay <= base,
            "{delay:?} is not jittered doubling backoff, capped, from {base:?}"
        );
    }
    assert!(started.elapsed() >= delays.iter().sum::<Duration>());
    assert_eq!(
        count.load(Ordering::SeqCst),
        4,
        "one connect plus three retries"
    );
}

#[tokio::test]
async fn a_user_close_ends_without_reconnecting_and_an_unreachable_first_connect_is_not_retried() {
    let (mut connection, mut accepted, count, _) =
        spawn(None, SessionOptions::default(), five_reconnects());
    let far = accepted.recv().await.unwrap();
    let _server = Server::accept(far, 1, 8, 8).await;
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await;
    assert!(connection.handle.close());
    assert_eq!(
        until(&mut connection.events, |e| matches!(
            e,
            SessionEvent::Link(_)
        ))
        .await,
        SessionEvent::Link(LinkState::Closed { error: None })
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);

    let mut failing = RfbConnection::spawn(
        || {
            std::future::ready(Err::<DuplexStream, _>(io::Error::from(
                io::ErrorKind::ConnectionRefused,
            )))
        },
        negotiator(None),
        SessionOptions::default(),
        five_reconnects(),
        Box::new(Recorder::default()),
    );
    let source = until(&mut failing.events, |e| {
        matches!(e, SessionEvent::ErrorSource { .. })
    })
    .await;
    assert_eq!(
        source,
        SessionEvent::ErrorSource {
            io: io::ErrorKind::ConnectionRefused,
            at: None
        }
    );
    let closed = until(&mut failing.events, |e| {
        matches!(e, SessionEvent::Link(LinkState::Closed { .. }))
    })
    .await;
    assert!(matches!(
        closed,
        SessionEvent::Link(LinkState::Closed { error: Some(_) })
    ));
}

#[tokio::test]
async fn a_hop_that_refuses_is_named_in_the_error_source() {
    use transitus_proto::transport::TransportError;
    let mut failing = RfbConnection::spawn(
        || {
            let refused = TransportError::Network {
                text: "refused".to_owned(),
                kind: io::ErrorKind::ConnectionRefused,
                at: Some("jump.lan:22".to_owned()),
            };
            std::future::ready(Err::<DuplexStream, _>(refused.into_io()))
        },
        negotiator(None),
        SessionOptions::default(),
        five_reconnects(),
        Box::new(Recorder::default()),
    );
    let source = until(&mut failing.events, |e| {
        matches!(e, SessionEvent::ErrorSource { .. })
    })
    .await;
    assert_eq!(
        source,
        SessionEvent::ErrorSource {
            io: io::ErrorKind::ConnectionRefused,
            at: Some("jump.lan:22".to_owned()),
        }
    );
}

#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_closes_the_link_after_the_connect_timeout() {
    let (mut connection, mut accepted, count, _) =
        spawn(None, SessionOptions::default(), five_reconnects());
    let _silent = accepted.recv().await.unwrap();
    let started = tokio::time::Instant::now();
    let closed = loop {
        if let SessionEvent::Link(LinkState::Closed { error }) =
            connection.events.recv().await.expect("alive")
        {
            break error;
        }
    };
    assert_eq!(started.elapsed(), DEFAULT_CONNECT_TIMEOUT);
    assert_eq!(
        closed,
        Some(RfbFailure::of(
            &RfbError::TimedOut(DEFAULT_CONNECT_TIMEOUT),
            false
        ))
    );
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "a first connect is not retried"
    );
    assert!(is_transient(&RfbError::TimedOut(DEFAULT_CONNECT_TIMEOUT)));
}

/// A connection whose every connect is refused; the start of each connect is recorded.
fn refusing(options: SessionOptions) -> (RfbConnection, Arc<Mutex<Vec<tokio::time::Instant>>>) {
    let starts = Arc::new(Mutex::new(Vec::new()));
    let recorded = starts.clone();
    let connection = RfbConnection::spawn(
        move || {
            recorded.lock().unwrap().push(tokio::time::Instant::now());
            std::future::ready(Err::<DuplexStream, _>(io::Error::from(
                io::ErrorKind::ConnectionRefused,
            )))
        },
        negotiator(None),
        options,
        five_reconnects(),
        Box::new(Recorder::default()),
    );
    (connection, starts)
}

/// The link states up to and including the one that closes the connection.
async fn link_states(events: &mut mpsc::UnboundedReceiver<SessionEvent>) -> Vec<LinkState> {
    let mut seen = Vec::new();
    while let Some(event) = events.recv().await {
        if let SessionEvent::Link(state) = event {
            let closed = matches!(state, LinkState::Closed { .. });
            seen.push(state);
            if closed {
                break;
            }
        }
    }
    seen
}

#[tokio::test(start_paused = true)]
async fn a_refused_first_connect_is_attempted_again_after_the_pause_up_to_the_attempts() {
    let options = SessionOptions {
        connect: ConnectAttempts::new(3, Some(DEFAULT_CONNECT_TIMEOUT), CONNECT_PAUSE),
        ..SessionOptions::default()
    };
    let (mut connection, starts) = refusing(options);
    let states = link_states(&mut connection.events).await;

    let refused = RfbFailure::of(
        &RfbError::Io(io::ErrorKind::ConnectionRefused.into()),
        false,
    );
    assert_eq!(refused.kind, FailureKind::Transport);
    assert_eq!(refused.summary, "Could not connect");
    let connecting = |attempt, last_error: Option<&RfbFailure>| LinkState::Connecting {
        attempt,
        of: 3,
        last_error: last_error.cloned(),
    };
    assert_eq!(
        states,
        [
            connecting(1, None),
            connecting(2, Some(&refused)),
            connecting(3, Some(&refused)),
            LinkState::Closed {
                error: Some(refused.clone())
            },
        ]
    );
    let starts = starts.lock().unwrap().clone();
    assert_eq!(starts.len(), 3, "three attempts of three");
    let gaps: Vec<_> = starts.windows(2).map(|pair| pair[1] - pair[0]).collect();
    assert_eq!(gaps, [CONNECT_PAUSE; 2]);
}

#[tokio::test(start_paused = true)]
async fn a_first_connect_that_times_out_is_attempted_again_with_the_configured_timeout() {
    let timeout = Duration::from_secs(7);
    let options = SessionOptions {
        connect: ConnectAttempts::new(3, Some(timeout), CONNECT_PAUSE),
        ..SessionOptions::default()
    };
    let (mut connection, mut accepted, count, _) = spawn(None, options, five_reconnects());
    let started = tokio::time::Instant::now();
    let mut silent = Vec::new();
    let closed = loop {
        tokio::select! {
            Some(far) = accepted.recv() => silent.push(far),
            event = connection.events.recv() => {
                if let SessionEvent::Link(LinkState::Closed { error }) = event.expect("alive") {
                    break error;
                }
            }
        }
    };

    assert_eq!(
        closed,
        Some(RfbFailure::of(&RfbError::TimedOut(timeout), false))
    );
    assert_eq!(count.load(Ordering::SeqCst), 3);
    assert_eq!(started.elapsed(), timeout * 3 + CONNECT_PAUSE * 2);
}

#[tokio::test(start_paused = true)]
async fn disconnecting_during_the_pause_stops_the_attempts() {
    let options = SessionOptions {
        connect: ConnectAttempts::new(5, Some(DEFAULT_CONNECT_TIMEOUT), CONNECT_PAUSE),
        ..SessionOptions::default()
    };
    let (mut connection, starts) = refusing(options);
    let first = connection.events.recv().await.expect("alive");
    assert!(matches!(
        first,
        SessionEvent::Link(LinkState::Connecting { attempt: 1, .. })
    ));
    assert!(connection.handle.close());

    let states = link_states(&mut connection.events).await;
    assert_eq!(states, [LinkState::Closed { error: None }]);
    assert_eq!(
        starts.lock().unwrap().len(),
        1,
        "no attempt after the cancel"
    );
}

#[tokio::test(start_paused = true)]
async fn a_reconnect_makes_at_most_the_attempts_each_with_the_connect_timeout() {
    let timeout = Duration::from_secs(7);
    let options = SessionOptions {
        connect: ConnectAttempts::new(5, Some(timeout), CONNECT_PAUSE),
        ..SessionOptions::default()
    };
    let policy = ReconnectPolicy {
        max_attempts: 3,
        ..ReconnectPolicy::default()
    };
    let (mut connection, mut accepted, count, _) = spawn(None, options, policy);
    let far = accepted.recv().await.unwrap();
    let server = Server::accept(far, 1, 8, 8).await;
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await;

    drop(server);
    let lost_at = tokio::time::Instant::now();
    let mut delays = Vec::new();
    let mut silent = Vec::new();
    let closed = loop {
        let event = connection.events.recv().await.expect("alive");
        match event {
            SessionEvent::Link(LinkState::Reconnecting {
                attempt,
                max_attempts,
                delay,
                ..
            }) => {
                assert_eq!((attempt as usize, max_attempts), (delays.len() + 1, 3));
                delays.push(delay);
                // This try reaches a peer that never answers.
                silent.push(accepted.recv().await.unwrap());
            }
            SessionEvent::Link(LinkState::Closed { error }) => break error,
            _ => {}
        }
    };

    assert_eq!(delays.len(), 3);
    let closed = closed.unwrap();
    assert_eq!(closed.kind, FailureKind::TimedOut);
    assert_eq!(closed.summary, "Connecting timed out");
    assert!(closed.detail.contains("gave up after 3"), "{closed}");
    assert!(
        closed
            .detail
            .contains(&RfbError::TimedOut(timeout).to_string()),
        "{closed}"
    );
    assert_eq!(count.load(Ordering::SeqCst), 4, "one connect, three tries");
    // The timers tick in whole milliseconds, so allow a little over.
    let expected = delays.iter().sum::<Duration>() + timeout * 3;
    let elapsed = lost_at.elapsed();
    assert!(
        elapsed >= expected && elapsed <= expected + Duration::from_millis(50),
        "each try gets the connect timeout: {elapsed:?} vs {expected:?}"
    );
}

#[test]
fn only_transport_failures_are_transient() {
    assert!(is_transient(&RfbError::Io(
        io::ErrorKind::ConnectionReset.into()
    )));
    assert!(!is_transient(&RfbError::Authentication("no".into())));
}

/// An update holding one ExtendedDesktopSize rectangle.
fn layout_update(reason: u16, status: u16, width: u16, height: u16, screens: &[Screen]) -> Vec<u8> {
    let mut bytes = vec![0u8, 0, 0, 1];
    for value in [reason, status, width, height] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&EXTENDED_DESKTOP_SIZE_ENCODING.to_be_bytes());
    bytes.extend_from_slice(&[screens.len() as u8, 0, 0, 0]);
    let request = SetDesktopSize::enclosing(screens.to_vec()).unwrap();
    bytes.extend_from_slice(&request.to_bytes()[8..]);
    bytes
}

fn head(id: u32, x: u16, width: u16, height: u16) -> Screen {
    Screen {
        id,
        x,
        y: 0,
        width,
        height,
        flags: 0,
    }
}

#[tokio::test]
async fn screen_layouts_are_reported_and_only_a_new_size_resizes_and_refreshes() {
    let (mut connection, mut accepted, _, recorder) =
        spawn(None, SessionOptions::default(), five_reconnects());
    let far = accepted.recv().await.unwrap();
    let mut server = Server::accept(far, 1, 16, 8).await;
    assert!(server.encodings.contains(&EXTENDED_DESKTOP_SIZE_ENCODING));
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await;

    // Before any layout the request is not allowed on the wire: the key queued after it is
    // the first thing the server reads.
    let request = SetDesktopSize::enclosing(vec![head(1, 0, 10, 8), head(2, 10, 10, 8)]).unwrap();
    assert!(connection.handle.set_desktop_size(request.clone()));
    assert!(connection.handle.key(true, 0x61, None));
    assert_eq!(server.client_message().await[0], 4);

    // The answer to the first full request: two heads in the current 16x8 framebuffer.
    let screens = [head(1, 0, 8, 8), head(2, 8, 8, 8)];
    server
        .io
        .write_all(&layout_update(0, 0, 16, 8, &screens))
        .await
        .unwrap();
    until(&mut connection.events, |e| {
        *e == SessionEvent::DesktopLayout
    })
    .await;
    let layouts = connection.handle.take_layouts();
    assert_eq!(layouts[0].layout.screens(), &screens);
    let features = until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Features(_))
    })
    .await;
    assert!(matches!(features, SessionEvent::Features(f) if f.extended_desktop_size()));
    // Same size: no resize, and an incremental (not full) request, so no layout loop.
    assert_eq!(server.client_message().await[..2], [3, 1]);
    assert_eq!(recorder.0.lock().unwrap().len(), 1, "only the initial size");

    // Now it goes out byte for byte, and the accepted answer resizes and refreshes.
    assert!(connection.handle.set_desktop_size(request.clone()));
    assert_eq!(server.client_message().await, request.to_bytes());
    server
        .io
        .write_all(&layout_update(1, 0, 20, 8, request.layout().screens()))
        .await
        .unwrap();
    until(&mut connection.events, |e| {
        *e == SessionEvent::DesktopLayout
    })
    .await;
    let layouts = connection.handle.take_layouts();
    assert_eq!(layouts[0].reason, LayoutReason::ThisClient);
    assert_eq!(server.client_message().await[..2], [3, 0], "a full refresh");
    assert_eq!(
        recorder.0.lock().unwrap().last(),
        Some(&DrawOp::Resize {
            width: 20,
            height: 8
        })
    );

    // A refusal carries undefined fields: reported, nothing resized.
    server
        .io
        .write_all(&layout_update(1, 3, 99, 99, &[head(0, 0, 99, 99)]))
        .await
        .unwrap();
    until(&mut connection.events, |e| {
        *e == SessionEvent::DesktopLayout
    })
    .await;
    let refused = connection.handle.take_layouts().remove(0);
    assert!(refused.is_refusal());
    assert_eq!(server.client_message().await[..2], [3, 1]);
    assert_eq!(recorder.0.lock().unwrap().len(), 2);

    // View-only sends none; the next thing on the wire is the key sent after leaving it.
    assert!(connection.handle.set_view_only(true));
    assert!(connection.handle.set_desktop_size(request));
    assert!(connection.handle.set_view_only(false));
    assert!(connection.handle.key(true, 0x61, None));
    assert_eq!(server.client_message().await[0], 4);
}

fn boxed(
    connect: impl Fn() -> std::future::Ready<io::Result<DuplexStream>> + Send + Sync + 'static,
) -> Connect<DuplexStream> {
    Arc::new(move || -> BoxFuture<'static, io::Result<DuplexStream>> { Box::pin(connect()) })
}

/// A connection over [`pipes`] without a password whose reconnects ask `respec`; the
/// attempt numbers it was asked with are recorded.
fn spawn_respecting(
    mut respec: impl FnMut(u32) -> Respec<DuplexStream> + Send + 'static,
) -> (
    RfbConnection,
    Accepted,
    Arc<AtomicUsize>,
    Arc<Mutex<Vec<u32>>>,
) {
    let (connect, accepted, count) = pipes();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let hook: RespecHook<DuplexStream> = Box::new(move |attempt| {
        log.lock().unwrap().push(attempt);
        Box::pin(std::future::ready(respec(attempt)))
    });
    let policy = ReconnectPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_millis(250),
    };
    let (tx, events) = mpsc::unbounded_channel();
    let (handle, task) = RfbConnection::spawn_respec(
        boxed(connect),
        negotiator(None),
        SessionOptions::default(),
        policy,
        Box::new(Recorder::default()),
        move |event| tx.send(event).is_ok(),
        Some(hook),
    );
    let connection = RfbConnection {
        handle,
        events,
        task,
    };
    (connection, accepted, count, asked)
}

async fn connected(connection: &mut RfbConnection) {
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Connected(_))
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_replacement_serves_the_next_reconnect_and_the_first_connect_is_not_asked_about() {
    let (fresh, mut fresh_accepted, fresh_count) = pipes();
    let mut replacement = Some(boxed(fresh));
    let (mut connection, mut accepted, count, asked) =
        spawn_respecting(move |_| match replacement.take() {
            Some(connect) => Respec::Replace {
                connect,
                negotiator: negotiator(Some(PASSWORD)),
                attempts: None,
            },
            None => Respec::Keep,
        });
    let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
    connected(&mut connection).await;
    assert!(
        asked.lock().unwrap().is_empty(),
        "not asked before the first connect"
    );

    drop(server);
    // VNC authentication succeeds only with the replaced negotiator's password.
    let far = fresh_accepted.recv().await.unwrap();
    let _server = Server::accept(far, VNC_AUTH_ID, 8, 8).await;
    connected(&mut connection).await;
    assert_eq!(*asked.lock().unwrap(), [1]);
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "the old opener is not used again"
    );
    assert_eq!(fresh_count.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn keep_reconnects_with_the_same_opener_and_is_asked_before_every_attempt() {
    let (mut connection, mut accepted, count, asked) = spawn_respecting(|_| Respec::Keep);
    let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
    connected(&mut connection).await;

    drop(server);
    drop(accepted.recv().await.unwrap());
    let _server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
    connected(&mut connection).await;
    assert_eq!(*asked.lock().unwrap(), [1, 2]);
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn attempts_from_the_hook_bound_the_reconnect_tries_from_the_next_failure_on() {
    let attempts = ConnectAttempts::limited(1, Duration::from_secs(30));
    let (mut connection, mut accepted, count, asked) =
        spawn_respecting(move |_| Respec::Attempts(attempts));
    let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
    connected(&mut connection).await;

    drop(server);
    drop(accepted.recv().await.unwrap());
    let closed = until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Link(LinkState::Closed { .. }))
    })
    .await;
    let SessionEvent::Link(LinkState::Closed { error: Some(error) }) = closed else {
        panic!("closed with a reason");
    };
    assert!(
        error.detail.contains("gave up after 1 reconnect attempts"),
        "{error}"
    );
    assert_eq!(*asked.lock().unwrap(), [1]);
    assert_eq!(
        count.load(Ordering::SeqCst),
        2,
        "the policy of 3 was cut to 1"
    );
}

#[tokio::test(start_paused = true)]
async fn stop_closes_with_its_reason_and_makes_no_further_attempt() {
    let (mut connection, mut accepted, count, asked) =
        spawn_respecting(|_| Respec::Stop("the session was deleted".to_owned()));
    let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
    connected(&mut connection).await;

    drop(server);
    let closed = until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Link(LinkState::Closed { .. }))
    })
    .await;
    assert_eq!(
        closed,
        SessionEvent::Link(LinkState::Closed {
            error: Some(RfbFailure::message(
                FailureKind::Stopped,
                "the session was deleted"
            ))
        })
    );
    assert_eq!(*asked.lock().unwrap(), [1]);
    assert_eq!(count.load(Ordering::SeqCst), 1, "no attempt after the stop");
    assert!(accepted.try_recv().is_err());
}

/// A legacy cut text message holding `text` (ASCII).
fn cut_text(text: &str) -> Vec<u8> {
    let mut bytes = vec![3, 0, 0, 0];
    bytes.extend_from_slice(&(text.len() as u32).to_be_bytes());
    bytes.extend_from_slice(text.as_bytes());
    bytes
}

/// A connected session over a `width` x `height` server with Extended Clipboard.
async fn open(width: u16, height: u16) -> (RfbConnection, Server) {
    let (mut connection, mut accepted, _, _) =
        spawn(None, SessionOptions::default(), five_reconnects());
    let far = accepted.recv().await.unwrap();
    let mut server = Server::accept(far, 1, width, height).await;
    connected(&mut connection).await;
    server
        .extended_clipboard(&ExtendedClipboardMessage::Caps {
            formats: ClipboardFormats::text(),
            max_sizes: vec![0],
        })
        .await;
    until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Features(_))
    })
    .await;
    (connection, server)
}

/// The events left unread once the session has handled everything the server wrote so far: the
/// answer to a clipboard request made now comes after all of it.
async fn unread(connection: &mut RfbConnection, server: &mut Server) -> Vec<SessionEvent> {
    let answer = connection.handle.request_clipboard();
    let request = ExtendedClipboardMessage::Request(ClipboardFormats::text());
    loop {
        let message = server.client_message().await;
        if message[0] == 6 && ExtendedClipboardMessage::parse(&message[8..]).unwrap() == request {
            break;
        }
    }
    server
        .extended_clipboard(&ExtendedClipboardMessage::Provide(vec![
            ClipboardItem::from_text("done"),
        ]))
        .await;
    assert_eq!(answer.await.unwrap(), "done");
    std::iter::from_fn(|| connection.events.try_recv().ok()).collect()
}

#[tokio::test]
async fn a_flood_of_cut_text_leaves_one_unread_event() {
    let (mut connection, mut server) = open(8, 8).await;
    for number in 0..100 {
        let bytes = cut_text(&format!("copy {number}"));
        server.io.write_all(&bytes).await.unwrap();
    }
    server.io.write_all(&[2, 2, 2]).await.unwrap();
    assert_eq!(
        unread(&mut connection, &mut server).await,
        [SessionEvent::ClipboardText, SessionEvent::Bell]
    );
    assert_eq!(
        connection.handle.take_clipboard_text().as_deref(),
        Some("copy 99")
    );
}

#[tokio::test]
async fn a_taken_slot_notifies_again() {
    let (mut connection, mut server) = open(8, 8).await;
    let offer = ExtendedClipboardMessage::Notify(ClipboardFormats::text());
    for round in ["first", "second"] {
        server.io.write_all(&cut_text(round)).await.unwrap();
        server.io.write_all(&[2]).await.unwrap();
        server.extended_clipboard(&offer).await;
        server.extended_clipboard(&offer).await;
        assert_eq!(
            unread(&mut connection, &mut server).await,
            [
                SessionEvent::ClipboardText,
                SessionEvent::Bell,
                SessionEvent::ClipboardOffered
            ],
            "{round}"
        );
        assert_eq!(
            connection.handle.take_clipboard_text().as_deref(),
            Some(round)
        );
        connection.handle.bell_taken();
        connection.handle.offer_taken();
    }
}

/// An update holding one 1x1 cursor shape of `shade`.
fn cursor_update(shade: u8) -> Vec<u8> {
    let mut bytes = vec![0u8, 0, 0, 1];
    for value in [0u16, 0, 1, 1] {
        bytes.extend_from_slice(&value.to_be_bytes());
    }
    bytes.extend_from_slice(&(-239i32).to_be_bytes());
    bytes.extend_from_slice(&[shade, shade, shade, 0, 0x80]);
    bytes
}

#[tokio::test]
async fn cursor_and_layout_floods_keep_the_latest_value() {
    let (mut connection, mut server) = open(16, 8).await;
    for shade in 1..=20 {
        server.io.write_all(&cursor_update(shade)).await.unwrap();
    }
    let refusal = layout_update(1, 3, 99, 99, &[head(0, 0, 99, 99)]);
    server.io.write_all(&refusal).await.unwrap();
    for width in 17..=36 {
        let update = layout_update(0, 0, width, 8, &[head(1, 0, width, 8)]);
        server.io.write_all(&update).await.unwrap();
    }
    let events = unread(&mut connection, &mut server).await;
    for wanted in [SessionEvent::Cursor, SessionEvent::DesktopLayout] {
        assert_eq!(events.iter().filter(|e| **e == wanted).count(), 1);
    }
    let cursor = connection.handle.take_cursor().expect("a shape");
    assert_eq!(cursor.rgba[0], 20);
    let layouts = connection.handle.take_layouts();
    assert_eq!(layouts.len(), 2);
    assert!(layouts[0].is_refusal(), "the refusal came first");
    assert_eq!(layouts[1].layout.width(), 36);
}

#[tokio::test]
async fn a_forwarded_layout_does_not_replace_an_unread_layout() {
    let (mut connection, mut server) = open(16, 8).await;
    let accepted = layout_update(1, 0, 20, 8, &[head(1, 0, 20, 8)]);
    let forwarded = layout_update(1, 4, 20, 8, &[head(1, 0, 20, 8)]);
    let refusal = layout_update(1, 3, 99, 99, &[head(0, 0, 99, 99)]);
    for update in [&accepted, &forwarded, &refusal] {
        server.io.write_all(update).await.unwrap();
    }
    unread(&mut connection, &mut server).await;
    let statuses: Vec<_> = connection
        .handle
        .take_layouts()
        .iter()
        .map(|layout| layout.status)
        .collect();
    assert_eq!(
        statuses,
        [LayoutStatus::Ok, LayoutStatus::InvalidLayout],
        "the layout, then its later refusal"
    );
}

/// A sink that panics on the first step it gets.
struct Panicking;

impl FramebufferSink for Panicking {
    fn apply(&mut self, _: &[DrawOp]) -> Result<(), String> {
        panic!("the sink failed");
    }
}

#[tokio::test]
async fn a_panicking_sink_closes_the_link_with_a_failure() {
    let (connect, mut accepted, count) = pipes();
    let mut connection = RfbConnection::spawn(
        connect,
        negotiator(None),
        SessionOptions::default(),
        five_reconnects(),
        Box::new(Panicking),
    );
    let _server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;

    // The channel closes with the task, so this is every event there is.
    let states = link_states(&mut connection.events).await;
    assert_eq!(
        states.last(),
        Some(&LinkState::Closed {
            error: Some(RfbFailure::message(
                FailureKind::Protocol,
                "the VNC session stopped after an internal error"
            ))
        })
    );
    assert_eq!(connection.events.recv().await, None);
    assert_eq!(count.load(Ordering::SeqCst), 1, "no reconnect");
}

#[tokio::test]
async fn dropping_the_task_sends_no_failure() {
    let (mut connection, mut accepted, _, _) =
        spawn(None, SessionOptions::default(), five_reconnects());
    let _server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
    connected(&mut connection).await;

    let RfbConnection {
        handle: _handle,
        mut events,
        task,
    } = connection;
    drop(task);
    assert_eq!(link_states(&mut events).await, []);
}

#[tokio::test(start_paused = true)]
async fn accept_then_drop_is_retried_up_to_the_cap() {
    let policy = ReconnectPolicy {
        max_attempts: 3,
        ..ReconnectPolicy::default()
    };
    let (mut connection, mut accepted, count, _) = spawn(None, SessionOptions::default(), policy);
    for _ in 0..4 {
        let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
        connected(&mut connection).await;
        drop(server);
    }
    let states = link_states(&mut connection.events).await;
    let Some(LinkState::Closed { error: Some(error) }) = states.last() else {
        panic!("closed with a reason: {states:?}");
    };
    assert!(
        error.detail.contains("gave up after 3 reconnect attempts"),
        "{error}"
    );
    assert_eq!(count.load(Ordering::SeqCst), 4);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_stayed_up_gets_all_attempts_again() {
    let policy = ReconnectPolicy {
        max_attempts: 1,
        ..ReconnectPolicy::default()
    };
    let (mut connection, mut accepted, count, _) = spawn(None, SessionOptions::default(), policy);
    for _ in 0..3 {
        let server = Server::accept(accepted.recv().await.unwrap(), 1, 8, 8).await;
        connected(&mut connection).await;
        tokio::time::advance(Duration::from_secs(30)).await;
        drop(server);
        let lost = until(&mut connection.events, |e| {
            matches!(e, SessionEvent::Link(_))
        })
        .await;
        assert!(
            matches!(
                lost,
                SessionEvent::Link(LinkState::Reconnecting { attempt: 1, .. })
            ),
            "{lost:?}"
        );
    }
    assert!(count.load(Ordering::SeqCst) >= 3);
}

#[test]
fn legacy_cut_text_is_latin1() {
    assert_eq!(latin1("aé€"), vec![b'a', 0xE9, b'?']);
}

#[tokio::test(start_paused = true)]
async fn a_new_connection_drops_the_unread_layouts_of_the_old_one() {
    let (mut connection, mut accepted, _, _) =
        spawn(None, SessionOptions::default(), five_reconnects());
    let far = accepted.recv().await.unwrap();
    let mut server = Server::accept(far, 1, 16, 8).await;
    connected(&mut connection).await;
    let update = layout_update(0, 0, 16, 8, &[head(1, 0, 16, 8)]);
    server.io.write_all(&update).await.unwrap();
    until(&mut connection.events, |e| {
        *e == SessionEvent::DesktopLayout
    })
    .await;

    drop(server);
    let far = accepted.recv().await.unwrap();
    let _server = Server::accept(far, 1, 16, 8).await;
    connected(&mut connection).await;
    assert_eq!(connection.handle.take_layouts(), []);
}

/// A connected 64x48 session that waits for the second half of an update, which is returned.
async fn half_updated(extended_clipboard: bool) -> (RfbConnection, Server, Vec<u8>) {
    let (connection, mut server) = if extended_clipboard {
        let (connection, mut server) = open(64, 48).await;
        let caps = server.client_message().await;
        assert_eq!(caps[0], 6);
        (connection, server)
    } else {
        let (mut connection, mut accepted, _, _) =
            spawn(None, SessionOptions::default(), five_reconnects());
        let far = accepted.recv().await.unwrap();
        let server = Server::accept(far, 1, 64, 48).await;
        connected(&mut connection).await;
        (connection, server)
    };
    let mut update = raw_update_bytes(0, 0, 8, 8, [1, 2, 3, 0]);
    let rest = update.split_off(update.len() / 2);
    server.io.write_all(&update).await.unwrap();
    settle().await;
    (connection, server, rest)
}

/// Lets the session handle everything it was given so far.
async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

/// The next client message; fails instead of waiting for one that does not come.
async fn sent(server: &mut Server) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(10), server.client_message())
        .await
        .expect("a client message in time")
}

#[tokio::test(start_paused = true)]
async fn input_is_sent_while_an_update_is_half_received() {
    let (mut connection, mut server, rest) = half_updated(false).await;
    assert!(connection.handle.pointer(1, 3, 500));
    assert!(connection.handle.key(true, 0x61, Some(0x1E)));
    assert_eq!(sent(&mut server).await, [5, 1, 0, 3, 0, 47]);
    assert_eq!(sent(&mut server).await, [4, 1, 0, 0, 0, 0, 0, 0x61]);

    server.io.write_all(&rest).await.unwrap();
    until(&mut connection.events, |e| *e == SessionEvent::Redraw).await;
    assert_eq!(sent(&mut server).await[..2], [3, 1]);
}

#[tokio::test(start_paused = true)]
async fn close_ends_a_session_stalled_mid_message() {
    let (mut connection, mut server, _rest) = half_updated(false).await;
    assert!(connection.handle.key(false, 0x61, None));
    assert!(connection.handle.close());
    let state = until(&mut connection.events, |e| {
        matches!(e, SessionEvent::Link(_))
    })
    .await;
    assert_eq!(state, SessionEvent::Link(LinkState::Closed { error: None }));
    assert_eq!(
        sent(&mut server).await,
        [4, 0, 0, 0, 0, 0, 0, 0x61],
        "a key released just before is not left down"
    );
}

#[tokio::test(start_paused = true)]
async fn view_only_applies_mid_update() {
    let (connection, mut server, _rest) = half_updated(false).await;
    let handle = &connection.handle;
    assert!(handle.set_view_only(true));
    assert!(handle.key(true, 0x61, None));
    assert!(handle.pointer(1, 3, 3));
    assert!(handle.send_clipboard("secret".into()).await.is_err());
    assert!(handle.set_view_only(false));
    assert!(handle.key(true, 0x62, None));
    assert_eq!(sent(&mut server).await, [4, 1, 0, 0, 0, 0, 0, 0x62]);
}

#[tokio::test(start_paused = true)]
async fn clipboard_sent_mid_update_follows_it() {
    let (connection, mut server, rest) = half_updated(false).await;
    // Too long to go out ahead of the update's end.
    let text = "x".repeat(INPUT_LIMIT);
    let copied = connection.handle.send_clipboard(text.clone());
    assert!(connection.handle.pointer(0, 1, 1));
    assert_eq!(sent(&mut server).await[0], 5);

    server.io.write_all(&rest).await.unwrap();
    assert_eq!(sent(&mut server).await[..2], [3, 1]);
    let message = sent(&mut server).await;
    assert_eq!(message[0], 6);
    assert_eq!(&message[8..], text.as_bytes());
    copied.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_copy_sent_mid_update_stays_ahead_of_the_keys_after_it() {
    for extended_clipboard in [false, true] {
        let (connection, mut server, _rest) = half_updated(extended_clipboard).await;
        let copied = connection.handle.send_clipboard("new".into());
        assert!(connection.handle.key(true, 0x76, None));
        assert_eq!(sent(&mut server).await[0], 6, "{extended_clipboard}");
        assert_eq!(sent(&mut server).await[0], 4, "{extended_clipboard}");
        copied.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn a_newer_copy_replaces_one_that_waits_for_the_update() {
    for newer in ["new".to_owned(), "n".repeat(INPUT_LIMIT)] {
        let (connection, mut server, rest) = half_updated(false).await;
        let handle = &connection.handle;
        // Too long to go out ahead of the update's end.
        let older = handle.send_clipboard("x".repeat(INPUT_LIMIT));
        settle().await;
        let copied = handle.send_clipboard(newer.clone());
        settle().await;
        server.io.write_all(&rest).await.unwrap();
        settle().await;
        assert!(handle.key(true, 0x76, None));

        let mut texts = Vec::new();
        loop {
            let message = sent(&mut server).await;
            match message[0] {
                4 => break,
                6 => texts.push(String::from_utf8(message[8..].to_vec()).unwrap()),
                _ => {}
            }
        }
        assert!(texts == [newer], "{} copies arrived", texts.len());
        assert!(older.await.is_err());
        copied.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn input_beyond_the_cap_is_dropped_while_the_server_stalls() {
    const MOVES: usize = 40_000;
    let (connection, mut server, _rest) = half_updated(false).await;
    let handle = &connection.handle;
    for _ in 0..MOVES {
        while !handle.pointer(0, 1, 1) {
            tokio::task::yield_now().await;
        }
    }
    settle().await;
    assert!(handle.key(true, 0x61, None));
    assert!(handle.key(false, 0x62, None));
    settle().await;

    let mut moves = 0;
    let key = loop {
        let message = sent(&mut server).await;
        if message[0] == 4 {
            break message;
        }
        moves += 1;
    };
    assert_eq!(key, [4, 0, 0, 0, 0, 0, 0, 0x62], "only the release");
    // The pipe between the two holds 64 KiB as well.
    assert!(moves * 6 <= INPUT_LIMIT + (1 << 16), "{moves} moves waited");
}

#[tokio::test(start_paused = true)]
async fn commands_beyond_the_cap_are_dropped_while_the_server_stalls() {
    let (mut connection, mut server, rest) = half_updated(false).await;
    for _ in 0..DEFERRED_LIMIT + 50 {
        assert!(connection.handle.refresh());
    }
    settle().await;
    server.io.write_all(&rest).await.unwrap();
    until(&mut connection.events, |e| *e == SessionEvent::Redraw).await;
    assert_eq!(sent(&mut server).await[..2], [3, 1]);
    assert!(connection.handle.key(true, 0x61, None));
    let mut refreshes = 0;
    while sent(&mut server).await[..2] == [3, 0] {
        refreshes += 1;
    }
    assert_eq!(refreshes, DEFERRED_LIMIT);
}
