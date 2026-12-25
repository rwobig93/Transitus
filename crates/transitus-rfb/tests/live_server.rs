//! Live interop against a real VNC server (the `ci/vnc-interop.yml` runs it per case): the
//! session itself, and the screen layout and SetDesktopSize.
//!
//! Follows the contract in the header of `ci/vnc-interop.yml`: ignored by default, the name
//! contains `vnc_e2e`, configured only through the environment, and it fails (never passes
//! silently) when run with `--ignored` but without the gate.
//!
//! ```text
//! TRANSITUS_VNC_E2E=1                    gate
//! TRANSITUS_VNC_SERVER                   tigervnc | x11vnc | wayvnc (for messages)
//! TRANSITUS_VNC_HOST / _PORT             where to connect
//! TRANSITUS_VNC_SECURITY                 none | vncauth | vencrypt (the only type offered)
//! TRANSITUS_VNC_USERNAME / _PASSWORD     test-only credentials
//! TRANSITUS_VNC_EXPECT_SIZE              WxH the ServerInit must report
//! TRANSITUS_VNC_PIN                      optional SHA-256 fingerprint to pin (vencrypt);
//!                                        without it the throwaway certificate is accepted
//!                                        once (test configuration only)
//! TRANSITUS_VNC_ENCODING                 raw | hextile | zrle | tight: offer only that
//!                                        encoding (vnc_e2e_forced_encoding...; skipped when unset)
//! vnc_e2e_changed_identity_update...     vencrypt only (skipped otherwise): a changed identity
//!                                        answered with "accept and store" replaces the pin
//! TRANSITUS_VNC_CLIPBOARD                1: the server (the tigervnc-auth image) keeps changing its
//!                                        clipboard to `transitus-server-clipboard`; vnc_e2e_server_clipboard...
//!                                        asserts the offer and the fetched text (skipped otherwise)
//! cargo test -p transitus-rfb --test live_server -- --ignored vnc_e2e --nocapture
//! ```

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedReceiver;
use transitus_rfb::multimonitor::{
    ExtendedDesktopSize, LayoutReason, LayoutStatus, Screen, ScreenLayout, SetDesktopSize,
};
use transitus_rfb::security::{
    BoxFuture, Confidentiality, Credentials, Fingerprint, IdentityKind, IdentityPrompter,
    MemoryPinStore, NONE_ID, NoIdentityPrompter, NoneSecurity, PinStore, PresentedIdentity,
    SecurityNegotiator, SecurityRegistry, ServerTrust, TrustDecision, VNC_AUTH_ID,
    VencryptSecurity, VncAuthSecurity,
};
use transitus_rfb::session::{
    DrawOp, ForcedEncoding, FramebufferSink, LinkState, ReconnectPolicy, RfbConnection,
    SessionEvent, SessionInfo, SessionOptions,
};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn required(name: &str) -> String {
    var(name).unwrap_or_else(|| panic!("{name} is required (see ci/vnc-interop.yml)"))
}

/// Accepts the throwaway test certificate for this connection only, printing it.
struct AcceptOnce;

impl IdentityPrompter for AcceptOnce {
    fn confirm_identity<'a>(
        &'a self,
        identity: &'a PresentedIdentity,
        _previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision> {
        eprintln!(
            "accepting {:?} {} once (test configuration)",
            identity.kind, identity.display_fingerprint
        );
        Box::pin(async { TrustDecision::AcceptOnce })
    }
}

/// What the updates carried.
#[derive(Clone, Debug, Default)]
struct Seen {
    encodings: BTreeSet<i32>,
    area: u64,
    resizes: Vec<(u16, u16)>,
}

/// Records the encodings and area of every update.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Seen>>);

impl FramebufferSink for Recorder {
    fn apply(&mut self, ops: &[DrawOp]) -> Result<(), String> {
        let mut seen = self.0.lock().unwrap();
        for op in ops {
            match op {
                DrawOp::Pixels {
                    width,
                    height,
                    encoding,
                    rgba,
                    ..
                } => {
                    assert_eq!(rgba.len(), usize::from(*width) * usize::from(*height) * 4);
                    seen.encodings.insert(*encoding);
                    seen.area += u64::from(*width) * u64::from(*height);
                }
                DrawOp::Copy { .. } => {
                    seen.encodings.insert(1);
                }
                DrawOp::Resize { width, height } => seen.resizes.push((*width, *height)),
            }
        }
        Ok(())
    }
}

async fn next(events: &mut UnboundedReceiver<SessionEvent>) -> SessionEvent {
    tokio::time::timeout(Duration::from_secs(30), events.recv())
        .await
        .expect("the server answered in time")
        .expect("the connection task is alive")
}

/// One case of the environment contract.
struct Case {
    server: String,
    host: String,
    port: u16,
    security: String,
    width: u16,
    height: u16,
}

impl Case {
    fn from_env() -> Self {
        assert_eq!(
            var("TRANSITUS_VNC_E2E").as_deref(),
            Some("1"),
            "set TRANSITUS_VNC_E2E=1 and the server variables (see ci/vnc-interop.yml)"
        );
        let (width, height) = required("TRANSITUS_VNC_EXPECT_SIZE")
            .split_once('x')
            .map(|(w, h)| (w.parse::<u16>().unwrap(), h.parse::<u16>().unwrap()))
            .expect("TRANSITUS_VNC_EXPECT_SIZE is WxH");
        Self {
            server: var("TRANSITUS_VNC_SERVER").unwrap_or_else(|| "unknown".into()),
            host: required("TRANSITUS_VNC_HOST"),
            port: required("TRANSITUS_VNC_PORT")
                .parse()
                .expect("numeric port"),
            security: required("TRANSITUS_VNC_SECURITY"),
            width,
            height,
        }
    }

    /// Connects with only the security type under test and waits for `Connected`.
    async fn connect(&self, recorder: &Recorder) -> (RfbConnection, SessionInfo) {
        let options = SessionOptions {
            jpeg_quality: Some(8),
            ..SessionOptions::default()
        };
        self.connect_with(recorder, options).await
    }

    async fn connect_with(
        &self,
        recorder: &Recorder,
        options: SessionOptions,
    ) -> (RfbConnection, SessionInfo) {
        let (store, prompter) = self.default_trust();
        self.connect_trusting(recorder, options, store, prompter)
            .await
    }

    /// The configured pin (`TRANSITUS_VNC_PIN`, never prompting) or, without one, a store that
    /// accepts the throwaway certificate once.
    fn default_trust(&self) -> (Arc<MemoryPinStore>, Arc<dyn IdentityPrompter>) {
        let store = Arc::new(MemoryPinStore::new());
        let prompter: Arc<dyn IdentityPrompter> = match var("TRANSITUS_VNC_PIN") {
            Some(pin) => {
                let pin = Fingerprint::from_hex(&pin).expect("SHA-256 fingerprint in hex");
                store
                    .pin(
                        &self.host,
                        self.port,
                        IdentityKind::TlsCertificate,
                        pin,
                        None,
                    )
                    .unwrap();
                Arc::new(NoIdentityPrompter)
            }
            None => Arc::new(AcceptOnce),
        };
        (store, prompter)
    }

    async fn connect_trusting(
        &self,
        recorder: &Recorder,
        options: SessionOptions,
        store: Arc<MemoryPinStore>,
        prompter: Arc<dyn IdentityPrompter>,
    ) -> (RfbConnection, SessionInfo) {
        let Self {
            server,
            host,
            port,
            security,
            ..
        } = self;
        let port = *port;
        // Only the type under test is negotiable, so the case proves that exact type.
        let mut registry = SecurityRegistry::new();
        let mut credentials = Credentials::new();
        match security.as_str() {
            "none" => {
                registry.register(Arc::new(NoneSecurity));
            }
            "vncauth" => {
                registry.register(Arc::new(VncAuthSecurity));
                credentials = credentials.with_password(required("TRANSITUS_VNC_PASSWORD"));
            }
            "vencrypt" => {
                registry.register(Arc::new(VencryptSecurity));
                credentials = credentials.with_password(required("TRANSITUS_VNC_PASSWORD"));
                if let Some(user) = var("TRANSITUS_VNC_USERNAME") {
                    credentials = credentials.with_username(user);
                }
            }
            other => {
                panic!("TRANSITUS_VNC_SECURITY must be none, vncauth or vencrypt, not {other}")
            }
        }
        let negotiator = SecurityNegotiator::new(host.clone(), port)
            .with_registry(registry)
            .with_credentials(credentials)
            .with_trust(ServerTrust::new(store, prompter));

        let address = (host.clone(), port);
        let mut connection = RfbConnection::spawn(
            move || {
                let address = address.clone();
                async move { TcpStream::connect(address).await }
            },
            negotiator,
            options,
            ReconnectPolicy {
                max_attempts: 0,
                ..ReconnectPolicy::default()
            },
            Box::new(recorder.clone()),
        );
        loop {
            match next(&mut connection.events).await {
                SessionEvent::Connected(info) => return (connection, info),
                SessionEvent::Link(LinkState::Closed { error }) => {
                    panic!("{server} {security} on {host}:{port} failed: {error:?}")
                }
                _ => {}
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs a live VNC server; see ci/vnc-interop.yml"]
async fn vnc_e2e_session_against_a_live_server() {
    let case = Case::from_env();
    let recorder = Recorder::default();
    let (mut connection, info) = case.connect(&recorder).await;
    let Case {
        server,
        port,
        security,
        width,
        height,
        ..
    } = &case;
    let (port, width, height) = (*port, *width, *height);
    let classification = info.classification();
    eprintln!(
        "{server} {security}:{port}: {:?}, {classification:?}, weak_auth {}, {:?} {}x{}",
        info.security, info.state.weak_auth, info.name, info.width, info.height
    );
    assert_eq!(
        (info.width, info.height),
        (width, height),
        "ServerInit size"
    );
    match security.as_str() {
        "none" => assert_eq!(info.state.security_type, NONE_ID),
        "vncauth" => {
            assert_eq!(info.state.security_type, VNC_AUTH_ID);
            // The persistent weak-auth/unencrypted indicator must be raised (security.md s4).
            assert!(info.state.weak_auth && classification.is_unencrypted());
        }
        _ => {
            assert_eq!(classification.confidentiality, Confidentiality::Encrypted);
            assert!(!info.state.weak_auth, "no warning for a TLS session");
        }
    }

    // The first full update covers the whole desktop.
    let area = u64::from(width) * u64::from(height);
    let mut features = None;
    while recorder.0.lock().unwrap().area < area {
        match next(&mut connection.events).await {
            SessionEvent::Redraw => connection.handle.redraw_taken(),
            SessionEvent::Features(found) => features = Some(found),
            SessionEvent::Link(LinkState::Closed { error }) => panic!("closed: {error:?}"),
            _ => {}
        }
    }
    // Input and clipboard go out without the server dropping the connection.
    assert!(connection.handle.pointer(0, width / 2, height / 2));
    connection
        .handle
        .send_clipboard("transitus vnc_e2e".into())
        .await
        .expect("clipboard offered");
    assert!(connection.handle.refresh());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while let Ok(event) = tokio::time::timeout_at(deadline, next(&mut connection.events)).await {
        match event {
            SessionEvent::Redraw => connection.handle.redraw_taken(),
            SessionEvent::Features(found) => features = Some(found),
            SessionEvent::Link(LinkState::Closed { error }) => panic!("closed: {error:?}"),
            _ => {}
        }
    }
    let seen = recorder.0.lock().unwrap().clone();
    eprintln!(
        "{server} {security}:{port}: encodings {:?}, resizes {:?}, features {features:?}",
        seen.encodings, seen.resizes
    );
    assert_eq!(seen.resizes.first(), Some(&(width, height)));

    close(connection).await;
}

/// The server is offered one real encoding (`TRANSITUS_VNC_ENCODING`) and Raw/CopyRect, and the
/// first full update must arrive decoded in the forced encoding. Skipped when the variable is
/// unset, so the plain `vnc_e2e` run does not need it.
#[tokio::test]
#[ignore = "needs a live VNC server; see ci/vnc-interop.yml"]
async fn vnc_e2e_forced_encoding_against_a_live_server() {
    let Some(name) = var("TRANSITUS_VNC_ENCODING") else {
        eprintln!("skipped: TRANSITUS_VNC_ENCODING is not set");
        return;
    };
    let forced = ForcedEncoding::from_name(&name)
        .unwrap_or_else(|| panic!("TRANSITUS_VNC_ENCODING must be raw, hextile, zrle or tight"));
    let case = Case::from_env();
    let label = format!("{} {}:{} {name}", case.server, case.security, case.port);
    let recorder = Recorder::default();
    let options = SessionOptions {
        jpeg_quality: Some(8),
        only_encoding: Some(forced),
        ..SessionOptions::default()
    };
    let (mut connection, _) = case.connect_with(&recorder, options).await;
    let area = u64::from(case.width) * u64::from(case.height);
    while recorder.0.lock().unwrap().area < area {
        match next(&mut connection.events).await {
            SessionEvent::Redraw => connection.handle.redraw_taken(),
            SessionEvent::Link(LinkState::Closed { error }) => {
                panic!("{label}: closed: {error:?}")
            }
            _ => {}
        }
    }
    let seen = recorder.0.lock().unwrap().clone();
    eprintln!("{label}: encodings {:?}", seen.encodings);
    assert!(
        seen.encodings.contains(&forced.wire_value()),
        "{label}: the server never sent the forced encoding: {:?}",
        seen.encodings
    );
    // Raw (0) and CopyRect (1) are the baseline offered beside the forced encoding.
    let others: Vec<_> = seen
        .encodings
        .iter()
        .filter(|&&encoding| encoding > 1 && encoding != forced.wire_value())
        .collect();
    assert!(
        others.is_empty(),
        "{label}: unexpected encodings {others:?}"
    );
    close(connection).await;
}

/// The text the tigervnc-auth image (`ci/vnc-tigervnc.Dockerfile`) keeps in its clipboard.
const SERVER_CLIPBOARD: &str = "transitus-server-clipboard";

/// The server changes its clipboard (`TRANSITUS_VNC_CLIPBOARD=1`, the tigervnc-auth image): an
/// Extended Clipboard offer must arrive and its text must be fetchable. Skipped when unset.
#[tokio::test]
#[ignore = "needs a live VNC server; see ci/vnc-interop.yml"]
async fn vnc_e2e_server_clipboard_against_a_live_server() {
    if var("TRANSITUS_VNC_CLIPBOARD").as_deref() != Some("1") {
        eprintln!("skipped: TRANSITUS_VNC_CLIPBOARD is not 1");
        return;
    }
    let case = Case::from_env();
    let label = format!("{} {}:{}", case.server, case.security, case.port);
    let recorder = Recorder::default();
    let (mut connection, _) = case.connect(&recorder).await;
    let mut features = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let offered = loop {
        match tokio::time::timeout_at(deadline, next(&mut connection.events)).await {
            Ok(SessionEvent::ClipboardOffered) => break true,
            Ok(SessionEvent::Redraw) => connection.handle.redraw_taken(),
            Ok(SessionEvent::Features(found)) => features = Some(found),
            Ok(SessionEvent::Link(LinkState::Closed { error })) => {
                panic!("{label}: closed: {error:?}")
            }
            Ok(_) => {}
            Err(_) => break false,
        }
    };
    assert!(offered, "{label}: the server never offered its clipboard");
    let text = tokio::time::timeout(
        Duration::from_secs(10),
        connection.handle.request_clipboard(),
    )
    .await
    .unwrap_or_else(|_| panic!("{label}: the server never provided the clipboard"))
    .unwrap_or_else(|error| panic!("{label}: clipboard request failed: {error}"));
    assert_eq!(text, SERVER_CLIPBOARD, "{label}: the fetched text");
    assert!(
        features.is_some_and(|found| found.extended_clipboard()),
        "{label}: the server did not announce Extended Clipboard: {features:?}"
    );
    close(connection).await;
}

/// Remembers what a changed-identity prompt showed and answers `AcceptAndStore`.
#[derive(Default)]
struct UpdatingPrompter {
    asked: Mutex<Vec<(Option<Fingerprint>, Fingerprint)>>,
}

impl IdentityPrompter for UpdatingPrompter {
    fn confirm_identity<'a>(
        &'a self,
        identity: &'a PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision> {
        self.asked
            .lock()
            .unwrap()
            .push((previous, identity.fingerprint));
        Box::pin(async { TrustDecision::AcceptAndStore })
    }
}

/// A TLS server whose certificate differs from the stored pin is accepted with "accept and
/// store": the pin becomes the real fingerprint, and the next connect needs no prompt. Skipped
/// unless the case is `vencrypt`.
#[tokio::test]
#[ignore = "needs a live VNC server; see ci/vnc-interop.yml"]
async fn vnc_e2e_changed_identity_update_against_a_live_server() {
    let case = Case::from_env();
    if case.security != "vencrypt" {
        eprintln!("skipped: {} has no TLS identity", case.security);
        return;
    }
    let label = format!("{} {}:{}", case.server, case.security, case.port);
    let kind = IdentityKind::TlsCertificate;
    let wrong = Fingerprint::from_bytes([0x11; 32]);
    let store = Arc::new(MemoryPinStore::new());
    store.pin(&case.host, case.port, kind, wrong, None).unwrap();
    let prompter = Arc::new(UpdatingPrompter::default());
    let options = || SessionOptions {
        jpeg_quality: Some(8),
        ..SessionOptions::default()
    };

    let recorder = Recorder::default();
    let (mut connection, _) = case
        .connect_trusting(&recorder, options(), store.clone(), prompter.clone())
        .await;
    first_full_update(&mut connection, &recorder, &case, &label).await;
    close(connection).await;
    let asked = prompter.asked.lock().unwrap().clone();
    let [(previous, presented)] = asked[..] else {
        panic!("{label}: expected exactly one prompt, got {asked:?}");
    };
    assert_eq!(
        previous,
        Some(wrong),
        "{label}: the prompt shows the old pin"
    );
    assert_ne!(
        presented, wrong,
        "{label}: the server presented another identity"
    );
    assert_eq!(
        store.pinned(&case.host, case.port, kind),
        Some(presented),
        "{label}: the pin is replaced by the presented fingerprint"
    );
    if let Some(pin) = var("TRANSITUS_VNC_PIN") {
        assert_eq!(
            Some(presented),
            Fingerprint::from_hex(&pin),
            "{label}: the presented fingerprint is the configured one"
        );
    }

    let recorder = Recorder::default();
    let (mut connection, _) = case
        .connect_trusting(&recorder, options(), store, Arc::new(NoIdentityPrompter))
        .await;
    first_full_update(&mut connection, &recorder, &case, &label).await;
    close(connection).await;
}

async fn close(mut connection: RfbConnection) {
    assert!(connection.handle.close());
    loop {
        if let SessionEvent::Link(LinkState::Closed { error }) = next(&mut connection.events).await
        {
            assert_eq!(error, None, "a user close is clean");
            break;
        }
    }
}

/// Waits for the first full update, so a close does not race the server still sending it: wayvnc
/// 0.7.2 dies of SIGPIPE when a TLS client closes mid-send (ci/vnc-wayvnc.Dockerfile), which
/// would fail every later case on that port.
async fn first_full_update(
    connection: &mut RfbConnection,
    recorder: &Recorder,
    case: &Case,
    label: &str,
) {
    let area = u64::from(case.width) * u64::from(case.height);
    assert!(
        pump_until(
            connection,
            recorder,
            &mut Vec::new(),
            Duration::from_secs(30),
            |seen, _| seen.area >= area,
        )
        .await,
        "{label}: the first full update"
    );
}

/// Handles events until `done` holds (true) or `timeout` passes (false), collecting layouts.
async fn pump_until(
    connection: &mut RfbConnection,
    recorder: &Recorder,
    layouts: &mut Vec<ExtendedDesktopSize>,
    timeout: Duration,
    done: impl Fn(&Seen, &[ExtendedDesktopSize]) -> bool,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if done(&recorder.0.lock().unwrap(), layouts) {
            return true;
        }
        let Ok(event) = tokio::time::timeout_at(deadline, next(&mut connection.events)).await
        else {
            return false;
        };
        match event {
            SessionEvent::Redraw => connection.handle.redraw_taken(),
            SessionEvent::DesktopLayout => layouts.extend(connection.handle.take_layouts()),
            SessionEvent::Link(LinkState::Closed { error }) => panic!("closed: {error:?}"),
            _ => {}
        }
    }
}

/// The answer to this client's last SetDesktopSize, if one arrived.
fn answer(layouts: &[ExtendedDesktopSize]) -> Option<&ExtendedDesktopSize> {
    layouts
        .iter()
        .rev()
        .find(|layout| layout.reason == LayoutReason::ThisClient)
}

/// The server's screen layout (ExtendedDesktopSize) and a two-head SetDesktopSize with a
/// non-aligned second head, which a multi-head server (TigerVNC) must apply; the original
/// layout is restored afterwards so the other cases see the expected size. Servers without
/// ExtendedDesktopSize (only a client-inferred split is possible) or that refuse the request
/// are reported, not failed - except TigerVNC, which supports both.
#[tokio::test]
#[ignore = "needs a live VNC server; see ci/vnc-interop.yml"]
async fn vnc_e2e_screen_layout_against_a_live_server() {
    let case = Case::from_env();
    let label = format!("{} {}:{}", case.server, case.security, case.port);
    let multi_head = case.server == "tigervnc";
    let recorder = Recorder::default();
    let (mut connection, _) = case.connect(&recorder).await;
    let mut layouts = Vec::new();
    let area = u64::from(case.width) * u64::from(case.height);
    let covered = |area: u64| move |seen: &Seen, _: &[ExtendedDesktopSize]| seen.area >= area;
    assert!(
        pump_until(
            &mut connection,
            &recorder,
            &mut layouts,
            Duration::from_secs(30),
            covered(area)
        )
        .await,
        "{label}: the first full update"
    );
    pump_until(
        &mut connection,
        &recorder,
        &mut layouts,
        Duration::from_secs(2),
        |_, found| !found.is_empty(),
    )
    .await;
    let Some(initial) = layouts.first().cloned() else {
        assert!(!multi_head, "{label}: TigerVNC sends ExtendedDesktopSize");
        eprintln!("{label}: no ExtendedDesktopSize layout; only a client-inferred split applies");
        return close(connection).await;
    };
    eprintln!("{label}: initial layout {:?}", initial.layout);
    assert_eq!(
        (initial.layout.width(), initial.layout.height()),
        (case.width, case.height)
    );

    // Two heads, the second 64 pixels lower than the first: 1440x600 in total.
    let first = initial
        .layout
        .screens()
        .first()
        .map_or(0, |screen| screen.id);
    let head = |id, x, y, width, height| Screen {
        id,
        x,
        y,
        width,
        height,
        flags: 0,
    };
    let request = SetDesktopSize::enclosing(vec![
        head(first, 0, 0, 800, 600),
        head(first.wrapping_add(1), 800, 64, 640, 480),
    ])
    .unwrap();
    layouts.clear();
    recorder.0.lock().unwrap().area = 0;
    assert!(connection.handle.set_desktop_size(request.clone()));
    assert!(
        pump_until(
            &mut connection,
            &recorder,
            &mut layouts,
            Duration::from_secs(10),
            |_, found| answer(found).is_some(),
        )
        .await,
        "{label}: the server must answer SetDesktopSize"
    );
    let reply = answer(&layouts).unwrap().clone();
    eprintln!(
        "{label}: SetDesktopSize answered {:?}: {:?}",
        reply.status, reply.layout
    );
    if reply.is_refusal() || !matches!(reply.status, LayoutStatus::Ok) {
        assert!(!multi_head, "{label}: TigerVNC applies a two-head layout");
        return close(connection).await;
    }
    assert_eq!(
        &reply.layout,
        request.layout(),
        "{label}: the applied layout"
    );
    assert_eq!(
        recorder.0.lock().unwrap().resizes.last(),
        Some(&(1440, 600))
    );
    assert!(
        pump_until(
            &mut connection,
            &recorder,
            &mut layouts,
            Duration::from_secs(10),
            covered(1440 * 600)
        )
        .await,
        "{label}: the resized desktop is sent"
    );

    // Put the server back as it was.
    let original = ScreenLayout::new(case.width, case.height, initial.layout.screens().to_vec())
        .unwrap_or_else(|_| ScreenLayout::single(case.width, case.height));
    layouts.clear();
    assert!(
        connection
            .handle
            .set_desktop_size(SetDesktopSize::new(original).unwrap())
    );
    assert!(
        pump_until(
            &mut connection,
            &recorder,
            &mut layouts,
            Duration::from_secs(10),
            |_, found| answer(found).is_some(),
        )
        .await
    );
    assert!(!answer(&layouts).unwrap().is_refusal(), "{label}: restored");
    assert_eq!(
        recorder.0.lock().unwrap().resizes.last(),
        Some(&(case.width, case.height))
    );
    close(connection).await;
}
