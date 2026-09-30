//! Live interop against a real VNC server (7-10's `ci/vnc-interop.yml` runs it per case).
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
//! cargo test -p transitus-rfb --test live_server -- --ignored vnc_e2e --nocapture
//! ```

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedReceiver;
use transitus_rfb::security::{
    BoxFuture, Confidentiality, Credentials, Fingerprint, IdentityKind, IdentityPrompter,
    MemoryPinStore, NONE_ID, NoneSecurity, PinStore, PresentedIdentity, SecurityNegotiator,
    SecurityRegistry, ServerTrust, TrustDecision, VNC_AUTH_ID, VencryptSecurity, VncAuthSecurity,
};
use transitus_rfb::session::{
    DrawOp, FramebufferSink, LinkState, ReconnectPolicy, RfbConnection, SessionEvent,
    SessionOptions,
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

#[tokio::test]
#[ignore = "needs a live VNC server; see ci/vnc-interop.yml"]
async fn vnc_e2e_session_against_a_live_server() {
    assert_eq!(
        var("TRANSITUS_VNC_E2E").as_deref(),
        Some("1"),
        "set TRANSITUS_VNC_E2E=1 and the server variables (see ci/vnc-interop.yml)"
    );
    let server = var("TRANSITUS_VNC_SERVER").unwrap_or_else(|| "unknown".into());
    let host = required("TRANSITUS_VNC_HOST");
    let port: u16 = required("TRANSITUS_VNC_PORT")
        .parse()
        .expect("numeric port");
    let security = required("TRANSITUS_VNC_SECURITY");
    let (width, height) = required("TRANSITUS_VNC_EXPECT_SIZE")
        .split_once('x')
        .map(|(w, h)| (w.parse::<u16>().unwrap(), h.parse::<u16>().unwrap()))
        .expect("TRANSITUS_VNC_EXPECT_SIZE is WxH");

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
        other => panic!("TRANSITUS_VNC_SECURITY must be none, vncauth or vencrypt, not {other}"),
    }
    let store = Arc::new(MemoryPinStore::new());
    let prompter: Arc<dyn IdentityPrompter> = match var("TRANSITUS_VNC_PIN") {
        Some(pin) => {
            let pin = Fingerprint::from_hex(&pin).expect("SHA-256 fingerprint in hex");
            store
                .pin(&host, port, IdentityKind::TlsCertificate, pin)
                .unwrap();
            Arc::new(transitus_rfb::security::NoIdentityPrompter)
        }
        None => Arc::new(AcceptOnce),
    };
    let negotiator = SecurityNegotiator::new(host.clone(), port)
        .with_registry(registry)
        .with_credentials(credentials)
        .with_trust(ServerTrust::new(store, prompter));

    let recorder = Recorder::default();
    let address = (host.clone(), port);
    let mut connection = RfbConnection::spawn(
        move || {
            let address = address.clone();
            async move { TcpStream::connect(address).await }
        },
        negotiator,
        SessionOptions {
            jpeg_quality: Some(8),
            ..SessionOptions::default()
        },
        ReconnectPolicy {
            max_attempts: 0,
            ..ReconnectPolicy::default()
        },
        Box::new(recorder.clone()),
    );

    let info = loop {
        match next(&mut connection.events).await {
            SessionEvent::Connected(info) => break info,
            SessionEvent::Link(LinkState::Closed { error }) => {
                panic!("{server} {security} on {host}:{port} failed: {error:?}")
            }
            _ => {}
        }
    };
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

    assert!(connection.handle.close());
    loop {
        if let SessionEvent::Link(LinkState::Closed { error }) = next(&mut connection.events).await
        {
            assert_eq!(error, None, "a user close is clean");
            break;
        }
    }
}
