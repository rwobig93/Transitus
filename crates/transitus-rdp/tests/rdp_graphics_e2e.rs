//! The graphics pipeline (MS-RDPEGFX) against a real server: xrdp 0.10 from
//! `ci/rdp-xrdp-gfx.Dockerfile`, TLS only, which offers the pipeline with RemoteFX Progressive
//! and H.264.
//!
//! Ignored by default; `scripts/rdp-e2e.sh` (and the `rdp-interop` CI job, ci/rdp-tests.yml)
//! start the server and run them with:
//!
//! - `TRANSITUS_RDP_E2E=1` (gate: an ignored run without it fails instead of passing vacuously)
//! - `TRANSITUS_RDP_HOST` (or `TRANSITUS_RDP_GFX_HOST` when the server runs elsewhere) and
//!   `TRANSITUS_RDP_GFX_PORT`: the xrdp 0.10 server
//! - `TRANSITUS_RDP_USERNAME`, `TRANSITUS_RDP_PASSWORD` (the image's test-only account)
//! - `TRANSITUS_RDP_OPENH264`: Cisco's OpenH264 library for this computer, for the H.264 test
//!
//! What the pipeline negotiated is read from the session's log ("graphics pipeline capabilities
//! confirmed"), captured through a process-wide tracing subscriber, so the tests run one at a
//! time.

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_display::{Framebuffer, SharedFramebuffer};
use transitus_proto::transport::TransportState;
use transitus_rdp::{
    BoxFuture, CertificateTrust, ConnectAttempts, Credentials, Dialer, H264Library, MemoryPinStore,
    RDP_CONNECT_TIMEOUT, RdpConfig, RdpEvent, RdpSecurity, RdpSession, SessionEnv, TrustDecision,
    TrustPrompter, UntrustedCertificate,
};

const STEP: Duration = Duration::from_secs(30);
/// The colour the test image paints its root window with.
const DESKTOP: [u8; 3] = [0x33, 0x66, 0x99];

struct Env {
    host: String,
    port: u16,
    username: String,
    password: String,
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn env() -> Env {
    assert_eq!(
        std::env::var("TRANSITUS_RDP_E2E").as_deref(),
        Ok("1"),
        "set TRANSITUS_RDP_E2E=1 (scripts/rdp-e2e.sh does) to run the RDP interop tests"
    );
    Env {
        host: std::env::var("TRANSITUS_RDP_GFX_HOST").unwrap_or_else(|_| var("TRANSITUS_RDP_HOST")),
        port: var("TRANSITUS_RDP_GFX_PORT")
            .parse()
            .expect("TRANSITUS_RDP_GFX_PORT is no port"),
        username: var("TRANSITUS_RDP_USERNAME"),
        password: var("TRANSITUS_RDP_PASSWORD"),
    }
}

static CAPTURED: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CAPTURED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Installs the capturing subscriber once and empties what an earlier test captured.
fn capture_logs() {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    let installed = *INSTALLED.get_or_init(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .without_time()
            .with_writer(|| Capture)
            .finish();
        tracing::subscriber::set_global_default(subscriber).is_ok()
    });
    assert!(installed, "this test binary owns the global subscriber");
    CAPTURED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

/// The line of the capabilities the server confirmed, once it arrived.
fn confirmed() -> Option<String> {
    let log = CAPTURED.lock().unwrap_or_else(PoisonError::into_inner);
    String::from_utf8_lossy(&log)
        .lines()
        .find(|line| line.contains("graphics pipeline capabilities confirmed"))
        .map(str::to_owned)
}

/// Accepts the test server's self-signed certificate.
struct Accept;

impl TrustPrompter for Accept {
    fn ask(&self, _certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        Box::pin(async { TrustDecision::AcceptOnce })
    }
}

struct Session {
    _session: RdpSession,
    events: mpsc::Receiver<RdpEvent>,
    framebuffer: SharedFramebuffer,
}

fn start(env: &Env, h264: Option<H264Library>) -> Session {
    let credentials = Credentials::new(&env.username, Secret::new(env.password.clone()));
    let mut config = RdpConfig::new(env.host.clone(), env.port, credentials);
    config.security = RdpSecurity::TlsOnly;
    config.graphics_pipeline = true;
    config.channels.h264 = h264;
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    let session_env = SessionEnv {
        dialer: Dialer::tcp(env.host.clone(), env.port),
        trust: Arc::new(CertificateTrust::new(Arc::new(MemoryPinStore::default()))),
        gateway_trust: None,
        prompter: Arc::new(Accept),
        connect: ConnectAttempts::off(RDP_CONNECT_TIMEOUT),
        scale_override: None,
    };
    let (session, events) =
        RdpSession::spawn(config, session_env, framebuffer.clone()).expect("spawn");
    Session {
        _session: session,
        events,
        framebuffer,
    }
}

fn shows_desktop(framebuffer: &SharedFramebuffer) -> bool {
    framebuffer
        .lock()
        .pixels()
        .as_chunks::<4>()
        .0
        .iter()
        .any(|pixel| {
            pixel[..3]
                .iter()
                .zip(DESKTOP)
                .all(|(have, want)| have.abs_diff(want) <= 6)
        })
}

/// Waits until the session is connected, the desktop colour is painted and the server
/// confirmed the pipeline's capabilities; returns the confirmation and every event seen.
async fn connect_and_paint(session: &mut Session) -> (String, Vec<RdpEvent>) {
    let mut seen = Vec::new();
    let done = tokio::time::timeout(STEP, async {
        loop {
            while let Ok(event) = session.events.try_recv() {
                seen.push(event);
            }
            let connected = seen
                .iter()
                .any(|event| matches!(event, RdpEvent::State(TransportState::Connected)));
            if let (true, true, Some(line)) =
                (connected, shows_desktop(&session.framebuffer), confirmed())
            {
                return line;
            }
            assert!(
                !seen
                    .iter()
                    .any(|event| matches!(event, RdpEvent::State(TransportState::Failed(_)))),
                "the session failed: {seen:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    match done {
        Ok(line) => (line, seen),
        Err(_) => panic!(
            "timed out: desktop painted {}, confirmed {:?}, events {seen:?}",
            shows_desktop(&session.framebuffer),
            confirmed()
        ),
    }
}

/// Without H.264 the pipeline still opens: xrdp confirms a version 10 set with AVC off and
/// paints the desktop through it (RemoteFX Progressive).
#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_the_pipeline_without_h264_paints_the_desktop() {
    let env = env();
    capture_logs();
    let mut session = start(&env, None);

    let (line, _) = connect_and_paint(&mut session).await;

    assert!(line.contains("version=\"10."), "{line}");
    assert!(line.contains("avc=false"), "{line}");
}

/// With Cisco's library the server confirms a set with AVC on and paints the desktop with
/// H.264.
#[tokio::test]
#[ignore = "needs the RDP test servers (scripts/rdp-e2e.sh)"]
async fn rdp_e2e_the_pipeline_with_h264_paints_the_desktop() {
    let env = env();
    let library = H264Library::at(var("TRANSITUS_RDP_OPENH264"));
    capture_logs();
    let mut session = start(&env, Some(library));

    let (line, events) = connect_and_paint(&mut session).await;

    assert!(line.contains("avc=true"), "{line}");
    let h264_unavailable = events.iter().find_map(|event| match event {
        RdpEvent::Connected(info) => info.h264_unavailable.clone(),
        _ => None,
    });
    assert_eq!(h264_unavailable, None, "the library loaded");
}
