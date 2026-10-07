//! Performance review harness for the RDP client (11-2, threshold T9): framebuffer update rate
//! and client CPU against xrdp while the desktop is idle and while it changes continuously.
//! Ignored by default; `scripts/perf-review/run-rdp.sh` starts the server from
//! `ci/rdp-xrdp.Dockerfile`, runs this test, and starts the animation driver in the xrdp
//! session once the test has measured the idle window.
//!
//! Environment: the `rdp_e2e.rs` contract (`TRANSITUS_RDP_E2E=1`, `_HOST`, `_TLS_PORT`,
//! `_USERNAME`, `_PASSWORD`) plus `TRANSITUS_PERF_IDLE_SECS` (idle window, default 8) and
//! `TRANSITUS_PERF_SECS` (animated window, default 10) and `TRANSITUS_PERF_DRIVER` (name of
//! the animation driver, only echoed into the report). A `RdpEvent::Frame` is one
//! framebuffer update delivered to the display (at most 60 per second, updates arriving
//! faster are coalesced), so the rate is the server's pace as seen by the display.
//!
//! The session is the one the app runs: `RdpSession::spawn` over `Dialer::tcp` (TCP_NODELAY,
//! TLS, IronRDP framing), reading the events as the app's event pump does; only the GPU upload
//! is missing (12-24: nothing in this path is unbuffered or otherwise unlike the app).
//! The animated phase fails when it sees no update at all, which means the driver did not run.

#[path = "../../../scripts/perf-review/rust/perf_support.rs"]
mod perf_support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use perf_support::{ProcStats, report};
use transitus_core::logging::Secret;
use transitus_display::{Framebuffer, SharedFramebuffer};
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_rdp::{
    BoxFuture, CertificateTrust, Credentials, Dialer, MemoryPinStore, RdpConfig, RdpEvent,
    RdpSecurity, RdpSession, SessionEnv, TrustDecision, TrustPrompter, UntrustedCertificate,
};

struct AcceptOnce;

impl TrustPrompter for AcceptOnce {
    fn ask(&self, _certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        Box::pin(async { TrustDecision::AcceptOnce })
    }
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn secs(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Counts `Frame` events (and the pixels they could cover) for `window`.
async fn count_frames(
    events: &mut tokio::sync::mpsc::Receiver<RdpEvent>,
    window: Duration,
) -> (u64, f64, Duration) {
    let start = Instant::now();
    let cpu_before = ProcStats::now().cpu;
    let deadline = tokio::time::Instant::now() + window;
    let mut frames = 0u64;
    while let Ok(Some(event)) = tokio::time::timeout_at(deadline, events.recv()).await {
        if matches!(event, RdpEvent::Frame) {
            frames += 1;
        }
    }
    let wall = start.elapsed();
    let cpu = ProcStats::now().cpu - cpu_before;
    (frames, cpu.as_secs_f64(), wall)
}

#[tokio::test]
#[ignore = "performance review, needs xrdp; run via scripts/perf-review/run-rdp"]
async fn perf_rdp_frame_rate() {
    assert_eq!(
        std::env::var("TRANSITUS_RDP_E2E").as_deref(),
        Ok("1"),
        "set TRANSITUS_RDP_E2E=1 (scripts/perf-review/run-rdp does)"
    );
    let host = var("TRANSITUS_RDP_HOST");
    let port: u16 = var("TRANSITUS_RDP_TLS_PORT").parse().expect("port");
    let credentials = Credentials::new(
        &var("TRANSITUS_RDP_USERNAME"),
        Secret::new(var("TRANSITUS_RDP_PASSWORD")),
    );
    let mut config = RdpConfig::new(host.clone(), port, credentials);
    config.security = RdpSecurity::TlsOnly;
    let framebuffer = SharedFramebuffer::new(Framebuffer::new(1, 1).expect("framebuffer"));
    let env = SessionEnv {
        dialer: Dialer::tcp(host, port),
        trust: Arc::new(CertificateTrust::new(Arc::new(MemoryPinStore::default()))),
        prompter: Arc::new(AcceptOnce),
        reconnect: ReconnectPolicy {
            enabled: false,
            ..ReconnectPolicy::default()
        },
        scale_override: None,
    };
    let (session, mut events) = RdpSession::spawn(config, env, framebuffer.clone()).expect("spawn");

    // Connected and the first frame of the desktop.
    let connected = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            match events.recv().await {
                Some(RdpEvent::Frame) => return true,
                Some(_) => {}
                None => return false,
            }
        }
    })
    .await;
    assert_eq!(connected, Ok(true), "the session produced a first frame");
    let (width, height) = {
        let fb = framebuffer.lock();
        (fb.width(), fb.height())
    };

    // Idle window: nothing changes on the server, the update rate shows what the session
    // costs on its own.
    let idle_window = Duration::from_secs(secs("TRANSITUS_PERF_IDLE_SECS", 8));
    let (idle_frames, idle_cpu, idle_wall) = count_frames(&mut events, idle_window).await;
    println!("PERF_MARK idle_done");
    report(
        "rdp_frame_rate",
        &format!(
            "phase=idle size={width}x{height} secs={:.1} frames={idle_frames} frames_per_s={:.1} cpu_pct_of_core={:.1}",
            idle_wall.as_secs_f64(),
            idle_frames as f64 / idle_wall.as_secs_f64(),
            idle_cpu / idle_wall.as_secs_f64() * 100.0
        ),
    );

    // Animated window: the script's driver changes the whole desktop continuously.
    let window = Duration::from_secs(secs("TRANSITUS_PERF_SECS", 10));
    let (frames, cpu, wall) = count_frames(&mut events, window).await;
    let driver = std::env::var("TRANSITUS_PERF_DRIVER").unwrap_or_else(|_| "unknown".into());
    report(
        "rdp_frame_rate",
        &format!(
            "phase=animated driver={driver} size={width}x{height} secs={:.1} frames={frames} frames_per_s={:.1} cpu_pct_of_core={:.1} cpu_ms_per_frame={:.2}",
            wall.as_secs_f64(),
            frames as f64 / wall.as_secs_f64(),
            cpu / wall.as_secs_f64() * 100.0,
            if frames == 0 {
                f64::NAN
            } else {
                cpu * 1000.0 / frames as f64
            },
        ),
    );
    session.disconnect();
    assert!(
        frames > 0,
        "no update arrived in the animated window: the driver did not run (see run-rdp.sh)"
    );
}
