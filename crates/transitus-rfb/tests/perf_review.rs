//! Performance review harness for the VNC client (11-2, thresholds T8a-T8c): frame rate and
//! client CPU cost per encoding against a live 7-10 interop server. Ignored by default; run
//! through `scripts/perf-review/run-vnc.{sh,ps1}`, which starts the servers and sets the same
//! environment contract as `live_server.rs` (`TRANSITUS_VNC_E2E=1`, `_SERVER`, `_HOST`,
//! `_PORT`, `_SECURITY` = none | vncauth, `_PASSWORD`).
//!
//! For each of Raw, Hextile, ZRLE and Tight the test connects with only that encoding (plus
//! CopyRect) advertised and runs two phases of `TRANSITUS_PERF_SECS` seconds (default 5):
//!
//! - `full`: non-incremental full-screen requests back to back, so the server re-encodes the
//!   whole desktop for every update (stressed case);
//! - `incremental`: incremental requests for the whole screen while something changes the
//!   desktop continuously (the script's animation driver; typical case).
//!
//! CPU is the whole test process (single-threaded runtime), so it covers decoding plus the
//! loopback socket reads and the update bookkeeping, not just the decoder function.

#[path = "../../../scripts/perf-review/rust/perf_support.rs"]
mod perf_support;

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use perf_support::{ProcStats, report};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use transitus_rfb::client::{RfbClient, ServerMessage};
use transitus_rfb::decoder::DecoderRegistry;
use transitus_rfb::decoders::{
    HEXTILE_ENCODING, TIGHT_ENCODING, TightCompressionLevel, ZRLE_ENCODING,
};
use transitus_rfb::encodings::{EncodingId, EncodingList};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Counts the bytes read from the server.
struct Counted {
    inner: TcpStream,
    read: Arc<AtomicU64>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if poll.is_ready() {
            self.read
                .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        }
        poll
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct Phase {
    updates: u64,
    pixels: u64,
    wire_bytes: u64,
    wall: Duration,
    cpu: Duration,
    seen: BTreeSet<i32>,
}

impl Phase {
    fn line(&self, server: &str, encoding: &str, phase: &str, width: u16, height: u16) -> String {
        let secs = self.wall.as_secs_f64();
        let frame_mpx = f64::from(width) * f64::from(height) / 1e6;
        let per_update_cpu_ms = if self.updates == 0 {
            f64::NAN
        } else {
            self.cpu.as_secs_f64() * 1000.0 / self.updates as f64
        };
        let mpx = self.pixels as f64 / 1e6;
        let cpu_ms_per_mpx = if mpx == 0.0 {
            f64::NAN
        } else {
            self.cpu.as_secs_f64() * 1000.0 / mpx
        };
        format!(
            "server={server} encoding={encoding} phase={phase} size={width}x{height} frame_mpx={frame_mpx:.3} secs={secs:.2} updates={} updates_per_s={:.1} mpx_per_s={:.1} wire_mib_per_s={:.2} cpu_ms_per_update={per_update_cpu_ms:.2} cpu_ms_per_mpx={cpu_ms_per_mpx:.2} cpu_pct_of_core={:.1} server_encodings_seen={:?}",
            self.updates,
            self.updates as f64 / secs,
            mpx / secs,
            self.wire_bytes as f64 / (1024.0 * 1024.0) / secs,
            self.cpu.as_secs_f64() / secs * 100.0,
            self.seen
        )
    }
}

async fn connect(
    host: &str,
    port: u16,
    security: &str,
    password: &str,
    wire: Arc<AtomicU64>,
) -> (RfbClient<Counted>, transitus_rfb::init::ServerInit) {
    let stream = TcpStream::connect((host, port)).await.expect("tcp connect");
    stream.set_nodelay(true).ok();
    let mut client = RfbClient::new(Counted {
        inner: stream,
        read: wire,
    })
    .with_decoder_registry(DecoderRegistry::with_extended());
    let secret = if security == "vncauth" { password } else { "" };
    client
        .handshake(secret.as_bytes())
        .await
        .expect("handshake (none or vncauth)");
    let init = client.init(true).await.expect("server init");
    (client, init)
}

/// Reads messages until one framebuffer update arrived (no timeout: a half-read message
/// cannot be resumed) and returns its rectangles.
async fn next_update(
    client: &mut RfbClient<Counted>,
    init: &transitus_rfb::init::ServerInit,
) -> Vec<transitus_rfb::decoder::DecodedRectangle> {
    loop {
        if let ServerMessage::FramebufferUpdate(rectangles) = client
            .read_server_message(&init.pixel_format)
            .await
            .expect("read")
        {
            return rectangles;
        }
    }
}

fn tally(phase: &mut Phase, rectangles: Vec<transitus_rfb::decoder::DecodedRectangle>) {
    phase.updates += 1;
    for rectangle in rectangles {
        if rectangle.header.encoding >= 0 && rectangle.header.encoding != 1 {
            phase.pixels += u64::from(rectangle.header.width) * u64::from(rectangle.header.height);
        }
        phase.seen.insert(rectangle.header.encoding);
    }
}

/// One phase on its own connection with only `list` (plus CopyRect) advertised. The first
/// full update (cursor, sizing, cold zlib state) is read before timing starts.
async fn run_phase(
    (host, port, security, password): (&str, u16, &str, &str),
    list: &EncodingList,
    incremental: bool,
    secs: u64,
) -> (Phase, u16, u16) {
    let wire = Arc::new(AtomicU64::new(0));
    let (mut client, init) = connect(host, port, security, password, wire.clone()).await;
    let (w, h) = (init.framebuffer_width, init.framebuffer_height);
    client.set_encodings(list).await.expect("set encodings");
    client
        .request_framebuffer_update(false, 0, 0, w, h)
        .await
        .expect("request");
    next_update(&mut client, &init).await;

    let mut phase = Phase::default();
    let wire_before = wire.load(Ordering::Relaxed);
    let cpu_before = ProcStats::now().cpu;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(secs);
    let mut last_done = start;
    while Instant::now() < deadline {
        client
            .request_framebuffer_update(incremental, 0, 0, w, h)
            .await
            .expect("request");
        if incremental {
            // A static desktop never answers an incremental request: the phase just ends and
            // the connection (with its half-read state) is dropped.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Ok(rectangles) =
                tokio::time::timeout(remaining, next_update(&mut client, &init)).await
            else {
                break;
            };
            tally(&mut phase, rectangles);
            last_done = Instant::now();
        } else {
            tally(&mut phase, next_update(&mut client, &init).await);
            last_done = Instant::now();
        }
    }
    // Full refreshes end at the last completed update; the incremental phase is wall-clock.
    phase.wall = if incremental {
        Duration::from_secs(secs)
    } else {
        last_done - start
    };
    phase.cpu = ProcStats::now().cpu - cpu_before;
    phase.wire_bytes = wire.load(Ordering::Relaxed) - wire_before;
    (phase, w, h)
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "performance review, needs a live VNC server; run via scripts/perf-review/run-vnc"]
async fn perf_vnc_decode_per_encoding() {
    assert_eq!(
        var("TRANSITUS_VNC_E2E").as_deref(),
        Some("1"),
        "set TRANSITUS_VNC_E2E=1 and the server variables (scripts/perf-review/run-vnc does)"
    );
    let server = var("TRANSITUS_VNC_SERVER").unwrap_or_else(|| "unknown".into());
    let host = var("TRANSITUS_VNC_HOST").expect("TRANSITUS_VNC_HOST");
    let port: u16 = var("TRANSITUS_VNC_PORT")
        .expect("TRANSITUS_VNC_PORT")
        .parse()
        .expect("numeric port");
    let security = var("TRANSITUS_VNC_SECURITY").expect("TRANSITUS_VNC_SECURITY");
    let password = var("TRANSITUS_VNC_PASSWORD").unwrap_or_default();
    let secs: u64 = var("TRANSITUS_PERF_SECS")
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);

    let encodings: [(&str, EncodingId); 4] = [
        ("raw", EncodingId::Raw),
        ("hextile", EncodingId::Other(HEXTILE_ENCODING)),
        ("zrle", EncodingId::Other(ZRLE_ENCODING)),
        ("tight", EncodingId::Other(TIGHT_ENCODING)),
    ];
    for (name, id) in encodings {
        let mut list = EncodingList::new();
        list.push(id).push(EncodingId::CopyRect);
        if name == "tight" {
            // Lossless Tight (no JPEG quality advertised); the zlib level the app uses.
            list.push_pseudo(&TightCompressionLevel::new(2));
        }
        let target = (host.as_str(), port, security.as_str(), password.as_str());
        let (full, w, h) = run_phase(target, &list, false, secs).await;
        report("vnc_decode", &full.line(&server, name, "full", w, h));
        let (incremental, w, h) = run_phase(target, &list, true, secs).await;
        report(
            "vnc_decode",
            &incremental.line(&server, name, "incremental", w, h),
        );
    }
}
