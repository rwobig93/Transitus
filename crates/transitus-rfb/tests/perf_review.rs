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
//! `perf_hextile_decode_synthetic`, `perf_zrle_decode_synthetic` and
//! `perf_tight_decode_synthetic` need no server: they time the decoders alone on generated
//! payloads, a stable number for comparing decoder changes (run with `--ignored --nocapture
//! synthetic` in release mode).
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
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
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

/// The connection as the decoders see it. The application reads the RFB stream through a
/// `BufReader` (`session.rs`), so that is the default; `TRANSITUS_PERF_UNBUFFERED=1` reads
/// the socket directly (one `recv` per small read), which is how 11-2 first measured.
enum Wire {
    Plain(Counted),
    Buffered(BufReader<Counted>),
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_read(cx, buf),
            Self::Buffered(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_write(cx, buf),
            Self::Buffered(inner) => Pin::new(inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_flush(cx),
            Self::Buffered(inner) => Pin::new(inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(inner) => Pin::new(inner).poll_shutdown(cx),
            Self::Buffered(inner) => Pin::new(inner).poll_shutdown(cx),
        }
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
) -> (RfbClient<Wire>, transitus_rfb::init::ServerInit) {
    let stream = TcpStream::connect((host, port)).await.expect("tcp connect");
    stream.set_nodelay(true).ok();
    let counted = Counted {
        inner: stream,
        read: wire,
    };
    let wire = if var("TRANSITUS_PERF_UNBUFFERED").as_deref() == Some("1") {
        Wire::Plain(counted)
    } else {
        Wire::Buffered(BufReader::new(counted))
    };
    let mut client = RfbClient::new(wire).with_decoder_registry(DecoderRegistry::with_extended());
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
    client: &mut RfbClient<Wire>,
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
    // `TRANSITUS_PERF_ENCODINGS=hextile` (comma separated) limits the run to those encodings.
    let only = var("TRANSITUS_PERF_ENCODINGS");
    for (name, id) in encodings {
        if only
            .as_deref()
            .is_some_and(|list| !list.split(',').any(|item| item.trim() == name))
        {
            continue;
        }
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

/// Builds a deterministic Hextile payload of `width` x `height` (32-bit pixels) mixing solid,
/// foreground-subrect, coloured-subrect and raw tiles in roughly the proportions a desktop
/// with text and a few images produces.
fn synthetic_hextile(width: usize, height: usize) -> Vec<u8> {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as u32
    };
    let pixel = |value: u32| value.to_le_bytes();
    let mut out = Vec::new();
    let mut have_colours = false;
    for tile_y in (0..height).step_by(16) {
        let tile_h = 16.min(height - tile_y);
        for tile_x in (0..width).step_by(16) {
            let tile_w = 16.min(width - tile_x);
            match next() % 10 {
                0..=3 => {
                    // Solid: later tiles may reuse the persisted background.
                    if have_colours && next() % 2 == 0 {
                        out.push(0);
                    } else {
                        out.push(2);
                        out.extend_from_slice(&pixel(next()));
                    }
                }
                4..=6 => {
                    out.push(2 | 4 | 8);
                    out.extend_from_slice(&pixel(next()));
                    out.extend_from_slice(&pixel(next()));
                    let count = 6 + (next() % 8) as usize;
                    out.push(count as u8);
                    for _ in 0..count {
                        let (x, y) = (next() as usize % tile_w, next() as usize % tile_h);
                        let w = 1 + next() as usize % 3.min(tile_w - x);
                        let h = 1 + next() as usize % 8.min(tile_h - y);
                        out.push(((x << 4) | y) as u8);
                        out.push((((w - 1) << 4) | (h - 1)) as u8);
                    }
                }
                7..=8 => {
                    out.push(2 | 8 | 16);
                    out.extend_from_slice(&pixel(next()));
                    let count = 10 + (next() % 10) as usize;
                    out.push(count as u8);
                    for _ in 0..count {
                        out.extend_from_slice(&pixel(next()));
                        let (x, y) = (next() as usize % tile_w, next() as usize % tile_h);
                        let h = 1 + next() as usize % 3.min(tile_h - y);
                        out.push(((x << 4) | y) as u8);
                        out.push((h - 1) as u8);
                    }
                }
                _ => {
                    out.push(1);
                    for _ in 0..tile_w * tile_h {
                        out.extend_from_slice(&pixel(next()));
                    }
                }
            }
            have_colours = true;
        }
    }
    out
}

/// Pure decode cost of a synthetic 1280x800 Hextile frame (no socket, no server): a stable
/// number to compare decoder changes with.
#[test]
#[ignore = "performance review; run in release mode with --nocapture"]
fn perf_hextile_decode_synthetic() {
    use transitus_rfb::decoders::HextileDecoder;
    use transitus_rfb::pixel_format::PixelFormat;

    let (width, height) = (1280usize, 800usize);
    let payload = synthetic_hextile(width, height);
    let format = PixelFormat::rgb_888();
    let frames = 40u32;
    let decode = || {
        HextileDecoder::decode_bytes(&payload, width as u16, height as u16, &format)
            .expect("synthetic payload decodes")
    };
    decode();
    let start = Instant::now();
    let mut checksum = 0u64;
    for _ in 0..frames {
        let frame = decode();
        checksum = checksum.wrapping_add(frame.iter().step_by(4099).map(|b| u64::from(*b)).sum());
    }
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    let mpx = width as f64 * height as f64 / 1e6;
    report(
        "hextile_decode_synthetic",
        &format!(
            "size={width}x{height} payload_bytes={} frames={frames} ms_per_frame={:.2} ms_per_mpx={:.2} checksum={checksum}",
            payload.len(),
            ms / f64::from(frames),
            ms / f64::from(frames) / mpx
        ),
    );
}

/// Deterministic xorshift for the synthetic payloads.
struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 33) as u32
    }

    fn below(&mut self, bound: usize) -> usize {
        self.next() as usize % bound
    }
}

/// Sync-flushes `data` through `compressor` (one connection-long zlib stream segment).
fn deflate_segment(compressor: &mut flate2::Compress, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    compressor
        .compress_vec(data, &mut out, flate2::FlushCompress::Sync)
        .expect("compress");
    out
}

fn compact_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x4000 {
        vec![(len & 0x7F) as u8 | 0x80, (len >> 7) as u8]
    } else {
        vec![
            (len & 0x7F) as u8 | 0x80,
            ((len >> 7) & 0x7F) as u8 | 0x80,
            (len >> 14) as u8,
        ]
    }
}

/// Appends a ZRLE run length (the value minus one, in 255-steps).
fn push_run_length(out: &mut Vec<u8>, run: usize) {
    let mut extra = run - 1;
    while extra >= 255 {
        out.push(255);
        extra -= 255;
    }
    out.push(extra as u8);
}

/// Uncompressed ZRLE tile data (CPIXELs are 3 bytes for the default RGB888 format) for a
/// `width` x `height` frame, mixing solid, packed-palette, RLE, palette-RLE and raw tiles.
fn synthetic_zrle_tiles(width: usize, height: usize, rng: &mut Prng) -> Vec<u8> {
    let cpixel = |rng: &mut Prng, out: &mut Vec<u8>| {
        let value = rng.next();
        out.extend_from_slice(&value.to_le_bytes()[..3]);
    };
    let mut out = Vec::new();
    for tile_y in (0..height).step_by(64) {
        let tile_h = 64.min(height - tile_y);
        for tile_x in (0..width).step_by(64) {
            let tile_w = 64.min(width - tile_x);
            let pixels = tile_w * tile_h;
            match rng.below(20) {
                0..=4 => {
                    out.push(1);
                    cpixel(rng, &mut out);
                }
                5..=9 => {
                    let size = [2, 3, 4, 5, 8, 16][rng.below(6)];
                    out.push(size as u8);
                    for _ in 0..size {
                        cpixel(rng, &mut out);
                    }
                    let bits = match size {
                        2 => 1,
                        3..=4 => 2,
                        _ => 4,
                    };
                    for _ in 0..tile_h {
                        // Runs of equal indices, as text and gradients produce.
                        let mut index = rng.below(size);
                        let mut row = vec![0u8; (tile_w * bits).div_ceil(8)];
                        for column in 0..tile_w {
                            if rng.below(4) == 0 {
                                index = rng.below(size);
                            }
                            let bit = column * bits;
                            row[bit / 8] |= (index as u8) << (8 - bits - bit % 8);
                        }
                        out.extend_from_slice(&row);
                    }
                }
                10..=13 => {
                    out.push(0x80 | 6);
                    for _ in 0..6 {
                        cpixel(rng, &mut out);
                    }
                    let mut left = pixels;
                    while left > 0 {
                        let run = (1 + rng.below(40)).min(left);
                        left -= run;
                        let index = rng.below(6) as u8;
                        if run == 1 {
                            out.push(index);
                        } else {
                            out.push(0x80 | index);
                            push_run_length(&mut out, run);
                        }
                    }
                }
                14..=16 => {
                    out.push(0x80);
                    let mut left = pixels;
                    while left > 0 {
                        let run = (1 + rng.below(60)).min(left);
                        left -= run;
                        cpixel(rng, &mut out);
                        push_run_length(&mut out, run);
                    }
                }
                _ => {
                    out.push(0);
                    for _ in 0..pixels {
                        cpixel(rng, &mut out);
                    }
                }
            }
        }
    }
    out
}

/// Pure decode cost of synthetic 1280x800 ZRLE frames (no socket, no server).
#[test]
#[ignore = "performance review; run in release mode with --nocapture"]
fn perf_zrle_decode_synthetic() {
    use transitus_rfb::decoders::ZrleDecoder;
    use transitus_rfb::pixel_format::PixelFormat;

    let (width, height) = (1280usize, 800usize);
    let format = PixelFormat::rgb_888();
    let frames = 30usize;
    let mut rng = Prng(0x2545_F491_4F6C_DD1D);
    let mut compressor = flate2::Compress::new(flate2::Compression::new(6), true);
    let mut payloads = Vec::new();
    let mut inflated_bytes = 0usize;
    for _ in 0..frames {
        let tiles = synthetic_zrle_tiles(width, height, &mut rng);
        inflated_bytes += tiles.len();
        let compressed = deflate_segment(&mut compressor, &tiles);
        let mut payload = (compressed.len() as u32).to_be_bytes().to_vec();
        payload.extend_from_slice(&compressed);
        payloads.push(payload);
    }
    let mut decoder = ZrleDecoder::new();
    let start = Instant::now();
    let mut checksum = 0u64;
    for payload in &payloads {
        let frame = decoder
            .decode_bytes(payload, width as u16, height as u16, &format)
            .expect("synthetic payload decodes");
        checksum = checksum.wrapping_add(frame.iter().step_by(4099).map(|b| u64::from(*b)).sum());
    }
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    let mpx = width as f64 * height as f64 / 1e6;
    report(
        "zrle_decode_synthetic",
        &format!(
            "size={width}x{height} frames={frames} inflated_bytes_per_frame={} ms_per_frame={:.2} ms_per_mpx={:.2} checksum={checksum}",
            inflated_bytes / frames,
            ms / frames as f64,
            ms / frames as f64 / mpx
        ),
    );
}

/// One synthetic Tight rectangle.
struct TightRect {
    width: u16,
    height: u16,
    payload: Vec<u8>,
}

/// Builds `frames` frames of lossless Tight rectangles of one variant, spread over the four
/// zlib streams: `copy64` (64x64 copy-filter tiles, wayvnc's mix), `gradient64`,
/// `palette2_strip` and `palette8_strip` (full-width strips, TigerVNC's mix).
fn synthetic_tight_rects(name: &str, frames: usize, rng: &mut Prng) -> Vec<TightRect> {
    let mut compressors: Vec<flate2::Compress> = (0..4)
        .map(|_| flate2::Compress::new(flate2::Compression::new(2), true))
        .collect();
    let (rect_w, rect_h) = match name {
        "copy64" | "gradient64" => (64usize, 64usize),
        _ => (1280, 50),
    };
    let per_frame = 1280usize * 800 / (rect_w * rect_h);
    let mut rects = Vec::new();
    for index in 0..frames * per_frame {
        let stream = index % 4;
        let mut payload = vec![(stream as u8) << 4];
        let data: Vec<u8> = match name {
            "copy64" => {
                // Mostly flat colours with some noise, as a desktop compresses.
                let mut rgb = Vec::with_capacity(rect_w * rect_h * 3);
                let mut colour = [rng.next() as u8, rng.next() as u8, rng.next() as u8];
                for _ in 0..rect_w * rect_h {
                    if rng.below(8) == 0 {
                        colour = [rng.next() as u8, rng.next() as u8, rng.next() as u8];
                    }
                    rgb.extend_from_slice(&colour);
                }
                rgb
            }
            "gradient64" => {
                payload[0] |= 0x40;
                payload.push(2);
                (0..rect_w * rect_h * 3)
                    .map(|_| (rng.below(5) as u8).wrapping_sub(2))
                    .collect()
            }
            strip => {
                payload[0] |= 0x40;
                payload.push(1);
                let colours = if strip == "palette2_strip" { 2 } else { 8 };
                payload.push((colours - 1) as u8);
                for _ in 0..colours {
                    for _ in 0..3 {
                        payload.push(rng.next() as u8);
                    }
                }
                if colours == 2 {
                    (0..rect_w.div_ceil(8) * rect_h)
                        .map(|_| {
                            if rng.below(3) == 0 {
                                rng.next() as u8
                            } else {
                                0
                            }
                        })
                        .collect()
                } else {
                    let mut palette_index = 0u8;
                    (0..rect_w * rect_h)
                        .map(|_| {
                            if rng.below(6) == 0 {
                                palette_index = rng.below(colours) as u8;
                            }
                            palette_index
                        })
                        .collect()
                }
            }
        };
        let compressed = deflate_segment(&mut compressors[stream], &data);
        payload.extend(compact_length(compressed.len()));
        payload.extend_from_slice(&compressed);
        rects.push(TightRect {
            width: rect_w as u16,
            height: rect_h as u16,
            payload,
        });
    }
    rects
}

/// Pure decode cost of synthetic lossless Tight rectangles per variant, in ms per megapixel.
#[test]
#[ignore = "performance review; run in release mode with --nocapture"]
fn perf_tight_decode_synthetic() {
    use transitus_rfb::decoders::{TightDecoder, TightVariant};
    use transitus_rfb::pixel_format::PixelFormat;

    let format = PixelFormat::rgb_888();
    let mut rng = Prng(0x9E37_79B9_7F4A_7C15);
    for name in ["copy64", "palette2_strip", "palette8_strip", "gradient64"] {
        let rects = synthetic_tight_rects(name, 12, &mut rng);
        let pixels: usize = rects
            .iter()
            .map(|rect| usize::from(rect.width) * usize::from(rect.height))
            .sum();
        let mut decoder = TightDecoder::new(TightVariant::Tight);
        let start = Instant::now();
        let mut checksum = 0u64;
        for rect in &rects {
            let data = decoder
                .decode_bytes(&rect.payload, rect.width, rect.height, &format)
                .expect("synthetic payload decodes");
            checksum = checksum.wrapping_add(data.iter().step_by(37).map(|b| u64::from(*b)).sum());
        }
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        report(
            "tight_decode_synthetic",
            &format!(
                "variant={name} rects={} ms_per_mpx={:.2} checksum={checksum}",
                rects.len(),
                ms / (pixels as f64 / 1e6)
            ),
        );
    }
}
