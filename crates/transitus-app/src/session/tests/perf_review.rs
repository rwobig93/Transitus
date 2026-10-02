//! Performance review harness for the session layer (11-2, thresholds T4-T7): input-to-grid
//! latency, memory per session, 50 concurrent SSH sessions, and the 1000-tab open/close leak
//! run modeled on the Tabby leak. A child of the session tests so it reuses their private
//! helpers (`system_harness`, `connect`, `close_tab`, ...); everything is `#[ignore]`.
//!
//! Run in release with `scripts/perf-review/run-app.{sh,ps1}`. Each test prints `PERF ...`
//! lines (see `scripts/perf-review/rust/perf_support.rs`) and asserts only hard failures
//! (a session that never connects, a counter that does not return to zero); the numbers are
//! compared with the thresholds fixed in `temp/performance-review/report.md`.
//!
//! The SSH and Telnet servers run in this process, so memory and CPU figures include their
//! server side: they are an upper bound for the client.

#[path = "../../../../../scripts/perf-review/rust/perf_support.rs"]
mod perf_support;

use std::time::{Duration, Instant};

use perf_support::{ProcStats, Samples, report, settle};

use super::*;

const MIB: f64 = 1024.0 * 1024.0;

fn mib(bytes: i64) -> f64 {
    bytes as f64 / MIB
}

/// Pumps the harness and yields until `done`, with a generous bound.
async fn drive(h: &mut Harness, mut done: impl FnMut(&mut Harness) -> bool) {
    bounded(async {
        loop {
            h.pump();
            if done(h) {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await;
}

/// Pumps for `pause` (what a running GUI would do while idle).
async fn idle_pump(h: &mut Harness, pause: Duration) {
    let end = Instant::now() + pause;
    while Instant::now() < end {
        h.pump();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Types `rounds` short lines into `tab` one at a time, each on a row of its own so a wrapped
/// line cannot split the token on the screen, and times how long the echo takes to show in the
/// terminal grid (send to visible, polled in a yield loop: the figure includes the pump, the
/// parser and the screen read).
async fn echo_rounds(h: &mut Harness, tab: TabId, rounds: usize, samples: &mut Samples) {
    for i in 0..rounds {
        let token = format!("<{i:04}>");
        let typed = format!("{token}\r\n");
        let start = Instant::now();
        assert!(h.sessions.send(tab, typed.as_bytes()));
        drive(h, |h| screen(h, tab).contains(&token)).await;
        samples.push(start.elapsed());
    }
}

/// Telnet loopback: the transport without SSH crypto, the floor for the session layer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance review, run in release via scripts/perf-review"]
async fn perf_telnet_input_to_grid_latency() {
    let telnet = TelnetServer::start().await;
    let mut h = system_harness(None, FakeBackend::new());
    let tab = connect(&mut h, telnet_spec(&telnet));
    states_until(&mut h, tab, is_connected).await;
    let mut samples = Samples::new();
    echo_rounds(&mut h, tab, 2_000, &mut samples).await;
    report("telnet_input_to_grid", &samples.summary());
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

/// SSH loopback. The shared `SshServer` fixture keeps every session channel's receiver
/// unread, and russh's bounded per-channel queue (100 messages) then stalls the server after
/// about 98 echoed writes (verified: the stall is the same for 8-byte and 2000-byte writes
/// and moves with the write count). Each session therefore takes 80 rounds and a fresh one
/// is opened for the next batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance review, run in release via scripts/perf-review"]
async fn perf_ssh_input_to_grid_latency() {
    const BATCHES: usize = 25;
    const ROUNDS: usize = 80;
    let ssh = SshServer::start().await;
    let mut h = system_harness(Some(&ssh), FakeBackend::new());
    let mut samples = Samples::new();
    for _ in 0..BATCHES {
        let tab = connect(&mut h, ssh_spec(&ssh));
        states_until(&mut h, tab, is_connected).await;
        wait_for_screen(&mut h, tab, "welcome").await;
        echo_rounds(&mut h, tab, ROUNDS, &mut samples).await;
        close_tab(&mut h, tab);
        wait_until(|| h.windows.live_tracker().live() == 0).await;
    }
    report(
        "ssh_input_to_grid",
        &format!(
            "sessions={BATCHES} rounds_per_session={ROUNDS} {}",
            samples.summary()
        ),
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance review, run in release via scripts/perf-review"]
async fn perf_fifty_concurrent_ssh_sessions() {
    const SESSIONS: usize = 50;
    const ROUNDS: usize = 40;
    const PAYLOAD: usize = 16_000;
    let ssh = SshServer::start().await;
    let mut h = system_harness(Some(&ssh), FakeBackend::new());
    let before = settle(Duration::from_millis(300));

    // Open all fifty at once.
    let opened = Instant::now();
    let tabs: Vec<TabId> = (0..SESSIONS)
        .map(|_| connect(&mut h, ssh_spec(&ssh)))
        .collect();
    drive(&mut h, |h| {
        tabs.iter()
            .all(|t| h.sessions.state(*t).is_some_and(is_connected))
    })
    .await;
    let connect_secs = opened.elapsed().as_secs_f64();
    for tab in &tabs {
        wait_for_screen(&mut h, *tab, "welcome").await;
    }
    let connected = settle(Duration::from_millis(500));
    let not_connected = tabs
        .iter()
        .filter(|t| !h.sessions.state(**t).is_some_and(is_connected))
        .count();

    // Idle for five seconds with every session open.
    let idle_start = ProcStats::now();
    let idle_clock = Instant::now();
    idle_pump(&mut h, Duration::from_secs(5)).await;
    let idle_end = ProcStats::now();
    let idle_cpu_pct =
        (idle_end.cpu - idle_start.cpu).as_secs_f64() / idle_clock.elapsed().as_secs_f64() * 100.0;

    // Load: every round sends a 16 KB payload ending in a marker to all tabs at once; a tab is
    // answered when the server's echo shows the marker on its screen.
    let mut samples = Samples::new();
    let load_start = ProcStats::now();
    let load_clock = Instant::now();
    for round in 0..ROUNDS {
        let marker = format!("<END-{round}>");
        let payload = format!("{}\r\n{marker}", "a".repeat(PAYLOAD));
        let sent = Instant::now();
        for tab in &tabs {
            while !h.sessions.send(*tab, payload.as_bytes()) {
                h.pump();
                tokio::task::yield_now().await;
            }
        }
        let mut pending: Vec<TabId> = tabs.clone();
        drive(&mut h, |h| {
            pending.retain(|tab| {
                if screen(h, *tab).contains(&marker) {
                    samples.push(sent.elapsed());
                    false
                } else {
                    true
                }
            });
            pending.is_empty()
        })
        .await;
    }
    let load_wall = load_clock.elapsed().as_secs_f64();
    let load_cpu = (ProcStats::now().cpu - load_start.cpu).as_secs_f64();
    let after_load = settle(Duration::from_millis(500));
    let echoed_mib = (SESSIONS * ROUNDS * (PAYLOAD + 10)) as f64 / MIB;

    report(
        "ssh_50_sessions",
        &format!(
            "sessions={SESSIONS} not_connected={not_connected} connect_all_s={connect_secs:.2} idle_private_mib_delta={:.1} idle_private_kib_per_session={:.0} idle_cpu_pct_of_core={idle_cpu_pct:.2} load_rounds={ROUNDS} payload_bytes={PAYLOAD} echo_{} load_wall_s={load_wall:.2} load_cpu_s={load_cpu:.2} load_echoed_mib={echoed_mib:.2} private_mib_after_load_delta={:.1}",
            mib(connected.private_delta(&before)),
            connected.private_delta(&before) as f64 / SESSIONS as f64 / 1024.0,
            samples.summary(),
            mib(after_load.private_delta(&before)),
        ),
    );

    for tab in &tabs {
        close_tab(&mut h, *tab);
    }
    wait_until(|| h.windows.live_tracker().live() == 0).await;
    assert_eq!(h.sessions.tabs().count(), 0);
    let closed = settle(Duration::from_secs(1));
    report(
        "ssh_50_sessions_closed",
        &format!(
            "private_mib_after_close_delta={:.1}",
            mib(closed.private_delta(&before))
        ),
    );
    assert_eq!(not_connected, 0, "every session reached Connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance review, run in release via scripts/perf-review"]
async fn perf_session_memory_with_full_scrollback() {
    const SESSIONS: usize = 20;
    const LINES: usize = 12_000;
    let telnet = TelnetServer::start().await;
    let mut h = system_harness(None, FakeBackend::new());
    let before = settle(Duration::from_millis(300));
    let tabs: Vec<TabId> = (0..SESSIONS)
        .map(|_| connect(&mut h, telnet_spec(&telnet)))
        .collect();
    drive(&mut h, |h| {
        tabs.iter()
            .all(|t| h.sessions.state(*t).is_some_and(is_connected))
    })
    .await;
    let idle = settle(Duration::from_millis(500));

    // The server echoes what it reads, so typed bytes become output: 12 000 typical log lines
    // per session, enough to reach the default 10 000-line scrollback limit.
    let lines: Vec<String> = (0..LINES)
        .map(|i| {
            format!(
                "{i:06} GigabitEthernet0/{} is up, line protocol is up, input errors {}, CRC {}\r\n",
                i % 48,
                i % 7,
                i % 13
            )
        })
        .collect();
    let blob: Vec<u8> = lines.concat().into_bytes();
    for tab in &tabs {
        for chunk in blob.chunks(1024) {
            while !h.sessions.send(*tab, chunk) {
                h.pump();
                tokio::task::yield_now().await;
            }
        }
    }
    let target = 10_000;
    drive(&mut h, |h| {
        tabs.iter().all(|t| {
            h.windows
                .terminal_mut(*t)
                .is_some_and(|term| term.parser().scrollback().len() >= target)
        })
    })
    .await;
    let full = settle(Duration::from_millis(500));
    let stored: usize = tabs
        .iter()
        .filter_map(|t| {
            h.windows
                .terminal_mut(*t)
                .map(|term| term.parser().scrollback().len())
        })
        .sum();
    report(
        "session_memory",
        &format!(
            "sessions={SESSIONS} transport=telnet idle_kib_per_session={:.0} full_scrollback_mib_per_session={:.2} full_minus_idle_mib_per_session={:.2} scrollback_rows_total={stored} note=server_in_process",
            idle.private_delta(&before) as f64 / SESSIONS as f64 / 1024.0,
            full.private_delta(&before) as f64 / SESSIONS as f64 / MIB,
            full.private_delta(&idle) as f64 / SESSIONS as f64 / MIB,
        ),
    );
    for tab in &tabs {
        close_tab(&mut h, *tab);
    }
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance review, run in release via scripts/perf-review"]
async fn perf_open_close_thousand_tabs() {
    const CYCLES: usize = 1_000;
    const WARMUP: usize = 10;
    let ssh = SshServer::start().await;
    let telnet = TelnetServer::start().await;
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let mut h = system_harness(Some(&ssh), ports);
    let runtime = tokio::runtime::Handle::current();

    let mut baseline = None;
    let mut at_half = None;
    let started = Instant::now();
    let mut trace = Vec::new();
    for round in 0..CYCLES {
        let spec = match round % 3 {
            0 => ssh_spec(&ssh),
            1 => telnet_spec(&telnet),
            _ => serial_spec(),
        };
        let tab = connect(&mut h, spec);
        states_until(&mut h, tab, is_connected).await;
        close_tab(&mut h, tab);
        wait_until(|| h.windows.live_tracker().live() == 0).await;
        if round + 1 == WARMUP {
            settle_tasks(&runtime).await;
            baseline = Some(settle(Duration::from_secs(1)));
        }
        if (round + 1) % 100 == 0 {
            let now = ProcStats::now();
            trace.push(format!("{}:{:.1}", round + 1, now.private_mib()));
        }
        if round + 1 == CYCLES / 2 {
            settle_tasks(&runtime).await;
            at_half = Some(settle(Duration::from_secs(1)));
        }
    }
    let loop_secs = started.elapsed().as_secs_f64();
    settle_tasks(&runtime).await;
    let end = settle(Duration::from_secs(2));
    let baseline = baseline.expect("baseline");
    let at_half = at_half.expect("half");
    let live = h.windows.live_tracker().live();
    let tabs = h.sessions.tabs().count();
    let alive_tasks = runtime.metrics().num_alive_tasks();
    let growth = end.private_delta(&baseline);
    report(
        "open_close_1000_tabs",
        &format!(
            "cycles={CYCLES} warmup={WARMUP} loop_s={loop_secs:.1} baseline_private_mib={:.2} half_private_mib={:.2} end_private_mib={:.2} growth_mib={:.2} growth_pct={:.2} growth_500_to_1000_mib={:.2} end_resident_mib={:.2} peak_resident_mib={:.2} live_tracker={live} tabs={tabs} alive_tasks={alive_tasks} private_mib_every_100_cycles=[{}]",
            baseline.private_mib(),
            at_half.private_mib(),
            end.private_mib(),
            mib(growth),
            growth as f64 / baseline.private_bytes as f64 * 100.0,
            mib(end.private_delta(&at_half)),
            end.resident_bytes as f64 / MIB,
            end.peak_resident_bytes as f64 / MIB,
            trace.join(" "),
        ),
    );
    assert_eq!(live, 0, "tracked tab/session/task objects returned to zero");
    assert_eq!(tabs, 0);
}

/// Gives finished connections a moment to wind down (server-side tasks included).
async fn settle_tasks(runtime: &tokio::runtime::Handle) {
    let mut last = usize::MAX;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = runtime.metrics().num_alive_tasks();
        if now == last {
            return;
        }
        last = now;
    }
}
