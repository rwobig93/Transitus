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
//!
//! Idle windows are event driven, like the GUI: it never polls the pump receivers (each is an
//! iced task woken by a message), and a harness loop calling `Harness::pump` every 20 ms cost
//! about 6 % of a core on Linux by itself (12-25, `perf_idle_cpu_breakdown`).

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

    // Idle for five seconds with every session open. The GUI never polls the pump receivers
    // (each one is an iced task that wakes on a message), so the window is event driven: a
    // polling loop here measured the loop itself (about 6 % of a core at 20 ms on Linux, with
    // no session open at all, see `perf_idle_cpu_breakdown`). Any pump event during the window
    // would mean an idle session is not idle, so it fails the run.
    let idle = IdleRun {
        transport: IdleTransport::Ssh,
        driver: IdleDriver::EventDriven,
        sessions: SESSIONS,
        window: Duration::from_secs(5),
    }
    .measure(&mut h)
    .await;
    let idle_cpu_pct = idle.cpu_pct_of_core;
    let idle_events = idle.pump_events;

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
            "sessions={SESSIONS} not_connected={not_connected} connect_all_s={connect_secs:.2} idle_private_mib_delta={:.1} idle_private_kib_per_session={:.0} idle_driver=event_driven idle_cpu_pct_of_core={idle_cpu_pct:.2} idle_pump_events={idle_events} load_rounds={ROUNDS} payload_bytes={PAYLOAD} echo_{} load_wall_s={load_wall:.2} load_cpu_s={load_cpu:.2} load_echoed_mib={echoed_mib:.2} private_mib_after_load_delta={:.1}",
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
    assert_eq!(idle_events, 0, "idle sessions produce no pump events");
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

/// How the idle window of [`IdleRun`] keeps the harness alive.
#[derive(Clone, Copy)]
enum IdleDriver {
    /// `Harness::pump` every `n` ms, what `idle_pump` does (the polling loop of the 11-2 run).
    Poll(u64),
    /// Nothing but a sleep: the app consumes pump events from iced tasks that wake on a
    /// message, it never polls, so this is what the GUI process does while sessions are idle.
    EventDriven,
}

impl IdleDriver {
    fn label(self) -> String {
        match self {
            Self::Poll(ms) => format!("poll{ms}ms"),
            Self::EventDriven => "event_driven".into(),
        }
    }
}

/// Which transport the idle sessions use.
#[derive(Clone, Copy)]
enum IdleTransport {
    Ssh,
    Telnet,
    /// No session at all: the harness and the in-process servers alone.
    None,
}

impl IdleTransport {
    fn label(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Telnet => "telnet",
            Self::None => "none",
        }
    }
}

/// One idle-CPU measurement of the 12-25 breakdown: `sessions` connected sessions, left alone
/// for `window` while `driver` keeps the harness alive. Nothing is written to any session, so
/// the shared `SshServer` fixture's stall after about 98 echoed writes per channel (unread
/// receivers) cannot be reached.
struct IdleRun {
    transport: IdleTransport,
    driver: IdleDriver,
    sessions: usize,
    window: Duration,
}

/// The result of an [`IdleRun`].
struct IdleReading {
    cpu_pct_of_core: f64,
    /// Pump events that arrived during the window (an idle session has none).
    pump_events: usize,
    /// Voluntary plus involuntary context switches per second, all threads (Linux only).
    context_switches_per_s: Option<f64>,
    /// CPU seconds per thread name over the window, busiest first (Linux only).
    threads: Vec<(String, f64)>,
}

impl IdleRun {
    async fn run(&self, ssh: &SshServer, telnet: &TelnetServer) -> IdleReading {
        let mut h = system_harness(Some(ssh), FakeBackend::new());
        let tabs: Vec<TabId> = (0..self.sessions)
            .map(|_| match self.transport {
                IdleTransport::Ssh => connect(&mut h, ssh_spec(ssh)),
                IdleTransport::Telnet => connect(&mut h, telnet_spec(telnet)),
                IdleTransport::None => unreachable!("no sessions are opened"),
            })
            .collect();
        drive(&mut h, |h| {
            tabs.iter()
                .all(|t| h.sessions.state(*t).is_some_and(is_connected))
        })
        .await;
        if matches!(self.transport, IdleTransport::Ssh) {
            for tab in &tabs {
                wait_for_screen(&mut h, *tab, "welcome").await;
            }
        }
        let reading = self.measure(&mut h).await;
        for tab in &tabs {
            close_tab(&mut h, *tab);
        }
        wait_until(|| h.windows.live_tracker().live() == 0).await;
        reading
    }

    /// The idle window with no session: harness and servers only.
    async fn run_without_sessions(&self) -> IdleReading {
        let mut h = system_harness(None, FakeBackend::new());
        self.measure(&mut h).await
    }

    async fn measure(&self, h: &mut Harness) -> IdleReading {
        // Let connection set-up tasks (key exchange tails, window adjusts) finish first.
        settle(Duration::from_millis(500));
        h.pump();
        let before = ThreadClock::now();
        let clock = Instant::now();
        let start = ProcStats::now();
        let mut pump_events = 0;
        match self.driver {
            IdleDriver::Poll(ms) => {
                let end = Instant::now() + self.window;
                while Instant::now() < end {
                    pump_events += h.pump();
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
            }
            IdleDriver::EventDriven => tokio::time::sleep(self.window).await,
        }
        let end = ProcStats::now();
        let elapsed = clock.elapsed().as_secs_f64();
        let after = ThreadClock::now();
        // Whatever the window queued for the UI (nothing, for an idle session).
        pump_events += h.pump();
        IdleReading {
            cpu_pct_of_core: (end.cpu - start.cpu).as_secs_f64() / elapsed * 100.0,
            pump_events,
            context_switches_per_s: after.context_switches_since(&before, elapsed),
            threads: after.cpu_since(&before),
        }
    }

    fn report(&self, run: usize, reading: &IdleReading) {
        let threads = reading
            .threads
            .iter()
            .take(6)
            .map(|(name, secs)| format!("{name}:{secs:.2}"))
            .collect::<Vec<_>>()
            .join(",");
        report(
            "idle_cpu",
            &format!(
                "transport={} driver={} sessions={} run={run} window_s={:.0} cpu_pct_of_core={:.2} pump_events={} context_switches_per_s={} threads_cpu_s=[{threads}]",
                self.transport.label(),
                self.driver.label(),
                self.sessions,
                self.window.as_secs_f64(),
                reading.cpu_pct_of_core,
                reading.pump_events,
                reading
                    .context_switches_per_s
                    .map_or("n/a".into(), |v| format!("{v:.0}")),
            ),
        );
    }
}

/// Per-thread CPU time and context switches from `/proc/self/task` (Linux); empty elsewhere.
struct ThreadClock {
    /// `(name, cpu seconds, context switches)` per thread id.
    threads: std::collections::HashMap<String, (String, f64, u64)>,
}

impl ThreadClock {
    fn now() -> Self {
        let mut threads = std::collections::HashMap::new();
        if let Ok(dir) = std::fs::read_dir("/proc/self/task") {
            for entry in dir.flatten() {
                let path = entry.path();
                let (Ok(stat), Ok(status)) = (
                    std::fs::read_to_string(path.join("stat")),
                    std::fs::read_to_string(path.join("status")),
                ) else {
                    continue;
                };
                let name = stat
                    .split_once('(')
                    .and_then(|(_, rest)| rest.rsplit_once(')'))
                    .map(|(name, _)| name.to_owned())
                    .unwrap_or_default();
                let after = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
                let fields: Vec<&str> = after.split_whitespace().collect();
                let ticks: u64 = [11, 12]
                    .iter()
                    .filter_map(|&i| fields.get(i).and_then(|f| f.parse::<u64>().ok()))
                    .sum();
                let switches: u64 = status
                    .lines()
                    .filter(|l| l.contains("ctxt_switches:"))
                    .filter_map(|l| l.split(':').nth(1)?.trim().parse::<u64>().ok())
                    .sum();
                let id = entry.file_name().to_string_lossy().into_owned();
                threads.insert(id, (name, ticks as f64 / 100.0, switches));
            }
        }
        Self { threads }
    }

    fn context_switches_since(&self, earlier: &Self, elapsed: f64) -> Option<f64> {
        if self.threads.is_empty() {
            return None;
        }
        let total: u64 = self
            .threads
            .iter()
            .map(|(id, (_, _, now))| now.saturating_sub(earlier.threads.get(id).map_or(0, |t| t.2)))
            .sum();
        Some(total as f64 / elapsed)
    }

    /// CPU seconds per thread name, busiest first.
    fn cpu_since(&self, earlier: &Self) -> Vec<(String, f64)> {
        let mut by_name: std::collections::BTreeMap<String, f64> = Default::default();
        for (id, (name, now, _)) in &self.threads {
            let delta = now - earlier.threads.get(id).map_or(0.0, |t| t.1);
            *by_name.entry(name.clone()).or_default() += delta;
        }
        let mut rows: Vec<(String, f64)> = by_name.into_iter().collect();
        rows.sort_by(|a, b| b.1.total_cmp(&a.1));
        rows
    }
}

/// 12-25: where the idle CPU of 50 connected sessions goes. Variants separate the polling
/// harness (a loop the GUI does not have), the in-process server and SSH crypto/keepalive
/// from the client's own cost. Three repetitions of each, all reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "performance review, run in release via scripts/perf-review"]
async fn perf_idle_cpu_breakdown() {
    const SESSIONS: usize = 50;
    const REPEATS: usize = 3;
    let ssh = SshServer::start().await;
    let telnet = TelnetServer::start().await;
    let window = Duration::from_secs(5);
    let variants = [
        (IdleTransport::Ssh, IdleDriver::Poll(20)),
        (IdleTransport::Ssh, IdleDriver::Poll(200)),
        (IdleTransport::Ssh, IdleDriver::EventDriven),
        (IdleTransport::Telnet, IdleDriver::Poll(20)),
        (IdleTransport::Telnet, IdleDriver::EventDriven),
        (IdleTransport::None, IdleDriver::Poll(20)),
        (IdleTransport::None, IdleDriver::EventDriven),
    ];
    for (transport, driver) in variants {
        for run in 1..=REPEATS {
            let idle = IdleRun {
                transport,
                driver,
                sessions: if matches!(transport, IdleTransport::None) {
                    0
                } else {
                    SESSIONS
                },
                window,
            };
            let reading = match transport {
                IdleTransport::None => idle.run_without_sessions().await,
                _ => idle.run(&ssh, &telnet).await,
            };
            idle.report(run, &reading);
            assert_eq!(
                reading.pump_events, 0,
                "idle sessions produce no pump events"
            );
        }
    }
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
