//! Performance review harness for the terminal engine (11-2): VT parser throughput, highlight
//! overhead and scrollback memory per session. Ignored by default; run in release mode with
//! `scripts/perf-review/run-term.{sh,ps1}` (thresholds T1-T3, T4b in
//! `temp/performance-review/report.md`).
//!
//! Each test prints `PERF ...` lines (see `perf_support.rs`) and asserts nothing about the
//! numbers: the review compares them with the thresholds fixed before the run.

#[path = "../../../scripts/perf-review/rust/perf_support.rs"]
mod perf_support;

use std::fmt::Write as _;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use perf_support::{ProcStats, report};
use transitus_term::gate::DenyAll;
use transitus_term::grid::Grid;
use transitus_term::highlight::{
    CompiledProfile, FrameBudget, HighlightEngine, HighlightProfile, HighlightRule, Overlay,
    ProfileSelection,
};
use transitus_term::parser::TermParser;
use transitus_term::reply::NullReply;
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};

const STREAM_BYTES: usize = 64 << 20;
const RUNS: usize = 3;

fn new_parser(rows: usize, cols: usize) -> TermParser {
    TermParser::new(
        Grid::new(rows, cols),
        Scrollback::new(ScrollbackConfig::default()),
        Box::new(DenyAll),
        Box::new(NullReply),
    )
}

fn feed_all(parser: &mut TermParser, data: &[u8]) {
    let mut rest = data;
    while !rest.is_empty() {
        rest = &rest[parser.feed(rest)..];
    }
}

/// Log lines, SGR, cursor addressing, OSC titles, tabs, line drawing, CJK/emoji and long lines.
fn mixed_line(i: usize, out: &mut String) {
    let n = i as u32;
    let _ = match i % 8 {
        0 => write!(
            out,
            "{i:08} INFO  request handled path=/api/v1/items/{} status=200 bytes={} ms={}\r\n",
            i % 977,
            i % 65_536,
            i % 311
        ),
        1 => write!(
            out,
            "\x1b[1;31mERROR\x1b[0m {i:08} \x1b[33mtimeout\x1b[39m talking to \x1b[4m10.0.{}.{}\x1b[24m\r\n",
            i % 250,
            (i / 7) % 250
        ),
        2 => write!(
            out,
            "\x1b[38;5;{}mindexed\x1b[0m \x1b[38;2;{};{};{}mtruecolor\x1b[0m\r\n",
            n % 256,
            n % 256,
            (n / 5) % 256,
            (n / 11) % 256
        ),
        3 => write!(
            out,
            "\x1b[{};{}Hcursor jump {i}\x1b[K\x1b[2Kredraw\r\n",
            1 + i % 24,
            1 + (i * 7) % 80
        ),
        4 => write!(
            out,
            "\x1b]0;user@host{}: ~/src\x07-rw-r--r--  1 user user {:>8} Sep 28 12:{:02} file_{i}.rs\r\n",
            i % 8,
            i % 1_000_000,
            i % 60
        ),
        5 => write!(
            out,
            "\u{4e2d}\u{6587}\u{5b57}\u{7b26} \u{65e5}\u{672c}\u{8a9e} \u{1f600} {i}\r\n"
        ),
        6 => write!(out, "name\tvalue\tunit\t{i}\t{}\r\n", i % 99),
        _ => write!(
            out,
            "{i} {}\r\n",
            "the quick brown fox jumps over the lazy dog ".repeat(4)
        ),
    };
}

fn plain_line(i: usize, out: &mut String) {
    let _ = write!(
        out,
        "{i:08} the quick brown fox jumps over the lazy dog {} 0123456789\r\n",
        i % 9973
    );
}

/// About `STREAM_BYTES` of lines built by `line`.
fn stream(line: fn(usize, &mut String)) -> Vec<u8> {
    let mut data = String::with_capacity(STREAM_BYTES + 512);
    let mut i = 0;
    while data.len() < STREAM_BYTES {
        line(i, &mut data);
        i += 1;
    }
    data.into_bytes()
}

#[test]
#[ignore = "performance review, run in release via scripts/perf-review"]
fn perf_vt_parser_throughput() {
    for (name, line) in [
        ("mixed", mixed_line as fn(usize, &mut String)),
        ("plain_ascii", plain_line),
    ] {
        let data = stream(line);
        let mut rates = Vec::new();
        for _ in 0..RUNS {
            let mut parser = new_parser(24, 80);
            let start = Instant::now();
            feed_all(&mut parser, black_box(&data));
            let secs = start.elapsed().as_secs_f64();
            black_box(&parser);
            rates.push(data.len() as f64 / secs / 1e6);
        }
        rates.sort_by(f64::total_cmp);
        report(
            &format!("vt_parser_{name}"),
            &format!(
                "bytes={} runs={RUNS} mb_s_min={:.1} mb_s_median={:.1} mb_s_max={:.1}",
                data.len(),
                rates[0],
                rates[RUNS / 2],
                rates[RUNS - 1]
            ),
        );
    }
}

/// Deterministic network device output, CR LF terminated.
fn network_corpus(lines: usize) -> Vec<String> {
    (0..lines)
        .map(|i| match i % 8 {
            0 => format!("GigabitEthernet0/{} is up, line protocol is up", i % 48),
            1 => format!(
                "Vlan{} is administratively down, line protocol is down",
                i % 400
            ),
            2 => format!(
                "Internet  10.{}.{}.{}  {}  aabb.cc{:02x}.{:04x}  ARPA  Vlan{}",
                i % 250,
                (i / 7) % 250,
                (i / 11) % 250,
                i % 60,
                i % 256,
                i % 65536,
                i % 400
            ),
            3 => format!(
                "%LINK-3-UPDOWN: Interface Gi0/{}, changed state to down (TAG{})",
                i % 48,
                i % 90
            ),
            4 => format!(
                "fe80::{:x}:{:x} via 2001:db8::{:x} metric {}",
                i % 999,
                i % 77,
                i,
                i % 200
            ),
            5 => "Building configuration... please wait while the running config is assembled"
                .to_owned(),
            6 => format!(
                "Warning: input error rate on Gi0/{} exceeds threshold, CRC {}",
                i % 48,
                i
            ),
            _ => format!(
                "    Last input {}:{:02}:{:02}, output never, output hang never, queue {}/75",
                i % 24,
                i % 60,
                (i / 3) % 60,
                i % 75
            ),
        })
        .collect()
}

fn profile_with_rules(count: usize) -> Arc<CompiledProfile> {
    let mut profile = HighlightProfile::network_gear();
    let mut n = 0;
    while profile.rules.len() < count {
        let pattern = match n % 3 {
            0 => format!(r"\bSW{n}-[A-Z]{{2,4}}-\d+\b"),
            1 => format!(r"(?i)\btag{n}(?:alpha|beta|gamma)\b"),
            _ => format!(r"%SYS{n}-\d-[A-Z_]+"),
        };
        profile.rules.push(HighlightRule {
            name: format!("generated-{n}"),
            pattern,
            priority: 10,
            overlay: Overlay::default(),
        });
        n += 1;
    }
    profile.rules.truncate(count);
    Arc::new(profile.compile().expect("profile compiles"))
}

/// Parses `chunks` (about one frame of output each) with or without a highlight pass per chunk.
fn run_chunks(chunks: &[Vec<u8>], profile: Option<&Arc<CompiledProfile>>) -> f64 {
    let mut parser = new_parser(24, 120);
    let mut engine = HighlightEngine::new(ProfileSelection::new(profile.cloned()));
    let budget = FrameBudget::unlimited();
    let start = Instant::now();
    for chunk in chunks {
        feed_all(&mut parser, chunk);
        if profile.is_some() {
            engine.apply_committed(parser.scrollback(), &budget);
        }
    }
    let secs = start.elapsed().as_secs_f64();
    black_box((&parser, engine.stats()));
    secs
}

#[test]
#[ignore = "performance review, run in release via scripts/perf-review"]
fn perf_highlight_overhead() {
    const LINES: usize = 200_000;
    const FRAME_LINES: usize = 24;
    let corpus = network_corpus(LINES);
    let chunks: Vec<Vec<u8>> = corpus
        .chunks(FRAME_LINES)
        .map(|lines| {
            let mut bytes = Vec::new();
            for line in lines {
                bytes.extend_from_slice(line.as_bytes());
                bytes.extend_from_slice(b"\r\n");
            }
            bytes
        })
        .collect();
    let total: usize = chunks.iter().map(Vec::len).sum();
    let bundled = profile_with_rules(HighlightProfile::network_gear().rules.len());
    let hundred = profile_with_rules(100);
    let bundled_rules = bundled.rule_count();

    let median = |profile: Option<&Arc<CompiledProfile>>| {
        let mut runs: Vec<f64> = (0..RUNS).map(|_| run_chunks(&chunks, profile)).collect();
        runs.sort_by(f64::total_cmp);
        runs[RUNS / 2]
    };
    // Interleave so thermal or scheduling drift hits every variant alike.
    let base = median(None);
    let with_bundled = median(Some(&bundled));
    let with_hundred = median(Some(&hundred));
    let base_again = median(None);
    let base = base.min(base_again);
    report(
        "highlight_overhead",
        &format!(
            "lines={LINES} bytes={total} base_s={base:.3} bundled_rules={bundled_rules} bundled_s={with_bundled:.3} bundled_extra_s={:.3} bundled_overhead_pct={:.1} hundred_rules_s={with_hundred:.3} hundred_extra_s={:.3} hundred_overhead_pct={:.1}",
            with_bundled - base,
            (with_bundled / base - 1.0) * 100.0,
            with_hundred - base,
            (with_hundred / base - 1.0) * 100.0,
        ),
    );
}

/// One typical log line of 8..127 characters.
fn typical_line(i: usize) -> String {
    let len = 8 + (i.wrapping_mul(2_654_435_761) >> 7) % 120;
    let words = [
        "GigabitEthernet0/1",
        "is",
        "up,",
        "line",
        "protocol",
        "input",
        "errors",
        "CRC",
        "10.20.30.40",
        "packets",
        "queue",
        "drops",
    ];
    let mut out = String::new();
    let mut k = i;
    while out.len() < len {
        k = k
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(words[(k >> 33) % words.len()]);
    }
    out.truncate(len);
    out
}

#[test]
#[ignore = "performance review, run in release via scripts/perf-review"]
fn perf_scrollback_memory_per_session() {
    const SESSIONS: usize = 20;
    const LINES: usize = 10_000;
    let lines: Vec<String> = (0..LINES + 2_000).map(typical_line).collect();
    let before = perf_support::settle(std::time::Duration::from_millis(200));
    let mut parsers: Vec<TermParser> = (0..SESSIONS).map(|_| new_parser(24, 80)).collect();
    let empty = perf_support::settle(std::time::Duration::from_millis(200));
    for parser in &mut parsers {
        // 12 000 lines: the 10 000-line default limit is reached and eviction is in steady state.
        for line in &lines {
            feed_all(parser, line.as_bytes());
            feed_all(parser, b"\r\n");
        }
    }
    let full = perf_support::settle(std::time::Duration::from_millis(200));
    let stored: usize = parsers.iter().map(|p| p.scrollback().len()).sum();
    black_box(&parsers);
    report(
        "scrollback_memory_per_session",
        &format!(
            "sessions={SESSIONS} lines_fed={} rows_stored_total={stored} empty_kib_per_session={:.1} full_mib_per_session={:.2}",
            lines.len(),
            empty.private_delta(&before) as f64 / SESSIONS as f64 / 1024.0,
            full.private_delta(&before) as f64 / SESSIONS as f64 / (1024.0 * 1024.0),
        ),
    );
    let _ = ProcStats::now();
}
