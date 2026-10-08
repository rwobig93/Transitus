//! Highlight overhead against raw terminal throughput.
//!
//! The VT parser (3-2) is not part of this bench: the "raw" baseline is the
//! 3-1 grid path only (`Grid::write` printing plus CR/LF committing rows to
//! scrollback), fed the same corpus. Overhead is the extra time the
//! highlight engine needs on top of that baseline, compared as
//! `grid_plus_highlight` vs `grid_only` at 100 active rules (the 7 bundled
//! network gear rules plus 93 generated ones). Each row is highlighted once,
//! when it commits to scrollback. Target (3-4): under 20%.
//!
//! The ratio is only meaningful against a slow baseline. Since the VT parser
//! work (12-20) the real parse+print path costs about 0.2 s for the 12 MB
//! corpus of the 11-2 performance review (temp/performance-review/report.md), so the same
//! highlight work reads as +150% to +230% there; 20% of that base (about
//! 0.04 s, 300 MB/s of multi-rule regex matching) is not reachable by any
//! regex engine that scans each line, so 12-21 tracks the absolute cost
//! instead. Measured on the Windows dev host (release, minimum of 7 runs,
//! 200 000 network gear lines, `HighlightEngine::apply_committed` only):
//! 0.35 s (7 rules) / 0.40 s (100 rules) before 12-21, 0.23 s / 0.25 s after
//! (ASCII rows scanned without a byte-to-column table, no literal prefilter
//! on per-rule searches, early exit of the pattern-set walk). Lines without
//! any match cost 0.155 s / 0.200 s before and 0.085 s after.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use transitus_term::grid::Grid;
use transitus_term::highlight::{
    CompiledProfile, FrameBudget, HighlightEngine, HighlightProfile, HighlightRule, Overlay,
    ProfileSelection,
};
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};

const ROWS: usize = 24;
const COLS: usize = 120;
const LINES: usize = 8_000;
const RULES: usize = 100;
/// Lines fed between highlight passes (roughly one frame of output).
const FRAME_LINES: usize = 24;

/// Deterministic mix of network device output; most lines match a few of the
/// bundled rules and none of the generated ones except the injected tags.
fn corpus() -> Vec<String> {
    (0..LINES)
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
    Arc::new(profile.compile().expect("bench profile compiles"))
}

fn new_term() -> (Grid, Scrollback) {
    let sb = Scrollback::new(ScrollbackConfig {
        max_lines: 1_000,
        max_bytes: usize::MAX,
    });
    (Grid::new(ROWS, COLS), sb)
}

fn print_line(grid: &mut Grid, sb: &mut Scrollback, line: &str) {
    let mut rest = line;
    while !rest.is_empty() {
        let n = grid.write(sb, rest);
        rest = &rest[n..];
    }
    grid.carriage_return();
    grid.linefeed(sb);
}

fn grid_only(lines: &[String]) {
    let (mut grid, mut sb) = new_term();
    for line in lines {
        print_line(&mut grid, &mut sb, line);
    }
    black_box((&grid, &sb));
}

fn grid_plus_highlight(lines: &[String], profile: &Arc<CompiledProfile>) {
    let (mut grid, mut sb) = new_term();
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(profile.clone())));
    let budget = FrameBudget::unlimited();
    for frame in lines.chunks(FRAME_LINES) {
        for line in frame {
            print_line(&mut grid, &mut sb, line);
        }
        engine.apply_committed(&sb, &budget);
    }
    black_box((&grid, &sb, engine.stats()));
}

fn highlight_throughput(c: &mut Criterion) {
    let lines = corpus();
    let bytes: usize = lines.iter().map(String::len).sum();
    let profile = profile_with_rules(RULES);
    assert_eq!(profile.rule_count(), RULES);

    let mut group = c.benchmark_group("highlight_throughput");
    group.throughput(Throughput::Bytes(bytes as u64));
    group.bench_function("grid_only", |b| b.iter(|| grid_only(&lines)));
    group.bench_function("grid_plus_highlight_100_rules", |b| {
        b.iter(|| grid_plus_highlight(&lines, &profile))
    });
    group.finish();
}

criterion_group!(benches, highlight_throughput);
criterion_main!(benches);
