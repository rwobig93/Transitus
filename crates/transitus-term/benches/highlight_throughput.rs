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
//! corpus of the 11-2 performance review, so the same
//! highlight work reads as +150% to +230% there; 20% of that base (about
//! 0.04 s, 300 MB/s of multi-rule regex matching) is not reachable by any
//! regex engine that scans each line, so 12-21 tracks the absolute cost
//! instead. Measured on the Windows dev host (release, minimum of 7 runs,
//! 200 000 network gear lines, `HighlightEngine::apply_committed` only):
//! 0.35 s (7 rules) / 0.40 s (100 rules) before 12-21, 0.23 s / 0.25 s after
//! (ASCII rows scanned without a byte-to-column table, no literal prefilter
//! on per-rule searches, early exit of the pattern-set walk). Lines without
//! any match cost 0.155 s / 0.200 s before and 0.085 s after.
//!
//! Built-in profiles (34-11): `compile/<slug>` times `CompiledRules::new` over the built-in
//! rules and `builtin_throughput/<slug>/{ascii,mixed}` runs 200 000 lines built from the
//! profile's sample (ASCII, then with a CJK and box-drawing tail); each run is the grid path
//! plus highlight (`grid_plus_highlight`), not the highlight pass alone. Measured on the
//! Windows 11 dev host on 2026-10-20 (release, criterion median, 10 samples, the 12 built-ins
//! of 34-05..34-09): compile 8.6 ms (serial-console) to 23.9 ms (linux-servers), 12.5 to
//! 14.9 ms for most; 200 000 ASCII lines 0.65 s (app-logs) to 1.59 s (firewall-security),
//! 200 000 mixed lines 0.85 s (serial-console) to 1.84 s (firewall-security); about 13 to 15
//! MiB/s for every profile.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use transitus_core::profiles::builtin;
use transitus_term::grid::Grid;
use transitus_term::highlight::{
    CompiledProfile, FrameBudget, HighlightEngine, HighlightProfile, HighlightRule, Overlay,
    ProfileSelection,
};
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};
use transitus_term::stored_rules::CompiledRules;

const ROWS: usize = 24;
const COLS: usize = 120;
const LINES: usize = 8_000;
const RULES: usize = 100;
/// Lines per built-in profile run.
const BUILTIN_LINES: usize = 200_000;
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
            group: None,
            overlay: Overlay::default(),
        });
        n += 1;
    }
    profile.rules.truncate(count);
    Arc::new(profile.compile().expect("bench profile compiles"))
}

/// [`profile_with_rules`] with its last rule swapped for one that colours a capture group of the
/// CRC count, which one corpus line in eight has.
fn profile_with_a_group_rule(count: usize) -> Arc<CompiledProfile> {
    let mut profile = HighlightProfile::network_gear();
    profile
        .rules
        .extend((profile.rules.len()..count - 1).map(|n| HighlightRule {
            name: format!("generated-{n}"),
            pattern: format!(r"\bSW{n}-[A-Z]{{2,4}}-\d+\b"),
            priority: 10,
            group: None,
            overlay: Overlay::default(),
        }));
    profile.rules.push(HighlightRule {
        name: "crc-count".to_owned(),
        pattern: r"\bCRC (\d+)".to_owned(),
        priority: 10,
        group: Some(1),
        overlay: Overlay::default(),
    });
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
    let grouped = profile_with_a_group_rule(RULES);
    assert_eq!(grouped.rule_count(), RULES);

    let mut group = c.benchmark_group("highlight_throughput");
    group.throughput(Throughput::Bytes(bytes as u64));
    group.bench_function("grid_only", |b| b.iter(|| grid_only(&lines)));
    group.bench_function("grid_plus_highlight_100_rules", |b| {
        b.iter(|| grid_plus_highlight(&lines, &profile))
    });
    group.bench_function("grid_plus_highlight_100_rules_one_group", |b| {
        b.iter(|| grid_plus_highlight(&lines, &grouped))
    });
    group.finish();
}

/// The sample lines of a built-in profile, cycled to `count` lines that all differ by a number;
/// `tail` is appended to each (empty for the ASCII mix).
fn sample_corpus(sample: &str, count: usize, tail: &str) -> Vec<String> {
    let lines: Vec<&str> = sample.lines().filter(|l| !l.trim().is_empty()).collect();
    (0..count)
        .map(|i| format!("{} #{i}{tail}", lines[i % lines.len()]))
        .collect()
}

/// Compile time and throughput of every built-in profile, through the stored-rules path a
/// session takes.
fn builtin_profiles(c: &mut Criterion) {
    let mut compile = c.benchmark_group("compile");
    for built_in in builtin::all() {
        let rules = &built_in.profile.rules;
        compile.bench_function(built_in.slug, |b| {
            b.iter(|| black_box(CompiledRules::new(&built_in.profile.name, rules)))
        });
    }
    compile.finish();

    let mut group = c.benchmark_group("builtin_throughput");
    group.sample_size(10);
    for built_in in builtin::all() {
        let compiled = Arc::new(
            CompiledRules::new(&built_in.profile.name, &built_in.profile.rules)
                .compiled
                .expect("built-in compiles"),
        );
        for (kind, tail) in [("ascii", ""), ("mixed", " 日本語 │ ├─")] {
            let lines = sample_corpus(&built_in.sample, BUILTIN_LINES, tail);
            let bytes: usize = lines.iter().map(String::len).sum();
            group.throughput(Throughput::Bytes(bytes as u64));
            group.bench_function(format!("{}/{kind}", built_in.slug), |b| {
                b.iter(|| grid_plus_highlight(&lines, &compiled))
            });
        }
    }
    group.finish();
}

criterion_group!(benches, highlight_throughput, builtin_profiles);
criterion_main!(benches);
