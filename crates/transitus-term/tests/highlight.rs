//! Highlight engine tests: rule compilation, span ranges on network gear
//! output, overlay isolation from cell data, and bounded rescans.

use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use transitus_term::cell::{Attrs, Cell, Color};
use transitus_term::grid::{Grapheme, Grid, Row};
use transitus_term::highlight::{
    ColorSpec, CompiledProfile, FrameBudget, HighlightEngine, HighlightProfile, HighlightRule,
    MAX_GROUP, MAX_RULES, Overlay, ProfileError, ProfileSelection,
};
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};

struct Term {
    grid: Grid,
    sb: Scrollback,
}

impl Term {
    fn new(rows: usize, cols: usize, max_lines: usize) -> Self {
        Self {
            grid: Grid::new(rows, cols),
            sb: Scrollback::new(ScrollbackConfig {
                max_lines,
                max_bytes: usize::MAX,
            }),
        }
    }

    /// Prints each line followed by CR+LF.
    fn feed_lines(&mut self, lines: &[&str]) {
        for line in lines {
            let mut rest = *line;
            while !rest.is_empty() {
                let n = self.grid.write(&mut self.sb, rest);
                rest = &rest[n..];
            }
            self.grid.carriage_return();
            self.grid.linefeed(&mut self.sb);
        }
    }
}

fn rule(name: &str, pattern: &str, priority: i32) -> HighlightRule {
    HighlightRule {
        name: name.to_owned(),
        pattern: pattern.to_owned(),
        priority,
        group: None,
        overlay: Overlay::default(),
    }
}

fn compile(rules: Vec<HighlightRule>) -> Arc<CompiledProfile> {
    let profile = HighlightProfile {
        name: "test".to_owned(),
        rules,
    };
    Arc::new(profile.compile().expect("profile compiles"))
}

fn network_gear() -> Arc<CompiledProfile> {
    Arc::new(
        HighlightProfile::network_gear()
            .compile()
            .expect("compiles"),
    )
}

/// Resolved spans of `text` as (byte range, rule name).
fn spans_in<'a>(profile: &'a CompiledProfile, text: &str) -> Vec<(Range<usize>, &'a str)> {
    profile
        .spans_in(text)
        .iter()
        .map(|s| (s.start..s.end, profile.rule_name(s.rule).unwrap()))
        .collect()
}

/// Stored engine spans of absolute row `abs` as (column range, rule name).
fn engine_spans<'a>(
    engine: &HighlightEngine,
    profile: &'a CompiledProfile,
    abs: u64,
) -> Vec<(Range<usize>, &'a str)> {
    engine
        .spans(abs)
        .iter()
        .map(|s| (s.cols.clone(), profile.rule_name(s.rule).unwrap()))
        .collect()
}

/// Feeds `lines`, then scans committed and visible rows without a limit.
fn highlight_all(term: &mut Term, engine: &mut HighlightEngine) {
    let budget = FrameBudget::unlimited();
    engine.apply_committed(&term.sb, &budget);
    engine.mark_screen_dirty();
    engine.apply_to_dirty(&term.grid, &term.sb, &budget);
}

#[test]
fn invalid_pattern_reports_the_offending_rule() {
    let profile = HighlightProfile {
        name: "broken".to_owned(),
        rules: vec![
            rule("good", "ok", 0),
            rule("unclosed", "(abc", 0),
            rule("empty", "", 0),
            rule("reversed", "[z-a]", 0),
        ],
    };
    let Err(ProfileError::InvalidRules(errors)) = profile.compile() else {
        panic!("expected rule errors");
    };
    let found: Vec<(usize, &str, &str)> = errors
        .iter()
        .map(|e| (e.index, e.name.as_str(), e.pattern.as_str()))
        .collect();
    assert_eq!(
        found,
        vec![
            (1, "unclosed", "(abc"),
            (2, "empty", ""),
            (3, "reversed", "[z-a]")
        ]
    );
    assert!(errors.iter().all(|e| !e.message.is_empty()));
    let text = ProfileError::InvalidRules(errors).to_string();
    assert!(
        text.contains("`unclosed`") && text.contains("(abc"),
        "{text}"
    );
}

#[test]
fn rule_count_and_pattern_length_are_limited() {
    let rules = (0..=MAX_RULES)
        .map(|i| rule("r", &format!("x{i}"), 0))
        .collect();
    let profile = HighlightProfile {
        name: "big".to_owned(),
        rules,
    };
    assert_eq!(
        profile.compile().unwrap_err(),
        ProfileError::TooManyRules {
            count: MAX_RULES + 1,
            limit: MAX_RULES
        }
    );

    let long = HighlightProfile {
        name: "long".to_owned(),
        rules: vec![rule("long", &"a".repeat(5000), 0)],
    };
    assert!(matches!(
        long.compile(),
        Err(ProfileError::InvalidRules(e)) if e.len() == 1 && e[0].index == 0
    ));
}

#[test]
fn network_gear_interface_state_spans() {
    let p = network_gear();
    assert_eq!(
        spans_in(&p, "GigabitEthernet0/1 is up, line protocol is up"),
        vec![(22..24, "interface-up"), (43..45, "interface-up")]
    );
    assert_eq!(
        spans_in(&p, "Vlan10 is administratively down, line protocol is down"),
        vec![(10..31, "interface-down"), (50..54, "interface-down")]
    );
    // No match inside longer words.
    assert_eq!(spans_in(&p, "backup setup markdown"), vec![]);
}

#[test]
fn network_gear_error_and_warning_spans() {
    let p = network_gear();
    assert_eq!(
        spans_in(&p, "Warning: interface flapping detected"),
        vec![(0..7, "warning"), (19..27, "warning")]
    );
    assert_eq!(
        spans_in(&p, "ERROR: authentication failed for user admin"),
        vec![(0..5, "error"), (22..28, "error")]
    );
}

#[test]
fn network_gear_address_spans() {
    let p = network_gear();
    assert_eq!(
        spans_in(&p, "host 192.168.10.254 mac 00:1a:2b:3c:4d:5e v6 fe80::1"),
        vec![(5..19, "ipv4"), (24..41, "mac"), (45..52, "ipv6")]
    );
    assert_eq!(
        spans_in(&p, "Internet 10.0.0.1 0 aabb.cc00.0100 ARPA"),
        vec![(9..17, "ipv4"), (20..34, "mac")]
    );
    assert_eq!(
        spans_in(&p, "2001:db8:0:0:0:0:0:1 and ::1"),
        vec![(0..20, "ipv6"), (25..28, "ipv6")]
    );
    // Not an address: octet out of range and a timestamp.
    assert_eq!(spans_in(&p, "300.1.1.1 12:30:45"), vec![]);
}

#[test]
fn err_disabled_is_interface_state_not_error() {
    let p = network_gear();
    assert_eq!(
        spans_in(&p, "Gi0/3 err-disabled"),
        vec![(6..18, "interface-down")]
    );
}

#[test]
fn higher_priority_wins_overlaps() {
    let p = compile(vec![
        rule("word", "[a-z]+", 1),
        rule("err", "err", 5),
        rule("here", "re", 9),
    ]);
    // "err" (3..6) outranks the word rule inside "error"; "re" outranks it
    // inside "here" (11..13).
    assert_eq!(
        spans_in(&p, "an error here"),
        vec![
            (0..2, "word"),
            (3..6, "err"),
            (6..8, "word"),
            (9..11, "word"),
            (11..13, "here"),
        ]
    );
}

#[test]
fn equal_priority_prefers_the_earlier_rule() {
    let p = compile(vec![rule("first", "abcd", 3), rule("second", "bc", 3)]);
    assert_eq!(spans_in(&p, "abcd"), vec![(0..4, "first")]);
    let swapped = compile(vec![rule("second", "bc", 3), rule("first", "abcd", 3)]);
    assert_eq!(
        spans_in(&swapped, "abcd"),
        vec![(0..1, "first"), (1..3, "second"), (3..4, "first")]
    );
}

#[test]
fn engine_spans_use_columns_not_bytes() {
    let p = network_gear();
    let mut term = Term::new(4, 40, 100);
    term.feed_lines(&["\u{65e5}\u{672c} error x"]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));
    highlight_all(&mut term, &mut engine);
    // Two wide characters take columns 0-3, a space column 4, "error" 5..10.
    assert_eq!(engine_spans(&engine, &p, 0), vec![(5..10, "error")]);
}

/// Reference scan of one row: its text with the columns of every byte, then
/// the profile's byte spans mapped back to columns.
fn reference_spans(profile: &CompiledProfile, row: &Row) -> Vec<(Range<usize>, usize)> {
    let end = if row.is_wrapped() {
        row.width() - usize::from(row.is_padded())
    } else {
        row.len()
    };
    let mut text = String::new();
    let mut byte_cols = Vec::new();
    for col in 0..end {
        let before = text.len();
        match row.grapheme(col) {
            Some(Grapheme::Char(c)) => text.push(c),
            Some(Grapheme::Cluster(s)) => text.push_str(s),
            None => continue,
        }
        let width = row.cell(col).width().max(1);
        byte_cols.extend(std::iter::repeat_n((col, col + width), text.len() - before));
    }
    profile
        .spans_in(&text)
        .iter()
        .map(|m| (byte_cols[m.start].0..byte_cols[m.end - 1].1, m.rule))
        .collect()
}

/// Every row of `term` (scrollback and screen) must hold the reference spans.
fn assert_engine_matches_reference(term: &Term, engine: &HighlightEngine, p: &CompiledProfile) {
    let first = term.sb.first_abs();
    let rows = term.sb.len() + term.grid.rows();
    let mut with_spans = 0;
    for abs in first..first + rows as u64 {
        let row = term.grid.history_row(&term.sb, abs).expect("row exists");
        let stored: Vec<_> = engine
            .spans(abs)
            .iter()
            .map(|s| (s.cols.clone(), s.rule))
            .collect();
        assert_eq!(stored, reference_spans(p, row), "row {abs}");
        with_spans += usize::from(!stored.is_empty());
    }
    assert!(with_spans > 10, "the corpus must exercise matches");
}

#[test]
fn engine_matches_the_reference_on_plain_wide_cluster_and_wrapped_rows() {
    let p = network_gear();
    let mut term = Term::new(6, 24, 1000);
    let long = format!("{} error 10.1.1.1 down", "x".repeat(30));
    let blank_tail = format!("error{}up", " ".repeat(30));
    let at_edge = format!("{}\u{65e5} up", "a".repeat(23));
    let lines = [
        "GigabitEthernet0/1 is up, line protocol is up",
        "\u{65e5}\u{672c} error x 10.0.0.1",
        "e\u{301}rror up \u{1f642} down",
        "",
        "   ",
        "aabb.cc00.0001 fe80::1 CRC",
        "Vlan10 is administratively down",
        &long,
        &at_edge,
        &blank_tail,
        "tab\tup\tdown",
        "caf\u{e9} warning timeout",
    ];
    for _ in 0..3 {
        term.feed_lines(&lines);
    }
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));
    highlight_all(&mut term, &mut engine);
    assert_engine_matches_reference(&term, &engine, &p);
}

#[test]
fn plain_ascii_rows_map_bytes_to_the_same_columns() {
    let p = network_gear();
    let mut term = Term::new(3, 40, 100);
    term.feed_lines(&["ab up cd error ef 10.0.0.1"]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));
    highlight_all(&mut term, &mut engine);
    assert_eq!(
        engine_spans(&engine, &p, 0),
        vec![(3..5, "interface-up"), (9..14, "error"), (18..26, "ipv4")]
    );
}

#[test]
fn rows_after_a_non_ascii_row_still_scan_correctly() {
    // The scratch buffers are shared: a wide row must not leak its column
    // table into the next plain row, nor the reverse.
    let p = network_gear();
    let mut term = Term::new(2, 40, 100);
    term.feed_lines(&[
        "\u{65e5}\u{672c} up",
        "ab up",
        "\u{65e5} down",
        "x error",
        "short",
    ]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));
    highlight_all(&mut term, &mut engine);
    assert_eq!(engine_spans(&engine, &p, 0), vec![(5..7, "interface-up")]);
    assert_eq!(engine_spans(&engine, &p, 1), vec![(3..5, "interface-up")]);
    assert_eq!(engine_spans(&engine, &p, 2), vec![(3..7, "interface-down")]);
    assert_eq!(engine_spans(&engine, &p, 3), vec![(2..7, "error")]);
    assert!(engine.spans(4).is_empty());
}

#[test]
fn engine_applies_network_gear_to_committed_and_visible_rows() {
    let p = network_gear();
    let mut term = Term::new(3, 60, 100);
    term.feed_lines(&[
        "GigabitEthernet0/1 is up, line protocol is up",
        "plain text line",
        "host 192.168.10.254 mac 00:1a:2b:3c:4d:5e",
        "ERROR: authentication failed",
        "Vlan10 is administratively down",
    ]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));
    let outcome = engine.apply_committed(&term.sb, &FrameBudget::unlimited());
    assert_eq!((outcome.scanned, outcome.deferred), (term.sb.len(), 0));
    assert_eq!(term.sb.len(), 3);
    assert_eq!(
        engine_spans(&engine, &p, 0),
        vec![(22..24, "interface-up"), (43..45, "interface-up")]
    );
    assert_eq!(engine_spans(&engine, &p, 1), vec![]);
    assert_eq!(
        engine_spans(&engine, &p, 2),
        vec![(5..19, "ipv4"), (24..41, "mac")]
    );
    // Rows 3 and 4 are still on screen, so they wait for a dirty scan.
    assert_eq!(engine_spans(&engine, &p, 3), vec![]);
    engine.mark_screen_dirty();
    engine.apply_to_dirty(&term.grid, &term.sb, &FrameBudget::unlimited());
    assert_eq!(
        engine_spans(&engine, &p, 3),
        vec![(0..5, "error"), (22..28, "error")]
    );
    assert_eq!(
        engine_spans(&engine, &p, 4),
        vec![(10..31, "interface-down")]
    );
}

#[test]
fn overlay_carries_rule_attributes() {
    let p = network_gear();
    let mut term = Term::new(2, 40, 10);
    term.feed_lines(&["host 10.1.1.1"]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));
    highlight_all(&mut term, &mut engine);
    let span = &engine.spans(0)[0];
    assert_eq!(span.overlay.fg, Some(Color::Indexed(6)));
    assert!(!span.overlay.bold);
    let applied = span.overlay.apply_to(Attrs::default());
    assert_eq!(applied.fg, Color::Indexed(6));
    assert_eq!(applied.bg, Color::Default);
}

#[test]
fn highlighting_never_mutates_cells() {
    let p = network_gear();
    let mut term = Term::new(3, 60, 100);
    term.feed_lines(&[
        "GigabitEthernet0/1 is up",
        "host 192.168.10.254 error",
        "\u{65e5}\u{672c} warning",
        "tail line down",
    ]);
    let snapshot = |t: &Term| -> (Vec<Vec<Cell>>, usize) {
        let rows =
            t.sb.iter()
                .chain(t.grid.visible_rows())
                .map(|r| r.cells().to_vec())
                .collect();
        (rows, t.grid.attrs().len())
    };
    let before = snapshot(&term);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));
    highlight_all(&mut term, &mut engine);
    assert!(!engine.spans(0).is_empty(), "test must actually highlight");
    assert!(!engine.spans(3).is_empty(), "visible rows highlighted too");
    assert_eq!(snapshot(&term), before);
}

#[test]
fn profile_change_rescans_only_visible_rows() {
    let old = compile(vec![rule("old", "line", 1)]);
    let new = network_gear();
    let mut term = Term::new(5, 40, 1000);
    let lines: Vec<String> = (0..60).map(|i| format!("line {i} is up")).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    term.feed_lines(&refs);
    assert_eq!(term.sb.len(), 56);

    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(old.clone())));
    highlight_all(&mut term, &mut engine);
    assert_eq!(engine_spans(&engine, &old, 10), vec![(0..4, "old")]);

    let before = engine.stats().lines_scanned;
    engine.set_session_override(Some(new.clone()));
    let outcome = engine.apply_to_dirty(&term.grid, &term.sb, &FrameBudget::unlimited());
    assert_eq!(outcome.scanned, 5);
    assert!(outcome.is_complete());
    assert_eq!(engine.stats().lines_scanned - before, 5);

    // Scrollback lines were not rescanned and carry no stale spans.
    assert!(engine.spans(10).is_empty());
    let first_visible = term.grid.abs_row(&term.sb, 0);
    assert_eq!(first_visible, 56);
    assert_eq!(
        engine_spans(&engine, &new, first_visible),
        vec![(11..13, "interface-up")]
    );

    // Nothing left to commit-scan either.
    let committed = engine.apply_committed(&term.sb, &FrameBudget::unlimited());
    assert_eq!(committed.scanned, 0);
    assert_eq!(engine.stats().lines_scanned - before, 5);
}

#[test]
fn zero_budget_defers_remaining_dirty_rows() {
    let p = network_gear();
    let mut term = Term::new(5, 40, 100);
    term.feed_lines(&["a is up", "b is up"]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p)));
    engine.mark_screen_dirty();
    let zero = || FrameBudget::new(Duration::ZERO);
    let mut scanned = 0;
    let mut frames = 0;
    loop {
        let outcome = engine.apply_to_dirty(&term.grid, &term.sb, &zero());
        assert_eq!(outcome.scanned, 1, "one row of progress per frame");
        scanned += outcome.scanned;
        frames += 1;
        assert_eq!(outcome.deferred, 5 - scanned);
        if outcome.is_complete() {
            break;
        }
    }
    assert_eq!((scanned, frames), (5, 5));
    assert_eq!(engine.stats().lines_scanned, 5);
}

#[test]
fn zero_budget_defers_committed_rows() {
    let p = network_gear();
    let mut term = Term::new(2, 40, 100);
    term.feed_lines(&["a is up", "b is up", "c is up", "d is up"]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p)));
    let first = engine.apply_committed(&term.sb, &FrameBudget::new(Duration::ZERO));
    assert_eq!((first.scanned, first.deferred), (1, 2));
    let rest = engine.apply_committed(&term.sb, &FrameBudget::unlimited());
    assert_eq!((rest.scanned, rest.deferred), (2, 0));
}

#[test]
fn evicted_rows_drop_their_spans() {
    let p = network_gear();
    let mut term = Term::new(2, 40, 3);
    term.feed_lines(&["a is up"]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));
    highlight_all(&mut term, &mut engine);
    assert_eq!(engine_spans(&engine, &p, 0), vec![(5..7, "interface-up")]);
    let lines: Vec<String> = (0..10).map(|i| format!("l{i} is up")).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    term.feed_lines(&refs);
    highlight_all(&mut term, &mut engine);
    assert_eq!(term.sb.first_abs(), 7);
    assert!(engine.spans(0).is_empty());
}

#[test]
fn session_override_wins_over_default() {
    let default = compile(vec![rule("default-rule", "x", 0)]);
    let session = compile(vec![rule("session-rule", "y", 0)]);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(default.clone())));
    assert!(Arc::ptr_eq(engine.active_profile().unwrap(), &default));
    engine.set_session_override(Some(session.clone()));
    assert!(Arc::ptr_eq(engine.active_profile().unwrap(), &session));
    engine.set_session_override(None);
    assert!(Arc::ptr_eq(engine.active_profile().unwrap(), &default));
    engine.set_default_profile(None);
    assert!(engine.active_profile().is_none());
}

#[test]
fn no_profile_means_no_spans_and_no_scans() {
    let mut term = Term::new(2, 40, 100);
    term.feed_lines(&["ERROR down", "x", "y"]);
    let mut engine = HighlightEngine::new(ProfileSelection::default());
    highlight_all(&mut term, &mut engine);
    assert!(engine.spans(0).is_empty());
    assert_eq!(engine.stats().lines_scanned, 0);
}

#[test]
fn bundled_profile_round_trips_through_toml() {
    let profile = HighlightProfile::network_gear();
    assert_eq!(profile.name, "network-gear");
    assert_eq!(profile.rules.len(), 7);
    let text = toml::to_string(&profile).expect("serializes");
    assert_eq!(HighlightProfile::from_toml(&text).unwrap(), profile);
    assert_eq!(profile.compile().unwrap().rule_count(), 7);
}

#[test]
fn color_specs_parse_and_format() {
    assert_eq!(ColorSpec::parse("red"), Ok(Color::Indexed(1)));
    assert_eq!(ColorSpec::parse("Bright-Cyan"), Ok(Color::Indexed(14)));
    assert_eq!(ColorSpec::parse("200"), Ok(Color::Indexed(200)));
    assert_eq!(ColorSpec::parse("#0a0B0c"), Ok(Color::Rgb(10, 11, 12)));
    assert_eq!(ColorSpec::parse("default"), Ok(Color::Default));
    assert!(ColorSpec::parse("mauve").is_err());
    assert!(ColorSpec::parse("#12345").is_err());
    assert!(ColorSpec::parse("256").is_err());
    for color in [
        Color::Default,
        Color::Indexed(3),
        Color::Indexed(12),
        Color::Indexed(99),
        Color::Rgb(1, 2, 3),
    ] {
        assert_eq!(ColorSpec::parse(&ColorSpec::format(color)), Ok(color));
    }
}

#[test]
fn a_hundred_rules_over_a_long_stream_finish_under_the_frame_budget_loop() {
    let rules = (0..100)
        .map(|i| rule(&format!("r{i}"), &format!(r"\bhost{i}\b|code-{i}-\d+"), 0))
        .collect();
    let p = compile(rules);
    let mut term = Term::new(5, 80, 1000);
    let lines: Vec<String> = (0..200)
        .map(|i| {
            format!(
                "line {i} from host{} with code-{}-7 and noise",
                i % 100,
                i % 100
            )
        })
        .collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    term.feed_lines(&refs);
    let mut engine = HighlightEngine::new(ProfileSelection::new(Some(p.clone())));

    let mut frames = 0;
    loop {
        let budget = FrameBudget::new(Duration::from_millis(2));
        let outcome = engine.apply_committed(&term.sb, &budget);
        frames += 1;
        assert!(
            outcome.scanned > 0 || outcome.is_complete(),
            "every frame progresses"
        );
        assert!(frames <= term.sb.len(), "at worst one row per frame");
        if outcome.is_complete() {
            break;
        }
    }

    assert_eq!(engine.stats().lines_scanned, term.sb.len() as u64);
    assert_eq!(
        engine_spans(&engine, &p, 7).len(),
        2,
        "host7 and code-7-7 are both found"
    );
}

fn group_rule(name: &str, pattern: &str, group: usize) -> HighlightRule {
    HighlightRule {
        group: Some(group),
        ..rule(name, pattern, 0)
    }
}

#[test]
fn a_group_rule_colours_only_its_capture_group() {
    let digits = compile(vec![group_rule("value", r"(\w+)=(\d+)", 2)]);
    let keys = compile(vec![group_rule("key", r"(\w+)=(\d+)", 1)]);
    let whole = compile(vec![rule("pair", r"(\w+)=(\d+)", 0)]);
    let line = "mtu=1500 speed=10000";

    assert_eq!(
        spans_in(&digits, line),
        vec![(4..8, "value"), (15..20, "value")]
    );
    assert_eq!(spans_in(&keys, line), vec![(0..3, "key"), (9..14, "key")]);
    assert_eq!(
        spans_in(&whole, line),
        vec![(0..8, "pair"), (9..20, "pair")]
    );
}

#[test]
fn a_group_that_took_no_part_or_matched_nothing_colours_nothing() {
    let optional = compile(vec![group_rule("code", r"error( \d+)?", 1)]);
    let empty = compile(vec![group_rule("none", r"x(\d*)", 1)]);

    assert_eq!(
        spans_in(&optional, "error here, error 42"),
        vec![(17..20, "code")]
    );
    assert!(spans_in(&empty, "x xy").is_empty());
}

#[test]
fn group_spans_resolve_overlaps_by_priority_and_order() {
    let group_first = compile(vec![
        group_rule("number", r"(?i)error (\d+)", 1),
        rule("word", r"[A-Za-z0-9]+", 0),
    ]);
    let whole_first = compile(vec![
        rule("word", r"[A-Za-z0-9]+", 0),
        group_rule("number", r"(?i)error (\d+)", 1),
    ]);
    let ranked = compile(vec![
        rule("word", r"[A-Za-z0-9]+", 0),
        HighlightRule {
            priority: 5,
            ..group_rule("number", r"(?i)error (\d+)", 1)
        },
    ]);

    assert_eq!(
        spans_in(&group_first, "ERROR 42"),
        vec![(0..5, "word"), (6..8, "number")]
    );
    assert_eq!(
        spans_in(&whole_first, "ERROR 42"),
        vec![(0..5, "word"), (6..8, "word")]
    );
    assert_eq!(
        spans_in(&ranked, "ERROR 42"),
        vec![(0..5, "word"), (6..8, "number")]
    );
}

#[test]
fn a_missing_zero_or_too_high_group_is_a_rule_error() {
    let profile = HighlightProfile {
        name: "groups".to_owned(),
        rules: vec![
            group_rule("fine", r"(a)(b)", 2),
            group_rule("zero", r"(a)", 0),
            group_rule("missing", r"(a)(b)", 3),
            group_rule("none", r"ab", 1),
            group_rule("huge", r"(a)", MAX_GROUP + 1),
        ],
    };
    let Err(ProfileError::InvalidRules(errors)) = profile.compile() else {
        panic!("expected rule errors");
    };
    let found: Vec<(usize, &str)> = errors
        .iter()
        .map(|e| (e.index, e.message.as_str()))
        .collect();

    assert_eq!(found[0].0, 1);
    assert!(found[0].1.contains("whole match"), "{found:?}");
    assert_eq!(
        found[1..3],
        [
            (2, "group 3 does not exist, the pattern has 2 groups"),
            (3, "group 1 does not exist, the pattern has 0 groups"),
        ]
    );
    assert_eq!(found[3].0, 4);
    assert!(found[3].1.contains("32"), "{found:?}");
}

#[test]
fn a_group_rule_survives_toml_and_a_rule_without_one_writes_no_group() {
    let profile = HighlightProfile {
        name: "t".to_owned(),
        rules: vec![
            group_rule("value", r"(\w+)=(\d+)", 2),
            rule("plain", "x", 0),
        ],
    };

    let text = toml::to_string(&profile).expect("toml");

    assert_eq!(text.matches("group = ").count(), 1, "{text}");
    assert_eq!(HighlightProfile::from_toml(&text).expect("parse"), profile);
}
