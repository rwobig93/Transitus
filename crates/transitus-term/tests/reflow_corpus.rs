//! Wrap + resize + scrollback corpus.
//!
//! Every case runs at least three resize sequences. After each individual
//! resize the logical content (history plus screen, joined across soft wraps)
//! and the cursor's logical position must be unchanged; after each sequence
//! returns to the starting size the physical layout (row text and wrap
//! flags) and the screen cursor must equal the original exactly. Pending
//! history is re-wrapped in small chunks to exercise the chunked path.

use transitus_term::grid::{Cursor, Grid, Row};
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};
use transitus_term::selection::{Anchor, Selection};

/// Minimal test driver: `\n` is CR+LF, everything else is printed.
struct Term {
    grid: Grid,
    sb: Scrollback,
}

impl Term {
    fn new(rows: usize, cols: usize) -> Self {
        Self {
            grid: Grid::new(rows, cols),
            sb: Scrollback::new(ScrollbackConfig {
                max_lines: 100_000,
                max_bytes: usize::MAX,
            }),
        }
    }

    fn feed(&mut self, text: &str) {
        for part in text.split_inclusive('\n') {
            let (body, newline) = match part.strip_suffix('\n') {
                Some(body) => (body, true),
                None => (part, false),
            };
            let mut rest = body;
            while !rest.is_empty() {
                let n = self.grid.write(&mut self.sb, rest);
                rest = &rest[n..];
            }
            if newline {
                self.grid.carriage_return();
                self.grid.linefeed(&mut self.sb);
            }
        }
    }

    fn resize(&mut self, rows: usize, cols: usize) {
        let mut status = self.grid.resize(&mut self.sb, rows, cols);
        while status.is_pending() {
            status = self.grid.reflow_step(&mut self.sb, 7);
        }
    }

    fn rows(&self) -> impl Iterator<Item = &Row> {
        self.sb.iter().chain(self.grid.visible_rows())
    }

    fn layout(&self) -> Vec<(String, bool)> {
        self.rows().map(|r| (r.text(), r.is_wrapped())).collect()
    }

    /// Logical lines (trailing blanks trimmed, trailing empty lines past the
    /// cursor dropped) and the cursor as (line index, cell offset).
    fn logical(&self) -> (Vec<String>, (usize, usize)) {
        let cursor = self.grid.cursor();
        let cursor_row = self.sb.len() + cursor.row;
        let mut lines = Vec::new();
        let mut current = String::new();
        let mut offset = 0;
        let mut at = (0, 0);
        for (i, row) in self.rows().enumerate() {
            if i == cursor_row {
                at = (
                    lines.len(),
                    offset + cursor.col + usize::from(cursor.pending_wrap),
                );
            }
            row.push_text(0, row.width(), &mut current);
            if row.is_wrapped() {
                offset += row.width() - usize::from(row.is_padded());
            } else {
                lines.push(current.trim_end_matches(' ').to_string());
                current.clear();
                offset = 0;
            }
        }
        if !current.is_empty() {
            lines.push(current.trim_end_matches(' ').to_string());
        }
        while lines.len() > at.0 + 1 && lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        (lines, at)
    }
}

struct Case {
    name: &'static str,
    rows: usize,
    cols: usize,
    script: fn(&mut Term),
    sequences: &'static [&'static [(isize, isize)]],
}

/// Sequences for a cursor with content below it: kept wide enough that the
/// text under the cursor still fits the screen, since rows that cannot fit
/// below a visible cursor are dropped (see `rows_below_cursor_that_cannot_fit_are_dropped`).
const MODERATE: &[&[(isize, isize)]] = &[
    &[(0, -40), (0, 40), (0, -7)],
    &[(0, -50), (0, 13)],
    &[(6, 20), (-4, -33), (0, 1)],
];

const SEQUENCES: &[&[(isize, isize)]] = &[
    // (row delta, col delta) relative to the case's starting size; the
    // starting size is appended automatically.
    &[(0, -40), (0, 40), (0, -7)],
    &[(0, -67), (0, -77), (0, 13)],
    &[(6, 20), (-12, -47), (0, 1)],
    &[(0, -78), (0, 120)],
];

fn case_sizes(case: &Case, seq: &[(isize, isize)]) -> Vec<(usize, usize)> {
    let mut sizes: Vec<(usize, usize)> = seq
        .iter()
        .map(|&(dr, dc)| {
            (
                case.rows.saturating_add_signed(dr).max(1),
                case.cols.saturating_add_signed(dc).max(2),
            )
        })
        .collect();
    sizes.push((case.rows, case.cols));
    sizes
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "short unwrapped lines with history, prompt at bottom",
            rows: 24,
            cols: 80,
            sequences: SEQUENCES,
            script: |t| {
                for i in 0..60 {
                    t.feed(&format!("line {i:02}: short output\n"));
                }
                t.feed("$ ");
            },
        },
        Case {
            name: "long wrapped lines straddling the scrollback boundary",
            rows: 24,
            cols: 80,
            sequences: SEQUENCES,
            script: |t| {
                for i in 0..40 {
                    let len = (i * 37) % 260;
                    let body: String = (0..len)
                        .map(|k| char::from(b'a' + (k % 26) as u8))
                        .collect();
                    t.feed(&format!("{i}:{body}\n"));
                }
                t.feed(&"x".repeat(80));
                t.feed(&"y".repeat(80));
                t.feed(&"exact".repeat(40));
            },
        },
        Case {
            name: "wide chars and emoji clusters at row ends",
            rows: 12,
            cols: 81,
            sequences: SEQUENCES,
            script: |t| {
                for i in 0..30 {
                    let pad = "-".repeat(i % 5);
                    t.feed(&format!(
                        "{pad}中文字符テスト한국어{}👨\u{200D}👩\u{200D}👧🇺🇸e\u{301}❤\u{FE0F}{i}\n",
                        "漢".repeat(i % 43)
                    ));
                }
                t.feed("终");
            },
        },
        Case {
            name: "cursor in pending-wrap at a full row",
            rows: 10,
            cols: 80,
            sequences: SEQUENCES,
            script: |t| {
                for i in 0..15 {
                    t.feed(&format!("row {i}\n"));
                }
                t.feed(&"p".repeat(160));
            },
        },
        Case {
            name: "cursor beyond content on a sparse screen",
            rows: 24,
            cols: 80,
            sequences: SEQUENCES,
            script: |t| {
                t.feed("first\n\n\nsecond line after blanks\n");
                t.feed("$ ");
                t.grid.set_cursor(5, 70);
            },
        },
        Case {
            name: "spaces at wrap boundaries inside a logical line",
            rows: 8,
            cols: 80,
            sequences: SEQUENCES,
            script: |t| {
                for _ in 0..6 {
                    t.feed(&format!("{} \n", "word ".repeat(40)));
                }
                t.feed(&"abcdefghi ".repeat(30));
                t.feed("   \n");
                t.feed(&format!("{}end", " ".repeat(79)));
            },
        },
        Case {
            name: "cursor moved back into a long wrapped command line",
            rows: 24,
            cols: 80,
            sequences: MODERATE,
            script: |t| {
                for i in 0..30 {
                    t.feed(&format!("output {i}\n"));
                }
                t.feed(&format!("$ {}", "--flag=value ".repeat(25)));
                let row = t.grid.cursor().row;
                t.grid.set_cursor(row - 2, 17);
            },
        },
        Case {
            name: "screen smaller than content with no history",
            rows: 6,
            cols: 80,
            sequences: SEQUENCES,
            script: |t| {
                t.feed(&"n".repeat(300));
            },
        },
    ]
}

/// Situations the corpus must actually reach, so a passing run is meaningful.
#[derive(Default)]
struct Coverage {
    padded_rows: usize,
    pending_cursors: usize,
    straddling_lines: usize,
    history_rows: usize,
}

impl Coverage {
    fn observe(&mut self, term: &Term) {
        self.padded_rows += term.rows().filter(|r| r.is_padded()).count();
        self.pending_cursors += usize::from(term.grid.cursor().pending_wrap);
        self.straddling_lines += usize::from(term.sb.iter().last().is_some_and(Row::is_wrapped));
        self.history_rows += term.sb.len();
    }
}

fn run_case(case: &Case, coverage: &mut Coverage) {
    assert!(
        case.sequences.len() >= 3,
        "{}: needs 3 sequences",
        case.name
    );
    for seq in case.sequences {
        let mut term = Term::new(case.rows, case.cols);
        (case.script)(&mut term);
        let layout = term.layout();
        let cursor: Cursor = term.grid.cursor();
        let logical = term.logical();
        let sizes = case_sizes(case, seq);
        for &(rows, cols) in &sizes {
            term.resize(rows, cols);
            coverage.observe(&term);
            assert_eq!((term.grid.rows(), term.grid.cols()), (rows, cols));
            let now = term.logical();
            assert_eq!(
                now.0, logical.0,
                "{}: content changed at {rows}x{cols}",
                case.name
            );
            assert_eq!(
                now.1, logical.1,
                "{}: cursor moved at {rows}x{cols}",
                case.name
            );
            let rows_now: Vec<_> = term.rows().collect();
            assert!(
                rows_now.iter().all(|r| r.width() == cols),
                "{}: row width",
                case.name
            );
        }
        assert_eq!(
            term.layout(),
            layout,
            "{}: layout after {sizes:?}",
            case.name
        );
        assert_eq!(
            term.grid.cursor(),
            cursor,
            "{}: cursor after {sizes:?}",
            case.name
        );
    }
}

#[test]
fn corpus_round_trips_every_case() {
    let mut coverage = Coverage::default();
    for case in cases() {
        run_case(&case, &mut coverage);
    }
    assert!(coverage.padded_rows > 0, "no wide char hit a row end");
    assert!(coverage.pending_cursors > 0, "no pending-wrap cursor");
    assert!(
        coverage.straddling_lines > 0,
        "no line straddled history and screen"
    );
    assert!(coverage.history_rows > 0, "no scrollback involved");
}

#[test]
fn chunked_reflow_keeps_history_consistent_mid_flight() {
    let mut term = Term::new(24, 80);
    for i in 0..2_000 {
        term.feed(&format!("{i:04} {}\n", "q".repeat(i % 150)));
    }
    let (before, _) = term.logical();
    let mut status = term.grid.resize(&mut term.sb, 24, 33);
    let mut calls = 0;
    while status.is_pending() {
        assert_eq!(term.logical().0, before, "content readable while pending");
        status = term.grid.reflow_step(&mut term.sb, 256);
        calls += 1;
    }
    assert!(calls >= 10, "{calls} step calls");
    assert_eq!(term.logical().0, before);
    assert!(term.rows().all(|r| r.width() == 33));
}

#[test]
fn line_limit_counts_logical_lines_so_narrowing_keeps_history() {
    // Cap equals the total line count, so the screen lines displaced into
    // history by narrowing still fit; a physical-row cap would keep ~7 lines.
    let mut term = Term::new(5, 80);
    term.sb.set_config(ScrollbackConfig {
        max_lines: 60,
        max_bytes: usize::MAX,
    });
    for i in 0..60 {
        term.feed(&format!("{i:02} {}\n", "w".repeat(70)));
    }
    let (before, _) = term.logical();
    term.resize(5, 10);
    assert!(
        term.sb.len() > 400,
        "physical rows far exceed the logical line cap"
    );
    assert_eq!(term.logical().0, before);
    term.resize(5, 80);
    assert_eq!(term.logical().0, before);
}

#[test]
fn byte_cap_during_reflow_evicts_oldest_lines_only() {
    let mut term = Term::new(5, 80);
    for i in 0..200 {
        term.feed(&format!("{i:03} {}\n", "b".repeat(60)));
    }
    let cap = term.sb.byte_size();
    term.sb.set_config(ScrollbackConfig {
        max_lines: 100_000,
        max_bytes: cap,
    });
    let (before, _) = term.logical();
    term.resize(5, 8);
    let (after, _) = term.logical();
    assert!(term.sb.byte_size() <= cap);
    assert!(
        after.len() < before.len(),
        "narrow rows cost more, so some history went"
    );
    let kept = &before[before.len() - after.len() + 1..];
    assert_eq!(&after[1..], kept, "survivors are the newest lines, intact");
    assert!(before.last() == after.last());
}

/// Selection anchors survive resize + reflow without drifting to other text.
#[test]
fn selection_anchors_survive_resize_and_reflow() {
    let mut term = Term::new(10, 40);
    for i in 0..30 {
        term.feed(&format!("filler {i} {}\n", "f".repeat(i * 3 % 70)));
    }
    // Target spans a soft wrap at 40 cols and ends in a wide character.
    let prefix = "z".repeat(31);
    term.feed(&format!("{prefix} TARGET-中文 end\n"));
    for i in 0..12 {
        term.feed(&format!("after {i}\n"));
    }
    let target_row = term
        .rows()
        .position(|r| r.text().starts_with(&prefix))
        .expect("target row") as u64;
    let abs = term.sb.first_abs() + target_row;
    let start = term.grid.anchor_at(&term.sb, abs, 32).expect("start");
    let end = term.grid.anchor_at(&term.sb, abs + 1, 4).expect("end");
    term.grid.set_selection(Some(Selection::new(start, end)));
    assert_eq!(
        term.grid.selection_text(&term.sb).as_deref(),
        Some("TARGET-中文")
    );

    for (rows, cols) in [(10, 17), (10, 7), (14, 100), (6, 3), (10, 40)] {
        let mut status = term.grid.resize(&mut term.sb, rows, cols);
        while status.is_pending() {
            assert_eq!(
                term.grid.selection_text(&term.sb).as_deref(),
                Some("TARGET-中文"),
                "mid-reflow at {rows}x{cols}"
            );
            status = term.grid.reflow_step(&mut term.sb, 5);
        }
        assert_eq!(
            term.grid.selection_text(&term.sb).as_deref(),
            Some("TARGET-中文"),
            "after reflow to {rows}x{cols}"
        );
    }
}

#[test]
fn selection_across_lines_survives_reflow() {
    let mut term = Term::new(6, 20);
    term.feed("alpha beta gamma delta epsilon\nzeta eta theta\n");
    let first = term.grid.abs_row(&term.sb, 0);
    let start = term.grid.anchor_at(&term.sb, first, 6).expect("start");
    let end = term.grid.anchor_at(&term.sb, first + 2, 4).expect("end");
    term.grid.set_selection(Some(Selection::new(end, start)));
    let expected = "beta gamma delta epsilon\nzeta";
    assert_eq!(
        term.grid.selection_text(&term.sb).as_deref(),
        Some(expected)
    );
    for cols in [7, 50, 3, 20] {
        term.resize(6, cols);
        assert_eq!(
            term.grid.selection_text(&term.sb).as_deref(),
            Some(expected),
            "{cols} cols"
        );
    }
}

/// Found by the `grid_ops` fuzz target (12-3): an anchor on a soft-wrapped continuation row with
/// a grapheme index near `usize::MAX` overflowed the sum with the graphemes of the rows before it
/// while the rewrap located the anchor.
#[test]
fn selection_anchor_with_a_huge_grapheme_index_survives_reflow() {
    let mut term = Term::new(6, 20);
    term.feed(&"w".repeat(45));
    let first = term.grid.abs_row(&term.sb, 0);
    let start = Anchor::new(first + 1, usize::MAX);
    let end = Anchor::new(first + 2, usize::MAX - 1);
    term.grid.set_selection(Some(Selection::new(start, end)));
    for cols in [7, 50, 3, 20] {
        term.resize(6, cols);
    }
}

#[test]
fn selection_is_dropped_once_its_history_is_evicted() {
    let mut term = Term::new(3, 20);
    term.sb.set_config(ScrollbackConfig {
        max_lines: 5,
        max_bytes: usize::MAX,
    });
    term.feed("old line\n");
    let abs = term.grid.abs_row(&term.sb, 0);
    let a = term.grid.anchor_at(&term.sb, abs, 0).expect("anchor");
    let b = term.grid.anchor_at(&term.sb, abs, 3).expect("anchor");
    term.grid.set_selection(Some(Selection::new(a, b)));
    for i in 0..20 {
        term.feed(&format!("new {i}\n"));
    }
    assert_eq!(term.grid.selection(), None);
}

/// Documented limit: when the text under a visible cursor alone is taller than
/// the screen, the cursor stays visible and the rows past the bottom are lost.
#[test]
fn rows_below_cursor_that_cannot_fit_are_dropped() {
    let mut term = Term::new(4, 20);
    term.feed(&"k".repeat(70));
    term.grid.set_cursor(0, 5);
    let (before, _) = term.logical();
    term.resize(4, 5);
    assert!(term.grid.cursor().row < 4);
    let (after, at) = term.logical();
    assert_eq!(at, (0, 5), "cursor keeps its logical offset");
    assert!(before[0].starts_with(&after[0]) && after[0].len() < before[0].len());
    assert!(!term.grid.row(3).expect("row").is_wrapped());
}
