//! OSC 8 links stored on the cells: they follow their text through scrolls,
//! line and character edits, reflow and the screen switch, and are read back
//! through [`TermParser::hyperlink_at`].

use std::sync::Arc;

use crate::cell::AttrId;
use crate::gate::DenyAll;
use crate::grid::{Grid, Row, test_rng::Rng};
use crate::osc::Hyperlink;
use crate::parser::TermParser;
use crate::reply::NullReply;
use crate::row_links::MAX_ROW_LINKS;
use crate::scrollback::{Scrollback, ScrollbackConfig};

fn parser(rows: usize, cols: usize) -> TermParser {
    TermParser::new(
        Grid::new(rows, cols),
        Scrollback::new(ScrollbackConfig::default()),
        Box::new(DenyAll),
        Box::new(NullReply),
    )
}

fn feed(p: &mut TermParser, text: &str) {
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        rest = &rest[p.feed(rest)..];
    }
}

fn open(name: char) -> String {
    format!("\x1b]8;;http://l/{name}\x1b\\")
}

const CLOSE: &str = "\x1b]8;;\x1b\\";

fn link(name: &str) -> Arc<Hyperlink> {
    Arc::new(Hyperlink {
        id: None,
        uri: format!("http://l/{name}"),
    })
}

fn mark(link: Option<&Hyperlink>) -> char {
    link.and_then(|l| l.uri.chars().last()).unwrap_or('.')
}

/// The link [`TermParser::hyperlink_at`] reports for each column of history
/// row `abs`, as the last character of its URI, or `.`.
fn marks_at(p: &TermParser, abs: u64) -> String {
    (0..p.grid().cols())
        .map(|c| mark(p.hyperlink_at(abs, c)))
        .collect()
}

fn marks(p: &TermParser, r: usize) -> String {
    marks_at(p, p.grid().abs_row(p.scrollback(), r))
}

fn screen_marks(p: &TermParser) -> Vec<String> {
    (0..p.grid().rows()).map(|r| marks(p, r)).collect()
}

/// [`marks_at`] for every row of history and screen.
fn stored_marks(p: &TermParser) -> Vec<String> {
    let (grid, sb) = (p.grid(), p.scrollback());
    let last = grid.abs_row(sb, grid.rows() - 1);
    (sb.first_abs()..=last)
        .map(|abs| marks_at(p, abs))
        .collect()
}

fn finish_reflow(p: &mut TermParser) {
    while p.reflow_step(64).is_pending() {}
}

/// The link of every cell of a small screen, tracked by hand: `.` for none.
struct Shadow {
    cells: Vec<Vec<char>>,
}

impl Shadow {
    fn new(rows: usize, cols: usize) -> Self {
        Self {
            cells: vec![vec!['.'; cols]; rows],
        }
    }

    fn rows(&self) -> Vec<String> {
        self.cells.iter().map(|row| row.iter().collect()).collect()
    }
}

#[test]
fn links_follow_random_edits_of_a_screen() {
    const ROWS: usize = 6;
    const COLS: usize = 10;
    for seed in 0..80 {
        let mut rng = Rng::new(seed);
        let mut p = parser(ROWS, COLS);
        let mut shadow = Shadow::new(ROWS, COLS);
        let mut active = '.';
        let mut stream = String::new();
        for step in 0..120 {
            let (r, c) = (rng.below(ROWS), rng.below(COLS));
            let n = 1 + rng.below(COLS - c);
            let goto = format!("\x1b[{};{}H", r + 1, c + 1);
            let piece = match rng.below(9) {
                0 => {
                    active = char::from(b'A' + u8::try_from(rng.below(4)).unwrap_or(0));
                    open(active)
                }
                1 => {
                    active = '.';
                    CLOSE.to_string()
                }
                2..=4 => {
                    shadow.cells[r][c..c + n].fill(active);
                    format!("{goto}{}", "x".repeat(n))
                }
                5 => {
                    let (from, to, mode) =
                        [(c, COLS, 0), (0, c + 1, 1), (0, COLS, 2)][rng.below(3)];
                    shadow.cells[r][from..to].fill('.');
                    format!("{goto}\x1b[{mode}K")
                }
                6 => {
                    shadow.cells[r][c..c + n].fill('.');
                    format!("{goto}\x1b[{n}X")
                }
                7 => {
                    shadow.cells[r][c..].rotate_right(n);
                    shadow.cells[r][c..c + n].fill('.');
                    format!("{goto}\x1b[{n}@")
                }
                _ if rng.below(2) == 0 => {
                    shadow.cells[r][c..].rotate_left(n);
                    shadow.cells[r][COLS - n..].fill('.');
                    format!("{goto}\x1b[{n}P")
                }
                _ => {
                    shadow.cells.iter_mut().for_each(|row| row.fill('.'));
                    "\x1b[2J".to_string()
                }
            };
            feed(&mut p, &piece);
            stream.push_str(&piece);
            assert_eq!(
                screen_marks(&p),
                shadow.rows(),
                "seed {seed} step {step}: {stream:?}"
            );
        }
    }
}

#[test]
fn a_region_scroll_moves_links_with_their_rows() {
    let mut p = parser(5, 8);
    for (i, name) in ('A'..='E').enumerate() {
        feed(
            &mut p,
            &format!("\x1b[{};1H{}xxx{CLOSE}", i + 1, open(name)),
        );
    }
    feed(&mut p, "\x1b[2;4r\x1b[4;1H\n");
    assert_eq!(
        screen_marks(&p),
        ["AAA.....", "CCC.....", "DDD.....", "........", "EEE....."]
    );
    feed(&mut p, "\x1b[T");
    assert_eq!(
        screen_marks(&p),
        ["AAA.....", "........", "CCC.....", "DDD.....", "EEE....."]
    );
}

#[test]
fn insert_and_delete_line_move_links_with_their_rows() {
    let mut p = parser(5, 8);
    for (i, name) in ('A'..='E').enumerate() {
        feed(
            &mut p,
            &format!("\x1b[{};1H{}xxx{CLOSE}", i + 1, open(name)),
        );
    }
    feed(&mut p, "\x1b[2;1H\x1b[L");
    assert_eq!(
        screen_marks(&p),
        ["AAA.....", "........", "BBB.....", "CCC.....", "DDD....."]
    );
    feed(&mut p, "\x1b[2M");
    assert_eq!(
        screen_marks(&p),
        ["AAA.....", "CCC.....", "DDD.....", "........", "........"]
    );
}

#[test]
fn character_edits_move_links_with_their_cells() {
    let mut p = parser(2, 8);
    feed(&mut p, &format!("{}wxyz{CLOSE}uv", open('A')));
    feed(&mut p, "\x1b[1;1H\x1b[2@");
    assert_eq!(marks(&p, 0), "..AAAA..");
    feed(&mut p, "\x1b[2P");
    assert_eq!(marks(&p, 0), "AAAA....");
    feed(&mut p, "\x1b[2X");
    assert_eq!(marks(&p, 0), "..AA....");
    feed(&mut p, "\x1b[1;4H\x1b[K");
    assert_eq!(marks(&p, 0), "..A.....");
    feed(&mut p, "\x1b[1;3H\x1b[1K");
    assert_eq!(marks(&p, 0), "........");
}

#[test]
fn reflow_keeps_links_on_their_text() {
    let mut p = parser(4, 12);
    feed(
        &mut p,
        &format!("{}aaaa{CLOSE}bbbb{}cccc{CLOSE}", open('A'), open('C')),
    );
    assert_eq!(marks(&p, 0), "AAAA....CCCC");

    p.resize(4, 5);
    finish_reflow(&mut p);
    assert_eq!(&screen_marks(&p)[..3], ["AAAA.", "...CC", "CC..."]);

    p.resize(4, 12);
    finish_reflow(&mut p);
    assert_eq!(marks(&p, 0), "AAAA....CCCC");
}

#[test]
fn reflow_keeps_the_link_of_a_wide_character() {
    let mut p = parser(4, 4);
    feed(&mut p, &format!("{}\u{4e2d}{CLOSE}a", open('A')));
    assert_eq!(marks(&p, 0), "AA..");
    p.resize(4, 2);
    finish_reflow(&mut p);
    assert_eq!(&screen_marks(&p)[..2], ["AA", ".."]);
}

#[test]
fn scrollback_rows_keep_their_links() {
    let mut p = parser(3, 8);
    for name in 'A'..='F' {
        feed(&mut p, &format!("{}x{CLOSE}\r\n", open(name)));
    }
    assert_eq!(
        stored_marks(&p),
        [
            "A.......", "B.......", "C.......", "D.......", "E.......", "F.......", "........",
        ]
    );
    let first = p.scrollback().first_abs();
    assert_eq!(
        p.hyperlink_at(first, 0).map(|l| l.uri.as_str()),
        Some("http://l/A")
    );
    assert!(p.hyperlink_at(first, 1).is_none());
    let history = p.scrollback().iter().filter(|row| row.has_links()).count();
    assert_eq!(history, p.scrollback().len());
}

#[test]
fn a_combining_mark_keeps_the_link_of_its_cell() {
    let mut p = parser(2, 8);
    feed(&mut p, &format!("{}e\u{301}x{CLOSE}", open('A')));
    assert_eq!(marks(&p, 0), "AA......");
    feed(&mut p, "\u{301}");
    assert_eq!(marks(&p, 0), "AA......", "joined after the link was closed");
}

#[test]
fn scrolling_the_screen_keeps_links_on_their_rows() {
    let mut p = parser(3, 6);
    for (i, name) in ('A'..='C').enumerate() {
        feed(&mut p, &format!("\x1b[{};1H{}xx{CLOSE}", i + 1, open(name)));
    }
    let top = p.grid().abs_row(p.scrollback(), 0);
    feed(&mut p, "\x1b[S");
    assert_eq!(screen_marks(&p), ["BB....", "CC....", "......"]);
    assert_eq!(
        marks_at(&p, top),
        "AA....",
        "found by absolute row in history"
    );
    feed(&mut p, "\x1b[T");
    assert_eq!(screen_marks(&p), ["......", "BB....", "CC...."]);
}

#[test]
fn links_leave_the_screen_with_the_alternate_screen() {
    let mut p = parser(3, 6);
    feed(&mut p, &format!("{}ab{CLOSE}", open('A')));
    feed(&mut p, "\x1b[?1049h");
    assert_eq!(screen_marks(&p), ["......", "......", "......"]);
    feed(&mut p, &format!("\x1b[2;1H{}cd{CLOSE}", open('B')));
    assert_eq!(screen_marks(&p), ["......", "BB....", "......"]);
    feed(&mut p, "\x1b[?1049l");
    assert_eq!(screen_marks(&p), ["AA....", "......", "......"]);
    feed(&mut p, "\x1b[?1049h");
    assert_eq!(screen_marks(&p), ["......", "......", "......"]);
}

#[test]
fn erase_display_and_reset_remove_links() {
    let mut p = parser(2, 6);
    feed(&mut p, &format!("{}ab{CLOSE}\x1b[2J", open('A')));
    assert_eq!(screen_marks(&p), ["......", "......"]);

    feed(&mut p, &format!("{}ab\x1bc", open('A')));
    assert_eq!(screen_marks(&p), ["......", "......"]);
    feed(&mut p, "c");
    assert_eq!(marks(&p, 0), "......", "RIS closes the open link");

    feed(&mut p, &format!("{}\x1b[2;1Hab{CLOSE}", open('A')));
    feed(&mut p, "\x1b[3J");
    assert_eq!(marks(&p, 1), "AA....", "ED 3 only drops history");
}

#[test]
fn reflow_keeps_every_cell_of_a_link_wrapped_over_three_rows() {
    let mut p = parser(4, 10);
    feed(&mut p, &format!("{}{}{CLOSE}", open('A'), "x".repeat(25)));
    assert_eq!(
        &screen_marks(&p)[..3],
        ["AAAAAAAAAA", "AAAAAAAAAA", "AAAAA....."]
    );

    p.resize(4, 7);
    finish_reflow(&mut p);
    let rows = stored_marks(&p);
    let linked: usize = rows.iter().map(|r| r.matches('A').count()).sum();
    assert_eq!(linked, 25, "{rows:?}");
    assert_eq!(rows.iter().filter(|r| r.as_str() == "AAAAAAA").count(), 3);

    p.resize(4, 40);
    finish_reflow(&mut p);
    let rows = stored_marks(&p);
    let line = rows.iter().find(|r| r.contains('A')).expect("linked row");
    assert_eq!(line, &format!("{}{}", "A".repeat(25), ".".repeat(15)));
    assert_eq!(
        rows.iter().map(|r| r.matches('A').count()).sum::<usize>(),
        25
    );
}

#[test]
fn a_link_cut_by_a_shrink_stays_on_its_text() {
    let mut p = parser(4, 10);
    feed(&mut p, &format!("ab{}cdefgh{CLOSE}", open('A')));
    assert_eq!(marks(&p, 0), "..AAAAAA..");
    p.resize(4, 5);
    finish_reflow(&mut p);
    assert_eq!(&screen_marks(&p)[..2], ["..AAA", "AAA.."]);
    p.resize(4, 10);
    finish_reflow(&mut p);
    assert_eq!(marks(&p, 0), "..AAAAAA..");
}

#[test]
fn many_distinct_links_stay_within_the_scrollback_bounds() {
    let config = ScrollbackConfig {
        max_lines: 1000,
        max_bytes: 256 * 1024,
    };
    let mut p = TermParser::new(
        Grid::new(24, 80),
        Scrollback::new(config),
        Box::new(DenyAll),
        Box::new(NullReply),
    );
    // 5000 lines of 20 linked characters: 100k cells, one link per line.
    for i in 0..5000 {
        let line = format!("\x1b]8;;http://l/{i}\x1b\\{}{CLOSE}\r\n", "x".repeat(20));
        feed(&mut p, &line);
    }
    let sb = p.scrollback();
    assert!(sb.len() <= 1000, "{}", sb.len());
    assert!(sb.byte_size() <= config.max_bytes, "{}", sb.byte_size());
    let abs = sb.first_abs();
    assert!(p.hyperlink_at(abs, 5).is_some());
    let live = p.grid().rows();
    assert!(
        (0..live).all(|r| p.grid().row(r).is_some_and(|row| row.heap_bytes() < 1024)),
        "screen rows hold one link each"
    );
}

#[test]
fn a_linked_space_is_stored_and_a_wide_character_links_both_halves() {
    let mut p = parser(2, 8);
    feed(&mut p, &format!("{}  \u{4e2d} {CLOSE}", open('A')));
    assert_eq!(marks(&p, 0), "AAAAA...");
    let row = p.grid().row(0).expect("row");
    assert_eq!(row.len(), 5);
}

#[test]
fn text_without_links_allocates_no_link_table() {
    let mut p = parser(3, 20);
    feed(
        &mut p,
        "plain text\r\nmore\r\n\x1b[2J\x1b[2Lagain\r\n\r\n\r\n",
    );
    let (grid, sb) = (p.grid(), p.scrollback());
    let last = grid.abs_row(sb, grid.rows() - 1);
    for abs in sb.first_abs()..=last {
        let row = grid.history_row(sb, abs).expect("row");
        assert!(!row.has_links());
    }
}

#[test]
fn a_row_holds_a_bounded_number_of_distinct_links() {
    let mut row = Row::new(400);
    for col in 0..400 {
        row.put(col, "x", AttrId::DEFAULT, false);
    }
    let shared_first = link("0");
    for col in 0..=MAX_ROW_LINKS {
        let target = if col == 0 {
            Arc::clone(&shared_first)
        } else {
            link(&col.to_string())
        };
        row.set_link(col, &target);
    }
    let linked = |row: &Row| (0..400).filter(|&c| row.link(c).is_some()).count();
    assert_eq!(linked(&row), MAX_ROW_LINKS);
    assert!(row.link(MAX_ROW_LINKS).is_none());

    // The same allocation takes no further slot.
    let first = Arc::clone(&shared_first);
    row.set_link(300, &first);
    assert_eq!(linked(&row), MAX_ROW_LINKS + 1);
    assert_eq!(row.cell(300).link_slot(), row.cell(0).link_slot());

    // Overwriting a linked cell frees its slot for a new link.
    row.put(3, "y", AttrId::DEFAULT, false);
    row.put(301, "y", AttrId::DEFAULT, false);
    row.set_link(MAX_ROW_LINKS, &link("new"));
    assert_eq!(mark(row.link(MAX_ROW_LINKS)), 'w');
    assert!(row.link(3).is_none());
    assert_eq!(row.link(4).map(|l| l.uri.as_str()), Some("http://l/4"));
}

#[test]
fn a_link_does_not_outlive_its_cells() {
    let mut row = Row::new(10);
    row.put(0, "x", AttrId::DEFAULT, false);
    row.set_link(0, &link("A"));
    assert!(row.has_links());
    row.erase(0, 10, AttrId::DEFAULT);
    row.compact();
    assert!(!row.has_links());
    assert_eq!(row.heap_bytes(), 0);
}

#[test]
fn a_reopened_link_reuses_its_slot_without_a_value_scan() {
    let mut p = parser(2, 600);
    let uri = |i: usize| format!("http://l/{i:0>2000}");
    let mut stream = String::new();
    for i in 0..254 {
        stream.push_str(&format!("\x1b]8;;{}\x1b\\x{CLOSE}", uri(i)));
    }
    stream.push_str(&format!("\x1b]8;;{}\x1b\\y{CLOSE}", uri(0)));
    feed(&mut p, &stream);
    let row = p.grid().row(0).expect("row");
    assert_eq!(row.cell(254).link_slot(), row.cell(0).link_slot());
}

#[test]
fn links_over_the_length_caps_are_dropped() {
    let mut p = parser(2, 20);
    let long_uri = "u".repeat(2100);
    feed(
        &mut p,
        &format!("\x1b]8;;http://l/{long_uri}\x1b\\x{CLOSE}"),
    );
    assert!(p.grid().row(0).is_some_and(|row| row.link(0).is_none()));

    let long_id = "i".repeat(251);
    feed(
        &mut p,
        &format!("\x1b]8;id={long_id};http://l/a\x1b\\y{CLOSE}"),
    );
    assert!(p.grid().row(0).is_some_and(|row| row.link(1).is_none()));

    let max_id = "i".repeat(250);
    feed(
        &mut p,
        &format!("\x1b]8;id={max_id};http://l/a\x1b\\z{CLOSE}"),
    );
    assert!(p.grid().row(0).is_some_and(|row| row.link(2).is_some()));
}

#[test]
fn link_text_counts_against_the_scrollback_budget() {
    let config = ScrollbackConfig {
        max_lines: 100_000,
        max_bytes: 512 * 1024,
    };
    let mut p = TermParser::new(
        Grid::new(4, 20),
        Scrollback::new(config),
        Box::new(DenyAll),
        Box::new(NullReply),
    );
    let padding = "p".repeat(2000);
    for i in 0..2000 {
        feed(
            &mut p,
            &format!("\x1b]8;;http://l/{i}/{padding}\x1b\\x{CLOSE}\r\n"),
        );
    }
    let sb = p.scrollback();
    assert!(sb.byte_size() <= config.max_bytes, "{}", sb.byte_size());
    assert!(sb.len() < 500, "{}", sb.len());
}
