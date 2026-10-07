//! OSC 8 links stored on the cells: agreement with the row-keyed store where
//! that is right, and the cases where only the cell storage follows the text.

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

/// The link of each column of visible row `r` as the last character of its
/// URI, or `.`.
fn marks(p: &TermParser, r: usize) -> String {
    let row = p.grid().row(r).expect("row");
    (0..p.grid().cols()).map(|c| mark(row.link(c))).collect()
}

fn screen_marks(p: &TermParser) -> Vec<String> {
    (0..p.grid().rows()).map(|r| marks(p, r)).collect()
}

/// [`marks`] for every row of history and screen, as the cells store them.
fn stored_marks(p: &TermParser) -> Vec<String> {
    let (grid, sb) = (p.grid(), p.scrollback());
    let last = grid.abs_row(sb, grid.rows() - 1);
    (sb.first_abs()..=last)
        .map(|abs| {
            let row = grid.history_row(sb, abs).expect("row");
            (0..grid.cols()).map(|c| mark(row.link(c))).collect()
        })
        .collect()
}

/// [`stored_marks`] as the row-keyed store reports them.
fn ranged_marks(p: &TermParser) -> Vec<String> {
    let (grid, sb) = (p.grid(), p.scrollback());
    let last = grid.abs_row(sb, grid.rows() - 1);
    (sb.first_abs()..=last)
        .map(|abs| {
            (0..grid.cols())
                .map(|c| mark(p.hyperlink_at(abs, c)))
                .collect()
        })
        .collect()
}

fn finish_reflow(p: &mut TermParser) {
    while p.reflow_step(64).is_pending() {}
}

#[test]
fn stored_links_agree_with_the_row_keyed_store_on_random_streams() {
    for seed in 0..60 {
        let mut rng = Rng::new(seed);
        let mut p = parser(6, 10);
        let mut stream = String::new();
        for step in 0..150 {
            let piece = match rng.below(9) {
                0 => open(char::from(b'A' + u8::try_from(rng.below(4)).unwrap_or(0))),
                1 => CLOSE.to_string(),
                2..=4 => (0..=rng.below(14))
                    .map(|_| ['a', 'b', ' ', 'c', '-'][rng.below(5)])
                    .collect(),
                5 | 6 => "\r\n".to_string(),
                7 => format!("\x1b[{};{}H", 1 + rng.below(6), 1 + rng.below(10)),
                _ => "\x1b[2J".to_string(),
            };
            feed(&mut p, &piece);
            stream.push_str(&piece);
            assert_eq!(
                stored_marks(&p),
                ranged_marks(&p),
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
    assert_eq!(stored_marks(&p), ranged_marks(&p));
    let history = p.scrollback().iter().filter(|row| row.has_links()).count();
    assert_eq!(history, p.scrollback().len());
}

#[test]
fn a_combining_mark_keeps_the_link_of_its_cell() {
    let mut p = parser(2, 8);
    feed(&mut p, &format!("{}e\u{301}x{CLOSE}", open('A')));
    assert_eq!(marks(&p, 0), "AA......");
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
    for col in 0..=MAX_ROW_LINKS {
        row.set_link(col, &link(&col.to_string()));
    }
    let linked = |row: &Row| (0..400).filter(|&c| row.link(c).is_some()).count();
    assert_eq!(linked(&row), MAX_ROW_LINKS);
    assert!(row.link(MAX_ROW_LINKS).is_none());

    // The same target, even from another allocation, takes no further slot.
    row.set_link(300, &link("0"));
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
