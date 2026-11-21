use super::*;
use crate::scrollback::ScrollbackConfig;

fn setup(rows: usize, cols: usize) -> (Grid, Scrollback) {
    (
        Grid::new(rows, cols),
        Scrollback::new(ScrollbackConfig::default()),
    )
}

fn put_str(grid: &mut Grid, sb: &mut Scrollback, s: &str) {
    let mut rest = s;
    while !rest.is_empty() {
        let n = grid.write(sb, rest);
        rest = &rest[n..];
    }
}

#[test]
fn dimensions_are_clamped_not_panicking() {
    for (r, c) in [(0, 0), (usize::MAX, usize::MAX), (1, 1), (0, 80)] {
        let (mut grid, mut sb) = setup(r, c);
        assert!((MIN_ROWS..=MAX_ROWS).contains(&grid.rows()));
        assert!((MIN_COLS..=MAX_COLS).contains(&grid.cols()));
        put_str(&mut grid, &mut sb, "a中b");
        grid.set_cursor(usize::MAX, usize::MAX);
        grid.scroll_up(&mut sb, usize::MAX);
        grid.linefeed(&mut sb);
        if let Some(row) = grid.row_mut(0) {
            row.erase(usize::MAX, 0, AttrId::DEFAULT);
            row.erase(0, usize::MAX, AttrId::DEFAULT);
        }
        assert_eq!(grid.cursor().row, grid.rows() - 1);
    }
}

#[test]
fn col_of_grapheme_saturates_for_huge_indexes() {
    let (mut grid, mut sb) = setup(3, 10);
    put_str(&mut grid, &mut sb, "a中b");
    let row = grid.row(0).expect("row");
    assert_eq!(row.col_of_grapheme(0), 0);
    assert_eq!(row.col_of_grapheme(1), 1);
    assert_eq!(row.col_of_grapheme(2), 3);
    assert_eq!(row.col_of_grapheme(3), 4);
    assert_eq!(row.col_of_grapheme(usize::MAX), usize::MAX);
    let anchor = Anchor::new(0, usize::MAX);
    assert_eq!(grid.resolve_anchor(&sb, anchor), Some((0, 10)));
}

#[test]
fn trailing_blanks_are_not_stored() {
    let (mut grid, mut sb) = setup(3, 10);
    put_str(&mut grid, &mut sb, "ab   ");
    let row = grid.row(0).expect("row");
    assert_eq!(row.len(), 2);
    assert_eq!(row.text(), "ab");
    assert_eq!(grid.cursor().col, 5);
}

#[test]
fn wrap_sets_continuation_flag() {
    let (mut grid, mut sb) = setup(3, 4);
    put_str(&mut grid, &mut sb, "abcdef");
    assert!(grid.row(0).expect("row").is_wrapped());
    assert!(!grid.row(1).expect("row").is_wrapped());
    assert_eq!(grid.row(1).expect("row").text(), "ef");
}

#[test]
fn pending_wrap_holds_cursor_in_last_column() {
    let (mut grid, mut sb) = setup(3, 4);
    put_str(&mut grid, &mut sb, "abcd");
    let cur = grid.cursor();
    assert_eq!((cur.row, cur.col, cur.pending_wrap), (0, 3, true));
    assert!(!grid.row(0).expect("row").is_wrapped());
}

#[test]
fn wide_char_at_last_column_pads_and_wraps() {
    let (mut grid, mut sb) = setup(3, 4);
    put_str(&mut grid, &mut sb, "abc中");
    let row0 = grid.row(0).expect("row");
    assert!(row0.is_wrapped() && row0.is_padded());
    assert_eq!(row0.text(), "abc");
    assert_eq!(grid.row(1).expect("row").text(), "中");
    assert_eq!(grid.cursor().col, 2);
}

#[test]
fn overwriting_half_of_wide_char_blanks_both_halves() {
    let (mut grid, mut sb) = setup(2, 6);
    put_str(&mut grid, &mut sb, "中文");
    grid.set_cursor(0, 1);
    put_str(&mut grid, &mut sb, "x");
    let row = grid.row(0).expect("row");
    assert_eq!(row.text(), " x文");
    assert!(!row.cell(0).is_wide());
}

#[test]
fn combining_mark_joins_previous_cell() {
    let (mut grid, mut sb) = setup(2, 6);
    put_str(&mut grid, &mut sb, "e\u{301}x");
    let row = grid.row(0).expect("row");
    assert_eq!(row.grapheme(0), Some(Grapheme::Cluster("e\u{301}")));
    assert_eq!(row.text(), "e\u{301}x");
    assert_eq!(grid.cursor().col, 2);
}

#[test]
fn combining_mark_split_across_writes_still_joins() {
    let (mut grid, mut sb) = setup(2, 6);
    put_str(&mut grid, &mut sb, "e");
    put_str(&mut grid, &mut sb, "\u{301}");
    assert_eq!(grid.cursor().col, 1);
    assert_eq!(grid.row(0).expect("row").text(), "e\u{301}");
}

#[test]
fn join_that_widens_at_last_column_rewraps() {
    let (mut grid, mut sb) = setup(3, 4);
    put_str(&mut grid, &mut sb, "abc\u{2764}");
    assert_eq!(
        grid.cursor(),
        Cursor {
            row: 0,
            col: 3,
            pending_wrap: true
        }
    );
    put_str(&mut grid, &mut sb, "\u{fe0f}");
    assert!(grid.row(0).expect("row").is_padded());
    assert_eq!(grid.row(1).expect("row").text(), "\u{2764}\u{fe0f}");
    assert_eq!(grid.cursor().col, 2);
}

#[test]
fn linefeed_breaks_grapheme_join() {
    let (mut grid, mut sb) = setup(3, 6);
    put_str(&mut grid, &mut sb, "e");
    grid.carriage_return();
    grid.linefeed(&mut sb);
    put_str(&mut grid, &mut sb, "\u{301}");
    assert_eq!(grid.row(0).expect("row").text(), "e");
    assert!(grid.row(1).expect("row").is_empty());
}

#[test]
fn zero_width_space_attaches_without_advancing() {
    let (mut grid, mut sb) = setup(2, 6);
    put_str(&mut grid, &mut sb, "a\u{200b}b");
    assert_eq!(grid.cursor().col, 2);
    assert_eq!(grid.row(0).expect("row").text(), "a\u{200b}b");
}

#[test]
fn clusters_stop_growing_at_the_byte_cap() {
    let cluster_len = |grid: &Grid| match grid.row(0).expect("row").grapheme(0) {
        Some(Grapheme::Cluster(s)) => s.len(),
        other => panic!("expected a cluster, got {other:?}"),
    };
    for (base, link) in [
        ("e", "\u{301}"),
        ("\u{1100}", "\u{1100}"),
        ("\u{1f468}", "\u{200d}\u{1f468}"),
        ("a", "\u{200b}"),
    ] {
        let (mut grid, mut sb) = setup(2, 8);
        let links = link.repeat(MAX_CLUSTER_BYTES / link.len() + 3);
        put_str(&mut grid, &mut sb, &format!("{base}{links}"));
        let len = cluster_len(&grid);
        assert!(
            len <= MAX_CLUSTER_BYTES && len + link.len() > MAX_CLUSTER_BYTES,
            "{base:?}+{link:?}: {len} bytes"
        );
    }
    let (mut grid, mut sb) = setup(2, 8);
    put_str(
        &mut grid,
        &mut sb,
        &format!("e{}x", "\u{301}".repeat(10_000)),
    );
    assert_eq!(
        grid.row(0).expect("row").grapheme(1),
        Some(Grapheme::Char('x'))
    );
}

#[test]
fn control_characters_are_ignored() {
    let (mut grid, mut sb) = setup(2, 6);
    put_str(&mut grid, &mut sb, "a\n\u{1b}\u{9b}b");
    assert_eq!(grid.row(0).expect("row").text(), "ab");
}

#[test]
fn processing_cap_bounds_each_write_of_50mb_line() {
    let (mut grid, mut sb) = setup(24, 80);
    let input = "x".repeat(50 * 1024 * 1024);
    let first = grid.write(&mut sb, &input);
    assert_eq!(
        first, WRITE_CHUNK_BYTES,
        "one call handles exactly one bounded chunk"
    );
    let second = grid.write(&mut sb, &input[first..]);
    assert_eq!(second, WRITE_CHUNK_BYTES);
    let expected_calls = input.len().div_ceil(WRITE_CHUNK_BYTES);
    assert_eq!(expected_calls, 800);
    assert!(sb.byte_size() <= sb.config().max_bytes);
}

#[test]
fn processing_cap_splits_on_char_boundary() {
    let (mut grid, mut sb) = setup(24, 80);
    let input = format!("{}é", "x".repeat(WRITE_CHUNK_BYTES - 1));
    let n = grid.write(&mut sb, &input);
    assert_eq!(n, WRITE_CHUNK_BYTES - 1);
    assert_eq!(grid.write(&mut sb, &input[n..]), 2);
}

#[test]
fn scrolled_rows_enter_scrollback_on_primary_only() {
    let (mut grid, mut sb) = setup(2, 10);
    for line in ["one", "two", "three"] {
        put_str(&mut grid, &mut sb, line);
        grid.carriage_return();
        grid.linefeed(&mut sb);
    }
    assert_eq!(sb.len(), 2);
    assert_eq!(sb.get(0).expect("row").text(), "one");
    assert!(grid.swap_alt());
    put_str(&mut grid, &mut sb, "alt");
    grid.linefeed(&mut sb);
    grid.linefeed(&mut sb);
    assert_eq!(sb.len(), 2, "alternate screen never scrolls into history");
    assert!(!grid.swap_alt());
    assert_eq!(grid.row(0).expect("row").text(), "three");
}

#[test]
fn alt_screen_starts_blank_at_primary_cursor() {
    let (mut grid, mut sb) = setup(3, 10);
    put_str(&mut grid, &mut sb, "hello");
    grid.swap_alt();
    assert!(grid.visible_rows().all(Row::is_empty));
    assert_eq!(grid.cursor().col, 5);
}

#[test]
fn erase_through_last_column_clears_wrap() {
    let (mut grid, mut sb) = setup(3, 4);
    put_str(&mut grid, &mut sb, "abcdef");
    let row = grid.row_mut(0).expect("row");
    row.erase(2, 4, AttrId::DEFAULT);
    assert!(!row.is_wrapped());
    assert_eq!(row.text(), "ab");
}

#[test]
fn erase_with_background_is_stored() {
    let (mut grid, _sb) = setup(3, 8);
    let attr = AttrId::default();
    let row = grid.row_mut(0).expect("row");
    row.erase(0, 3, attr);
    assert!(row.is_empty());
    let mut table = AttrTable::new();
    let bg = table.intern(Attrs {
        bg: crate::cell::Color::Indexed(4),
        ..Attrs::default()
    });
    row.erase(0, 3, bg);
    assert_eq!(row.len(), 3);
}

fn texts(grid: &Grid) -> Vec<String> {
    grid.visible_rows().map(Row::text).collect()
}

fn numbered(rows: usize, cols: usize) -> (Grid, Scrollback) {
    let (mut grid, mut sb) = setup(rows, cols);
    for r in 0..rows {
        grid.set_cursor(r, 0);
        put_str(&mut grid, &mut sb, &r.to_string());
    }
    (grid, sb)
}

#[test]
fn insert_and_delete_chars_shift_within_row() {
    let (mut grid, mut sb) = setup(2, 6);
    put_str(&mut grid, &mut sb, "abcdef");
    grid.set_cursor(0, 1);
    grid.insert_chars(2, AttrId::DEFAULT);
    assert_eq!(grid.row(0).expect("row").text(), "a  bcd");
    grid.delete_chars(3, AttrId::DEFAULT);
    assert_eq!(grid.row(0).expect("row").text(), "acd");
    grid.delete_chars(usize::MAX, AttrId::DEFAULT);
    grid.insert_chars(usize::MAX, AttrId::DEFAULT);
    assert_eq!(grid.row(0).expect("row").text(), "a");
}

#[test]
fn insert_and_delete_chars_repair_wide_characters() {
    let (mut grid, mut sb) = setup(2, 6);
    put_str(&mut grid, &mut sb, "中文x");
    grid.set_cursor(0, 1);
    grid.insert_chars(1, AttrId::DEFAULT);
    let row = grid.row(0).expect("row");
    assert_eq!(row.text(), "   文x", "split wide char blanks both halves");
    assert!(row.cell(3).is_wide());
    grid.set_cursor(0, 4);
    grid.delete_chars(1, AttrId::DEFAULT);
    let row = grid.row(0).expect("row");
    assert_eq!(row.text(), "    x");
    assert!(row.cells().iter().all(|c| !c.is_wide() && !c.is_spacer()));
    grid.set_cursor(1, 0);
    put_str(&mut grid, &mut sb, "abcd中");
    grid.set_cursor(1, 0);
    grid.insert_chars(1, AttrId::DEFAULT);
    let row = grid.row(1).expect("row");
    assert_eq!(
        row.text(),
        " abcd",
        "wide char pushed half off the edge is dropped"
    );
    assert!(row.cells().iter().all(|c| !c.is_wide()));
}

#[test]
fn region_scroll_keeps_rows_outside_and_skips_history() {
    let (mut grid, mut sb) = numbered(5, 4);
    assert!(grid.set_scroll_region(1, 3));
    grid.set_cursor(3, 0);
    grid.linefeed(&mut sb);
    assert_eq!(texts(&grid), ["0", "2", "3", "", "4"]);
    assert_eq!(sb.len(), 0, "partial region never feeds history");
    grid.set_cursor(1, 0);
    grid.reverse_index();
    assert_eq!(texts(&grid), ["0", "", "2", "3", "4"]);
    grid.scroll_region_up(&mut sb, 2, AttrId::DEFAULT);
    assert_eq!(texts(&grid), ["0", "3", "", "", "4"]);
    grid.set_cursor(4, 0);
    grid.linefeed(&mut sb);
    assert_eq!(grid.cursor().row, 4, "below the region the cursor stops");
    assert_eq!(texts(&grid), ["0", "3", "", "", "4"]);
}

#[test]
fn invalid_scroll_regions_are_rejected() {
    let (mut grid, _sb) = setup(5, 4);
    assert!(!grid.set_scroll_region(3, 3));
    assert!(!grid.set_scroll_region(4, 1));
    assert!(!grid.set_scroll_region(0, 5));
    assert_eq!(grid.scroll_region(), (0, 4));
}

#[test]
fn full_region_scroll_feeds_history() {
    let (mut grid, mut sb) = numbered(3, 4);
    grid.scroll_region_up(&mut sb, 2, AttrId::DEFAULT);
    assert_eq!(sb.len(), 2);
    assert_eq!(texts(&grid), ["2", "", ""]);
}

#[test]
fn insert_and_delete_lines_stay_inside_region() {
    let (mut grid, _sb) = numbered(5, 4);
    grid.set_scroll_region(1, 3);
    grid.set_cursor(2, 2);
    grid.insert_lines(1, AttrId::DEFAULT);
    assert_eq!(texts(&grid), ["0", "1", "", "2", "4"]);
    assert_eq!(grid.cursor().col, 0);
    grid.delete_lines(usize::MAX, AttrId::DEFAULT);
    assert_eq!(texts(&grid), ["0", "1", "", "", "4"]);
    grid.set_cursor(4, 0);
    grid.insert_lines(1, AttrId::DEFAULT);
    assert_eq!(
        texts(&grid),
        ["0", "1", "", "", "4"],
        "outside region: no-op"
    );
}

#[test]
fn scroll_fill_carries_background() {
    let (mut grid, mut sb) = numbered(3, 4);
    let fill = grid.intern_attrs(Attrs {
        bg: crate::cell::Color::Indexed(4),
        ..Attrs::default()
    });
    grid.scroll_region_up(&mut sb, 1, fill);
    let row = grid.row(2).expect("row");
    assert_eq!(row.len(), 4);
    assert!(row.cells().iter().all(|c| c.attr() == fill));
}

/// A row that scrolls or is inserted away comes back exactly as a new blank row
/// would, whatever it held (wide characters, clusters, a wrap flag).
#[test]
fn rows_blanked_by_edits_equal_new_blank_rows() {
    let fill = AttrId::DEFAULT;
    let colored = {
        let mut grid = Grid::new(3, 12);
        grid.intern_attrs(Attrs {
            bg: crate::cell::Color::Indexed(4),
            ..Attrs::default()
        })
    };
    for fill in [fill, colored] {
        let mut expected = Row::new(12);
        if fill != AttrId::DEFAULT {
            expected.erase(0, 12, fill);
        }
        for edit in 0..4 {
            let (mut grid, mut sb) = setup(3, 12);
            put_str(&mut grid, &mut sb, "e\u{301}中x 中e\u{301}e\u{301} wrap me");
            grid.set_cursor(0, 0);
            match edit {
                0 => grid.scroll_region_up(&mut sb, 9, fill),
                1 => grid.scroll_region_down(9, fill),
                2 => grid.insert_lines(9, fill),
                _ => grid.delete_lines(9, fill),
            }
            for row in grid.visible_rows() {
                assert_eq!(format!("{row:?}"), format!("{expected:?}"), "edit {edit}");
            }
        }
    }
}

/// Scrolls and line edits that blank whole rows reuse the rows' storage: tens of
/// thousands of them per second would otherwise be an allocation each (7 times
/// slower on a 4096 row window).
#[test]
fn blanking_rows_with_a_background_reuses_their_storage() {
    let (mut grid, mut sb) = setup(8, 40);
    grid.fill_screen('E');
    let fill = grid.intern_attrs(Attrs {
        bg: crate::cell::Color::Indexed(4),
        ..Attrs::default()
    });
    let storage = |grid: &Grid| {
        let mut ptrs: Vec<_> = grid.visible_rows().map(|r| r.cells().as_ptr()).collect();
        ptrs.sort();
        ptrs
    };
    let before = storage(&grid);
    grid.set_cursor(0, 0);
    grid.delete_lines(usize::MAX, fill);
    assert_eq!(storage(&grid), before, "delete lines");
    grid.insert_lines(usize::MAX, fill);
    assert_eq!(storage(&grid), before, "insert lines");
    grid.scroll_region_down(usize::MAX, fill);
    assert_eq!(storage(&grid), before, "scroll down");
    assert!(
        grid.row(7)
            .expect("row")
            .cells()
            .iter()
            .all(|c| c.attr() == fill)
    );
    let _ = &mut sb;
}

#[test]
fn autowrap_off_overwrites_last_column() {
    let (mut grid, mut sb) = setup(2, 4);
    grid.set_autowrap(false);
    put_str(&mut grid, &mut sb, "abcdef中");
    assert_eq!(texts(&grid), ["ab中", ""]);
    assert!(!grid.cursor().pending_wrap);
    assert!(!grid.row(0).expect("row").is_wrapped());
}

#[test]
fn save_and_restore_cursor_per_screen() {
    let (mut grid, mut sb) = setup(4, 8);
    let bold = Attrs {
        flags: crate::cell::AttrFlags::BOLD,
        ..Attrs::default()
    };
    grid.set_pen(bold);
    put_str(&mut grid, &mut sb, "abcdefgh");
    grid.save_cursor();
    grid.set_pen(Attrs::default());
    grid.set_cursor(2, 1);
    grid.swap_alt();
    grid.restore_cursor();
    assert_eq!(grid.cursor(), Cursor::default(), "alt has no saved cursor");
    grid.swap_alt();
    grid.restore_cursor();
    assert_eq!(
        grid.cursor(),
        Cursor {
            row: 0,
            col: 7,
            pending_wrap: true
        }
    );
    assert_eq!(grid.attrs().get(grid.pen()), bold);
    grid.resize(&mut sb, 2, 4);
    grid.restore_cursor();
    assert_eq!(grid.cursor().col, 3, "restored position is clamped");
    assert!(!grid.cursor().pending_wrap);
}

#[test]
fn erase_in_line_and_display_modes() {
    let (mut grid, mut sb) = setup(3, 4);
    for r in 0..3 {
        grid.set_cursor(r, 0);
        put_str(&mut grid, &mut sb, "abcd");
    }
    grid.set_cursor(1, 1);
    grid.erase_in_line(EraseMode::ToEnd, AttrId::DEFAULT);
    assert_eq!(texts(&grid), ["abcd", "a", "abcd"]);
    grid.set_cursor(2, 2);
    grid.erase_in_line(EraseMode::ToStart, AttrId::DEFAULT);
    assert_eq!(texts(&grid), ["abcd", "a", "   d"]);
    grid.set_cursor(1, 0);
    grid.erase_in_display(EraseMode::ToEnd, AttrId::DEFAULT);
    assert_eq!(texts(&grid), ["abcd", "", ""]);
    put_str(&mut grid, &mut sb, "xy");
    grid.set_cursor(1, 0);
    grid.erase_in_display(EraseMode::ToStart, AttrId::DEFAULT);
    assert_eq!(texts(&grid), ["", " y", ""]);
    grid.erase_chars(usize::MAX, AttrId::DEFAULT);
    grid.erase_in_display(EraseMode::All, AttrId::DEFAULT);
    assert!(grid.visible_rows().all(Row::is_empty));
}

#[test]
fn fill_screen_clears_wrap_padding_and_clusters() {
    let (mut grid, mut sb) = setup(2, 3);
    put_str(&mut grid, &mut sb, "ab\u{4e2d}e\u{301}");
    assert!(grid.row(0).expect("row").is_padded());
    grid.fill_screen('E');
    for r in 0..2 {
        let row = grid.row(r).expect("row");
        assert_eq!(row.text(), "EEE");
        assert!(!row.is_wrapped() && !row.is_padded());
        assert!((0..3).all(|c| row.grapheme(c) == Some(Grapheme::Char('E'))));
    }
}

#[test]
fn fill_screen_writes_every_cell() {
    let (mut grid, mut sb) = setup(2, 3);
    put_str(&mut grid, &mut sb, "中");
    grid.fill_screen('E');
    assert_eq!(texts(&grid), ["EEE", "EEE"]);
}

#[test]
fn resize_resets_scroll_region() {
    let (mut grid, mut sb) = setup(5, 4);
    grid.set_scroll_region(1, 2);
    grid.resize(&mut sb, 8, 4);
    assert_eq!(grid.scroll_region(), (0, 7));
}

#[test]
fn cluster_table_stays_bounded_under_overwrite() {
    let (mut grid, mut sb) = setup(2, 8);
    for _ in 0..1000 {
        grid.set_cursor(0, 0);
        put_str(&mut grid, &mut sb, "e\u{301}");
    }
    let row = grid.row(0).expect("row");
    assert!(row.clusters.len() <= 2 * 8 + 1);
    assert_eq!(row.text(), "e\u{301}");
}

#[test]
fn char_width_is_the_cluster_width_of_one_character() {
    let mut buf = [0; 4];
    for c in ('\0'..=char::MAX).filter(|c| !c.is_control()) {
        assert_eq!(
            char_width(c),
            cluster_width(c.encode_utf8(&mut buf)),
            "U+{:04X}",
            c as u32
        );
    }
}

/// Two `never_clusters` characters must never form one cluster. The break
/// rules join a pair only when one side is Extend, ZWJ or SpacingMark, is
/// Prepend, is Hangul jamo or a syllable, or both are regional indicators,
/// so each character is checked against a sample of every such class on
/// both sides (and against Extended_Pictographic, which the doc promises).
#[test]
fn never_clusters_characters_are_plain_other() {
    let single = |text: &str| is_single_grapheme(text);
    let base = 'a';
    let (jamo_l, jamo_v, jamo_t) = ('\u{1100}', '\u{1161}', '\u{11a8}');
    let indicator = '\u{1f1e6}';
    let mut checked = 0;
    for c in ('\0'..=char::MAX).filter(|&c| never_clusters(c)) {
        let after = |a: char| single(&format!("{a}{c}"));
        let before = |b: char| single(&format!("{c}{b}"));
        let class = format!("U+{:04X}", c as u32);
        assert!(
            !after(base),
            "{class} joins a base: Extend, ZWJ or SpacingMark"
        );
        assert!(!before(base), "{class} is Prepend");
        for jamo in [jamo_l, jamo_v, jamo_t] {
            assert!(!after(jamo) && !before(jamo), "{class} joins Hangul jamo");
        }
        assert!(!after(indicator), "{class} is a regional indicator");
        assert!(
            !single(&format!("{c}\u{200d}\u{1f600}")),
            "{class} is Extended_Pictographic"
        );
        checked += 1;
    }
    assert!(checked > 25_000, "{checked}");
}

/// Runs a deterministic operation stream, printing text through `print`.
fn run_ops(
    seed: u64,
    (rows, cols): (usize, usize),
    print: fn(&mut Grid, &mut Scrollback, &str),
) -> (Grid, Scrollback) {
    let (mut grid, mut sb) = setup(rows, cols);
    let mut rng = test_rng::Rng::new(seed);
    let pens = [
        Attrs::default(),
        Attrs {
            flags: crate::cell::AttrFlags::BOLD,
            ..Attrs::default()
        },
        Attrs {
            bg: crate::cell::Color::Indexed(4),
            ..Attrs::default()
        },
    ];
    let texts = [
        "ab c",
        " ",
        "x",
        "中",
        "中文 日本語",
        "é",
        "e\u{301}",
        "\u{200d}",
        "\u{600}",
        "\u{1100}\u{1161}",
        "😀",
        "z",
    ];
    for _ in 0..400 {
        match rng.below(24) {
            0 => grid.carriage_return(),
            1 => grid.linefeed(&mut sb),
            2 => grid.set_cursor(rng.below(rows + 1), rng.below(cols + 1)),
            3 => grid.set_autowrap(rng.below(4) != 0),
            4 => grid.set_pen(pens[rng.below(pens.len())]),
            5 => grid.erase_in_line(
                [EraseMode::ToEnd, EraseMode::ToStart, EraseMode::All][rng.below(3)],
                AttrId::DEFAULT,
            ),
            6 => grid.insert_chars(1 + rng.below(3), AttrId::DEFAULT),
            7 => grid.delete_chars(1 + rng.below(3), AttrId::DEFAULT),
            8 => grid.erase_chars(1 + rng.below(3), AttrId::DEFAULT),
            9 => {
                grid.swap_alt();
            }
            _ => {
                let mut text = String::new();
                for _ in 0..1 + rng.below(4) {
                    text.push_str(texts[rng.below(texts.len())]);
                }
                print(&mut grid, &mut sb, &text);
            }
        }
    }
    (grid, sb)
}

fn assert_same(a: &(Grid, Scrollback), b: &(Grid, Scrollback), what: &str) {
    let ((ga, sa), (gb, sb)) = (a, b);
    assert_eq!(ga.cursor(), gb.cursor(), "{what}: cursor");
    assert_eq!(ga.last_printed(), gb.last_printed(), "{what}: last printed");
    assert_eq!(ga.is_alt(), gb.is_alt(), "{what}: screen");
    for (i, (ra, rb)) in ga.visible_rows().zip(gb.visible_rows()).enumerate() {
        assert_eq!(ra.cells(), rb.cells(), "{what}: row {i} cells");
        assert_eq!(ra.text(), rb.text(), "{what}: row {i} text");
        assert_eq!(ra.is_wrapped(), rb.is_wrapped(), "{what}: row {i} wrap");
        assert_eq!(ra.is_padded(), rb.is_padded(), "{what}: row {i} pad");
    }
    assert_eq!(sa.len(), sb.len(), "{what}: history length");
    for i in 0..sa.len() {
        let (ra, rb) = (sa.get(i).expect("row"), sb.get(i).expect("row"));
        assert_eq!(ra.cells(), rb.cells(), "{what}: history {i} cells");
        assert_eq!(ra.is_wrapped(), rb.is_wrapped(), "{what}: history {i} wrap");
        assert_eq!(ra.is_padded(), rb.is_padded(), "{what}: history {i} pad");
    }
}

/// An [`AsciiRun`] must leave the grid exactly as printing each character with
/// [`Grid::print`] would, whatever state the operation stream has reached.
#[test]
fn ascii_run_matches_printing_one_by_one() {
    fn one_by_one(grid: &mut Grid, sb: &mut Scrollback, text: &str) {
        for c in text.chars() {
            grid.print(sb, c);
        }
    }
    fn queued(grid: &mut Grid, sb: &mut Scrollback, text: &str) {
        let mut run = AsciiRun::default();
        for c in text.chars() {
            if !run.push(grid, c) {
                run.flush(grid, sb);
                grid.print(sb, c);
            }
        }
        run.flush(grid, sb);
    }
    for seed in 1..=60 {
        for dims in [(4, 6), (3, 2), (5, 17)] {
            let a = run_ops(seed, dims, one_by_one);
            let b = run_ops(seed, dims, queued);
            assert_same(&a, &b, &format!("seed {seed} {dims:?}"));
        }
    }
}

#[test]
fn ascii_run_declines_what_it_cannot_match() {
    let (mut grid, mut sb) = setup(2, 4);
    let mut run = AsciiRun::default();
    put_str(&mut grid, &mut sb, "abcd");
    assert!(grid.cursor().pending_wrap);
    assert!(!run.push(&grid, 'x'), "pending wrap");
    grid.set_cursor(1, 0);
    put_str(&mut grid, &mut sb, "\u{600}");
    assert!(!run.push(&grid, 'x'), "a Prepend character joins ASCII");
    assert!(!run.push(&grid, '中'), "not ASCII");
    assert!(!run.push(&grid, '\u{7f}'), "control");
    assert!(run.is_empty());

    // A run stops at the end of the row.
    grid.set_cursor(0, 1);
    grid.print(&mut sb, 'a');
    assert!(run.push(&grid, 'b'));
    assert!(run.push(&grid, 'c'));
    assert!(!run.push(&grid, 'd'), "no room: column 4 does not exist");
    run.flush(&mut grid, &mut sb);
    assert!(run.is_empty());
    assert_eq!(grid.row(0).expect("row").text(), "aabc");
    assert!(grid.cursor().pending_wrap);

    // Half of a wide character takes the repair path, and still comes out right.
    let (mut grid, mut sb) = setup(1, 6);
    put_str(&mut grid, &mut sb, "中");
    grid.set_cursor(0, 1);
    assert!(run.push(&grid, 'x'));
    run.flush(&mut grid, &mut sb);
    assert_eq!(grid.row(0).expect("row").text(), " x");
}

#[test]
fn ascii_run_follows_text_that_cannot_join_it() {
    let (mut grid, mut sb) = setup(2, 12);
    let mut run = AsciiRun::default();
    put_str(&mut grid, &mut sb, "中é");
    assert!(
        run.push(&grid, 'x'),
        "kanji and Latin letters never join ASCII"
    );
    run.flush(&mut grid, &mut sb);
    assert_eq!(grid.row(0).expect("row").text(), "中éx");
    put_str(&mut grid, &mut sb, "😀");
    assert!(!run.push(&grid, 'y'), "an emoji may start a longer cluster");
}

#[test]
fn ascii_run_keeps_gaps_blank_and_trims_trailing_blanks() {
    let (mut grid, mut sb) = setup(1, 12);
    let mut run = AsciiRun::default();
    grid.set_cursor(0, 3);
    for c in "ab  ".chars() {
        assert!(run.push(&grid, c));
    }
    run.flush(&mut grid, &mut sb);
    let row = grid.row(0).expect("row");
    assert_eq!(row.len(), 5, "trailing blanks are not stored");
    assert_eq!(row.text(), "   ab");
    grid.set_cursor(0, 3);
    for c in "    ".chars() {
        assert!(run.push(&grid, c));
    }
    run.flush(&mut grid, &mut sb);
    assert!(
        grid.row(0).expect("row").is_empty(),
        "blanks overwrote the text"
    );
}

/// Scrolling reuses rows: history keeps the content, the screen gets a
/// blank row, and nothing leaks between them.
#[test]
fn scrolled_rows_are_reused_blank() {
    let (mut grid, mut sb) = setup(3, 8);
    for i in 0..40 {
        put_str(&mut grid, &mut sb, &format!("line{i}"));
        grid.set_pen(Attrs {
            flags: crate::cell::AttrFlags::BOLD,
            ..Attrs::default()
        });
        put_str(&mut grid, &mut sb, "e\u{301}");
        grid.set_pen(Attrs::default());
        grid.carriage_return();
        grid.linefeed(&mut sb);
    }
    assert_eq!(grid.row(2).expect("row").text(), "");
    assert!(
        grid.visible_rows()
            .all(|r| !r.is_wrapped() && !r.is_padded())
    );
    let last = sb.get(sb.len() - 1).expect("row");
    assert_eq!(last.text(), "line37e\u{301}");
    assert_eq!(grid.row(0).expect("row").text(), "line38e\u{301}");
    assert_eq!(last.width(), 8);
    // Rows leave the grid compact, as `Row::compact` leaves them.
    for row in sb.iter() {
        assert_eq!(row.cells.capacity(), row.cells.len());
        assert_eq!(row.clusters.capacity(), row.clusters.len());
    }
}

/// `Scrollback::commit` (row reuse) must store exactly what `Scrollback::push`
/// of the same row stores, evictions included, and leave the live row blank.
#[test]
fn commit_stores_what_push_stores() {
    let config = crate::scrollback::ScrollbackConfig {
        max_lines: 5,
        max_bytes: usize::MAX,
    };
    let (mut by_push, mut by_commit) = (Scrollback::new(config), Scrollback::new(config));
    let mut live = Row::new(10);
    let mut rng = test_rng::Rng::new(7);
    let mut table = AttrTable::new();
    let attrs = [
        AttrId::DEFAULT,
        table.intern(Attrs {
            bg: crate::cell::Color::Indexed(1),
            ..Attrs::default()
        }),
    ];
    // (text, wide)
    let pieces = [
        ("abc", false),
        (" ", false),
        ("中", true),
        ("e\u{301}", false),
        ("x", false),
        ("\u{1f469}\u{200d}\u{1f467}", true),
    ];
    for round in 0..200 {
        let mut row = Row::new(10);
        let mut col = 0;
        for _ in 0..rng.below(8) {
            let (text, wide) = pieces[rng.below(pieces.len())];
            row.put(col, text, attrs[rng.below(attrs.len())], wide);
            col += if wide { 2 } else { 1 };
            if col >= 10 {
                break;
            }
        }
        row.set_wrapped(round % 7 == 0);
        live.clone_from(&row);
        by_push.push(row.clone());
        by_commit.commit(&mut live, 10);
        assert!(live.is_empty() && !live.is_wrapped() && !live.is_padded());
        assert_eq!(live.width(), 10);
        assert_eq!(by_push.len(), by_commit.len(), "round {round}");
        assert_eq!(by_push.byte_size(), by_commit.byte_size(), "round {round}");
        assert_eq!(
            by_push.line_count(),
            by_commit.line_count(),
            "round {round}"
        );
        assert_eq!(by_push.first_abs(), by_commit.first_abs(), "round {round}");
        for (a, b) in by_push.iter().zip(by_commit.iter()) {
            assert_eq!(a.cells(), b.cells(), "round {round}");
            assert_eq!(a.is_wrapped(), b.is_wrapped());
            assert_eq!(a.width(), b.width());
            assert_eq!(a.heap_bytes(), b.heap_bytes(), "round {round}");
        }
    }
}
