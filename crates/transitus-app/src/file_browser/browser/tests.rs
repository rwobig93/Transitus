use jiff::tz::Offset;

use super::*;

fn entry(name: &str, kind: EntryKind) -> FileEntry {
    FileEntry {
        name: name.to_owned(),
        kind,
        size: Some(1),
        mode: Some(0o644),
        modified: None,
    }
}

fn listing(path: &str, names: &[(&str, EntryKind)]) -> Listing {
    Listing {
        path: path.to_owned(),
        entries: names.iter().map(|(n, k)| entry(n, *k)).collect(),
    }
}

#[test]
fn folders_sort_first_then_by_name_ignoring_case() {
    let sorted = sorted(vec![
        entry("b.txt", EntryKind::File),
        entry("Zeta", EntryKind::Dir),
        entry("A.txt", EntryKind::File),
        entry("alpha", EntryKind::Dir),
    ]);
    let names: Vec<_> = sorted.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["alpha", "Zeta", "A.txt", "b.txt"]);
}

#[test]
fn a_finished_load_replaces_the_entries_and_the_path() {
    let mut pane = Pane::new(Side::Remote, "/home/me");
    let ticket = pane.begin_load();
    assert_eq!(pane.load(), &Load::Loading);

    let applied = pane.finish_load(
        ticket,
        Ok(listing(
            "/srv",
            &[("b", EntryKind::File), ("a", EntryKind::Dir)],
        )),
    );

    assert!(applied);
    assert_eq!(pane.path(), "/srv");
    assert_eq!(pane.input(), "/srv");
    assert_eq!(pane.entries()[0].name, "a");
    assert_eq!(pane.load(), &Load::Idle);
}

#[test]
fn a_result_from_a_superseded_load_is_ignored() {
    let mut pane = Pane::new(Side::Remote, "/");
    let first = pane.begin_load();
    let second = pane.begin_load();

    assert!(!pane.finish_load(first, Ok(listing("/old", &[]))));
    assert_eq!(
        pane.load(),
        &Load::Loading,
        "still waiting for the newer load"
    );
    assert!(pane.finish_load(second, Ok(listing("/new", &[]))));
    assert_eq!(pane.path(), "/new");
}

#[test]
fn a_failed_load_keeps_the_old_entries_and_says_why() {
    let mut pane = Pane::new(Side::Remote, "/");
    let ticket = pane.begin_load();
    pane.finish_load(ticket, Ok(listing("/a", &[("f", EntryKind::File)])));
    let ticket = pane.begin_load();

    pane.finish_load(ticket, Err("permission denied".to_owned()));

    assert_eq!(pane.load(), &Load::Failed("permission denied".to_owned()));
    assert_eq!(pane.path(), "/a");
    assert_eq!(pane.entries().len(), 1);
}

#[test]
fn the_selection_survives_a_reload_only_while_the_entry_exists() {
    let mut pane = Pane::new(Side::Remote, "/");
    let ticket = pane.begin_load();
    pane.finish_load(
        ticket,
        Ok(listing(
            "/",
            &[("a", EntryKind::File), ("b", EntryKind::File)],
        )),
    );
    pane.select("a");
    pane.select("missing");
    assert_eq!(pane.selected(), Some("a"));

    let ticket = pane.begin_load();
    pane.finish_load(ticket, Ok(listing("/", &[("a", EntryKind::File)])));
    assert_eq!(pane.selected(), Some("a"));

    let ticket = pane.begin_load();
    pane.finish_load(ticket, Ok(listing("/", &[("b", EntryKind::File)])));
    assert_eq!(pane.selected(), None);
}

fn pane_with(names: &[&str]) -> Pane {
    let mut pane = Pane::new(Side::Remote, "/");
    let ticket = pane.begin_load();
    let entries: Vec<_> = names.iter().map(|n| (*n, EntryKind::File)).collect();
    pane.finish_load(ticket, Ok(listing("/", &entries)));
    pane
}

#[test]
fn the_selection_steps_through_the_entries_and_stops_at_the_ends() {
    let mut pane = pane_with(&["a", "b", "c"]);

    assert!(pane.move_selection(SelectMove::Next, 10));
    assert_eq!(
        pane.selected(),
        Some("a"),
        "nothing selected: Down picks the first"
    );
    assert!(pane.move_selection(SelectMove::Next, 10));
    assert!(pane.move_selection(SelectMove::Next, 10));
    assert_eq!(pane.selected(), Some("c"));
    assert!(
        !pane.move_selection(SelectMove::Next, 10),
        "no wrap past the end"
    );
    assert_eq!(pane.selected(), Some("c"));
    assert!(pane.move_selection(SelectMove::Previous, 10));
    assert_eq!(pane.selected(), Some("b"));
    assert!(pane.move_selection(SelectMove::First, 10));
    assert_eq!(pane.selected(), Some("a"));
    assert!(
        !pane.move_selection(SelectMove::Previous, 10),
        "no wrap past the start"
    );
    assert!(pane.move_selection(SelectMove::Last, 10));
    assert_eq!(pane.selected(), Some("c"));
}

#[test]
fn up_with_nothing_selected_picks_the_last_entry_and_an_empty_pane_stays_empty() {
    let mut pane = pane_with(&["a", "b"]);
    assert!(pane.move_selection(SelectMove::Previous, 10));
    assert_eq!(pane.selected(), Some("b"));

    let mut empty = pane_with(&[]);
    for step in [SelectMove::Next, SelectMove::Last, SelectMove::Previous] {
        assert!(!empty.move_selection(step, 10));
    }
    assert_eq!(empty.selected(), None);
}

#[test]
fn the_selection_never_moves_onto_a_row_the_view_does_not_draw() {
    let mut pane = pane_with(&["a", "b", "c", "d"]);

    assert!(pane.move_selection(SelectMove::Last, 2));
    assert_eq!(pane.selected(), Some("b"));
    assert!(!pane.move_selection(SelectMove::Next, 2));
    assert_eq!(pane.selected(), Some("b"));
}

#[test]
fn scrolling_reveals_a_selected_row_with_the_least_movement() {
    let mut pane = pane_with(&["a", "b", "c", "d", "e", "f"]);
    // Three rows of 10 fit; the list is scrolled down by one row.
    pane.set_viewport(Viewport {
        offset: 10.0,
        height: 30.0,
    });

    pane.select("a");
    assert_eq!(
        pane.reveal_offset(10.0),
        Some(0.0),
        "above the view: align to the top"
    );
    pane.select("b");
    assert_eq!(pane.reveal_offset(10.0), None, "the first visible row");
    pane.select("d");
    assert_eq!(pane.reveal_offset(10.0), None, "the last visible row");
    pane.select("e");
    assert_eq!(
        pane.reveal_offset(10.0),
        Some(20.0),
        "below the view: align to the bottom"
    );
    pane.select("f");
    assert_eq!(pane.reveal_offset(10.0), Some(30.0));
}

#[test]
fn nothing_scrolls_before_the_view_reported_its_size_or_without_a_selection() {
    let mut pane = pane_with(&["a", "b"]);
    pane.select("b");
    assert_eq!(pane.reveal_offset(10.0), None, "no viewport yet");

    pane.set_viewport(Viewport {
        offset: 0.0,
        height: 0.0,
    });
    assert_eq!(
        pane.reveal_offset(10.0),
        None,
        "a zero-height viewport is unknown"
    );

    let mut none = pane_with(&["a"]);
    none.set_viewport(Viewport {
        offset: 0.0,
        height: 5.0,
    });
    assert_eq!(none.reveal_offset(10.0), None, "nothing selected");
}

#[test]
fn toggling_adds_and_removes_rows_and_only_a_single_row_is_the_selected_one() {
    let mut pane = pane_with(&["a", "b", "c", "d"]);
    pane.select("a");

    pane.toggle("c");
    assert_eq!(pane.selected_names(), ["a", "c"]);
    assert_eq!(pane.selection_len(), 2);
    assert_eq!(pane.selected(), None, "several rows: no single selection");
    assert!(pane.is_selected("c") && !pane.is_selected("b"));
    assert_eq!(pane.cursor(), Some("c"));

    pane.toggle("a");
    assert_eq!(pane.selected_names(), ["c"]);
    assert_eq!(pane.selected(), Some("c"));

    pane.toggle("c");
    assert_eq!(pane.selection_len(), 0);
    assert_eq!(pane.selected(), None);
    pane.toggle("missing");
    assert_eq!(pane.selection_len(), 0, "a row that does not exist");
}

#[test]
fn a_range_runs_from_the_anchor_in_both_directions_and_replaces_the_last_range() {
    let mut pane = pane_with(&["a", "b", "c", "d", "e"]);
    pane.select("c");

    assert!(pane.select_range("a"));
    assert_eq!(pane.selected_names(), ["a", "b", "c"]);
    assert_eq!(pane.cursor(), Some("a"));

    assert!(pane.select_range("e"));
    assert_eq!(
        pane.selected_names(),
        ["c", "d", "e"],
        "the anchor stays on c, so the earlier range does not stay"
    );
    assert!(!pane.select_range("e"), "the same range again is no change");

    let mut fresh = pane_with(&["a", "b", "c"]);
    assert!(fresh.select_range("b"), "no anchor: just that row");
    assert_eq!(fresh.selected_names(), ["b"]);
    assert!(!fresh.select_range("missing"));
    assert_eq!(fresh.selected_names(), ["b"]);
}

#[test]
fn extending_grows_and_shrinks_the_range_around_the_anchor() {
    let mut pane = pane_with(&["a", "b", "c", "d"]);
    pane.select("b");

    assert!(pane.extend(SelectMove::Next, 10));
    assert!(pane.extend(SelectMove::Next, 10));
    assert_eq!(pane.selected_names(), ["b", "c", "d"]);
    assert!(!pane.extend(SelectMove::Next, 10), "stops at the end");
    assert!(pane.extend(SelectMove::Previous, 10));
    assert_eq!(pane.selected_names(), ["b", "c"]);
    assert!(pane.extend(SelectMove::Previous, 10));
    assert_eq!(pane.selected_names(), ["b"]);
    assert!(pane.extend(SelectMove::Previous, 10));
    assert_eq!(pane.selected_names(), ["a", "b"]);
    assert!(pane.extend(SelectMove::Last, 10));
    assert_eq!(pane.selected_names(), ["b", "c", "d"]);
    assert!(pane.extend(SelectMove::First, 10));
    assert_eq!(pane.selected_names(), ["a", "b"]);

    let mut none = pane_with(&["a", "b"]);
    assert!(none.extend(SelectMove::Next, 10), "nothing selected: first");
    assert_eq!(none.selected_names(), ["a"]);
}

#[test]
fn select_all_takes_only_the_rows_the_view_draws() {
    let mut pane = pane_with(&["apple", "bean", "cherry", "date"]);

    assert!(pane.select_all(3));
    assert_eq!(pane.selected_names(), ["apple", "bean", "cherry"]);
    assert!(!pane.select_all(3), "again: no change");

    assert!(pane.set_filter("AN".to_owned()), "rows were dropped");
    assert_eq!(pane.selected_names(), ["bean"]);
    assert_eq!(
        pane.selected(),
        Some("bean"),
        "one row left: a single selection"
    );

    assert!(!pane.select_all(10), "only bean is drawn and selected");
    pane.set_filter("rr".to_owned());
    assert_eq!(pane.selection_len(), 0, "bean is hidden too");
    assert!(pane.select_all(10));
    assert_eq!(pane.selected_names(), ["cherry"]);
}

#[test]
fn rows_beyond_the_cap_or_hidden_by_the_filter_cannot_be_selected() {
    let names: Vec<String> = (0..MAX_ROWS + 3).map(|i| format!("f{i:05}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut pane = pane_with(&refs);
    let beyond = names.last().unwrap().clone();

    pane.select(&beyond);
    pane.toggle(&beyond);
    assert_eq!(pane.selection_len(), 0);
    assert!(pane.select_all(MAX_ROWS));
    assert_eq!(pane.selection_len(), MAX_ROWS);
    assert!(!pane.is_selected(&beyond));
    pane.select("f00000");
    assert!(!pane.select_range(&beyond), "a hidden end of a range");
    assert_eq!(pane.selected_names(), ["f00000"]);

    pane.set_filter("f0000".to_owned());
    pane.select("f00001");
    assert!(pane.select_all(MAX_ROWS));
    assert_eq!(pane.selection_len(), 10, "f00000 to f00009 match");
    pane.toggle("f00100");
    assert_eq!(pane.selection_len(), 10, "filtered out");
}

#[test]
fn collapsing_keeps_the_cursor_row_or_else_the_first_selected_one() {
    let mut pane = pane_with(&["a", "b", "c", "d"]);
    pane.select_all(10);
    pane.toggle("c");
    pane.toggle("c");
    assert_eq!(pane.cursor(), Some("c"));

    assert!(pane.collapse());
    assert_eq!(pane.selected_names(), ["c"]);
    assert!(!pane.collapse(), "one row: nothing to collapse");

    pane.select_all(10);
    pane.toggle("d");
    assert!(!pane.is_selected("d") && pane.cursor() == Some("d"));
    assert!(pane.collapse());
    assert_eq!(
        pane.selected_names(),
        ["a"],
        "the cursor row is not selected"
    );
}

#[test]
fn a_plain_step_from_several_rows_moves_the_cursor_and_selects_one_row() {
    let mut pane = pane_with(&["a", "b", "c", "d"]);
    pane.select("b");
    pane.extend(SelectMove::Next, 10);
    assert_eq!(pane.selected_names(), ["b", "c"]);

    assert!(pane.move_selection(SelectMove::Next, 10));
    assert_eq!(pane.selected_names(), ["d"], "from the cursor row c");

    pane.select_all(10);
    assert_eq!(pane.cursor(), Some("d"), "select all keeps the cursor");
    assert!(
        pane.move_selection(SelectMove::Last, 10),
        "already on the last row, but several are selected"
    );
    assert_eq!(pane.selected_names(), ["d"]);
}

#[test]
fn a_reload_keeps_the_selected_names_that_still_exist() {
    let mut pane = pane_with(&["a", "b", "c"]);
    pane.select_all(10);

    let ticket = pane.begin_load();
    pane.finish_load(
        ticket,
        Ok(listing(
            "/",
            &[("c", EntryKind::File), ("a", EntryKind::File)],
        )),
    );

    assert_eq!(pane.selected_names(), ["a", "c"]);
    assert!(pane.is_selected("a") && !pane.is_selected("b"));
}

#[test]
fn the_cursor_row_is_scrolled_to_and_the_menu_opens_on_it() {
    let mut pane = pane_with(&["a", "b", "c", "d", "e", "f"]);
    pane.set_viewport(Viewport {
        offset: 0.0,
        height: 30.0,
    });
    pane.select("a");
    pane.extend(SelectMove::Last, 10);
    assert_eq!(pane.selection_len(), 6);

    assert_eq!(pane.reveal_offset(10.0), Some(30.0), "follows the cursor f");
    assert_eq!(pane.menu_row(), Some("f"));
    pane.point_at("b");
    assert_eq!(pane.menu_row(), Some("b"));
    assert_eq!(pane.selection_len(), 6, "pointing changes no selection");
    pane.point_at("missing");
    assert_eq!(pane.menu_row(), Some("b"));
}

#[test]
fn remote_paths_use_posix_rules_for_parent_and_child() {
    let mut pane = Pane::new(Side::Remote, "/a/b");
    assert_eq!(pane.parent(), Some("/a".to_owned()));
    assert_eq!(pane.child("c.txt"), "/a/b/c.txt");
    pane.path = "/".to_owned();
    assert_eq!(pane.parent(), None);
    assert_eq!(pane.child("etc"), "/etc");
}

#[test]
fn local_paths_use_the_platform_rules_for_parent_and_child() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("sub");
    let pane = Pane::new(Side::Local, sub.to_string_lossy());
    assert_eq!(
        pane.parent().as_deref(),
        Some(dir.path().to_string_lossy().as_ref())
    );
    assert_eq!(Path::new(&pane.child("f.txt")), sub.join("f.txt").as_path());
}

#[test]
fn a_local_listing_has_kinds_sizes_and_sorts_folders_first() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("zdir")).unwrap();
    std::fs::write(dir.path().join("a.txt"), b"12345").unwrap();

    let listing = list_local(dir.path()).unwrap();

    let seen: Vec<_> = listing
        .entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind, e.size))
        .collect();
    assert_eq!(
        seen,
        [
            ("zdir", EntryKind::Dir, None),
            ("a.txt", EntryKind::File, Some(5))
        ]
    );
    assert!(
        listing
            .entries
            .iter()
            .all(|e| e.mode.is_some() && e.modified.is_some())
    );
    assert!(Path::new(&listing.path).is_absolute());
}

#[test]
fn listing_a_missing_folder_is_a_readable_error() {
    let dir = tempfile::tempdir().unwrap();
    let message =
        super::super::local_fs::io_message(&list_local(&dir.path().join("nope")).unwrap_err());
    assert!(!message.is_empty());
    assert!(!message.chars().any(char::is_control));
}

#[test]
fn times_are_shown_in_the_given_zone_and_unknown_times_as_a_dash() {
    let ahead = Offset::from_seconds(5 * 3600 + 30 * 60)
        .expect("offset in range")
        .to_time_zone();
    let behind = Offset::from_seconds(-8 * 3600)
        .expect("offset in range")
        .to_time_zone();
    let cases = [
        (0, "1970-01-01 05:30", "1969-12-31 16:00"),
        (1_700_000_000, "2023-11-15 03:43", "2023-11-14 14:13"),
        (951_782_400, "2000-02-29 05:30", "2000-02-28 16:00"),
        (4_102_444_799, "2100-01-01 05:29", "2099-12-31 15:59"),
    ];
    for (secs, ahead_text, behind_text) in cases {
        assert_eq!(format_mtime_in(Some(epoch_plus(secs)), &ahead), ahead_text);
        assert_eq!(
            format_mtime_in(Some(epoch_plus(secs)), &behind),
            behind_text
        );
    }
    assert_eq!(format_mtime_in(None, &ahead), "-");
}

/// A time `secs` after the epoch, for tests.
pub fn epoch_plus(secs: u64) -> SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)
}
