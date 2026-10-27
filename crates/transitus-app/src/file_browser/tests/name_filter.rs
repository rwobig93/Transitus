//! The name filter of a pane: what it lets through, how it counts the cap, and what the keyboard
//! and the selection may reach while it is active.

use super::*;
use crate::panels::focus_probe::Probe;

/// A server folder `/big` with `reports` files whose names contain `report` (in mixed case) and
/// `others` that do not, opened in the server pane.
async fn rig_with_big_folder(reports: usize, others: usize) -> Rig {
    let mut rig = Rig::new().await;
    for i in 0..reports {
        let name = match i % 3 {
            0 => format!("report-{i}.txt"),
            1 => format!("Report-{i}.txt"),
            _ => format!("my-REPORT-{i}.txt"),
        };
        rig.fs.add_file(&format!("/big/{name}"), b"r");
    }
    for i in 0..others {
        rig.fs.add_file(&format!("/big/file-{i}.txt"), b"f");
    }
    rig.open_remote("/big").await;
    rig
}

async fn filter(rig: &mut Rig, side: Side, text: &str) {
    rig.send(Message::FilterEdited(side, text.to_owned())).await;
}

fn shown(rig: &Rig, side: Side) -> Vec<String> {
    rig.browser
        .pane(side)
        .matching()
        .map(|entry| entry.name.clone())
        .collect()
}

#[tokio::test]
async fn the_visible_rows_are_exactly_the_matches_ignoring_case() {
    let mut rig = rig_with_big_folder(1500, 3500).await;
    assert_eq!(rig.names(Side::Remote).len(), 5000);

    filter(&mut rig, Side::Remote, "report").await;

    let expected: Vec<String> = rig
        .names(Side::Remote)
        .into_iter()
        .filter(|name| name.to_lowercase().contains("report"))
        .collect();
    assert_eq!(expected.len(), 1500);
    assert_eq!(shown(&rig, Side::Remote), expected);
    assert_eq!(
        status_words(rig.browser.pane(Side::Remote), false),
        strings::sftp_filtered_count(1500, 5000)
    );
    let words = texts(&rig.browser);
    assert!(
        !words.iter().any(|t| t.contains("more not shown")),
        "1500 matches fit under the cap, nothing is hidden by it"
    );
    assert!(words.iter().any(|t| t == "Report-1.txt"));
    assert!(
        !words.iter().any(|t| t == "file-1.txt"),
        "a name that does not match is not drawn"
    );

    filter(&mut rig, Side::Remote, "REPORT-1").await;
    assert!(shown(&rig, Side::Remote).iter().all(|n| n.contains("-1")));

    filter(&mut rig, Side::Remote, "").await;
    assert_eq!(shown(&rig, Side::Remote).len(), 5000);
    assert_eq!(
        status_words(rig.browser.pane(Side::Remote), false),
        strings::sftp_item_count(5000)
    );
}

#[tokio::test]
async fn the_cap_counts_matches_only_and_the_note_names_the_hidden_count_and_the_filter() {
    let mut rig = rig_with_big_folder(MAX_ROWS + 500, 1000).await;

    let hidden_note = strings::sftp_rows_hidden(500);

    // No filter: 3500 rows, 1500 hidden.
    let words = texts(&rig.browser);
    assert!(
        words.contains(&strings::sftp_rows_hidden(1500)),
        "the unfiltered list hides 1500 rows and says so"
    );

    // The filter narrows to 2500 matches: the cap still hides 500 of them, and only them.
    filter(&mut rig, Side::Remote, "report").await;
    let words = texts(&rig.browser);
    assert!(
        words.contains(&hidden_note),
        "the note counts matches the cap cuts, not names the filter removed"
    );

    // A narrower filter fits: the note goes away.
    filter(&mut rig, Side::Remote, "report-3").await;
    assert!(
        !texts(&rig.browser)
            .iter()
            .any(|t| t.contains("more not shown"))
    );
}

#[test]
fn the_hidden_note_keeps_its_hint() {
    let note = strings::sftp_rows_hidden(42);
    assert!(note.contains("42"), "{note}");
    assert!(
        note.contains("Type in the filter to narrow the list"),
        "{note}"
    );
}

#[tokio::test]
async fn escape_in_a_filter_box_clears_only_that_box() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.fs.add_file("/srv/b.txt", b"b");
    rig.open_remote("/srv").await;
    let mut keys = Keyboard::default();

    keys.focus_id(&rig, rig.browser.filter_input_id(Side::Local));
    keys.type_text(&mut rig, "loc").await;
    keys.focus_id(&rig, rig.browser.filter_input_id(Side::Remote));
    keys.type_text(&mut rig, "a.t").await;
    assert_eq!(rig.browser.pane(Side::Remote).filter(), "a.t");
    assert_eq!(rig.browser.pane(Side::Local).filter(), "loc");

    let sent = keys.send(&mut rig, &tap(Named::Escape)).await;
    assert!(
        matches!(sent.as_slice(), [Message::FilterClear(Side::Remote)]),
        "{sent:?}"
    );
    assert_eq!(rig.browser.pane(Side::Remote).filter(), "");
    assert_eq!(
        rig.browser.pane(Side::Local).filter(),
        "loc",
        "the other pane keeps its filter"
    );
}

#[tokio::test]
async fn escape_elsewhere_in_the_browser_leaves_the_filter_alone() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    filter(&mut rig, Side::Remote, "a").await;
    let mut keys = Keyboard::default();

    keys.focus_list(&rig, Side::Remote);
    let sent = keys.send(&mut rig, &tap(Named::Escape)).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::FilterClear(_))),
        "{sent:?}"
    );
    keys.focus_id(&rig, rig.browser.path_input_id(Side::Remote));
    let sent = keys.send(&mut rig, &tap(Named::Escape)).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::FilterClear(_))),
        "{sent:?}"
    );
    assert_eq!(rig.browser.pane(Side::Remote).filter(), "a");
}

#[tokio::test]
async fn the_filter_box_is_a_tab_stop_between_the_path_box_and_the_list_and_enter_moves_on() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    let mut keys = Keyboard::default();

    let order: Vec<Option<String>> = keys
        .ui(&rig)
        .focusables()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    for side in [Side::Local, Side::Remote] {
        let at = |id: widget::Id| {
            let id = Some(format!("{id:?}"));
            order
                .iter()
                .position(|seen| *seen == id)
                .expect("focusable")
        };
        let (path, filter, list) = (
            at(rig.browser.path_input_id(side)),
            at(rig.browser.filter_input_id(side)),
            at(rig.browser.list_id(side)),
        );
        assert!(path < filter && filter < list, "{side:?}: {order:?}");
    }

    keys.focus_id(&rig, rig.browser.filter_input_id(Side::Remote));
    let sent = keys.send(&mut rig, &tap(Named::Enter)).await;
    assert!(
        sent.iter()
            .any(|m| matches!(m, Message::FocusPane(Side::Remote))),
        "Enter hands the keyboard to the list: {sent:?}"
    );
    let focus = rig.browser.update(Message::FocusPane(Side::Remote));
    let mut probe = Probe::new(rig.browser.view());
    probe.apply(focus);
    assert_eq!(
        probe.focused(),
        Some(crate::panels::focus_probe::named(
            rig.browser.list_id(Side::Remote)
        ))
    );
}

#[tokio::test]
async fn the_clear_button_is_a_stop_only_while_a_filter_is_set() {
    let mut rig = Rig::new().await;
    rig.open_remote("/srv").await;

    let empty = Probe::new(rig.browser.view()).activate_each(Named::Space);
    assert!(
        !empty
            .iter()
            .flatten()
            .any(|m| matches!(m, Message::FilterClear(_))),
        "{empty:?}"
    );

    filter(&mut rig, Side::Remote, "x").await;
    let set = Probe::new(rig.browser.view()).activate_each(Named::Space);
    assert_eq!(set.len(), empty.len() + 1, "the Clear button is a stop");
    assert!(
        set.iter()
            .flatten()
            .any(|m| matches!(m, Message::FilterClear(Side::Remote))),
        "{set:?}"
    );

    rig.send(Message::FilterClear(Side::Remote)).await;
    assert_eq!(rig.browser.pane(Side::Remote).filter(), "");
}

#[tokio::test]
async fn a_selection_the_filter_hides_is_dropped_and_nothing_hidden_is_transferred() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/alpha.txt", b"a");
    rig.fs.add_file("/srv/beta.txt", b"b");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "beta.txt".to_owned()))
        .await;
    assert_eq!(rig.browser.chmod, "0644");

    filter(&mut rig, Side::Remote, "alp").await;

    assert_eq!(rig.browser.pane(Side::Remote).selected(), None);
    assert!(rig.browser.chmod.is_empty(), "the chmod field follows");
    rig.send(Message::Transfer(Side::Remote)).await;
    assert_eq!(
        rig.browser.notice.as_deref(),
        Some(strings::SFTP_NOTHING_SELECTED)
    );
    assert!(rig.browser.action.is_none());
    assert!(jobs(&rig).is_empty());

    // A selection that still matches survives, and a hidden row cannot be pressed into one.
    rig.send(Message::Pressed(Side::Remote, "alpha.txt".to_owned()))
        .await;
    filter(&mut rig, Side::Remote, "ALPHA").await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("alpha.txt"));
    rig.send(Message::Pressed(Side::Remote, "beta.txt".to_owned()))
        .await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("alpha.txt"));
}

#[tokio::test]
async fn keyboard_movement_stays_among_the_matches_and_reload_keeps_the_filter() {
    let mut rig = Rig::new().await;
    for name in ["a1", "b1", "a2", "b2", "a3"] {
        rig.fs.add_file(&format!("/srv/{name}"), b"x");
    }
    rig.open_remote("/srv").await;
    filter(&mut rig, Side::Remote, "a").await;

    for expected in ["a1", "a2", "a3", "a3"] {
        rig.send(Message::Moved(Side::Remote, SelectMove::Next))
            .await;
        assert_eq!(rig.browser.pane(Side::Remote).selected(), Some(expected));
    }
    rig.send(Message::Moved(Side::Remote, SelectMove::First))
        .await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("a1"));

    rig.send(Message::Refresh(Side::Remote)).await;
    assert_eq!(rig.browser.pane(Side::Remote).filter(), "a");
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("a1"));

    rig.fs.add_dir("/srv/sub");
    rig.send(Message::PathEdited(Side::Remote, "/srv/sub".to_owned()))
        .await;
    rig.send(Message::PathSubmitted(Side::Remote)).await;
    assert_eq!(
        rig.browser.pane(Side::Remote).filter(),
        "",
        "another folder starts unfiltered"
    );
}

#[tokio::test]
async fn a_file_in_a_folder_of_five_thousand_is_found_by_typing_and_downloaded_by_keys() {
    let mut rig = rig_with_big_folder(10, 4990).await;
    let mut keys = Keyboard::default();

    keys.focus_id(&rig, rig.browser.filter_input_id(Side::Remote));
    keys.type_text(&mut rig, "report-9.").await;
    assert_eq!(shown(&rig, Side::Remote), ["report-9.txt"]);

    keys.focus_list(&rig, Side::Remote);
    keys.send(&mut rig, &tap(Named::ArrowDown)).await;
    keys.send(&mut rig, &tap(Named::F5)).await;
    rig.finish_transfers().await;

    assert_eq!(rig.local_bytes("report-9.txt"), b"r");
    assert!(!rig.local_file("file-9.txt").exists());
}

#[tokio::test]
async fn a_filter_that_hides_the_renamed_row_closes_the_rename_and_issues_nothing() {
    let mut rig = rig_with_big_folder(3, 3).await;
    rig.send(Message::Pressed(Side::Remote, "report-0.txt".to_owned()))
        .await;
    rig.send(Message::DragCancelled).await;
    rig.send(Message::RenameStart(Side::Remote)).await;
    rig.send(Message::EditEdited("renamed.txt".to_owned()))
        .await;
    assert!(rig.browser.edit.is_some());

    filter(&mut rig, Side::Remote, "report").await;
    assert!(
        rig.browser.edit.is_some(),
        "the filter still shows the row, so the rename stays open"
    );

    filter(&mut rig, Side::Remote, "file-").await;
    assert!(rig.browser.edit.is_none(), "the renamed row is hidden");
    assert!(
        rig.browser.step(Message::EditApply).is_empty(),
        "no rename is issued for a row nobody can see"
    );
    assert!(rig.names(Side::Remote).contains(&"report-0.txt".to_owned()));
}

#[tokio::test]
async fn a_filter_of_the_other_pane_leaves_a_rename_open_and_a_new_folder_survives_any_filter() {
    let mut rig = rig_with_big_folder(3, 3).await;
    rig.send(Message::Pressed(Side::Remote, "report-0.txt".to_owned()))
        .await;
    rig.send(Message::DragCancelled).await;
    rig.send(Message::RenameStart(Side::Remote)).await;
    filter(&mut rig, Side::Local, "zzz").await;
    assert!(
        rig.browser.edit.is_some(),
        "another pane's filter is not its business"
    );
    rig.send(Message::EditCancel).await;

    rig.send(Message::NewFolderStart(Side::Remote)).await;
    filter(&mut rig, Side::Remote, "nothing-matches-this").await;
    assert!(
        rig.browser.edit.is_some(),
        "a new folder has no row to hide"
    );
}
