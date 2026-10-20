//! Upload, Download, drag and Delete with several rows selected: one action, one question.

use super::*;

/// Selects `names` in `side`'s pane: the first by a plain press, the others with Ctrl.
async fn select(rig: &mut Rig, side: Side, names: &[&str]) {
    rig.send(Message::DragCancelled).await;
    let mut names = names.iter();
    if let Some(first) = names.next() {
        rig.send(Message::Pressed(side, (*first).to_owned())).await;
        rig.send(Message::DragCancelled).await;
    }
    rig.send(Message::ModifiersChanged(Modifiers::CTRL)).await;
    for name in names {
        rig.send(Message::Pressed(side, (*name).to_owned())).await;
        rig.send(Message::DragCancelled).await;
    }
    rig.send(Message::ModifiersChanged(Modifiers::empty()))
        .await;
}

fn remote_names(rig: &Rig) -> Vec<String> {
    let mut names: Vec<_> = jobs(rig).into_iter().map(|job| job.remote_path).collect();
    names.sort();
    names
}

/// A server folder `/srv` of `a.txt`, `b.txt`, `c.txt` and `d.txt`, and the same files in the
/// local folder with other contents.
async fn rig_with_four_files() -> Rig {
    let mut rig = Rig::new().await;
    for name in ["a.txt", "b.txt", "c.txt", "d.txt"] {
        rig.fs.add_file(&format!("/srv/{name}"), b"remote");
    }
    rig.open_remote("/srv").await;
    rig
}

fn write_local(rig: &Rig, names: &[&str]) {
    for name in names {
        std::fs::write(rig.local_file(name), b"local").unwrap();
    }
}

#[tokio::test]
async fn three_selected_files_download_as_one_action() {
    let mut rig = rig_with_four_files().await;
    select(&mut rig, Side::Remote, &["a.txt", "b.txt", "d.txt"]).await;

    rig.send(Message::Transfer(Side::Remote)).await;

    assert!(rig.browser.action.is_none());
    assert_eq!(
        remote_names(&rig),
        ["/srv/a.txt", "/srv/b.txt", "/srv/d.txt"]
    );
    assert_eq!(rig.browser.notice(), Some("Added 3 files to the transfers"));
    rig.finish_transfers().await;
    for name in ["a.txt", "b.txt", "d.txt"] {
        assert_eq!(rig.local_bytes(name), b"remote", "{name}");
    }
    assert!(!rig.local_file("c.txt").exists());
}

#[tokio::test]
async fn three_selected_files_upload_as_one_action() {
    let mut rig = Rig::new().await;
    write_local(&rig, &["one", "two", "three", "four"]);
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    select(&mut rig, Side::Local, &["four", "one", "two"]).await;

    rig.send(Message::Transfer(Side::Local)).await;

    assert_eq!(remote_names(&rig), ["/srv/four", "/srv/one", "/srv/two"]);
    rig.finish_transfers().await;
    assert_eq!(rig.remote_bytes("/srv/one"), b"local");
    assert!(rig.fs.contents("/srv/three").is_none());
}

#[tokio::test]
async fn a_folder_and_a_file_download_together() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/d/x.txt", b"x");
    rig.fs.add_file("/srv/d/sub/y.txt", b"y");
    rig.fs.add_file("/srv/f.txt", b"f");
    rig.fs.add_file("/srv/skip.txt", b"s");
    rig.open_remote("/srv").await;
    select(&mut rig, Side::Remote, &["d", "f.txt"]).await;

    rig.send(Message::Transfer(Side::Remote)).await;
    rig.finish_transfers().await;

    assert_eq!(
        remote_names(&rig),
        ["/srv/d/sub/y.txt", "/srv/d/x.txt", "/srv/f.txt"]
    );
    assert_eq!(rig.local_bytes("d/x.txt"), b"x");
    assert_eq!(rig.local_bytes("d/sub/y.txt"), b"y");
    assert_eq!(rig.local_bytes("f.txt"), b"f");
    assert!(!rig.local_file("skip.txt").exists());
}

#[tokio::test]
async fn a_batch_asks_about_every_name_that_exists_in_one_pass_and_queues_nothing_before() {
    let mut rig = rig_with_four_files().await;
    write_local(&rig, &["a.txt", "b.txt"]);
    rig.send(Message::Refresh(Side::Local)).await;
    select(&mut rig, Side::Remote, &["a.txt", "b.txt", "c.txt"]).await;

    rig.send(Message::Transfer(Side::Remote)).await;

    assert!(rig.is_asking());
    assert_eq!(rig.conflicts().total(), 3);
    assert_eq!(rig.conflicts().conflicts(), 2, "c.txt is free");
    assert!(jobs(&rig).is_empty(), "nothing is queued while asking");

    rig.answer(Answer::Replace).await;
    rig.answer(Answer::Cancel).await;
    rig.finish_transfers().await;

    assert_eq!(remote_names(&rig), ["/srv/a.txt", "/srv/c.txt"]);
    assert_eq!(rig.local_bytes("a.txt"), b"remote", "replaced");
    assert_eq!(rig.local_bytes("b.txt"), b"local", "cancelled: kept");
    assert_eq!(rig.local_bytes("c.txt"), b"remote");
}

#[tokio::test]
async fn one_selected_row_still_makes_one_item() {
    let mut rig = rig_with_four_files().await;
    select(&mut rig, Side::Remote, &["b.txt"]).await;

    rig.send(Message::Transfer(Side::Remote)).await;

    assert_eq!(remote_names(&rig), ["/srv/b.txt"]);
    assert_eq!(rig.browser.notice(), Some("Added 1 file to the transfers"));
    rig.finish_transfers().await;
}

#[tokio::test]
async fn nothing_selected_transfers_nothing_and_says_so() {
    let mut rig = rig_with_four_files().await;

    rig.send(Message::Transfer(Side::Remote)).await;

    assert!(jobs(&rig).is_empty());
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));
}

#[tokio::test]
async fn the_typed_browser_still_sends_one_local_row() {
    let mut typed = TypedRig::new().await;
    typed.type_path("/up").await;
    for name in ["one", "two"] {
        std::fs::write(typed.dir.path().join(name), b"x").unwrap();
    }
    typed.send(Message::Refresh(Side::Local)).await;
    typed.select_local("one").await;
    typed.send(Message::ModifiersChanged(Modifiers::CTRL)).await;
    typed
        .send(Message::Pressed(Side::Local, "two".to_owned()))
        .await;

    typed.send(Message::Transfer(Side::Local)).await;

    assert!(typed.jobs().is_empty());
    assert_eq!(typed.browser.notice(), Some(strings::SFTP_SELECT_ONE));
}

// ---- Drag ----

#[tokio::test]
async fn dragging_a_selected_row_to_the_other_pane_transfers_the_whole_selection() {
    let mut rig = rig_with_four_files().await;
    select(&mut rig, Side::Remote, &["a.txt", "b.txt", "c.txt"]).await;

    rig.send(Message::Pressed(Side::Remote, "b.txt".to_owned()))
        .await;
    rig.send(Message::DragEntered(Side::Local)).await;
    rig.send(Message::DragReleased).await;

    assert_eq!(
        remote_names(&rig),
        ["/srv/a.txt", "/srv/b.txt", "/srv/c.txt"]
    );
    rig.finish_transfers().await;
    assert_eq!(rig.local_bytes("c.txt"), b"remote");
}

#[tokio::test]
async fn dragging_a_row_outside_the_selection_transfers_only_that_row() {
    let mut rig = rig_with_four_files().await;
    select(&mut rig, Side::Remote, &["a.txt", "b.txt"]).await;

    rig.send(Message::Pressed(Side::Remote, "d.txt".to_owned()))
        .await;
    rig.send(Message::DragEntered(Side::Local)).await;
    rig.send(Message::DragReleased).await;

    assert_eq!(remote_names(&rig), ["/srv/d.txt"]);
    rig.finish_transfers().await;
}

#[tokio::test]
async fn a_drag_that_stays_in_its_pane_starts_nothing() {
    let mut rig = rig_with_four_files().await;
    select(&mut rig, Side::Remote, &["a.txt", "b.txt", "c.txt"]).await;

    rig.send(Message::Pressed(Side::Remote, "b.txt".to_owned()))
        .await;
    rig.send(Message::DragEntered(Side::Remote)).await;
    rig.send(Message::DragReleased).await;

    assert!(jobs(&rig).is_empty());
    assert!(rig.browser.action.is_none());
    assert_eq!(
        rig.browser.pane(Side::Remote).selected_names(),
        ["b.txt"],
        "a click on a member collapses"
    );
}

#[tokio::test]
async fn dragging_local_rows_onto_the_server_pane_uploads_them_all() {
    let mut rig = Rig::new().await;
    write_local(&rig, &["one", "two", "three"]);
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    select(&mut rig, Side::Local, &["one", "three"]).await;

    rig.send(Message::Pressed(Side::Local, "one".to_owned()))
        .await;
    rig.send(Message::DragEntered(Side::Remote)).await;
    rig.send(Message::DragReleased).await;

    assert_eq!(remote_names(&rig), ["/srv/one", "/srv/three"]);
    rig.finish_transfers().await;
}

// ---- Delete on the server ----

/// A server folder `/srv` with the folders `t1` (a, sub/b) and `t2` (c), the files `x.txt` and
/// `y.txt` and a link `ln`, and `keep.txt` which no test selects.
async fn rig_with_trees() -> Rig {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/t1/a", b"a");
    rig.fs.add_file("/srv/t1/sub/b", b"b");
    rig.fs.add_file("/srv/t2/c", b"c");
    rig.fs.add_file("/srv/x.txt", b"x");
    rig.fs.add_file("/srv/y.txt", b"y");
    rig.fs.add_file("/srv/keep.txt", b"k");
    rig.fs.add_symlink("/srv/ln", "/srv/keep.txt");
    rig.open_remote("/srv").await;
    rig
}

#[tokio::test]
async fn several_entries_give_one_question_with_the_totals_and_one_removal_order() {
    let mut rig = rig_with_trees().await;
    let before = rig.fs.paths();
    select(&mut rig, Side::Remote, &["t1", "t2", "x.txt"]).await;

    rig.send(Message::DeleteStart(Side::Remote)).await;

    assert_eq!(rig.delete_phase(), Some(DeletePhase::Asking));
    assert_eq!(rig.delete_words(), "Delete 3 items (4 files, 3 folders)?");
    assert_eq!(rig.fs.paths(), before, "asking removes nothing");
    let Some(PlannedDelete::Remote(plan)) = rig.browser.delete.as_ref().unwrap().plan.clone()
    else {
        panic!("a server plan");
    };
    assert_eq!(
        plan.files,
        ["/srv/t1/a", "/srv/t1/sub/b", "/srv/t2/c", "/srv/x.txt"]
    );
    assert_eq!(
        plan.dirs_deepest_first,
        ["/srv/t1/sub", "/srv/t1", "/srv/t2"],
        "each folder after what is inside it"
    );
    assert!(
        rig.browser.delete_popup().is_some(),
        "the question is a popup"
    );

    rig.send(Message::DeleteConfirm).await;

    assert_eq!(
        rig.fs.paths(),
        ["/srv", "/srv/keep.txt", "/srv/ln", "/srv/y.txt"]
    );
    assert_eq!(
        rig.browser.notice(),
        Some("Deleted 3 selected items, 7 in all")
    );
    assert_eq!(rig.names(Side::Remote), ["keep.txt", "ln", "y.txt"]);
}

#[tokio::test]
async fn a_link_among_several_is_removed_as_a_link_and_the_question_says_so() {
    let mut rig = rig_with_trees().await;
    select(&mut rig, Side::Remote, &["ln", "y.txt"]).await;

    rig.send(Message::DeleteStart(Side::Remote)).await;

    assert_eq!(
        rig.delete_words(),
        "Delete 2 items (2 files)? Links in them are removed, not what they point to"
    );
    rig.send(Message::DeleteConfirm).await;
    assert!(
        rig.fs.contents("/srv/keep.txt").is_some(),
        "the target stays"
    );
    assert!(rig.fs.contents("/srv/y.txt").is_none());
}

#[tokio::test]
async fn one_row_that_is_too_big_to_count_aborts_the_whole_question() {
    let mut rig = rig_with_trees().await;
    for index in 0..=DeleteLimits::default().max_entries {
        rig.fs.add_file(&format!("/srv/big/f{index}"), b"");
    }
    rig.send(Message::Refresh(Side::Remote)).await;
    let before = rig.fs.paths();
    select(&mut rig, Side::Remote, &["x.txt", "big", "y.txt"]).await;

    rig.send(Message::DeleteStart(Side::Remote)).await;

    assert_eq!(rig.delete_phase(), None, "no question is asked");
    assert_eq!(
        rig.browser.notice(),
        Some("Cannot delete: there are more than 10000 items inside; delete it in parts")
    );
    assert!(rig.browser.step(Message::DeleteConfirm).is_empty());
    assert_eq!(rig.fs.paths(), before, "nothing was removed");
}

#[tokio::test]
async fn cancelling_a_running_multi_delete_stops_it_and_reports_the_count() {
    let mut rig = rig_with_trees().await;
    let before = rig.fs.paths();
    select(&mut rig, Side::Remote, &["t2", "x.txt"]).await;
    rig.send(Message::DeleteStart(Side::Remote)).await;
    let mut removal = rig.browser.step(Message::DeleteConfirm);
    assert_eq!(rig.delete_phase(), Some(DeletePhase::Deleting));
    assert_eq!(rig.delete_words(), "Deleting the 2 selected items...");

    rig.browser.step(Message::DeleteCancel);
    let report = rig.browser.filesystems().run(removal.pop().unwrap()).await;
    let effects = rig.browser.step(report);
    rig.run(effects).await;

    assert_eq!(rig.fs.paths(), before);
    assert_eq!(
        rig.browser.notice(),
        Some(
            "Deleted 0 of 3 items of the 2 selected items, then stopped: the delete was cancelled. The rest is still on the server"
        )
    );
}

#[tokio::test]
async fn cancelling_the_question_of_several_entries_removes_nothing() {
    let mut rig = rig_with_trees().await;
    let before = rig.fs.paths();
    select(&mut rig, Side::Remote, &["t1", "x.txt"]).await;
    rig.send(Message::DeleteStart(Side::Remote)).await;

    rig.send(Message::DeleteCancel).await;

    assert_eq!(rig.delete_phase(), None);
    assert_eq!(rig.fs.paths(), before);
}

// ---- Menu ----

#[tokio::test]
async fn the_menu_labels_show_the_count_only_above_one() {
    let mut rig = menu_rig().await;
    std::fs::write(rig.local_file("other.txt"), b"o").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;

    rig.send(Message::Pressed(Side::Remote, "docs".to_owned()))
        .await;
    let press = right_click_row(&rig.browser, Side::Remote, "docs");
    rig.send(press).await;
    let labels: Vec<_> = menu_items(&rig.browser)
        .into_iter()
        .map(|(label, _, _)| label)
        .collect();
    assert!(labels.contains(&"Download".to_owned()), "{labels:?}");
    assert!(labels.contains(&"Delete".to_owned()), "{labels:?}");
    rig.send(Message::ContextClose).await;

    select(&mut rig, Side::Local, &["local.txt", "other.txt"]).await;
    let press = right_click_row(&rig.browser, Side::Local, "local.txt");
    rig.send(press).await;
    let items = menu_items(&rig.browser);
    assert!(items.contains(&on("Upload 2 items")), "{items:?}");
    assert!(items.contains(&on("Delete 2 items")), "{items:?}");
}
