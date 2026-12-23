//! Several selected rows in a pane: modifier clicks, keys, the gating of single-item actions and
//! what the menu and the view show.

use super::*;
use crate::widgets::annotated::probe::collect;
use crate::widgets::context_menu::MenuNode;

/// A server folder `/m` with `a.txt`, `b.txt`, `c.txt`, `d.txt` and `e.txt`.
async fn rig_with_five() -> Rig {
    let mut rig = Rig::new().await;
    for name in ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt"] {
        rig.fs.add_file(&format!("/m/{name}"), b"x");
    }
    rig.open_remote("/m").await;
    rig
}

fn chosen(rig: &Rig) -> Vec<String> {
    rig.browser
        .pane(Side::Remote)
        .selected_names()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

async fn hold(rig: &mut Rig, modifiers: Modifiers) {
    rig.send(Message::ModifiersChanged(modifiers)).await;
}

async fn press(rig: &mut Rig, name: &str) {
    rig.send(Message::Pressed(Side::Remote, name.to_owned()))
        .await;
}

/// Ctrl+click on each of `names`.
async fn ctrl_click(rig: &mut Rig, names: &[&str]) {
    hold(rig, Modifiers::CTRL).await;
    for name in names {
        press(rig, name).await;
    }
    hold(rig, Modifiers::empty()).await;
}

#[tokio::test]
async fn ctrl_toggles_shift_ranges_and_a_plain_click_collapses() {
    let mut rig = rig_with_five().await;

    press(&mut rig, "b.txt").await;
    assert_eq!(chosen(&rig), ["b.txt"]);
    hold(&mut rig, Modifiers::CTRL).await;
    press(&mut rig, "d.txt").await;
    assert_eq!(chosen(&rig), ["b.txt", "d.txt"]);
    press(&mut rig, "b.txt").await;
    assert_eq!(chosen(&rig), ["d.txt"], "Ctrl on a selected row removes it");

    hold(&mut rig, Modifiers::SHIFT).await;
    press(&mut rig, "a.txt").await;
    assert_eq!(
        chosen(&rig),
        ["a.txt", "b.txt"],
        "the range runs from the row Ctrl last touched (b.txt)"
    );
    press(&mut rig, "e.txt").await;
    assert_eq!(chosen(&rig), ["b.txt", "c.txt", "d.txt", "e.txt"]);

    hold(&mut rig, Modifiers::empty()).await;
    press(&mut rig, "a.txt").await;
    assert_eq!(
        chosen(&rig),
        ["a.txt"],
        "a plain click on an unselected row"
    );
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("a.txt"));
}

#[tokio::test]
async fn a_plain_press_on_a_selected_member_waits_for_the_release_before_collapsing() {
    let mut rig = rig_with_five().await;
    ctrl_click(&mut rig, &["a.txt", "b.txt", "c.txt"]).await;
    assert_eq!(chosen(&rig), ["a.txt", "b.txt", "c.txt"]);

    press(&mut rig, "b.txt").await;
    assert_eq!(chosen(&rig), ["a.txt", "b.txt", "c.txt"], "kept for a drag");
    assert!(rig.browser.drag_active());
    rig.send(Message::DragReleased).await;
    assert_eq!(chosen(&rig), ["b.txt"], "a click: collapsed on the release");
    assert!(!rig.browser.drag_active());

    // A drag that leaves the pane keeps the selection.
    ctrl_click(&mut rig, &["d.txt"]).await;
    assert_eq!(chosen(&rig), ["b.txt", "d.txt"]);
    press(&mut rig, "d.txt").await;
    rig.browser.step(Message::DragEntered(Side::Local));
    rig.send(Message::DragReleased).await;
    assert_eq!(
        chosen(&rig),
        ["b.txt", "d.txt"],
        "released over the other pane: nothing collapses"
    );

    // A drag that ends over its own pane is a click.
    press(&mut rig, "d.txt").await;
    rig.browser.step(Message::DragEntered(Side::Remote));
    rig.send(Message::DragReleased).await;
    assert_eq!(chosen(&rig), ["d.txt"]);

    // A press on a row outside the selection collapses at once.
    ctrl_click(&mut rig, &["a.txt"]).await;
    press(&mut rig, "e.txt").await;
    assert_eq!(chosen(&rig), ["e.txt"]);
}

#[tokio::test]
async fn single_item_actions_say_to_select_one_and_do_nothing_with_several_rows_selected() {
    let mut rig = rig_with_five().await;
    ctrl_click(&mut rig, &["a.txt", "b.txt"]).await;
    assert_eq!(rig.browser.chmod, "", "no mode to show for several rows");

    for (message, name) in [
        (Message::OpenSelected(Side::Remote), "Enter"),
        (Message::File(Side::Remote, FileAction::View), "F3"),
        (Message::RenameStart(Side::Remote), "F2"),
        (Message::ChmodApply, "Apply"),
    ] {
        rig.send(message).await;
        assert_eq!(
            rig.browser.notice(),
            Some(strings::SFTP_SELECT_ONE),
            "{name}"
        );
        rig.send(Message::DismissNotice).await;
    }
    assert!(rig.browser.edit.is_none() && rig.browser.delete.is_none());
    assert!(jobs(&rig).is_empty());
    assert_eq!(rig.browser.remote_path(), "/m", "nothing was opened");

    rig.send(Message::NewFolderStart(Side::Remote)).await;
    assert!(rig.browser.edit.is_some(), "New folder stays available");

    // Nothing selected keeps the old words.
    let mut empty = rig_with_five().await;
    empty.send(Message::RenameStart(Side::Remote)).await;
    assert_eq!(empty.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));
}

#[tokio::test]
async fn the_permissions_bar_is_hidden_while_several_rows_are_selected() {
    let mut rig = rig_with_five().await;
    press(&mut rig, "a.txt").await;
    assert!(texts(&rig.browser).contains(&strings::SFTP_CHMOD_LABEL.to_owned()));

    ctrl_click(&mut rig, &["b.txt"]).await;
    assert!(!texts(&rig.browser).contains(&strings::SFTP_CHMOD_LABEL.to_owned()));
}

#[tokio::test]
async fn the_status_line_counts_the_selected_rows_only_when_there_are_several() {
    let mut rig = rig_with_five().await;
    let status = |rig: &Rig| status_words(rig.browser.pane(Side::Remote), false);
    assert_eq!(status(&rig), strings::sftp_item_count(5));

    press(&mut rig, "a.txt").await;
    assert_eq!(status(&rig), strings::sftp_item_count(5));
    ctrl_click(&mut rig, &["c.txt", "d.txt"]).await;
    assert_eq!(
        status(&rig),
        strings::sftp_with_selected(&strings::sftp_item_count(5), 3)
    );
}

#[tokio::test]
async fn every_selected_row_is_drawn_with_the_bar_and_the_fill() {
    let mut rig = rig_with_five().await;
    press(&mut rig, "a.txt").await;
    ctrl_click(&mut rig, &["c.txt"]).await;

    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let bar = row_cues::paint::rgb8(row_cues::selection_bar_color(&theme));
        let pane = rig.browser.pane(Side::Remote);
        let paint = |name: &str| {
            row_cues::paint::render(
                rig.browser
                    .entry_row(Side::Remote, pane.entry(name).unwrap()),
                &theme,
                iced::Size::new(400, ROW_HEIGHT as u32),
                theme.palette().background,
            )
        };
        for (name, selected) in [
            ("a.txt", true),
            ("b.txt", false),
            ("c.txt", true),
            ("d.txt", false),
        ] {
            let y = ROW_HEIGHT as u32 / 2;
            assert_eq!(
                paint(name).rgb(1, y) == bar,
                selected,
                "{}: {name}",
                app_theme.id
            );
        }
    }
}

/// Sends Ctrl+A (a character key, which the named-key helpers do not build).
fn ctrl_a() -> [iced::Event; 2] {
    let key = keyboard::Key::Character("a".into());
    let physical_key =
        keyboard::key::Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
    [
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key: key.clone(),
            physical_key,
            location: keyboard::Location::Standard,
            modifiers: Modifiers::CTRL,
            text: None,
            repeat: false,
        }),
        iced::Event::Keyboard(keyboard::Event::KeyReleased {
            modified_key: key.clone(),
            key,
            physical_key,
            location: keyboard::Location::Standard,
            modifiers: Modifiers::CTRL,
        }),
    ]
}

#[tokio::test]
async fn the_keyboard_extends_selects_all_and_collapses_with_escape() {
    let mut rig = rig_with_five().await;
    let mut keys = Keyboard::default();
    press(&mut rig, "b.txt").await;
    keys.focus_list(&rig, Side::Remote);

    let sent = keys
        .send(&mut rig, &tap_with(Named::ArrowDown, Modifiers::SHIFT))
        .await;
    assert_eq!(shown(&sent), ["Extend(Remote, Next)"]);
    keys.send(&mut rig, &tap_with(Named::ArrowDown, Modifiers::SHIFT))
        .await;
    assert_eq!(chosen(&rig), ["b.txt", "c.txt", "d.txt"]);
    keys.send(&mut rig, &tap_with(Named::ArrowUp, Modifiers::SHIFT))
        .await;
    assert_eq!(chosen(&rig), ["b.txt", "c.txt"]);
    assert_eq!(rig.browser.chmod, "");

    keys.send(&mut rig, &tap(Named::Escape)).await;
    assert_eq!(
        chosen(&rig),
        ["c.txt"],
        "Escape keeps the row the cursor is on"
    );
    assert_eq!(rig.browser.chmod, "0644", "the single row's mode is back");

    let sent = keys.send(&mut rig, &ctrl_a()).await;
    assert_eq!(shown(&sent), ["SelectAll(Remote)"]);
    assert_eq!(chosen(&rig).len(), 5);

    let sent = keys.send(&mut rig, &tap(Named::ArrowDown)).await;
    assert_eq!(shown(&sent), ["Moved(Remote, Next)"]);
    assert_eq!(chosen(&rig), ["d.txt"], "a plain step selects one row");
}

#[tokio::test]
async fn escape_is_left_alone_unless_a_row_is_selected() {
    let mut rig = rig_with_five().await;
    let mut keys = Keyboard::default();
    press(&mut rig, "b.txt").await;
    keys.focus_list(&rig, Side::Remote);

    let sent = keys.send(&mut rig, &tap(Named::Escape)).await;
    assert_eq!(shown(&sent), ["Collapse(Remote)"], "one row selected");
    assert_eq!(rig.browser.pane(Side::Remote).selection_len(), 0);
    let sent = keys.send(&mut rig, &tap(Named::Escape)).await;
    assert!(sent.is_empty(), "nothing selected: {sent:?}");

    press(&mut rig, "b.txt").await;
    ctrl_click(&mut rig, &["c.txt"]).await;
    keys.focus_list(&rig, Side::Remote);
    let sent = keys.send(&mut rig, &tap(Named::Escape)).await;
    assert_eq!(shown(&sent), ["Collapse(Remote)"]);
}

#[tokio::test]
async fn the_menu_of_several_rows_gates_the_single_item_entries_and_not_the_rest() {
    let mut rig = menu_rig().await;
    rig.send(Message::Pressed(Side::Remote, "docs".to_owned()))
        .await;
    rig.send(Message::ModifiersChanged(Modifiers::CTRL)).await;
    rig.send(Message::Pressed(Side::Remote, "zed.txt".to_owned()))
        .await;
    rig.send(Message::ModifiersChanged(Modifiers::empty()))
        .await;
    assert_eq!(rig.browser.pane(Side::Remote).selection_len(), 2);

    let press = right_click_row(&rig.browser, Side::Remote, "docs");
    rig.send(press).await;

    assert_eq!(
        rig.browser.pane(Side::Remote).selection_len(),
        2,
        "a right press inside the selection keeps it"
    );
    let one = strings::SFTP_MENU_SELECT_ONE;
    assert_eq!(
        menu_items(&rig.browser),
        [
            off("Open", one),
            off("Open with...", one),
            off("View", one),
            on("Download 2 items"),
            off("Rename", one),
            on("Delete 2 items"),
            on("New folder"),
            off("Permissions", one),
        ]
    );
    let menus = collect::<MenuNode, Message>(rig.browser.view())
        .into_iter()
        .filter(|node| matches!(node, MenuNode::Menu { .. }))
        .count();
    assert_eq!(menus, 1, "only the menu row carries the open menu");

    // A right press outside the selection selects that row alone.
    rig.send(Message::ContextClose).await;
    let press = right_click_row(&rig.browser, Side::Local, "local.txt");
    rig.send(press).await;
    assert_eq!(rig.browser.pane(Side::Local).selected(), Some("local.txt"));
    assert_eq!(
        rig.browser.pane(Side::Remote).selection_len(),
        2,
        "the other pane is untouched"
    );
    assert_eq!(menu_items(&rig.browser)[3], on("Upload"));
}

#[tokio::test]
async fn the_menu_key_opens_the_menu_of_the_cursor_row() {
    let mut rig = menu_rig().await;
    rig.send(Message::Pressed(Side::Remote, "docs".to_owned()))
        .await;
    rig.send(Message::ModifiersChanged(Modifiers::SHIFT)).await;
    rig.send(Message::Pressed(Side::Remote, "zed.txt".to_owned()))
        .await;

    rig.send(Message::ContextKey(Side::Remote)).await;

    assert!(rig.browser.menu.is_open());
    assert_eq!(rig.browser.pane(Side::Remote).menu_row(), Some("zed.txt"));
    assert_eq!(menu_items(&rig.browser).len(), 8);
}

#[tokio::test]
async fn the_name_filter_drops_hidden_rows_from_a_multi_selection() {
    let mut rig = rig_with_five().await;
    press(&mut rig, "a.txt").await;
    ctrl_click(&mut rig, &["b.txt", "c.txt"]).await;

    rig.send(Message::FilterEdited(Side::Remote, "b.".to_owned()))
        .await;

    assert_eq!(chosen(&rig), ["b.txt"]);
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("b.txt"));
    assert_eq!(rig.browser.chmod, "0644", "back to a single row");
}

#[tokio::test]
async fn the_local_pane_selects_several_rows_too_and_the_typed_browser_keeps_working() {
    let mut rig = Rig::new().await;
    for name in ["one", "two", "three"] {
        std::fs::write(rig.local_file(name), b"x").unwrap();
    }
    rig.send(Message::Refresh(Side::Local)).await;
    rig.send(Message::Pressed(Side::Local, "one".to_owned()))
        .await;
    rig.send(Message::ModifiersChanged(Modifiers::CTRL)).await;
    rig.send(Message::Pressed(Side::Local, "two".to_owned()))
        .await;

    assert_eq!(
        rig.browser.pane(Side::Local).selected_names(),
        ["one", "two"]
    );
    rig.send(Message::Transfer(Side::Local)).await;
    assert_eq!(rig.browser.notice(), Some("Added 2 files to the transfers"));
    assert_eq!(jobs(&rig).len(), 2);
    rig.finish_transfers().await;

    let mut typed = TypedRig::new().await;
    typed.type_path("/up").await;
    for name in ["one", "two"] {
        std::fs::write(typed.dir.path().join(name), b"x").unwrap();
    }
    typed.send(Message::Refresh(Side::Local)).await;
    typed
        .send(Message::Pressed(Side::Local, "one".to_owned()))
        .await;
    typed.send(Message::ModifiersChanged(Modifiers::CTRL)).await;
    typed
        .send(Message::Pressed(Side::Local, "two".to_owned()))
        .await;
    assert_eq!(typed.browser.pane(Side::Local).selection_len(), 2);
    typed.send(Message::Transfer(Side::Local)).await;
    assert_eq!(typed.browser.notice(), Some(strings::SFTP_SELECT_ONE));
    // The typed server pane has no list to select in.
    typed.send(Message::SelectAll(Side::Remote)).await;
    assert_eq!(typed.browser.pane(Side::Remote).selection_len(), 0);
}

#[tokio::test]
async fn a_modifier_held_while_the_window_loses_focus_does_not_stay_down() {
    let mut rig = rig_with_five().await;
    press(&mut rig, "b.txt").await;
    hold(&mut rig, Modifiers::CTRL).await;

    // The key goes up in another window; the host reports the lost focus as no modifiers.
    rig.send(HostEvent::ModifiersChanged(Modifiers::empty()).message())
        .await;
    press(&mut rig, "d.txt").await;

    assert_eq!(chosen(&rig), ["d.txt"], "a plain press, not a Ctrl toggle");
}
