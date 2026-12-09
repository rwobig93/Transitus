use transitus_core::model::{ButtonBar, ColorProfile, HighlightProfile, KeepaliveProfile};

use super::color::{self as color_editor, Slot};
use super::kind::ProfileStore;
use super::shell::{MessageOf, ShellMessage};
use super::*;
use crate::dialogs::session_editor;

fn dialog(dir: &tempfile::TempDir) -> ProfileEditors {
    let mut editors = ProfileEditors::default();
    editors.set_data_dir(dir.path());
    editors
}

fn color_shell(editors: &ProfileEditors) -> &shell::Shell<color::ColorEditor> {
    match editors.open() {
        Some(Open::Color(pane)) => &pane.shell,
        _ => panic!("the color tab is not open"),
    }
}

fn send_color(editors: &mut ProfileEditors, message: MessageOf<color::ColorEditor>) {
    let _ = editors.update(Message::Color(message));
}

#[test]
fn a_finished_list_resize_is_taken_once_and_the_next_tab_opens_with_it() {
    use crate::widgets::split::SplitChange;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    let resize = |editors: &mut ProfileEditors, fraction, finished| {
        send_color(
            editors,
            ShellMessage::ListSplit(SplitChange { fraction, finished }),
        );
    };

    resize(&mut editors, 0.3, false);
    assert_eq!(editors.take_list_split(), None, "a drag is not over yet");
    resize(&mut editors, 0.31, true);
    assert_eq!(editors.take_list_split(), Some(0.31));
    assert_eq!(editors.take_list_split(), None, "taken once");

    let _ = editors.update(Message::Switch(ProfileType::Highlight));
    match editors.open() {
        Some(Open::Highlight(pane)) => assert_eq!(pane.shell.list_split(), 0.31),
        _ => panic!("the highlight tab is not open"),
    }
}

#[test]
fn a_color_profile_is_created_edited_saved_and_persisted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));

    send_color(&mut editors, ShellMessage::New);
    send_color(&mut editors, ShellMessage::Name("Solarized".to_owned()));
    send_color(
        &mut editors,
        ShellMessage::Edit(color_editor::Edit::Hex(Slot::Ansi(1), "#dc322f".to_owned())),
    );
    // The preview shows the edit before the profile is saved.
    let editor = color_shell(&editors).editor().expect("open profile");
    assert_eq!(editor.preview_color(Slot::Ansi(1)).r, 0xdc);
    assert!(color_shell(&editors).entries().is_empty(), "not saved yet");
    send_color(&mut editors, ShellMessage::Save);

    let store = ProfileStore::<ColorProfile>::open(dir.path()).expect("open");
    let listed = store.list().expect("list");
    assert_eq!(listed.len(), 1);
    let stored = store.load(listed[0].id).expect("stored");
    assert_eq!(stored.name, "Solarized");
    assert_eq!(stored.palette[1].r, 0xdc);
}

#[test]
fn only_color_and_highlight_profile_changes_are_reported_and_each_is_reported_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);

    let _ = editors.update(Message::Open(ProfileType::Keepalive));
    let _ = editors.update(Message::Keepalive(ShellMessage::New));
    let _ = editors.update(Message::Keepalive(ShellMessage::Save));
    let _ = editors.update(Message::Keepalive(ShellMessage::ToggleDefault));
    assert!(editors.take_changes().is_empty(), "keepalive applies later");

    let _ = editors.update(Message::Open(ProfileType::Highlight));
    let _ = editors.update(Message::Highlight(ShellMessage::New));
    assert!(editors.take_changes().is_empty(), "a draft is not stored");
    let _ = editors.update(Message::Highlight(ShellMessage::Save));
    assert!(editors.take_changes().appearance, "the highlight save");
    let _ = editors.update(Message::Highlight(ShellMessage::ToggleDefault));
    assert!(editors.take_changes().is_empty(), "no highlight default");

    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);
    assert!(editors.take_changes().is_empty(), "a draft is not stored");
    send_color(&mut editors, ShellMessage::Save);
    assert!(editors.take_changes().appearance);
    assert!(editors.take_changes().is_empty(), "reported once");

    send_color(&mut editors, ShellMessage::ToggleDefault);
    assert!(editors.take_changes().is_empty(), "no color default");
    send_color(&mut editors, ShellMessage::Delete);
    assert!(editors.take_changes().is_empty(), "asking changes nothing");
    send_color(&mut editors, ShellMessage::ConfirmDelete);
    assert!(editors.take_changes().appearance, "the delete");
}

#[test]
fn a_keepalive_profile_has_no_default_of_its_own() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Keepalive));
    let _ = editors.update(Message::Keepalive(ShellMessage::New));
    let _ = editors.update(Message::Keepalive(ShellMessage::Save));
    let _ = editors.update(Message::Keepalive(ShellMessage::ToggleDefault));

    let profiles = transitus_core::profiles::Profiles::<KeepaliveProfile>::open(dir.path());
    assert_eq!(profiles.expect("open").default_id(), None);
    assert!(!dir.path().join("profiles").join("defaults.toml").exists());
}

#[test]
fn a_highlight_profile_with_a_bad_rule_is_not_saved_and_the_dialog_stays_up() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Highlight));
    let _ = editors.update(Message::Highlight(ShellMessage::New));
    let _ = editors.update(Message::Highlight(ShellMessage::Edit(
        highlight::Edit::AddRule,
    )));
    let _ = editors.update(Message::Highlight(ShellMessage::Edit(
        highlight::Edit::Pattern(0, "(oops".to_owned()),
    )));

    let _ = editors.update(Message::Highlight(ShellMessage::Save));

    assert!(editors.is_open());
    let store = ProfileStore::<HighlightProfile>::open(dir.path()).expect("open");
    assert!(
        store
            .list()
            .expect("list")
            .iter()
            .all(|entry| entry.builtin)
    );
    let Some(Open::Highlight(pane)) = editors.open() else {
        panic!("highlight tab");
    };
    assert!(!pane.shell.problems().is_empty());
}

#[test]
fn switching_tabs_with_unsaved_changes_asks_and_only_a_discard_switches() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);

    let _ = editors.update(Message::Switch(ProfileType::Keepalive));
    assert!(
        matches!(editors.open(), Some(Open::Color(_))),
        "still on color"
    );
    assert!(color_shell(&editors).is_confirming_discard());

    send_color(&mut editors, ShellMessage::KeepEditing);
    assert!(!color_shell(&editors).is_confirming_discard());

    // Asking again and discarding switches.
    let _ = editors.update(Message::Switch(ProfileType::Keepalive));
    send_color(&mut editors, ShellMessage::Discard);
    assert!(matches!(editors.open(), Some(Open::Keepalive(_))));
}

/// Saves two button bars in `dir` and leaves the editors closed.
fn two_saved_bars(dir: &tempfile::TempDir) -> [transitus_core::model::ButtonBarId; 2] {
    let mut editors = dialog(dir);
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    for name in ["First", "Second"] {
        let _ = editors.update(Message::ButtonBar(ShellMessage::New));
        let _ = editors.update(Message::ButtonBar(ShellMessage::Name(name.to_owned())));
        let _ = editors.update(Message::ButtonBar(ShellMessage::Save));
    }
    let listed = ProfileStore::<ButtonBar>::open(dir.path())
        .expect("open")
        .list()
        .expect("list");
    let [first, second] = &listed[..] else {
        panic!("two bars");
    };
    let _ = editors.update(Message::Close);
    [first.id, second.id]
}

#[test]
fn edit_bar_selects_the_bar_when_the_editors_are_closed_or_already_on_the_bar_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let [first, second] = two_saved_bars(&dir);
    let mut editors = dialog(&dir);

    let _ = editors.update(Message::EditBar(second));
    assert_eq!(editors.shown_type(), Some(ProfileType::ButtonBar));
    assert_eq!(editors.button_bar_shown(), Some(second));

    let _ = editors.update(Message::EditBar(first));
    assert_eq!(editors.button_bar_shown(), Some(first));
}

#[test]
fn edit_bar_over_another_tab_with_unsaved_changes_asks_and_a_discard_shows_the_bar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let [_, bar] = two_saved_bars(&dir);
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);

    let _ = editors.update(Message::EditBar(bar));
    assert!(
        matches!(editors.open(), Some(Open::Color(_))),
        "still on color"
    );
    assert!(color_shell(&editors).is_confirming_discard());

    send_color(&mut editors, ShellMessage::Discard);
    assert_eq!(editors.shown_type(), Some(ProfileType::ButtonBar));
    assert_eq!(editors.button_bar_shown(), Some(bar));
}

#[test]
fn edit_bar_over_a_clean_tab_switches_at_once_and_selects_the_bar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let [_, bar] = two_saved_bars(&dir);
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));

    let _ = editors.update(Message::EditBar(bar));

    assert_eq!(editors.button_bar_shown(), Some(bar));
}

#[test]
fn keeping_the_unsaved_changes_drops_the_bar_with_the_tab_switch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let [_, bar] = two_saved_bars(&dir);
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);
    let _ = editors.update(Message::EditBar(bar));

    send_color(&mut editors, ShellMessage::KeepEditing);
    assert!(
        matches!(editors.open(), Some(Open::Color(_))),
        "stays on color"
    );
    assert!(!color_shell(&editors).is_confirming_discard());

    let _ = editors.update(Message::Close);
    send_color(&mut editors, ShellMessage::Discard);
    assert!(
        !editors.is_open(),
        "closed: neither the tab nor the bar come back"
    );
}

#[test]
fn a_dropped_tab_switch_does_not_come_back_on_a_later_close() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);
    let _ = editors.update(Message::Switch(ProfileType::Highlight));
    send_color(&mut editors, ShellMessage::KeepEditing);

    let _ = editors.update(Message::Close);
    send_color(&mut editors, ShellMessage::Discard);

    assert!(
        !editors.is_open(),
        "closed, not switched to the highlight tab"
    );
}

#[test]
fn closing_a_clean_dialog_closes_and_a_dirty_one_asks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    let _ = editors.update(Message::Close);
    assert!(!editors.is_open());

    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);
    let _ = editors.update(Message::Close);
    assert!(editors.is_open());
    send_color(&mut editors, ShellMessage::Discard);
    assert!(!editors.is_open());
}

#[test]
fn only_an_open_editor_with_unsaved_changes_counts_as_dirty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    assert_eq!(editors.dirty_count(), 0, "closed");

    let _ = editors.update(Message::Open(ProfileType::Color));
    assert_eq!(editors.dirty_count(), 0, "opened and untouched");

    send_color(&mut editors, ShellMessage::New);
    assert_eq!(editors.dirty_count(), 1, "a new profile is unsaved");

    let _ = editors.update(Message::Close);
    send_color(&mut editors, ShellMessage::Discard);
    assert_eq!(editors.dirty_count(), 0, "discarded and closed");
}

#[test]
fn switching_to_the_open_tab_does_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);

    let _ = editors.update(Message::Switch(ProfileType::Color));

    assert!(!color_shell(&editors).is_confirming_discard());
    assert!(color_shell(&editors).is_new());
}

#[test]
fn without_a_data_dir_the_dialog_reports_the_store_as_unavailable_and_closes() {
    let mut editors = ProfileEditors::default();

    let _ = editors.update(Message::Open(ProfileType::Color));
    assert!(editors.is_open());
    assert!(editors.open().is_none());
    drop(editors.dialog.as_ref().expect("open").view());

    let _ = editors.update(Message::Close);
    assert!(!editors.is_open());
}

#[test]
fn every_type_opens_and_builds_its_view() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    for ty in ProfileType::ALL {
        let _ = editors.update(Message::Open(*ty));
        let dialog = editors.dialog.as_ref().expect("open");
        drop(dialog.view());
    }
    drop(toolbar());
}

#[test]
fn the_open_type_tab_has_a_marker_and_an_underline_the_others_lack() {
    use crate::widgets::selection_cue::{Shape, probe::flags};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    for (index, ty) in ProfileType::ALL.iter().enumerate() {
        let _ = editors.update(Message::Open(*ty));
        let expected: Vec<bool> = (0..ProfileType::ALL.len())
            .map(|other| other == index)
            .collect();
        let dialog = editors.dialog.as_ref().expect("open");

        // No profile is stored; the list holds only unselected built-ins, which have a
        // marker slot but no bar.
        let mut markers = expected.clone();
        if *ty == ProfileType::Highlight {
            markers.extend(
                transitus_core::profiles::builtin::all()
                    .iter()
                    .map(|_| false),
            );
        }
        if *ty == ProfileType::Keepalive {
            // The built-in Network Gear profile.
            markers.push(false);
        }
        if *ty == ProfileType::KeyMapping {
            // The built-in Default and Network Gear profiles.
            markers.extend([false, false]);
        }
        if *ty == ProfileType::Protocols {
            // The built-in profile of the protocol shown first.
            markers.push(false);
        }
        assert_eq!(flags(dialog.view(), Shape::Marker), markers, "{ty:?}");
        assert_eq!(flags(dialog.view(), Shape::Bar), expected, "{ty:?}");
    }
}

#[test]
fn a_message_for_another_type_is_ignored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));

    let _ = editors.update(Message::Keepalive(ShellMessage::New));

    assert!(!color_shell(&editors).is_new());
}

/// A new bar named "Ops" with one button that runs `backup.lua`, saved.
fn save_script_bar(editors: &mut ProfileEditors) {
    use button_bar::{Edit, Kind};

    for message in [
        ShellMessage::New,
        ShellMessage::Name("Ops".to_owned()),
        ShellMessage::Edit(Edit::AddButton),
        ShellMessage::Edit(Edit::Label(0, "Backup".to_owned())),
        ShellMessage::Edit(Edit::Kind(0, Kind::Script)),
        ShellMessage::Edit(Edit::Hook(0, "backup.lua".to_owned())),
        ShellMessage::Save,
    ] {
        let _ = editors.update(Message::ButtonBar(message));
    }
}

fn stored_bars(dir: &tempfile::TempDir) -> usize {
    ProfileStore::<ButtonBar>::open(dir.path())
        .expect("open")
        .list()
        .expect("list")
        .len()
}

#[test]
fn the_scripts_given_before_opening_decide_which_hooks_a_bar_may_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    editors.refresh_scripts(Some(Arc::default()));
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    save_script_bar(&mut editors);
    assert_eq!(stored_bars(&dir), 0, "the library had no such script");

    editors.refresh_scripts(Some(vec!["backup.lua".to_owned()].into()));
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    save_script_bar(&mut editors);
    assert_eq!(stored_bars(&dir), 1);
}

#[test]
fn a_library_refreshed_while_the_editor_is_open_applies_without_reopening() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    editors.refresh_scripts(Some(Arc::default()));
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    save_script_bar(&mut editors);
    assert_eq!(stored_bars(&dir), 0, "the library had no such script");

    editors.refresh_scripts(Some(vec!["backup.lua".to_owned()].into()));
    let _ = editors.update(Message::ButtonBar(ShellMessage::Save));

    assert_eq!(stored_bars(&dir), 1, "the same open editor now saves");
}

#[test]
fn hidden_scripts_let_a_hook_save_whether_given_before_or_while_the_editor_is_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let hidden: Arc<[String]> = vec!["backup.lua".to_owned()].into();
    editors.refresh_scripts(Some(Arc::default()));
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    save_script_bar(&mut editors);
    assert_eq!(stored_bars(&dir), 0, "no one knows the script");

    editors.refresh_hidden_scripts(Arc::clone(&hidden));
    let _ = editors.update(Message::ButtonBar(ShellMessage::Save));
    assert_eq!(stored_bars(&dir), 1, "the open editor was told");

    let later = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&later);
    editors.refresh_scripts(Some(Arc::default()));
    editors.refresh_hidden_scripts(hidden);
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    save_script_bar(&mut editors);
    assert_eq!(stored_bars(&later), 1, "an editor opened later is told too");
}

#[test]
fn an_unreadable_library_does_not_block_saving_a_script_bar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    editors.refresh_scripts(None);
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));

    save_script_bar(&mut editors);

    assert_eq!(stored_bars(&dir), 1, "saved with a warning");
}

#[test]
fn refreshed_credentials_reach_the_open_button_bar_editor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let id = transitus_core::model::CredentialRef::random();
    editors.refresh_credentials(vec![CredentialName::new(id, None)]);
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    let _ = editors.update(Message::ButtonBar(ShellMessage::New));
    assert_eq!(
        editors.button_bar_credentials().expect("open"),
        [strings::credential_label(id)]
    );

    editors.refresh_credentials(vec![CredentialName::new(id, Some("prod".to_owned()))]);

    assert_eq!(editors.button_bar_credentials().expect("open"), ["prod"]);
}

#[test]
fn an_edit_that_moves_a_button_row_asks_for_focus_and_typing_does_not() {
    use button_bar::Edit;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    let _ = editors.update(Message::ButtonBar(ShellMessage::New));
    let mut edit = |edit| editors.update(Message::ButtonBar(ShellMessage::Edit(edit)));

    assert_eq!(edit(Edit::AddButton).units(), 1, "the new label");
    assert_eq!(edit(Edit::AddButton).units(), 1);
    assert_eq!(edit(Edit::Label(1, "x".to_owned())).units(), 0);
    assert_eq!(edit(Edit::MoveUp(1)).units(), 1, "the moved row");
    assert_eq!(edit(Edit::RemoveButton(0)).units(), 1);
}

use iced::keyboard::key::Named;

use crate::dialogs::keys::harness::{Ui, press};

/// The messages as the names they debug-print to.
fn names(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| format!("{m:?}")).collect()
}

fn view(editors: &ProfileEditors) -> Ui<'_, Message> {
    Ui::new(editors.dialog.as_ref().expect("open").view())
}

fn apply(editors: &mut ProfileEditors, messages: Vec<Message>) {
    for message in messages {
        let _ = editors.update(message);
    }
}

#[test]
fn the_dialog_opens_on_its_tab_and_the_toolbar_button_opens_it_from_the_keyboard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);

    let mut toolbar = Ui::new(toolbar());
    toolbar.focus(TOOLBAR_ID);
    assert_eq!(names(&toolbar.tap(Named::Enter)), ["Show"]);
    assert_eq!(names(&toolbar.tap(Named::Space)), ["Show"]);

    let task = editors.update(Message::Show);
    assert_eq!(task.units(), 1, "focus the tab");
    assert!(matches!(editors.open(), Some(Open::Color(_))));
    let mut ui = view(&editors);
    let tabs = ui
        .focusables()
        .into_iter()
        .filter(|(id, _)| *id == Some(Ui::<Message>::named(TAB_ID)))
        .count();
    assert_eq!(tabs, 1, "one tab button is the way in");
    ui.focus(TAB_ID);
    assert_eq!(ui.focused(), Some(Ui::<Message>::named(TAB_ID)));
}

#[test]
fn the_window_is_headed_by_one_window_title() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));

    let parts = collect::<Part, _>(editors.dialog.as_ref().expect("open").view());

    assert_eq!(
        parts
            .iter()
            .filter(|part| matches!(part, Part::WindowTitle(_)))
            .collect::<Vec<_>>(),
        [&Part::WindowTitle(strings::PROFILES_TITLE.to_owned())]
    );
}

#[test]
fn escape_closes_a_clean_dialog_and_asks_before_dropping_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    let sent = view(&editors).send(&[press(Named::Escape, false)], None);
    assert_eq!(names(&sent), ["Close"]);
    apply(&mut editors, sent);
    assert!(!editors.is_open());

    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);
    let sent = view(&editors).send(&[press(Named::Escape, false)], None);
    assert_eq!(names(&sent), ["Close"]);
    let asked = editors.update(sent.into_iter().next().expect("close"));
    assert!(color_shell(&editors).is_confirming_discard());
    assert_eq!(asked.units(), 1, "the safe answer takes focus");

    // Escape and Enter answer the question with "keep editing"; discarding needs focus on
    // its button and a press.
    assert_eq!(
        names(&view(&editors).send(&[press(Named::Escape, false)], None)),
        ["Color(KeepEditing)"]
    );
    assert_eq!(
        names(&view(&editors).tap(Named::Enter)),
        ["Color(KeepEditing)"]
    );
    {
        let mut ui = view(&editors);
        ui.focus(popup::focus_id(shell::QUESTION_POPUP));
        assert_eq!(names(&ui.tap(Named::Enter)), ["Color(KeepEditing)"]);
        let mut ui = view(&editors);
        ui.focus(popup::focus_id(shell::QUESTION_POPUP));
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Color(Discard)"]);
    }
    assert!(editors.is_open(), "none of that closed the dialog");

    let answered = editors.update(Message::Color(ShellMessage::KeepEditing));
    assert_eq!(answered.units(), 1, "Save gets focus back");
    assert!(editors.is_open());
}

#[test]
fn enter_saves_the_open_profile_and_does_nothing_with_none_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    assert!(
        view(&editors).tap(Named::Enter).is_empty(),
        "no profile open: nothing to save"
    );

    send_color(&mut editors, ShellMessage::New);
    let sent = view(&editors).tap(Named::Enter);
    assert_eq!(names(&sent), ["Color(Save)"]);
    apply(&mut editors, sent);

    let store = ProfileStore::<ColorProfile>::open(dir.path()).expect("open");
    assert_eq!(
        store.list().expect("list").len(),
        1,
        "saved from the keyboard"
    );
}

#[test]
fn enter_never_deletes_and_answers_the_delete_question_with_keep_editing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);
    send_color(&mut editors, ShellMessage::Save);
    send_color(&mut editors, ShellMessage::Delete);
    assert!(color_shell(&editors).delete_question().is_some());

    assert_eq!(
        names(&view(&editors).tap(Named::Enter)),
        ["Color(KeepEditing)"]
    );
    assert_eq!(
        names(&view(&editors).send(&[press(Named::Escape, false)], None)),
        ["Color(KeepEditing)"]
    );
    let store = ProfileStore::<ColorProfile>::open(dir.path()).expect("open");
    assert_eq!(store.list().expect("list").len(), 1, "still stored");
}

#[test]
fn a_dialog_that_could_not_open_closes_with_enter_or_escape() {
    let mut editors = ProfileEditors::default();
    let task = editors.update(Message::Open(ProfileType::Color));
    assert_eq!(task.units(), 1, "Close gets the focus");
    assert!(editors.open().is_none());

    let mut ui = view(&editors);
    ui.focus(CLOSE_ID);
    assert_eq!(ui.focused(), Some(Ui::<Message>::named(CLOSE_ID)));
    assert_eq!(names(&ui.tap(Named::Enter)), ["Close"]);
    assert_eq!(names(&view(&editors).tap(Named::Enter)), ["Close"]);
    assert_eq!(
        names(&view(&editors).send(&[press(Named::Escape, false)], None)),
        ["Close"]
    );
}

#[test]
fn show_opens_the_color_tab_and_leaves_open_editors_as_they_are() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    assert!(editors.view().is_none(), "nothing to draw while closed");

    let _ = editors.update(Message::Show);
    assert!(matches!(editors.open(), Some(Open::Color(_))));
    assert!(editors.view().is_some());

    send_color(&mut editors, ShellMessage::New);

    let task = editors.update(Message::Show);
    assert_eq!(task.units(), 0);
    assert!(matches!(editors.open(), Some(Open::Color(_))));
    assert!(
        color_shell(&editors).is_new(),
        "the new profile is still there"
    );
}

#[test]
fn close_drops_the_open_editors_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);

    editors.close();

    assert!(!editors.is_open());
    assert!(editors.view().is_none());
}

#[test]
fn the_editors_fill_the_window_and_keep_close_at_its_bottom_right() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);

    // The harness window is 900x700; the editors have no width or height of their own.
    let footer = Ui::new(editors.view().expect("open"))
        .bounds_of(FOOTER_ID)
        .expect("laid out");
    assert_eq!(footer.x + footer.width, 900.0 - PADDING);
    assert!(
        (footer.y + footer.height - (700.0 - PADDING)).abs() < 0.5,
        "{footer:?}"
    );

    let mut failed = ProfileEditors::default();
    let _ = failed.update(Message::Open(ProfileType::Color));
    let footer = Ui::new(failed.view().expect("open"))
        .bounds_of(FOOTER_ID)
        .expect("laid out");
    assert!(
        (footer.y + footer.height - (700.0 - PADDING)).abs() < 0.5,
        "{footer:?}"
    );
}

#[test]
fn the_button_bar_tab_creates_a_bar_and_enter_saves_it_from_the_keyboard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    assert!(matches!(editors.open(), Some(Open::ButtonBar(_))));
    assert!(
        view(&editors).tap(Named::Enter).is_empty(),
        "no bar open: nothing to save"
    );

    let _ = editors.update(Message::ButtonBar(ShellMessage::New));
    let sent = view(&editors).tap(Named::Enter);
    assert_eq!(names(&sent), ["ButtonBar(Save)"]);
    apply(&mut editors, sent);

    let store = ProfileStore::<ButtonBar>::open(dir.path()).expect("open");
    assert_eq!(
        store.list().expect("list").len(),
        1,
        "saved from the keyboard"
    );
}

#[test]
fn on_the_button_bar_tab_tab_reaches_duplicate_between_set_as_default_and_delete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::ButtonBar));
    let _ = editors.update(Message::ButtonBar(ShellMessage::New));
    let _ = editors.update(Message::ButtonBar(ShellMessage::Save));
    let id = ProfileStore::<ButtonBar>::open(dir.path())
        .expect("open")
        .list()
        .expect("list")[0]
        .id;
    let _ = editors.update(Message::ButtonBar(ShellMessage::Select(id)));
    let mut ui = view(&editors);

    let count = ui.focusables().len();
    // 5 tabs, "New", one list entry, the name field, Save, set-as-default, Duplicate,
    // Delete, Close.
    assert!(count >= 13, "found {count} focusable controls");
    let mut seen = Vec::new();
    for _ in 0..count {
        ui.tab();
        seen.push(ui.focused_position().expect("something has focus"));
    }
    assert_eq!(
        seen,
        (0..count).collect::<Vec<_>>(),
        "in order, none skipped"
    );
}

fn a_scheme_file(dir: &tempfile::TempDir) -> PathBuf {
    let file = dir.path().join("scheme.yaml");
    let mut yaml = String::from("scheme: \"Tiny\"\n");
    for n in 0..16 {
        yaml.push_str(&format!("base{n:02X}: \"{n:02x}{n:02x}{n:02x}\"\n"));
    }
    std::fs::write(&file, yaml).expect("write");
    file
}

fn color_edit(editors: &mut ProfileEditors, edit: color_editor::Edit) {
    send_color(editors, ShellMessage::Edit(edit));
}

#[test]
fn browse_asks_the_picker_once_and_the_picked_file_imports() {
    use crate::import_export::picker::PickKind;
    use crate::import_export::picker::test_support::RecordingPicker;

    let dir = tempfile::tempdir().expect("tempdir");
    let file = a_scheme_file(&dir);
    let picker = RecordingPicker::default();
    let mut editors = ProfileEditors::with_picker(Arc::new(picker.clone()));
    editors.set_data_dir(dir.path());
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);

    color_edit(&mut editors, color_editor::Edit::Browse);

    let requests = picker.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].kind, PickKind::OpenFile);
    let names: Vec<_> = requests[0].filters.iter().map(|f| f.extensions).collect();
    assert_eq!(names[0], ["itermcolors", "json", "yaml", "yml"]);
    assert_eq!(names[1], ["*"]);
    color_edit(
        &mut editors,
        color_editor::Edit::ImportPath("typed".to_owned()),
    );
    assert_eq!(picker.requests().len(), 1, "other edits ask for nothing");

    color_edit(&mut editors, color_editor::Edit::Picked(Some(file)));
    color_edit(&mut editors, color_editor::Edit::Import);

    let editor = color_shell(&editors).editor().expect("open profile");
    assert_eq!(
        editor.import_status(),
        Some(&color_editor::ImportStatus::Imported(Some(
            "Tiny".to_owned()
        )))
    );
    assert_eq!(editor.draft_color(Slot::Ansi(1)).r, 8);
}

#[test]
fn a_cancelled_dialog_keeps_the_typed_path() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = a_scheme_file(&dir);
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);

    color_edit(
        &mut editors,
        color_editor::Edit::ImportPath(file.display().to_string()),
    );
    color_edit(&mut editors, color_editor::Edit::Picked(None));
    color_edit(&mut editors, color_editor::Edit::Import);

    let editor = color_shell(&editors).editor().expect("open profile");
    assert_eq!(
        editor.import_status(),
        Some(&color_editor::ImportStatus::Imported(Some(
            "Tiny".to_owned()
        )))
    );
}

#[test]
fn tab_reaches_the_tabs_the_list_and_the_buttons() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Color));
    send_color(&mut editors, ShellMessage::New);
    let mut ui = view(&editors);

    let count = ui.focusables().len();
    // 4 tabs, "New", the name field, import field and button, the hex fields, Save,
    // set-as-default is disabled for a new profile, Delete, Close.
    assert!(count >= 4 + 1 + 1 + 4, "found {count} focusable controls");
    let mut seen = Vec::new();
    for _ in 0..count {
        ui.tab();
        seen.push(ui.focused_position().expect("something has focus"));
    }
    assert_eq!(
        seen,
        (0..count).collect::<Vec<_>>(),
        "in order, none skipped"
    );
}

use protocol::{FormEdit, ProtocolMessage};
use transitus_core::model::{ProfileProtocol, SshProtocolProfile, VncProtocolProfile};

fn send_ssh(
    editors: &mut ProfileEditors,
    message: MessageOf<protocol::ProtocolEditor<SshProtocolProfile>>,
) -> Task<Message> {
    editors.update(Message::Protocols(ProtocolMessage::Ssh(message)))
}

fn protocol_pane(editors: &ProfileEditors) -> &protocol::ProtocolPane {
    match editors.open() {
        Some(Open::Protocols(pane)) => pane,
        _ => panic!("the protocols tab is not open"),
    }
}

#[test]
fn the_protocols_tab_creates_a_profile_and_enter_saves_it_from_the_keyboard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Protocols));
    assert!(
        view(&editors).tap(Named::Enter).is_empty(),
        "no profile open: nothing to save"
    );

    let _ = send_ssh(&mut editors, ShellMessage::New);
    let sent = view(&editors).tap(Named::Enter);
    assert_eq!(names(&sent), ["Protocols(Ssh(Save))"]);
    apply(&mut editors, sent);

    let stored = ProfileStore::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .list()
        .expect("list");
    assert_eq!(
        stored.iter().filter(|entry| !entry.builtin).count(),
        1,
        "saved from the keyboard"
    );
    let changes = editors.take_protocol_changes();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].protocol, ProfileProtocol::Ssh);
    assert!(editors.take_protocol_changes().is_empty(), "reported once");
}

#[test]
fn escape_on_the_protocols_tab_closes_a_clean_tab_and_asks_before_dropping_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Protocols));
    assert_eq!(
        names(&view(&editors).send(&[press(Named::Escape, false)], None)),
        ["Close"]
    );

    let _ = send_ssh(&mut editors, ShellMessage::New);
    let asked = editors.update(Message::Close);
    assert!(editors.is_asking());
    assert_eq!(asked.units(), 1, "the safe answer takes focus");
    assert_eq!(
        names(&view(&editors).send(&[press(Named::Escape, false)], None)),
        ["Protocols(Ssh(KeepEditing))"]
    );
    assert_eq!(
        names(&view(&editors).tap(Named::Enter)),
        ["Protocols(Ssh(KeepEditing))"]
    );
    let _ = send_ssh(&mut editors, ShellMessage::Discard);
    assert!(!editors.is_open());
}

#[test]
fn opening_the_protocols_tab_reads_its_stores_in_a_task_and_other_tabs_ask_for_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);

    let color = editors.update(Message::Open(ProfileType::Color));
    let protocols = editors.update(Message::Open(ProfileType::Protocols));

    assert_eq!(color.units(), 1, "the focus only");
    assert_eq!(protocols.units(), 2, "the focus and the read of the stores");
    let switched = editors.update(Message::Switch(ProfileType::Color));
    let back = editors.update(Message::Switch(ProfileType::Protocols));
    assert_eq!(switched.units(), 0);
    assert_eq!(back.units(), 1, "switching back reads the stores again");
}

#[test]
fn escape_and_enter_answer_the_cleartext_question_with_cancel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Protocols));
    let _ = editors.update(Message::Protocols(ProtocolMessage::Protocol(
        ProfileProtocol::Vnc,
    )));
    let vnc = |message| Message::Protocols(ProtocolMessage::Vnc(message));
    let _ = editors.update(vnc(ShellMessage::New));

    let asked = editors.update(vnc(ShellMessage::Edit(FormEdit::Form(
        session_editor::Message::AskCleartext,
    ))));
    assert!(editors.is_asking());
    assert_eq!(asked.units(), 1, "Cancel takes focus");
    let cancel = "Protocols(Vnc(Edit(Form(CleartextAnswered(false)))))";
    assert_eq!(
        names(&view(&editors).send(&[press(Named::Escape, false)], None)),
        [cancel]
    );
    assert_eq!(names(&view(&editors).tap(Named::Enter)), [cancel]);
    let mut ui = view(&editors);
    ui.focus(popup::focus_id(shell::QUESTION_POPUP));
    ui.tab();
    assert_eq!(
        names(&ui.tap(Named::Enter)),
        ["Protocols(Vnc(Edit(Form(CleartextAnswered(true)))))"],
        "turning it on needs a deliberate move"
    );
    let _ = VncProtocolProfile::empty(String::new());
}

#[test]
fn switching_from_the_protocols_tab_with_unsaved_changes_asks_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Protocols));
    let _ = send_ssh(&mut editors, ShellMessage::New);

    let _ = editors.update(Message::Protocols(ProtocolMessage::Protocol(
        ProfileProtocol::Telnet,
    )));
    assert!(editors.is_asking(), "the protocol switch asks");
    let _ = send_ssh(&mut editors, ShellMessage::KeepEditing);

    let _ = editors.update(Message::Switch(ProfileType::Color));
    assert!(matches!(editors.open(), Some(Open::Protocols(_))));
    let _ = send_ssh(&mut editors, ShellMessage::Discard);
    assert!(
        matches!(editors.open(), Some(Open::Color(_))),
        "the tab switch, not the dropped protocol switch"
    );
}

#[test]
fn tab_walks_the_protocols_tab_in_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut editors = dialog(&dir);
    let _ = editors.update(Message::Open(ProfileType::Protocols));
    let _ = send_ssh(&mut editors, ShellMessage::New);
    assert_eq!(protocol_pane(&editors).protocol(), ProfileProtocol::Ssh);
    let mut ui = view(&editors);

    let count = ui.focusables().len();
    // 6 tabs, the protocol selector, "New", the built-in entry, the name field, the form's
    // two tabs and rows, Save, set-as-default (disabled), Duplicate (disabled), Delete,
    // Close.
    assert!(
        count >= 6 + 1 + 1 + 1 + 1 + 2 + 2,
        "found {count} focusable controls"
    );
    let mut seen = Vec::new();
    for _ in 0..count {
        ui.tab();
        seen.push(ui.focused_position().expect("something has focus"));
    }
    assert_eq!(
        seen,
        (0..count).collect::<Vec<_>>(),
        "in order, none skipped"
    );
}
