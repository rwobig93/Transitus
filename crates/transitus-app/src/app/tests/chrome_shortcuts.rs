use super::*;

fn chord_press(letter: &str) -> iced::Event {
    use crate::workspace::test_support::key_press;
    key_press(
        iced::keyboard::Key::Character(letter.into()),
        iced::keyboard::Modifiers::CTRL | iced::keyboard::Modifiers::SHIFT,
        None,
    )
}

pub(super) fn heard_chords(app: &App, window: window::Id, letter: &str) -> Vec<String> {
    crate::workspace::test_support::deliver(
        app.chrome_subscription(),
        window,
        &[chord_press(letter)],
    )
    .into_iter()
    .map(|message| format!("{message:?}"))
    .collect()
}

#[test]
fn the_chrome_chords_are_heard_in_every_window_and_do_what_the_toolbar_buttons_do() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    let main = app.windows.main_window();

    // Heard, and tagged with the window they were pressed in.
    let heard = heard_chords(&app, main, "p");
    assert_eq!(heard.len(), 1, "{heard:?}");
    assert!(heard[0].starts_with("Chrome(Some("), "{heard:?}");
    assert!(heard[0].ends_with("Settings)"), "{heard:?}");
    let elsewhere = window::Id::unique();
    assert!(!heard_chords(&app, elsewhere, "r").is_empty());

    assert!(settings_windows(&app).is_empty());
    let _ = app.update(Message::Chrome(Some(main), Chord::Settings));
    let opened = settings_windows(&app);
    assert_eq!(opened.len(), 1, "Ctrl+Shift+P opens the settings window");
    let _ = app.update(Message::Chrome(Some(opened[0]), Chord::Settings));
    assert_eq!(settings_windows(&app), opened, "again from it: still one");

    assert!(profiles_windows(&app).is_empty());
    let _ = app.update(Message::Chrome(Some(main), Chord::ProfileEditors));
    assert!(app.profile_editors.is_open(), "Ctrl+Shift+A opens them");
    assert_eq!(profiles_windows(&app).len(), 1, "in a window of their own");
}

#[test]
fn edit_bars_opens_the_bar_tab_and_closing_the_dialog_reloads_the_panel() {
    use crate::dialogs::profile_editors::shell::ShellMessage;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    let shown = |app: &mut App| {
        app.panels
            .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
            .expect("panel")
            .shown()
            .map(|bar| bar.name.clone())
    };
    app.panels
        .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        .expect("panel")
        .open(dir.path(), dir.path(), VaultSlot::default());

    let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBars));
    assert!(app.profile_editors.is_open());
    for message in [ShellMessage::New, ShellMessage::Save] {
        let _ = app.update(Message::ProfileEditors(
            profile_editors::Message::ButtonBar(message),
        ));
    }
    assert_eq!(shown(&mut app), None, "the watcher has not looked yet");

    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Close));

    assert!(!app.profile_editors.is_open());
    assert_eq!(shown(&mut app).as_deref(), Some(strings::BAR_NEW_NAME));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edit_bar_opens_the_editor_on_that_bar_and_selects_it_when_the_editor_is_open() {
    use transitus_core::button_bar::{BarExport, ButtonAction, EscapedString};
    use transitus_core::model::{Button, ButtonBar, ButtonBarId};

    use crate::dialogs::profile_editors::ProfileType;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    let id = ButtonBarPanel::panel_id();
    app.panels
        .host_mut::<ButtonBarPanel>(&id)
        .expect("panel")
        .open(dir.path(), dir.path(), VaultSlot::default());
    let bars: Vec<ButtonBar> = ["Lab", "Prod"]
        .into_iter()
        .map(|name| ButtonBar {
            id: ButtonBarId::random(),
            name: name.into(),
            buttons: vec![Button {
                label: "Go".into(),
                action: ButtonAction::SendString(EscapedString::parse("go").expect("parses")),
                hook_args: Default::default(),
                hook_ask: false,
            }],
            schema_version: ButtonBar::SCHEMA_VERSION,
        })
        .collect();
    let export = BarExport::from_bars(&bars).to_toml().expect("export");
    let _ = app.update(Message::ButtonBar(
        button_bar_panel::Message::ClipboardRead(Some(export)),
    ));
    let panel = app.panels.host::<ButtonBarPanel>(&id).expect("panel");
    let imported = |name: &str| panel.bar_id_named(name).expect("an imported bar");
    let (lab, prod) = (imported("Lab"), imported("Prod"));

    let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBar(prod)));
    assert_eq!(
        app.profile_editors.shown_type(),
        Some(ProfileType::ButtonBar)
    );
    assert_eq!(app.profile_editors.button_bar_shown(), Some(prod));

    // Already open: only the selection changes.
    let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBar(lab)));
    assert_eq!(app.profile_editors.button_bar_shown(), Some(lab));

    // Open on another tab with unsaved changes: the question comes first, a discard then
    // shows the button bar tab with the bar chosen, and keeping the changes leaves the editor.
    let new_color = || {
        Message::ProfileEditors(profile_editors::Message::Color(
            crate::dialogs::profile_editors::shell::ShellMessage::New,
        ))
    };
    let answer = |message| Message::ProfileEditors(profile_editors::Message::Color(message));
    use crate::dialogs::profile_editors::shell::ShellMessage;
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Switch(
        ProfileType::Color,
    )));
    let _ = app.update(new_color());
    let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBar(prod)));
    assert_eq!(app.profile_editors.shown_type(), Some(ProfileType::Color));
    assert!(app.profile_editors.is_asking());

    let _ = app.update(answer(ShellMessage::KeepEditing));
    assert_eq!(app.profile_editors.shown_type(), Some(ProfileType::Color));
    assert!(!app.profile_editors.is_asking());

    let _ = app.update(Message::ButtonBar(button_bar_panel::Message::EditBar(prod)));
    let _ = app.update(answer(ShellMessage::Discard));
    assert_eq!(
        app.profile_editors.shown_type(),
        Some(ProfileType::ButtonBar)
    );
    assert_eq!(app.profile_editors.button_bar_shown(), Some(prod));
}

#[test]
fn the_workspace_chord_hands_the_keyboard_back_to_the_terminal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let _ = app.update(Message::Panels(panels::Message::FocusNext));
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
    assert!(!main_terminal_focused(&app));

    let _ = app.update(Message::Chrome(Some(main), Chord::Workspace));

    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    assert!(main_terminal_focused(&app));
}

#[test]
fn the_workspace_chord_works_from_the_settings_window_and_focuses_the_main_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::Panels(panels::Message::FocusNext));
    assert!(!main_terminal_focused(&app));
    let _ = app.update(Message::OpenSettings);
    let settings = settings_windows(&app)[0];

    let task = app.update(Message::Chrome(Some(settings), Chord::Workspace));

    assert!(main_terminal_focused(&app), "the terminal has the keys");
    assert!(task.units() > 0, "the main window is asked to focus");
    assert_eq!(settings_windows(&app), [settings], "the window stays open");
}

#[test]
fn the_chrome_chords_are_not_heard_or_acted_on_while_a_modal_is_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    let main = app.windows.main_window();
    assert!(!heard_chords(&app, main, "p").is_empty());

    open_modal(&mut app);
    assert!(heard_chords(&app, main, "p").is_empty(), "not listened for");

    // One that was already in flight when the dialog opened.
    let _ = app.update(Message::Chrome(Some(main), Chord::Settings));
    assert!(
        settings_windows(&app).is_empty(),
        "a dropped chord does nothing"
    );

    close_modal(&mut app);
    assert!(!heard_chords(&app, main, "p").is_empty(), "heard again");
}

#[test]
fn the_settings_chord_works_from_any_window_and_the_profile_chord_only_from_the_main_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());

    let other = window::Id::unique();
    let _ = app.update(Message::Chrome(Some(other), Chord::ProfileEditors));
    assert!(!app.profile_editors.is_open());

    let _ = app.update(Message::Chrome(Some(other), Chord::Settings));
    assert_eq!(settings_windows(&app).len(), 1);
}

#[test]
fn a_session_chord_does_nothing_without_a_session_whose_bar_offers_the_action() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();

    for action in [BarAction::Reconnect, BarAction::Disconnect, BarAction::Sftp] {
        assert!(app.bar_message(main, action).is_none(), "{action:?}");
    }
    for chord in [Chord::Reconnect, Chord::Disconnect, Chord::Sftp] {
        assert_eq!(
            app.update(Message::Chrome(Some(main), chord)).units(),
            0,
            "{chord:?}: no session, no task"
        );
    }
}
