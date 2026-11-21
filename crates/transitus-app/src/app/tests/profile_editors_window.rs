use super::*;

pub(super) fn profiles_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::Profiles)
        .collect()
}

fn app_with_profiles(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    app
}

pub(super) fn show_profiles() -> Message {
    Message::ProfileEditors(profile_editors::Message::Show)
}

/// Starts a new color profile, which has unsaved changes.
fn start_color_profile(app: &mut App) {
    use crate::dialogs::profile_editors::shell::ShellMessage;

    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
        ShellMessage::New,
    )));
}

#[test]
fn the_profiles_button_opens_one_window_and_a_second_press_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);

    let opened = app.update(show_profiles());
    let windows = profiles_windows(&app);
    assert_eq!(windows.len(), 1);
    assert!(opened.units() > 0, "a window is requested");
    let window = windows[0];
    assert!(app.profile_editors.is_open());
    assert_eq!(app.title(window), strings::profiles_window_title());
    drop(app.view(window));
    assert!(
        !app.modal_open(),
        "a window, not a modal over the main window"
    );

    let again = app.update(show_profiles());
    assert_eq!(profiles_windows(&app), [window], "no second window");
    assert_eq!(again.units(), 1, "only a focus request");
}

#[test]
fn pressing_the_profiles_button_again_keeps_the_open_tab_and_unsaved_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);
    let _ = app.update(show_profiles());
    start_color_profile(&mut app);

    let _ = app.update(show_profiles());
    let _ = app.update(Message::Chrome(
        Some(app.windows.main_window()),
        Chord::ProfileEditors,
    ));

    assert_eq!(profiles_windows(&app).len(), 1);
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Close));
    assert!(
        app.profile_editors.is_open(),
        "the new profile was kept, so closing asks"
    );
}

#[test]
fn asking_for_a_type_while_the_window_is_open_switches_to_it_and_asks_when_dirty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);
    let _ = app.update(show_profiles());
    start_color_profile(&mut app);
    let edit_bars = || Message::ButtonBar(button_bar_panel::Message::EditBars);

    let _ = app.update(edit_bars());
    assert_eq!(profiles_windows(&app).len(), 1, "still one window");
    assert!(
        app.profile_editors.is_asking(),
        "unsaved changes ask before the tab switches"
    );
}

/// An app whose unlocked vault holds a credential labelled `label`, with the button bar
/// editor open on a new bar; returns the app and the credential's id.
fn app_with_bar_editor_over_vault(
    dir: &tempfile::TempDir,
    label: &str,
) -> (App, transitus_core::model::CredentialRef) {
    use crate::dialogs::profile_editors::shell::ShellMessage;
    use transitus_vault::{EntryKind, VaultEntry};

    let mut app = app_with_unlocked_vault(dir);
    app.profile_editors.set_data_dir(dir.path());
    let entry = VaultEntry::new(EntryKind::Password(transitus_core::logging::Secret::new(
        "hunter2".to_owned(),
    )))
    .with_label(label)
    .expect("label");
    let vault = app.session_lock.vault().expect("vault");
    vault
        .lock()
        .expect("vault lock")
        .put_entry(&entry)
        .expect("put");
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
        profile_editors::ProfileType::ButtonBar,
    )));
    let _ = app.update(Message::ProfileEditors(
        profile_editors::Message::ButtonBar(ShellMessage::New),
    ));
    (app, entry.id)
}

#[test]
fn locking_the_vault_updates_the_credentials_of_an_open_button_bar_editor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, id) = app_with_bar_editor_over_vault(&dir, "prod");
    assert_eq!(
        app.profile_editors.button_bar_credentials().expect("open"),
        ["prod"]
    );

    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));

    assert_eq!(
        app.profile_editors.button_bar_credentials().expect("open"),
        [strings::credential_label(id)],
        "a locked vault shows short ids"
    );
}

#[test]
fn focusing_the_profiles_window_gives_the_open_editor_the_current_credentials() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, id) = app_with_bar_editor_over_vault(&dir, "prod");
    // Locked behind the editor's back, as an idle lock would.
    app.session_lock.lock();
    assert_eq!(
        app.profile_editors.button_bar_credentials().expect("open"),
        ["prod"],
        "nothing told the editor yet"
    );

    let window = profiles_windows(&app)[0];
    focus_window(&mut app, window);

    assert_eq!(
        app.profile_editors.button_bar_credentials().expect("open"),
        [strings::credential_label(id)]
    );
}

#[test]
fn the_profiles_windows_close_button_asks_before_losing_unsaved_changes() {
    use crate::dialogs::profile_editors::shell::ShellMessage;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);
    let _ = app.update(show_profiles());
    let window = profiles_windows(&app)[0];
    start_color_profile(&mut app);

    title_bar_close(&mut app, window);
    assert!(!closing(&app, window), "the question comes first");
    assert!(app.profile_editors.is_open());
    assert!(app.profile_editors.is_asking());

    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::CloseRequested,
    ));
    assert!(!closing(&app, window), "the OS close button asks too");

    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
        ShellMessage::KeepEditing,
    )));
    assert!(
        !closing(&app, window),
        "keep editing leaves the window open"
    );

    title_bar_close(&mut app, window);
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
        ShellMessage::Discard,
    )));
    assert!(!app.profile_editors.is_open());
    assert!(closing(&app, window), "discarding closes the window");
}

#[test]
fn the_profiles_windows_close_button_closes_it_when_nothing_is_unsaved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);
    let _ = app.update(show_profiles());
    let window = profiles_windows(&app)[0];

    title_bar_close(&mut app, window);

    assert!(!app.profile_editors.is_open());
    assert!(closing(&app, window));
    assert_eq!(app.profiles_window(), None);
}

fn options_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::SendOptions)
        .collect()
}

/// Applies `edit` to the open button bar editor.
fn edit_bar(app: &mut App, edit: profile_editors::button_bar::Edit) -> Task<Message> {
    use crate::dialogs::profile_editors::shell::ShellMessage;

    app.update(Message::ProfileEditors(
        profile_editors::Message::ButtonBar(ShellMessage::Edit(edit)),
    ))
}

/// An app with the button bar tab open on a new bar of two send buttons; the first holds
/// `ab` with its caret between the letters.
fn app_with_send_buttons(dir: &tempfile::TempDir) -> App {
    use iced::widget::text_editor::{Action, Edit as TextEdit, Motion};

    use crate::dialogs::profile_editors::button_bar::Edit;
    use crate::dialogs::profile_editors::shell::ShellMessage;
    use crate::panels::send_text::EditAction;

    let mut app = app_with_profiles(dir);
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
        profile_editors::ProfileType::ButtonBar,
    )));
    let _ = app.update(Message::ProfileEditors(
        profile_editors::Message::ButtonBar(ShellMessage::New),
    ));
    for _ in 0..2 {
        let _ = edit_bar(&mut app, Edit::AddButton);
    }
    let act = |action| Edit::TextAction(0, EditAction(action));
    let paste = Action::Edit(TextEdit::Paste(std::sync::Arc::new("ab".to_owned())));
    let _ = edit_bar(&mut app, act(paste));
    let _ = edit_bar(&mut app, act(Action::Move(Motion::Left)));
    app
}

fn texts_of_bar(app: &App) -> Vec<String> {
    app.profile_editors.button_bar_texts().expect("open")
}

#[test]
fn the_options_button_opens_one_window_a_second_press_focuses_it_and_an_insert_lands_at_the_caret()
{
    use crate::dialogs::profile_editors::button_bar::Edit;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_send_buttons(&dir);
    assert!(options_windows(&app).is_empty());

    let opened = edit_bar(&mut app, Edit::OpenOptions(0));
    let windows = options_windows(&app);
    assert_eq!(windows.len(), 1);
    assert!(opened.units() > 0, "a window is requested");
    let window = windows[0];
    assert_eq!(app.title(window), strings::send_options_window_title());
    drop(app.view(window));

    let again = edit_bar(&mut app, Edit::OpenOptions(0));
    assert_eq!(options_windows(&app), [window], "no second window");
    assert!(again.units() > 0, "a focus request");

    let _ = app.update(Message::SendOptions(
        window,
        send_options::Message::Insert("{host}".to_owned()),
    ));
    assert_eq!(texts_of_bar(&app), ["a{host}b", ""]);
    assert!(
        !closing(&app, window),
        "the window stays open across inserts"
    );
    let _ = app.update(Message::SendOptions(
        window,
        send_options::Message::Insert("\\r".to_owned()),
    ));
    assert_eq!(
        texts_of_bar(&app),
        ["a{host}\\rb", ""],
        "the caret moved on"
    );

    let _ = edit_bar(&mut app, Edit::OpenOptions(1));
    assert_eq!(options_windows(&app), [window]);
    let _ = app.update(Message::SendOptions(
        window,
        send_options::Message::Insert("{key:esc}".to_owned()),
    ));
    assert_eq!(
        texts_of_bar(&app),
        ["a{host}\\rb", "{key:esc}"],
        "a box nobody clicked takes it at the end; another row's press retargets the window"
    );

    let _ = app.update(Message::SendOptions(window, send_options::Message::Close));
    assert!(closing(&app, window));
}

#[test]
fn closing_the_profiles_window_closes_the_options_window() {
    use crate::dialogs::profile_editors::button_bar::Edit;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_send_buttons(&dir);
    let profiles = profiles_windows(&app)[0];
    let _ = edit_bar(&mut app, Edit::OpenOptions(0));
    let window = options_windows(&app)[0];

    close_window(&mut app, profiles);

    assert!(!app.profile_editors.is_open());
    assert!(closing(&app, window));
}

#[test]
fn removing_the_target_row_closes_the_options_window_and_a_late_insert_does_nothing() {
    use crate::dialogs::profile_editors::button_bar::Edit;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_send_buttons(&dir);
    let _ = edit_bar(&mut app, Edit::OpenOptions(1));
    let window = options_windows(&app)[0];
    assert!(!closing(&app, window));

    let _ = edit_bar(&mut app, Edit::RemoveButton(1));
    assert!(closing(&app, window), "its row is gone");

    let _ = app.update(Message::SendOptions(
        window,
        send_options::Message::Insert("{host}".to_owned()),
    ));
    assert_eq!(texts_of_bar(&app), ["ab"], "nothing was inserted anywhere");
}

#[test]
fn a_window_the_os_closed_forgets_its_row() {
    use crate::dialogs::profile_editors::button_bar::Edit;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_send_buttons(&dir);
    let _ = edit_bar(&mut app, Edit::OpenOptions(0));
    let window = options_windows(&app)[0];

    close_window(&mut app, window);

    assert!(options_windows(&app).is_empty());
    assert!(!app.profile_editors.insert_into_button_text("{host}"));
    assert_eq!(texts_of_bar(&app), ["ab", ""]);
}

#[test]
fn the_profiles_windows_close_button_closes_it_after_a_save() {
    use crate::dialogs::profile_editors::shell::ShellMessage;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);
    let _ = app.update(show_profiles());
    let window = profiles_windows(&app)[0];
    start_color_profile(&mut app);
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
        ShellMessage::Save,
    )));

    title_bar_close(&mut app, window);

    assert!(closing(&app, window), "saved: nothing to ask");
}

#[test]
fn a_profiles_window_the_os_closed_takes_the_editors_with_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);
    let _ = app.update(show_profiles());
    start_color_profile(&mut app);
    let window = profiles_windows(&app)[0];

    close_window(&mut app, window);

    assert!(profiles_windows(&app).is_empty());
    assert!(!app.profile_editors.is_open(), "the open profile is gone");
    let _ = app.update(show_profiles());
    assert_eq!(profiles_windows(&app).len(), 1, "a fresh window opens");
    assert!(app.profile_editors.is_open());
}

#[test]
fn the_profiles_window_reopens_at_the_size_it_closed_with() {
    use iced::Size;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);
    let request = |app: &App| {
        app.windows
            .child_request(ChildKind::Profiles)
            .settings()
            .clone()
    };
    let _ = app.update(show_profiles());
    let window = profiles_windows(&app)[0];
    let opened = request(&app);
    assert_eq!(opened.size, ChildKind::Profiles.default_size());
    assert_eq!(opened.min_size, Some(ChildKind::Profiles.min_size()));
    open_and_resize(
        &mut app,
        window,
        None,
        opened.size,
        Size::new(1100.0, 800.0),
    );

    title_bar_close(&mut app, window);
    close_window(&mut app, window);

    assert_eq!(request(&app).size, Size::new(1100.0, 800.0));
}

#[test]
fn the_main_window_stays_usable_behind_the_profiles_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_profiles(&dir);
    let main = app.windows.main_window();

    let _ = app.update(show_profiles());

    assert!(!app.modal_open());
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    drop(app.view(main));
    assert!(
        !heard_chords(&app, main, "p").is_empty(),
        "chords are still heard"
    );
}
