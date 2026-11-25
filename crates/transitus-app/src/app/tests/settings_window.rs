use super::*;
use crate::windows::Lifecycle;

pub(super) fn settings_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::Settings)
        .collect()
}

#[test]
fn the_settings_button_opens_one_window_and_a_second_press_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    assert!(settings_windows(&app).is_empty());

    let opened = app.update(Message::OpenSettings);
    let windows = settings_windows(&app);
    assert_eq!(windows.len(), 1);
    assert!(opened.units() > 0, "a window is requested");
    let window = windows[0];
    assert_eq!(app.title(window), strings::settings_window_title());
    drop(app.view(window));

    let again = app.update(Message::OpenSettings);
    assert_eq!(settings_windows(&app), [window], "no second window");
    assert_eq!(again.units(), 1, "only a focus request");
}

#[test]
fn the_log_name_help_opens_once_from_the_settings_and_its_close_button_closes_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let helps = |app: &App| -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::LogFormatHelp)
            .collect()
    };
    let opened = app.update(Message::Settings(
        settings_screen::Message::OpenLogFormatHelp,
    ));
    assert!(opened.units() > 0, "a window is requested");
    let windows = helps(&app);
    assert_eq!(windows.len(), 1);
    let window = windows[0];
    assert_eq!(app.title(window), strings::log_format_help_window_title());
    drop(app.view(window));

    let again = app.update(Message::Settings(
        settings_screen::Message::OpenLogFormatHelp,
    ));
    assert_eq!(helps(&app), [window], "no second window");
    assert!(again.units() > 0, "a focus request");

    let copied = app.update(Message::LogFormatHelp(
        window,
        log_format_help::Message::Copy("{session}.log".to_owned()),
    ));
    assert_eq!(copied.units(), 1, "the clipboard write");

    let _ = app.update(Message::LogFormatHelp(
        window,
        log_format_help::Message::Close,
    ));
    assert!(
        app.windows
            .registry()
            .info(window)
            .is_none_or(|info| info.lifecycle == Lifecycle::Closing),
        "the window closes"
    );
}

#[test]
fn the_keymaps_window_toggles_from_the_view_menu_and_closes_on_its_button() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    let open = |app: &App| -> Vec<window::Id> {
        app.windows
            .registry()
            .ids_with_role(WindowRole::Keymaps)
            .filter(|&id| {
                app.windows
                    .registry()
                    .info(id)
                    .is_some_and(|info| info.lifecycle != Lifecycle::Closing)
            })
            .collect()
    };
    let checked = |app: &App| {
        view_menu_items(app)
            .into_iter()
            .find(|(label, _)| label == strings::VIEW_MENU_KEYMAPS)
            .and_then(|(_, checked)| checked)
    };
    let _ = app.update(Message::OpenViewMenu);
    assert_eq!(checked(&app), Some(false));

    pick_view_item(&mut app, 4);
    let windows = open(&app);
    assert_eq!(windows.len(), 1, "the menu entry opens it");
    let window = windows[0];
    assert_eq!(app.title(window), strings::keymaps_window_title());
    drop(app.view(window));
    let _ = app.update(Message::OpenViewMenu);
    assert_eq!(checked(&app), Some(true));
    let _ = app.update(Message::CloseViewMenu);

    let focus = app.update(Message::ToggleKeymaps);
    assert!(focus.units() > 0, "closing is requested");
    assert!(open(&app).is_empty(), "the second choice closes it");
    let _ = app.update(Message::OpenViewMenu);
    assert_eq!(checked(&app), Some(false));

    let _ = app.update(Message::ToggleKeymaps);
    let reopened = open(&app);
    assert_eq!(reopened.len(), 1);
    let _ = app.update(Message::Keymaps(reopened[0], keymaps::Message::Close));
    assert!(open(&app).is_empty(), "the Close button closes it");
}

#[test]
fn the_keymaps_search_is_set_cleared_and_reset_on_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::ToggleKeymaps);
    let window = app
        .windows
        .registry()
        .ids_with_role(WindowRole::Keymaps)
        .next()
        .expect("the window opens");

    let _ = app.update(Message::Keymaps(
        window,
        keymaps::Message::SearchChanged("ctrl".into()),
    ));
    assert_eq!(app.keymaps_filter.query(), "ctrl");
    let _ = app.update(Message::Keymaps(window, keymaps::Message::SearchCleared));
    assert!(!app.keymaps_filter.is_active());

    let _ = app.update(Message::Keymaps(
        window,
        keymaps::Message::SearchChanged("tab".into()),
    ));
    let _ = app.update(Message::ToggleKeymaps);
    let _ = app.update(Message::ToggleKeymaps);
    assert_eq!(app.keymaps_filter.query(), "", "opening resets the search");
}

#[test]
fn browsing_for_the_script_folder_shows_the_folder_dialog_starting_at_the_typed_one() {
    use crate::import_export::picker::{PickKind, test_support::RecordingPicker};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let picker = RecordingPicker::default();
    app.file_picker = Arc::new(picker.clone());
    let _ = app.update(Message::OpenSettings);
    let message = Message::Settings;

    let _ = app.update(message(settings_screen::Message::ScriptLibraryBrowse));
    let _ = app.update(message(settings_screen::Message::ScriptLibraryEdited(
        dir.path().display().to_string(),
    )));
    let _ = app.update(message(settings_screen::Message::ScriptLibraryBrowse));

    let requests = picker.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| r.kind == PickKind::Folder));
    assert_eq!(requests[0].directory, None);
    assert_eq!(requests[1].directory.as_deref(), Some(dir.path()));
}

#[test]
fn stepping_the_settings_section_list_moves_keyboard_focus_with_the_selection() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::OpenSettings);

    let picked = app.update(Message::Settings(
        settings_screen::Message::SectionSelected(settings_screen::SettingsSection::Protocols),
    ));
    let stepped = app.update(Message::Settings(settings_screen::Message::SectionStepped(
        crate::widgets::key_hook::ArrowKey::Down,
    )));

    assert_eq!(
        stepped.units(),
        picked.units() + 1,
        "stepping adds one focus request"
    );
}

#[test]
fn closing_the_settings_window_lets_the_next_press_open_a_new_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::OpenSettings);
    let first = settings_windows(&app)[0];

    let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
        first,
        title_bar::Message::Close,
    )));
    assert_eq!(app.settings_window(), None, "closing is not open");
    let _ = app.update(Message::Windows(window_modes::Message::Window(
        windows::Message::Event(first, window::Event::Closed),
    )));
    assert!(settings_windows(&app).is_empty(), "dropped on close");
    assert!(!app.windows.is_shutting_down());

    let _ = app.update(Message::OpenSettings);
    let reopened = settings_windows(&app);
    assert_eq!(reopened.len(), 1);
    assert_ne!(reopened[0], first);
}

/// Reports window `id` opened at `size` (and `position`), then resized to `resized` and
/// asked whether that is maximized, as iced would.
pub(super) fn open_and_resize(
    app: &mut App,
    id: window::Id,
    position: Option<iced::Point>,
    size: iced::Size,
    resized: iced::Size,
) {
    let events = [
        windows::Message::Event(id, window::Event::Opened { position, size }),
        windows::Message::Event(id, window::Event::Resized(resized)),
        windows::Message::Maximized(id, false),
    ];
    for event in events {
        let _ = app.update(Message::Windows(window_modes::Message::Window(event)));
    }
}

pub(super) fn close_window(app: &mut App, id: window::Id) {
    let _ = app.update(Message::Windows(window_modes::Message::Window(
        windows::Message::Event(id, window::Event::Closed),
    )));
}

#[test]
fn dialog_windows_open_over_the_main_window_at_the_size_last_used_for_their_kind() {
    use iced::window::Position;
    use iced::{Point, Size};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    assert_eq!(app.windows.load_window_states(dir.path()), None);
    let main = app.windows.main_window();
    open_and_resize(
        &mut app,
        main,
        Some(Point::new(100.0, 100.0)),
        Size::new(1200.0, 800.0),
        Size::new(1400.0, 900.0),
    );
    let request = |app: &App, kind| app.windows.child_request(kind).settings().clone();

    let _ = app.update(Message::OpenSettings);
    let settings = settings_windows(&app)[0];
    let opened_at = request(&app, ChildKind::Settings);
    assert_eq!(opened_at.size, ChildKind::Settings.default_size());
    assert!(
        matches!(opened_at.position, Position::Specific(at) if at == Point::new(200.0, 120.0)),
        "centered over the main window: {:?}",
        opened_at.position
    );
    open_and_resize(
        &mut app,
        settings,
        None,
        opened_at.size,
        Size::new(1000.0, 850.0),
    );
    close_window(&mut app, settings);

    let reopened = request(&app, ChildKind::Settings);
    assert_eq!(reopened.size, Size::new(1000.0, 850.0));
    assert!(matches!(reopened.position, Position::Specific(at) if at == Point::new(300.0, 125.0)));
    assert_eq!(
        request(&app, ChildKind::SessionProperties).size,
        ChildKind::SessionProperties.default_size(),
        "another kind keeps its own size"
    );

    // Every properties window shares one size: the last one closed wins.
    for _ in 0..2 {
        let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    }
    let properties = properties_windows(&app);
    for (window, width) in properties.iter().zip([800.0, 900.0]) {
        let size = ChildKind::SessionProperties.default_size();
        open_and_resize(&mut app, *window, None, size, Size::new(width, 600.0));
    }
    for window in properties.iter().rev() {
        close_window(&mut app, *window);
    }
    assert_eq!(
        request(&app, ChildKind::SessionProperties).size,
        Size::new(800.0, 600.0)
    );
    assert_eq!(
        request(&app, ChildKind::Settings).size,
        Size::new(1000.0, 850.0)
    );

    let mut next_run = app_in(&dir, LockedFields::default());
    assert_eq!(next_run.windows.load_window_states(dir.path()), None);
    assert_eq!(
        request(&next_run, ChildKind::Settings).size,
        Size::new(1000.0, 850.0),
        "remembered across runs"
    );
}

#[test]
fn the_settings_window_follows_a_line_ending_chosen_in_the_send_panel_while_it_is_open() {
    use transitus_core::broadcast::LineEnding;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let ending = |app: &App| {
        SettingsModel::rows(&app.settings)
            .into_iter()
            .find(|row| row.id == settings_screen::RowId::SendLineEnding)
            .expect("row")
            .value
    };
    let _ = app.update(Message::CommandPanel(command_panel::Message::EndingChosen(
        LineEnding::Lf,
    )));
    assert_eq!(ending(&app), "CR", "nothing syncs while no window is open");

    let _ = app.update(Message::OpenSettings);
    assert_eq!(ending(&app), "LF", "synced when the window opens");

    let _ = app.update(Message::CommandPanel(command_panel::Message::EndingChosen(
        LineEnding::CrLf,
    )));
    assert_eq!(ending(&app), "CR+LF");
}

#[test]
fn a_pointer_move_over_a_display_does_not_resync_the_open_settings_window() {
    use transitus_core::broadcast::LineEnding;
    use transitus_display::LocalInput;

    use crate::widgets::remote_display::RemoteDisplay;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let ending = |app: &App| {
        SettingsModel::rows(&app.settings)
            .into_iter()
            .find(|row| row.id == settings_screen::RowId::SendLineEnding)
            .expect("row")
            .value
    };
    let _ = app.update(Message::OpenSettings);
    // Changed behind the window's back, so only a sync can show it.
    app.panels
        .host_mut::<CommandPanel>(&CommandPanel::panel_id())
        .expect("send panel")
        .set_defaults(command_panel::SendDefaults {
            ending: LineEnding::CrLf,
            threshold: 5,
        });
    let before = ending(&app);

    let moved = RemoteDisplay::blank().input_message(LocalInput::PointerMoved { x: 1, y: 1 });
    let main = app.windows.main_window();
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        workspace::Message::RemoteDisplay(moved),
    )));
    assert_eq!(ending(&app), before, "a pointer move syncs nothing");

    let _ = app.update(Message::OpenSettings);
    assert_eq!(ending(&app), "CR+LF", "any other message does");
}
