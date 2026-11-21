use super::*;

pub(super) fn properties_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::SessionProperties)
        .collect()
}

pub(super) fn closing(app: &App, window: window::Id) -> bool {
    app.windows
        .registry()
        .info(window)
        .is_some_and(|info| info.lifecycle == windows::Lifecycle::Closing)
}

pub(super) fn app_with_editors(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    app.session_editors.set_data_dir(dir.path());
    app
}

#[test]
fn edit_opens_one_properties_window_per_session_and_new_session_one_each_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let id = SessionId::random();
    assert!(properties_windows(&app).is_empty());

    let _ = app.session_tree_action(session_tree::Action::Edit(id));
    let opened = properties_windows(&app);
    assert_eq!(opened.len(), 1);
    let window = opened[0];
    assert_eq!(app.session_editors.window_for(id), Some(window));
    drop(app.view(window));
    assert!(app.title(window).contains(strings::EDITOR_TITLE_EDIT));

    let again = app.session_tree_action(session_tree::Action::Edit(id));
    assert_eq!(properties_windows(&app), opened, "no second window");
    assert_eq!(again.units(), 1, "the open one is focused");

    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    assert_eq!(properties_windows(&app).len(), 3);

    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::Cancel,
    ));
    assert!(!app.session_editors.is_open(window));
    assert!(closing(&app, window), "cancel closes the window too");
    let _ = app.update(Message::Windows(window_modes::Message::Window(
        windows::Message::Event(window, window::Event::Closed),
    )));
    assert!(!app.windows.is_shutting_down());
    assert_eq!(properties_windows(&app).len(), 2);
}

#[test]
fn a_properties_window_is_not_modal_and_leaves_the_workspaces_and_shortcuts_alone() {
    use crate::workspace::test_support::{close_tab_chord, deliver, key_press};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let main = app.windows.main_window();
    let f6 = key_press(
        iced::keyboard::Key::Named(iced::keyboard::key::Named::F6),
        iced::keyboard::Modifiers::empty(),
        None,
    );
    let heard = |app: &App| {
        let panels = deliver(app.panels_subscription(), main, std::slice::from_ref(&f6));
        let workspace = app.windows.main_workspace().expect("central");
        let shortcuts = deliver(workspace.subscription(), main, &[close_tab_chord()]);
        (panels.len(), shortcuts.len())
    };

    let _ = app.update(Message::SessionTree(session_tree::Message::NewSession));

    assert_eq!(properties_windows(&app).len(), 1);
    assert!(!app.modal_open());
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    assert!(
        main_terminal_focused(&app),
        "the terminal keeps the keyboard"
    );
    assert_eq!(heard(&app), (1, 1), "F6 and Ctrl+Shift+W still act");
    assert!(!heard_chords(&app, main, "p").is_empty());
}

#[test]
fn the_close_button_closes_a_properties_window_and_the_main_window_without_sessions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let main = app.windows.main_window();
    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    let window = properties_windows(&app)[0];

    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::CloseRequested,
    ));
    assert!(closing(&app, window), "nothing to lose: it closes");

    let _ = app.update(Message::SessionProperties(
        main,
        session_editor::Message::CloseRequested,
    ));
    assert!(closing(&app, main), "no session is active: it closes");
    assert!(!app.windows.is_shutting_down(), "until iced reports it");
}

#[test]
fn the_custom_title_bar_is_in_every_titled_window_and_switches_off_live() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;
    use transitus_core::settings::TitleBarStyle;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let main = app.windows.main_window();
    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    let properties = properties_windows(&app)[0];
    let buttons = |app: &App, window| {
        let names = [
            strings::TITLE_BAR_MINIMIZE_HINT,
            strings::TITLE_BAR_MAXIMIZE_HINT,
            strings::TITLE_BAR_CLOSE_HINT,
        ];
        collect::<ControlName, Message>(app.view(window))
            .iter()
            .filter(|control| names.contains(&control.name.as_str()))
            .count()
    };
    assert_eq!(buttons(&app, main), 3, "the default is the custom bar");
    assert_eq!(buttons(&app, properties), 3);
    assert!(
        collect::<ControlName, Message>(app.view(main))
            .iter()
            .any(|control| control.name == strings::connect_bar_name()),
        "the toolbar is in the bar"
    );

    let _ = app.update(Message::Settings(
        settings_screen::Message::TitleBarSelected(TitleBarStyle::Native),
    ));
    assert_eq!(buttons(&app, main), 0, "the OS bar is back");
    assert_eq!(buttons(&app, properties), 0);
    assert_eq!(app.windows.registry().title_bar(), TitleBarStyle::Native);
}

/// Per caption button (minimize, maximize, close), the pixels in its face that differ from
/// the bar's background in `window` rendered at rest on the software renderer.
fn caption_ink(app: &App, window: window::Id, size: iced::Size<u32>) -> [usize; 3] {
    use crate::panels::row_cues::paint::render_settled;

    let theme = app.theme(window);
    let background = theme.palette().background;
    let image = render_settled(app.view(window), &theme, size, background, None);
    let right = size.width - crate::style::BORDER.ceil() as u32;
    let background = image.rgb(right - 120, 12);
    let mut ink = [0; 3];
    for (index, count) in ink.iter_mut().enumerate() {
        let from = right - 120 + 40 * index as u32;
        for y in 6..26 {
            for x in from + 4..from + 36 {
                if image.rgb(x, y) != background {
                    *count += 1;
                }
            }
        }
    }
    ink
}

#[test]
fn the_caption_buttons_are_painted_in_the_main_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let ink = caption_ink(&app, main, iced::Size::new(1440, 900));
    assert!(ink.iter().all(|count| *count > 0), "main: {ink:?}");
}

#[test]
fn the_caption_buttons_are_painted_in_a_workspace_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
        "alice@files:22",
        "SFTP",
        std::sync::Arc::new(crate::file_browser::OsFs),
        None,
    )));
    let (placement, _) = app.windows.open_session("files", None, files);
    assert_ne!(placement.window, app.windows.main_window());
    let ink = caption_ink(&app, placement.window, iced::Size::new(900, 600));
    assert!(ink.iter().all(|count| *count > 0), "workspace: {ink:?}");
}

#[test]
fn the_title_bar_close_of_a_properties_window_goes_through_its_editor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    let window = properties_windows(&app)[0];

    let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
        window,
        title_bar::Message::Close,
    )));

    assert!(!app.session_editors.is_open(window), "the editor decided");
    assert!(closing(&app, window), "nothing to lose: it closes");
}

#[test]
fn manage_credentials_without_a_vault_asks_to_create_one_in_the_main_window_and_keeps_the_editor() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Without a vault, the manager starts with the "Create vault" dialog.
    let without_vault = || {
        let mut app = app_with_editors(&dir);
        app.session_lock.set_dirs(
            dir.path(),
            dir.path(),
            dir.path().join("scripts"),
            dir.path().join("vault"),
        );
        app
    };
    let mut app = without_vault();
    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    let window = properties_windows(&app)[0];

    let toolbar = without_vault()
        .update(Message::SessionLock(session_lock::Message::Manage))
        .units();

    let task = app.update(Message::SessionProperties(
        window,
        session_editor::Message::ManageCredentials,
    ));

    assert_eq!(
        task.units(),
        toolbar,
        "what the toolbar button does: the main window comes forward for the dialog"
    );
    assert!(app.session_lock.is_dialog_open());
    assert!(
        credentials_windows(&app).is_empty(),
        "no window until a vault exists"
    );
    assert!(app.session_editors.is_open(window));
    assert!(!closing(&app, window));
}
