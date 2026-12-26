use super::*;

fn theme_editor_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::ThemeEditor)
        .collect()
}

pub(super) fn settings_message(message: settings_screen::Message) -> Message {
    Message::Settings(message)
}

pub(super) fn theme_message(edit: theme_editor::Edit) -> Message {
    Message::ThemeEditor(theme_editor::Message::Edit(edit))
}

/// Saves a custom theme `id` that is the light theme in another name.
fn add_custom_theme(app: &mut App, id: &str, name: &str) {
    let light = app.themes.get(theme::LIGHT_ID).expect("light").spec();
    let custom = theme::ThemeSpec {
        id: id.to_owned(),
        name: name.to_owned(),
        ..light
    };
    app.theme_store
        .save(&custom, None, None, &app.themes)
        .expect("save");
    app.reload_themes();
}

#[test]
fn the_new_custom_theme_button_opens_one_editor_window_and_a_second_press_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let new_theme = || settings_message(settings_screen::Message::NewCustomTheme);

    let opened = app.update(new_theme());
    let windows = theme_editor_windows(&app);
    assert_eq!(windows.len(), 1);
    assert!(opened.units() > 0, "a window is requested");
    let window = windows[0];
    assert!(app.theme_editors.is_open());
    assert_eq!(
        app.title(window),
        strings::theme_editor_title("New theme", true)
    );
    drop(app.view(window));
    assert!(!app.modal_open(), "a window, not a modal");

    let again = app.update(new_theme());
    assert_eq!(theme_editor_windows(&app), [window], "no second window");
    assert_eq!(again.units(), 1, "only a focus request");

    // Asking for an existing theme while the new one is untouched replaces it.
    add_custom_theme(&mut app, "sunset", "Sunset");
    let _ = app.update(settings_message(settings_screen::Message::EditCustomTheme(
        "sunset".to_owned(),
    )));
    assert_eq!(theme_editor_windows(&app), [window]);
    assert_eq!(app.theme_editors.edited_id(), Some("sunset"));
    assert_eq!(
        app.title(window),
        strings::theme_editor_title("Sunset", false)
    );
}

#[test]
fn a_new_theme_starts_as_a_copy_of_the_theme_in_use() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    add_custom_theme(&mut app, "sunset", "Sunset");
    let _ = app.update(settings_message(
        settings_screen::Message::CustomThemeSelected("sunset".to_owned()),
    ));
    let active = app.active_theme().spec();

    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));

    let _ = app.update(Message::ThemeEditor(theme_editor::Message::Save));
    let saved = app.themes.get("new-theme").expect("saved under its name");
    assert_eq!(saved.spec().palette, active.palette);
    assert_ne!(saved.id, active.id);
}

#[test]
fn closing_a_dirty_editor_asks_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    let window = theme_editor_windows(&app)[0];
    let _ = app.update(theme_message(theme_editor::Edit::Name(
        "Changed".to_owned(),
    )));

    title_bar_close(&mut app, window);
    assert!(!closing(&app, window), "the question comes first");
    assert!(app.theme_editors.is_open() && app.theme_editors.is_asking());

    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::CloseRequested,
    ));
    assert!(!closing(&app, window), "the OS close button asks too");

    let _ = app.update(Message::ThemeEditor(theme_editor::Message::KeepEditing));
    assert!(
        !closing(&app, window),
        "keep editing leaves the window open"
    );

    title_bar_close(&mut app, window);
    let _ = app.update(Message::ThemeEditor(theme_editor::Message::Discard));
    assert!(!app.theme_editors.is_open());
    assert!(closing(&app, window), "discarding closes the window");
    assert_eq!(app.theme_editor_window(), None);
    assert!(app.themes.get("new-theme").is_none(), "nothing was saved");
}

#[test]
fn a_clean_editor_closes_at_once_and_a_window_the_os_closed_takes_the_editor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    let window = theme_editor_windows(&app)[0];
    title_bar_close(&mut app, window);
    assert!(closing(&app, window));
    assert!(!app.theme_editors.is_open());
    close_window(&mut app, window);
    assert!(theme_editor_windows(&app).is_empty());

    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    let window = theme_editor_windows(&app)[0];
    let _ = app.update(theme_message(theme_editor::Edit::Name(
        "Changed".to_owned(),
    )));
    close_window(&mut app, window);
    assert!(theme_editor_windows(&app).is_empty());
    assert!(!app.theme_editors.is_open(), "the unsaved theme is gone");
}

#[test]
fn the_theme_editor_window_draws_its_caption_buttons_as_the_settings_window_does() {
    use crate::panels::row_cues::paint;
    use iced::{Point, Size};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::OpenSettings);
    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    let editor = theme_editor_windows(&app)[0];
    let settings = app
        .windows
        .registry()
        .ids_with_role(WindowRole::Settings)
        .next()
        .expect("the settings window");
    assert!(
        app.windows.title_bar(editor).is_some(),
        "the app draws the bar"
    );

    let size = Size::new(1000, 800);
    let buttons = |window, pointer| {
        let theme = app.theme(window);
        let background = theme.palette().background;
        let image = &paint::render_settled(app.view(window), &theme, size, background, pointer);
        (0..title_bar::SLIM_HEIGHT as u32)
            .flat_map(|y| (size.width - 120..size.width).map(move |x| image.rgb(x, y)))
            .collect::<Vec<_>>()
    };
    let on_close = Point::new(size.width as f32 - 20.0, title_bar::SLIM_HEIGHT / 2.0);
    for pointer in [None, Some(on_close)] {
        assert_eq!(
            buttons(editor, pointer),
            buttons(settings, pointer),
            "{pointer:?}"
        );
    }
}

#[test]
fn the_theme_editor_window_reopens_at_the_size_it_closed_with() {
    use iced::Size;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let request = |app: &App| {
        app.windows
            .child_request(ChildKind::ThemeEditor)
            .settings()
            .clone()
    };
    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    let window = theme_editor_windows(&app)[0];
    let opened = request(&app);
    assert_eq!(opened.size, ChildKind::ThemeEditor.default_size());
    assert_eq!(opened.min_size, Some(ChildKind::ThemeEditor.min_size()));
    open_and_resize(
        &mut app,
        window,
        None,
        opened.size,
        Size::new(1000.0, 800.0),
    );

    title_bar_close(&mut app, window);
    close_window(&mut app, window);

    assert_eq!(request(&app).size, Size::new(1000.0, 800.0));
}

#[test]
fn deleting_the_selected_theme_falls_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    add_custom_theme(&mut app, "sunset", "Sunset");
    let _ = app.update(settings_message(
        settings_screen::Message::CustomThemeSelected("sunset".to_owned()),
    ));
    assert_eq!(app.active_theme().id, "sunset");
    let file = dir.path().join("themes").join("sunset.toml");
    assert!(file.exists());

    let _ = app.update(settings_message(
        settings_screen::Message::DeleteCustomTheme("sunset".to_owned()),
    ));
    assert!(file.exists(), "the question comes first");
    assert!(app.settings.is_asking_theme_delete());
    let _ = app.update(settings_message(
        settings_screen::Message::DeleteThemeCancelled,
    ));
    assert!(file.exists(), "cancelling deletes nothing");
    assert_eq!(app.active_theme().id, "sunset");

    let _ = app.update(settings_message(
        settings_screen::Message::DeleteCustomTheme("sunset".to_owned()),
    ));
    let _ = app.update(settings_message(
        settings_screen::Message::DeleteThemeConfirmed,
    ));

    assert!(!file.exists());
    assert_eq!(app.active_theme().id, theme::DARK_ID, "back to the choice");
    assert_eq!(
        app.settings.effective().custom_theme,
        None,
        "the stale id is cleared, so a later theme with the id is not picked"
    );
    assert_eq!(
        SettingsModel::load(dir.path()).effective().custom_theme,
        None,
        "and so is the saved choice"
    );
    assert!(app.themes.get("sunset").is_none());
    // A new theme that gets the same id is not selected by the old choice.
    add_custom_theme(&mut app, "sunset", "Sunset again");
    assert_eq!(app.active_theme().id, theme::DARK_ID);
}

#[test]
fn deleting_a_theme_closes_the_editor_open_on_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    add_custom_theme(&mut app, "sunset", "Sunset");
    let _ = app.update(settings_message(settings_screen::Message::EditCustomTheme(
        "sunset".to_owned(),
    )));
    let window = theme_editor_windows(&app)[0];

    let _ = app.update(settings_message(
        settings_screen::Message::DeleteCustomTheme("sunset".to_owned()),
    ));
    let _ = app.update(settings_message(
        settings_screen::Message::DeleteThemeConfirmed,
    ));

    assert!(!app.theme_editors.is_open());
    assert!(closing(&app, window));
}

fn app_with_a_broken_theme(dir: &tempfile::TempDir) -> (App, std::path::PathBuf) {
    let mut app = app_in(dir, LockedFields::default());
    let themes = dir.path().join("themes");
    std::fs::create_dir_all(&themes).expect("themes dir");
    let broken = themes.join("broken.toml");
    std::fs::write(&broken, "not a theme").expect("write");
    app.reload_themes();
    assert_eq!(app.themes.errors.len(), 1, "the file failed to load");
    (app, broken)
}

#[test]
fn confirming_the_delete_of_a_broken_theme_file_removes_it_and_its_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, broken) = app_with_a_broken_theme(&dir);

    let _ = app.update(settings_message(
        settings_screen::Message::DeleteBrokenTheme(broken.clone()),
    ));
    assert!(app.settings.is_asking_theme_delete());
    let _ = app.update(settings_message(
        settings_screen::Message::DeleteThemeCancelled,
    ));
    assert!(broken.exists(), "cancelling deletes nothing");
    assert_eq!(app.themes.errors.len(), 1);

    let _ = app.update(settings_message(
        settings_screen::Message::DeleteBrokenTheme(broken.clone()),
    ));
    let _ = app.update(settings_message(
        settings_screen::Message::DeleteThemeConfirmed,
    ));

    assert!(!broken.exists());
    assert!(app.themes.errors.is_empty());
    assert!(!app.sessions.has_prompt(), "no failure notice");
}

#[test]
fn a_broken_theme_file_outside_the_themes_folder_is_refused_with_a_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, _broken) = app_with_a_broken_theme(&dir);
    let outside = dir.path().join("settings.toml");
    std::fs::write(&outside, "keep").expect("write");
    app.themes.errors.push(theme::ThemeLoadError {
        path: outside.clone(),
        error: theme::ThemeError::EmptyName,
    });
    app.settings.set_broken_themes(app.themes.error_paths());

    let _ = app.update(settings_message(
        settings_screen::Message::DeleteBrokenTheme(outside.clone()),
    ));
    let _ = app.update(settings_message(
        settings_screen::Message::DeleteThemeConfirmed,
    ));

    assert!(outside.exists(), "the file survives");
    assert!(app.sessions.has_prompt(), "the refusal is shown");
}

#[test]
fn a_request_to_delete_a_file_that_did_not_fail_to_load_is_ignored() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, broken) = app_with_a_broken_theme(&dir);
    add_custom_theme(&mut app, "sunset", "Sunset");
    let loaded = dir.path().join("themes").join("sunset.toml");

    app.delete_theme_file(&loaded);

    assert!(loaded.exists(), "a loaded theme is not a broken file");
    assert!(broken.exists());
    assert!(!app.sessions.has_prompt());
}

#[test]
fn a_saved_theme_applies_at_once_when_it_is_the_active_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    add_custom_theme(&mut app, "sunset", "Sunset");
    let _ = app.update(settings_message(
        settings_screen::Message::CustomThemeSelected("sunset".to_owned()),
    ));
    let before = background(&app);
    let _ = app.update(settings_message(settings_screen::Message::EditCustomTheme(
        "sunset".to_owned(),
    )));
    let window = theme_editor_windows(&app)[0];

    let _ = app.update(theme_message(theme_editor::Edit::Hex(
        theme_editor::Field::Palette(theme_editor::Key::Background),
        "#123456".to_owned(),
    )));
    let _ = app.update(theme_message(theme_editor::Edit::Name("Dusk".to_owned())));
    assert_eq!(background(&app), before, "nothing applies before Save");
    let _ = app.update(Message::ThemeEditor(theme_editor::Message::Save));

    assert_eq!(app.active_theme().id, "sunset");
    assert_eq!(app.active_theme().name, "Dusk");
    assert_ne!(background(&app), before);
    assert_eq!(app.theme(window).palette().background, background(&app));
    assert!(!app.theme_editors.is_open());
    assert!(closing(&app, window));
}

#[test]
fn a_new_theme_is_selected_when_the_user_ticked_use_this_theme() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    let _ = app.update(theme_message(theme_editor::Edit::Name("Mine".to_owned())));
    let _ = app.update(theme_message(theme_editor::Edit::UseToggled(true)));

    let _ = app.update(Message::ThemeEditor(theme_editor::Message::Save));

    assert_eq!(app.active_theme().id, "mine");
    assert_eq!(
        app.settings.effective().custom_theme.as_deref(),
        Some("mine")
    );
}

#[test]
fn a_locked_theme_cannot_be_selected_from_the_editor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let locked = LockedFields {
        theme: true,
        ..LockedFields::default()
    };
    let mut app = app_in(&dir, locked);
    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    let _ = app.update(theme_message(theme_editor::Edit::UseToggled(true)));

    let _ = app.update(Message::ThemeEditor(theme_editor::Message::Save));

    assert!(app.themes.get("new-theme").is_some(), "it is still saved");
    assert_eq!(app.settings.effective().custom_theme, None);
}

#[test]
fn the_editor_window_keeps_the_theme_in_use_whatever_is_typed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    let window = theme_editor_windows(&app)[0];
    let before = app.theme(window).palette().background;

    let _ = app.update(theme_message(theme_editor::Edit::Hex(
        theme_editor::Field::Palette(theme_editor::Key::Background),
        "#ffffff".to_owned(),
    )));

    assert_eq!(app.theme(window).palette().background, before);
    drop(app.view(window));
}

#[test]
fn deleting_a_session_closes_its_properties_window_with_a_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let (deleted, kept) = (SessionId::random(), SessionId::random());
    let _ = app.session_tree_action(session_tree::Action::Edit(deleted));
    let _ = app.session_tree_action(session_tree::Action::Edit(kept));
    let window = app.session_editors.window_for(deleted).expect("open");
    assert!(!app.sessions.has_prompt());

    let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
        StoreEvent::SessionUpdated { session: kept },
        StoreEvent::SessionDeleted { session: deleted },
    ]));

    assert!(!app.session_editors.is_open(window));
    assert!(closing(&app, window));
    assert!(app.sessions.has_prompt(), "a notice says why it closed");
    assert!(app.session_editors.window_for(kept).is_some());
}

#[test]
fn editing_the_color_of_a_session_updates_its_open_tabs_without_reconnecting() {
    use transitus_core::model::SessionAccent;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let mut saved = crate::panels::session_tree::test_support::root_session("core", "h", &[]);
    let quick = "quick:telnet:quick.example:23";
    let saved_key = SessionKey::Saved(saved.id).to_string();
    for key in [saved_key.clone(), quick.to_owned()] {
        let _ = app.windows.open_session(
            "tab",
            Some(key),
            crate::workspace::Content::Placeholder { kind: "x".into() },
        );
    }
    let accents = |app: &App| -> Vec<(String, Option<SessionAccent>)> {
        app.windows
            .workspace(main)
            .expect("workspace")
            .tabs()
            .filter_map(|tab| Some((tab.session()?.to_owned(), tab.accent())))
            .collect()
    };
    let show = |app: &mut App, session: &transitus_core::model::Session| {
        app.panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
            .expect("the tree")
            .show_sessions(Vec::new(), vec![session.clone()]);
        let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
            StoreEvent::SessionUpdated {
                session: session.id,
            },
        ]));
    };
    let tab_ids = |app: &App| -> Vec<_> {
        app.windows
            .workspace(main)
            .expect("workspace")
            .tabs()
            .map(|tab| tab.id())
            .collect()
    };
    let before = tab_ids(&app);

    show(&mut app, &saved);
    assert_eq!(
        accents(&app),
        [(saved_key.clone(), None), (quick.to_owned(), None)]
    );

    saved.accent = Some(SessionAccent::Teal);
    show(&mut app, &saved);
    assert_eq!(
        accents(&app),
        [
            (saved_key.clone(), Some(SessionAccent::Teal)),
            (quick.to_owned(), None)
        ],
        "only the saved session's tab is colored"
    );

    saved.accent = None;
    show(&mut app, &saved);
    assert_eq!(accents(&app)[0], (saved_key, None), "None clears it");
    assert_eq!(tab_ids(&app), before, "the same tabs, none reopened");
}

#[test]
fn editing_a_session_updates_the_tip_of_its_open_tabs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let mut saved = crate::panels::session_tree::test_support::root_session("core", "h1", &[]);
    saved.description = "Edge router".to_owned();
    let _ = app.windows.open_session(
        "tab",
        Some(SessionKey::Saved(saved.id).to_string()),
        crate::workspace::Content::Placeholder { kind: "x".into() },
    );
    let _ = app.windows.open_session(
        "quick",
        Some("quick:telnet:quick.example:23".to_owned()),
        crate::workspace::Content::Placeholder { kind: "x".into() },
    );
    let tips = |app: &App| -> Vec<Option<(String, String, String)>> {
        app.windows
            .workspace(main)
            .expect("workspace")
            .tabs()
            .filter(|tab| tab.session().is_some())
            .map(|tab| {
                tab.session_tip()
                    .map(|tip| (tip.name.clone(), tip.host.clone(), tip.description.clone()))
            })
            .collect()
    };
    let show = |app: &mut App, session: &transitus_core::model::Session| {
        app.panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
            .expect("the tree")
            .show_sessions(Vec::new(), vec![session.clone()]);
        let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
            StoreEvent::SessionUpdated {
                session: session.id,
            },
        ]));
    };

    show(&mut app, &saved);
    assert_eq!(
        tips(&app),
        [
            Some(("core".into(), "h1".into(), "Edge router".into())),
            None
        ]
    );

    saved.name = "core2".to_owned();
    saved.description = String::new();
    show(&mut app, &saved);
    assert_eq!(
        tips(&app)[0],
        Some(("core2".into(), "h1".into(), String::new()))
    );
}

#[test]
fn the_open_tabs_of_a_saved_session_are_found_whatever_their_protocol() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let [terminal, rdp, vnc, closed] = [(); 4].map(|()| SessionId::random());
    for key in [
        SessionKey::Saved(terminal).to_string(),
        rdp_session::RdpKey::Saved(rdp).to_string(),
        crate::vnc::VncKey::Saved(vnc).to_string(),
        SessionKey::Quick(session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Telnet,
            username: None,
            host: "quick.example".into(),
            port: 23,
            port_typed: true,
        })
        .to_string(),
    ] {
        let _ = app.windows.open_session(
            "tab",
            Some(key),
            crate::workspace::Content::Placeholder { kind: "x".into() },
        );
    }

    for session in [terminal, rdp, vnc] {
        assert!(app.has_open_tabs(session));
    }
    assert!(!app.has_open_tabs(closed));
}

#[test]
fn the_admin_proxy_lock_reaches_the_editors_field_policy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = app_in(
        &dir,
        LockedFields {
            proxy: true,
            ..LockedFields::default()
        },
    );

    let (policy, _) = app.session_editor_inputs();

    assert!(!policy.allows(session_editor::FieldId::Jump));
}

#[test]
fn only_a_logging_default_locked_off_locks_the_editors_logging_row() {
    let logging_policy = |default_on: bool| {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut effective = SettingsModel::load(dir.path()).effective().clone();
        effective.session_logging_default = default_on;
        let settings = SettingsModel::from_resolved(
            dir.path().to_owned(),
            effective,
            LockedFields {
                session_logging_default: true,
                ..LockedFields::default()
            },
            Vec::new(),
        );
        let app = App::with_parts(
            settings,
            ThemeCatalog::builtin(),
            VaultAtStart::default(),
            ChildWindows::default(),
        )
        .0;
        app.session_editor_inputs().0
    };

    assert!(logging_policy(true).allows(session_editor::FieldId::SessionLogging));
    assert!(!logging_policy(false).allows(session_editor::FieldId::SessionLogging));
}

#[test]
fn tab_in_the_settings_window_moves_focus_inside_it() {
    use crate::panels::focus_probe::Probe;
    use crate::workspace::test_support::key_press;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::OpenSettings);
    let window = settings_windows(&app)[0];
    let mut probe = Probe::new(app.view(window));
    assert!(probe.focusable_count() > 1, "the settings have controls");
    let tab = |shift| {
        let modifiers = if shift {
            iced::keyboard::Modifiers::SHIFT
        } else {
            iced::keyboard::Modifiers::empty()
        };
        key_press(
            iced::keyboard::Key::Named(iced::keyboard::key::Named::Tab),
            modifiers,
            None,
        )
    };
    assert_eq!(probe.focused_position(), None);

    probe.send(&[tab(false)]);
    assert_eq!(probe.focused_position(), Some(0));
    probe.send(&[tab(false)]);
    assert_eq!(probe.focused_position(), Some(1));
    probe.send(&[tab(true)]);
    assert_eq!(probe.focused_position(), Some(0));
}

#[test]
fn the_main_and_settings_windows_build_a_view() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    drop(app.view(app.windows.main_window()));

    let _ = app.update(Message::OpenSettings);
    for window in app.windows.registry().ids().collect::<Vec<_>>() {
        drop(app.view(window));
    }
}
