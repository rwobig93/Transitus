use super::*;

fn import_export_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::ImportExport)
        .collect()
}

fn ask_for_import_export(app: &mut App, direction: import_export::Direction) -> Task<Message> {
    app.update(Message::Settings(
        settings_screen::Message::OpenImportExport(direction),
    ))
}

fn export_message(message: import_export::export_view::Message) -> Message {
    Message::ImportExport(import_export::Message::Export(message))
}

#[test]
fn the_export_button_opens_one_import_export_window_and_a_second_press_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let export = import_export::Direction::Export;

    let opened = ask_for_import_export(&mut app, export);
    let windows = import_export_windows(&app);
    assert_eq!(windows.len(), 1);
    assert!(opened.units() > 0, "a window is requested");
    let window = windows[0];
    assert_eq!(app.import_export.direction(), Some(export));
    assert_eq!(
        app.title(window),
        strings::import_export_title(Some(export))
    );
    drop(app.view(window));
    assert!(!app.modal_open(), "a window, not a modal");

    let _ = ask_for_import_export(&mut app, export);
    assert_eq!(import_export_windows(&app), [window], "no second window");

    let _ = ask_for_import_export(&mut app, import_export::Direction::Import);
    assert_eq!(import_export_windows(&app), [window]);
    assert_eq!(
        app.import_export.direction(),
        Some(import_export::Direction::Import),
        "the same window switches to import"
    );
    drop(app.view(window));

    title_bar_close(&mut app, window);
    assert!(closing(&app, window), "an idle window closes at once");
    assert!(!app.import_export.is_open());
    close_window(&mut app, window);
    assert!(import_export_windows(&app).is_empty());
}

#[test]
fn closing_the_import_export_window_while_an_export_runs_asks_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = ask_for_import_export(&mut app, import_export::Direction::Export);
    let window = import_export_windows(&app)[0];
    let generation = app
        .import_export
        .export_state()
        .expect("export mode")
        .generation();
    use import_export::export_view::Message as Export;
    let preview = import_export::service::Preview::of_sessions(&["web"]);
    let _ = app.update(export_message(Export::Previewed(generation, Ok(preview))));
    let _ = app.update(export_message(Export::Passphrase("phrase".to_owned())));
    let _ = app.update(export_message(Export::Confirm("phrase".to_owned())));
    let _ = app.update(export_message(Export::Export));
    let path = dir.path().join("out.txexport");
    let _ = app.update(export_message(Export::SavePicked(Some(path.clone()))));
    assert!(app.import_export.is_busy());

    title_bar_close(&mut app, window);
    assert!(!closing(&app, window), "the question comes first");
    assert!(app.import_export.is_asking());
    let _ = app.update(Message::ImportExport(import_export::Message::KeepOpen));
    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::CloseRequested,
    ));
    assert!(!closing(&app, window), "the OS close button asks too");

    let _ = app.update(Message::ImportExport(import_export::Message::CloseAnyway));
    assert!(closing(&app, window));
    assert!(!app.import_export.is_open());
    assert!(!path.exists(), "the export never ran here");
}

#[test]
fn the_export_window_follows_the_vault_and_unlock_opens_the_unlock_dialog() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_unlocked_vault(&dir);
    let _ = ask_for_import_export(&mut app, import_export::Direction::Export);
    let plan = |app: &App| {
        app.import_export
            .export_state()
            .expect("export mode")
            .plan()
    };
    assert!(plan(&app).includes_credentials(), "unlocked and ticked");

    let _ = app.update(Message::SessionLock(session_lock::Message::Lock));
    assert!(
        !plan(&app).credentials_available,
        "the lock reaches the window"
    );
    assert!(!app.session_lock.is_dialog_open());
    let _ = app.update(export_message(import_export::export_view::Message::Unlock));
    assert!(app.session_lock.is_dialog_open(), "the unlock dialog opens");
}
