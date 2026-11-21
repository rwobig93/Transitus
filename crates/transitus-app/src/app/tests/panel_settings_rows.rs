use super::*;

#[test]
fn the_panel_opening_rows_set_the_triggers_and_folder_memory_and_save_the_layout() {
    use crate::panels::state::{FolderMode, OpenOn};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    let saved = || std::fs::read_to_string(dir.path().join("panel-layout.toml")).unwrap();
    assert_eq!(app.panels.open_on(Slot::Left), OpenOn::Hover);
    assert_eq!(app.panels.open_on(Slot::Bottom), OpenOn::Click);
    assert_eq!(app.panels.folder_mode(), FolderMode::Remember);

    for message in [
        settings_screen::Message::SessionListOpenOnSelected(OpenOn::Click),
        settings_screen::Message::DrawerOpenOnSelected(OpenOn::Hover),
        settings_screen::Message::FolderModeSelected(FolderMode::Expanded),
    ] {
        let _ = app.update(Message::Settings(message));
    }

    assert_eq!(app.panels.open_on(Slot::Left), OpenOn::Click);
    assert_eq!(app.panels.open_on(Slot::Bottom), OpenOn::Hover);
    assert_eq!(app.panels.folder_mode(), FolderMode::Expanded);
    let text = saved();
    assert!(text.contains("left_open_on = \"click\""), "{text}");
    assert!(text.contains("bottom_open_on = \"hover\""), "{text}");
    assert!(text.contains("folder_mode = \"expanded\""), "{text}");
    assert!(!text.contains("remember_folders"), "{text}");
}

#[test]
fn the_send_defaults_rows_reach_the_send_panel_and_its_file() {
    use transitus_core::broadcast::LineEnding;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let id = CommandPanel::panel_id();
    app.panels
        .host_mut::<CommandPanel>(&id)
        .expect("registered")
        .open(dir.path(), &dir.path().join("data"));

    let mut settings = |message| {
        let _ = app.update(Message::Settings(message));
    };
    settings(settings_screen::Message::SendLineEndingSelected(
        LineEnding::CrLf,
    ));
    settings(settings_screen::Message::SendThresholdEdited(
        "25".to_owned(),
    ));
    settings(settings_screen::Message::SendThresholdSubmitted);

    let panel = app.panels.host::<CommandPanel>(&id).expect("registered");
    assert_eq!(
        panel.defaults(),
        command_panel::SendDefaults {
            ending: LineEnding::CrLf,
            threshold: 25
        }
    );
    let saved = std::fs::read_to_string(dir.path().join(command_panel::PREFS_FILE)).unwrap();
    assert!(
        saved.contains("CrLf") && saved.contains("confirm_threshold = 25"),
        "{saved}"
    );
}
