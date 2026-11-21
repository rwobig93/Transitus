use super::*;

fn failure_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::FailureDetail)
        .collect()
}

#[test]
fn show_detail_opens_one_window_per_tab_and_asking_again_only_focuses_it() {
    use crate::widgets::failure_panel::{FailureReason, FailureReport};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let (tab, _received) = main_terminal(&mut app);
    let report = FailureReport::new(FailureReason::ConnectFailed, "connection refused")
        .with_short("The server refused the connection");
    let show = |app: &mut App, tab: TabId| {
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            main,
            workspace::Message::FailureDetail(tab, report.clone()),
        )));
    };

    show(&mut app, tab);
    let windows = failure_windows(&app);
    assert_eq!(windows.len(), 1);
    let window = windows[0];
    assert_eq!(
        app.title(window),
        strings::failure_detail_title(
            app.find_tab(tab).expect("tab").title(),
            FailureReason::ConnectFailed
        )
    );
    drop(app.view(window));
    assert!(!app.modal_open(), "a window, not a modal");

    show(&mut app, tab);
    assert_eq!(failure_windows(&app), [window], "the open one is reused");

    let _ = app.update(Message::FailureDetail(
        window,
        failure_detail::Message::Close,
    ));
    assert!(closing(&app, window));
    close_window(&mut app, window);
    assert!(failure_windows(&app).is_empty());
    assert_eq!(
        app.failure_details.title(window),
        strings::secondary_window_title(None),
        "its detail is dropped"
    );
    show(&mut app, tab);
    assert_eq!(failure_windows(&app).len(), 1, "a closed one opens again");
}

#[test]
fn open_settings_on_a_failure_opens_the_settings_window_at_the_section_of_its_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    assert!(settings_windows(&app).is_empty());

    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        workspace::Message::OpenSettings(settings_screen::RowId::HostKeyLegacy),
    )));
    let windows = settings_windows(&app);
    assert_eq!(windows.len(), 1);
    drop(app.view(windows[0]));
    assert_eq!(
        app.settings.selected_section(),
        settings_screen::SettingsSection::Protocols
    );
}
