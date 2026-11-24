use super::*;

fn details_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::SessionDetails)
        .collect()
}

fn press_details(app: &mut App, tab: TabId) {
    let _ = app.update(Message::Session(session::Message::Bar(
        tab,
        BarAction::Details,
    )));
}

fn open_file_tab(app: &mut App) -> window_modes::SessionPlacement {
    let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
        "alice@files:22",
        "SFTP",
        std::sync::Arc::new(crate::file_browser::OsFs),
        None,
    )));
    app.windows.open_session("files", None, files).0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn details_opens_one_window_per_tab_that_shows_the_details_and_is_not_a_modal() {
    use crate::credential_origin::probe::texts;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);

    press_details(&mut app, tab);
    let windows = details_windows(&app);
    assert_eq!(windows.len(), 1);
    let window = windows[0];
    assert_eq!(
        app.title(window),
        strings::session_details_window_title(app.find_tab(tab).expect("tab").title())
    );
    let shown = texts(app.view(window));
    let details = app.session_details_of(tab).expect("details");
    assert!(shown.contains(&strings::SESSION_DETAILS_COPY.to_owned()));
    assert!(shown.contains(&strings::SESSION_DETAILS_CONNECTION.to_owned()));
    assert_eq!(
        app.session_detail_windows
            .text_of(window, strings::SESSION_DETAILS_CONNECTION),
        Some(
            details
                .lines_of(strings::SESSION_DETAILS_CONNECTION)
                .expect("connection rows")
                .join("\n")
                .as_str()
        )
    );
    assert!(!app.modal_open(), "a window, not a modal");

    press_details(&mut app, tab);
    let _ = app.update(Message::OpenSessionDetails(tab));
    assert_eq!(
        details_windows(&app),
        [window],
        "asking again only focuses it"
    );

    let _ = app.update(Message::SessionDetails(
        window,
        session_details_window::Message::Close,
    ));
    assert!(closing(&app, window));
    close_window(&mut app, window);
    assert!(details_windows(&app).is_empty());
    assert_eq!(app.session_detail_windows.tab(window), None);
    press_details(&mut app, tab);
    assert_eq!(details_windows(&app).len(), 1, "a closed one opens again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_details_window_follows_the_live_state_of_the_session() {
    use crate::credential_origin::probe::texts;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = open_file_tab(&mut app).tab;
    let _ = app.update(Message::OpenSessionDetails(tab));
    let window = details_windows(&app)[0];
    assert!(!texts(app.view(window)).contains(&strings::SESSION_DETAILS_WARNINGS.to_owned()));

    app.windows
        .files_tab_mut(tab)
        .expect("file tab")
        .set_warnings(vec!["Plain FTP sends everything unencrypted".to_owned()]);
    let _ = app.sync_session_detail_windows();

    let shown = texts(app.view(window));
    assert!(shown.contains(&strings::SESSION_DETAILS_WARNINGS.to_owned()));
    assert_eq!(
        app.session_detail_windows
            .text_of(window, strings::SESSION_DETAILS_WARNINGS),
        Some("Plain FTP sends everything unencrypted")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_closes_the_details_window_and_a_tab_without_details_opens_none() {
    use crate::dialogs::keys::harness::Ui;
    use iced::keyboard::key::Named;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let (plain, _received) = main_terminal(&mut app);
    let _ = app.update(Message::OpenSessionDetails(plain));
    assert!(details_windows(&app).is_empty(), "not a session");

    let tab = quick_telnet(&mut app, 23);
    let _ = app.update(Message::OpenSessionDetails(tab));
    let window = details_windows(&app)[0];
    let mut ui = Ui::new(app.view(window));
    let sent = ui.tap(Named::Escape);
    assert!(matches!(
        sent.as_slice(),
        [Message::SessionDetails(shown, session_details_window::Message::Close)] if *shown == window
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_tab_closes_its_details_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let tab = quick_telnet(&mut app, 23);
    press_details(&mut app, tab);
    let window = details_windows(&app)[0];

    assert!(
        app.windows
            .workspace_mut(main)
            .expect("workspace")
            .close_tab(tab)
    );
    settle(&mut app);

    assert!(closing(&app, window));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_opens_nothing_for_a_session_without_a_live_forward_control() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);
    press_details(&mut app, tab);
    let window = details_windows(&app)[0];

    let _ = app.update(Message::SessionDetails(
        window,
        session_details_window::Message::Forwards,
    ));

    assert!(!app.offers_live_forwards(tab));
    assert_eq!(
        app.windows
            .registry()
            .ids_with_role(WindowRole::LiveForwards)
            .count(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_tab_has_the_details_button_once_and_it_opens_the_window_from_the_keyboard() {
    use crate::panels::focus_probe::Probe;
    use iced::keyboard::key::Named;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let tab = open_file_tab(&mut app).tab;

    let shown = status_texts(&app, main, true);
    assert_eq!(
        shown
            .iter()
            .filter(|text| **text == strings::SESSION_DETAILS)
            .count(),
        1,
        "{shown:?}"
    );
    for key in [Named::Enter, Named::Space] {
        let mut probe = Probe::new(app.status_bar(main, true));
        let pressed = probe.activate_each(key);
        assert!(
            matches!(
                pressed.as_slice(),
                [messages] if matches!(messages.as_slice(), [Message::OpenSessionDetails(opened)] if *opened == tab)
            ),
            "{key:?}: {pressed:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_tab_draws_the_details_button_once_and_a_plain_terminal_has_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let (_plain, _received) = main_terminal(&mut app);
    assert!(
        !status_texts(&app, main, true).contains(&strings::SESSION_DETAILS.to_owned()),
        "a terminal that is not a session has no details"
    );
    assert!(app.details_button(main).is_none());

    let _ = quick_telnet(&mut app, 23);

    let shown = status_texts(&app, main, true);
    assert_eq!(
        shown
            .iter()
            .filter(|text| **text == strings::SESSION_DETAILS)
            .count(),
        1,
        "{shown:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_details_button_opens_the_window_of_the_active_tab_of_a_detached_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let placement = open_file_tab(&mut app);
    assert_ne!(placement.window, main);

    let shown = status_texts(&app, placement.window, false);
    assert!(
        shown.contains(&strings::SESSION_DETAILS.to_owned()),
        "{shown:?}"
    );
    assert!(app.details_button(main).is_none());
    let _ = app.update(Message::OpenSessionDetails(placement.tab));
    assert_eq!(details_windows(&app).len(), 1);
}
