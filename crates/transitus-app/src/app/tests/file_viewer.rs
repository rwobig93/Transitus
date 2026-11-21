use super::*;

fn viewer_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::FileViewer)
        .collect()
}

#[test]
fn every_viewer_request_opens_a_window_and_closing_it_frees_the_viewer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let request = |name: &str| {
        Message::ViewerRequest(ViewerRequest::Open {
            path: dir.path().join(name),
            title: name.to_owned(),
        })
    };

    let opened = app.update(request("a.txt"));
    let _ = app.update(request("a.txt"));
    let windows = viewer_windows(&app);
    assert_eq!(windows.len(), 2, "one window per request");
    assert!(opened.units() > 0, "a window is requested");
    let window = windows[0];
    assert_eq!(
        app.title(window),
        strings::secondary_window_title(Some("a.txt"))
    );
    drop(app.view(window));
    assert!(!app.modal_open(), "a window, not a modal");

    let _ = app.update(Message::Viewer(window, viewer::Message::Close));
    assert!(closing(&app, window));
    close_window(&mut app, window);
    assert_eq!(viewer_windows(&app).len(), 1);
    assert_eq!(
        app.viewers.title(window),
        strings::secondary_window_title(None),
        "its viewer is dropped"
    );
}
