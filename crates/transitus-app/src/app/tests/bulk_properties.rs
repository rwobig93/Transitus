use super::*;

fn bulk_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::BulkProperties)
        .collect()
}

fn app_with_bulk(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    app.bulk_editors.set_data_dir(dir.path());
    app
}

#[test]
fn bulk_edit_opens_one_window_per_selection_and_focuses_the_one_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_bulk(&dir);
    let [first, second, third] = [(); 3].map(|()| SessionId::random());
    assert!(bulk_windows(&app).is_empty());

    let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![first, second]));
    let opened = bulk_windows(&app);
    assert_eq!(opened.len(), 1);
    let window = opened[0];
    assert_eq!(
        app.bulk_editors.window_for(&[second, first]),
        Some(window),
        "the same sessions in another order"
    );
    drop(app.view(window));
    assert_eq!(app.title(window), strings::bulk_title(2));
    assert!(
        app.windows
            .registry()
            .role(window)
            .is_some_and(WindowRole::has_title_bar)
    );

    let again = app.session_tree_action(session_tree::Action::BulkEdit(vec![second, first]));
    assert_eq!(bulk_windows(&app), opened, "no second window");
    assert_eq!(again.units(), 1, "the open one is focused");

    let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![first, third]));
    assert_eq!(
        bulk_windows(&app).len(),
        2,
        "another selection, another window"
    );
    assert!(
        properties_windows(&app).is_empty(),
        "a bulk window is not a properties window"
    );
}

#[test]
fn a_bulk_windows_close_buttons_go_through_its_editor() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_bulk(&dir);
    let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![SessionId::random()]));
    let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![SessionId::random()]));
    let [title_bar, os_bar] = bulk_windows(&app)[..] else {
        panic!("two windows");
    };

    let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
        title_bar,
        title_bar::Message::Close,
    )));
    let _ = app.update(Message::SessionProperties(
        os_bar,
        session_editor::Message::CloseRequested,
    ));

    for window in [title_bar, os_bar] {
        assert!(!app.bulk_editors.is_open(window), "the editor decided");
        assert!(closing(&app, window), "nothing to lose: it closes");
    }
}

#[test]
fn deleting_the_last_selected_session_closes_the_bulk_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_bulk(&dir);
    let [deleted, kept, other] = [(); 3].map(|()| SessionId::random());
    let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![deleted, kept]));
    let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![other]));
    let window = app.bulk_editors.window_for(&[deleted, kept]).expect("open");
    let alone = app.bulk_editors.window_for(&[other]).expect("open");

    let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
        StoreEvent::SessionDeleted { session: deleted },
    ]));
    assert!(app.bulk_editors.is_open(window), "one session is left");
    assert!(!closing(&app, window));
    assert_eq!(app.bulk_editors.window_for(&[kept]), Some(window));

    let _ = app.session_tree_action(session_tree::Action::StoreChanged(vec![
        StoreEvent::SessionDeleted { session: kept },
    ]));
    assert!(!app.bulk_editors.is_open(window));
    assert!(closing(&app, window), "none are left");
    assert!(
        app.bulk_editors.is_open(alone),
        "another selection is not touched"
    );
}

#[test]
fn the_main_window_stays_usable_behind_a_bulk_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_bulk(&dir);
    let main = app.windows.main_window();

    let _ = app.session_tree_action(session_tree::Action::BulkEdit(vec![SessionId::random()]));

    assert!(!app.modal_open());
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    drop(app.view(main));
}
