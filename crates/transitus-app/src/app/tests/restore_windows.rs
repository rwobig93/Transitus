//! Secondary windows survive a restart: they reopen with their tabs and offer to restore them,
//! and a layout file from before they were saved still loads.

use super::*;
use crate::workspace::{Content, Tab};

fn open(app: &mut App, title: &str, key: &str) -> TabId {
    let content = Content::Placeholder { kind: "x".into() };
    app.windows
        .open_session(title, Some(key.to_owned()), content)
        .0
        .tab
}

/// The titles of the tabs in `window`, in tab order.
fn titles(app: &App, window: window::Id) -> Vec<String> {
    app.windows
        .workspace(window)
        .expect("workspace")
        .tabs()
        .map(|tab| Tab::title(tab).to_owned())
        .collect()
}

fn started(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    app.windows.load_persisted(dir.path());
    let _ = app.windows.reopen_saved_windows();
    app
}

fn accept(app: &mut App, window: window::Id) {
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        window,
        workspace::Message::RestoreAccepted,
    )));
}

#[test]
fn two_secondary_windows_reopen_with_their_tabs_after_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut app = started(&dir);
        let _kept = open(&mut app, "kept", "k-kept");
        let first = open(&mut app, "first", "k-first");
        let second = open(&mut app, "second", "k-second");
        let third = open(&mut app, "third", "k-third");
        let _ = app.tab_action(first, TabAction::MoveToNewWindow);
        let _ = app.tab_action(second, TabAction::MoveToNewWindow);
        let with_second = app.windows.find_tab(second).expect("moved");
        let _ = app.tab_action(third, TabAction::MoveToWindow(with_second));
        let _ = app.after_windows_changed();
    }

    let mut app = started(&dir);

    let offered = app.windows.windows_offering_restore();
    assert_eq!(offered.len(), 2, "one offer per saved window");
    for window in &offered {
        accept(&mut app, *window);
    }
    let mut restored: Vec<Vec<String>> = offered.iter().map(|w| titles(&app, *w)).collect();
    restored.sort();
    assert_eq!(restored, [vec!["first"], vec!["second", "third"]]);
    let keys: Vec<Option<&str>> = app
        .windows
        .workspace(offered[1])
        .expect("workspace")
        .tabs()
        .map(Tab::session)
        .collect();
    assert_eq!(keys, [Some("k-second"), Some("k-third")]);
}

#[test]
fn a_window_closed_before_the_restart_is_not_reopened() {
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut app = started(&dir);
        let _main_tab = open(&mut app, "main", "k-main");
        let moved = open(&mut app, "moved", "k-moved");
        let _ = app.tab_action(moved, TabAction::MoveToNewWindow);
        let _ = app.after_windows_changed();
        let window = app.windows.find_tab(moved).expect("moved");
        let _ = app.update(Message::Windows(window_modes::Message::Workspace(
            window,
            workspace::Message::CloseTab(moved),
        )));
    }

    let app = started(&dir);

    assert!(app.windows.windows_offering_restore().is_empty());
}

#[test]
fn a_layout_file_from_before_secondary_windows_were_saved_restores_only_the_main_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("workspace-layout.toml"),
        "schema_version = 1\n[root]\nnode = \"tile\"\nactive = 1\n\
         [[root.tabs]]\ntitle = \"router\"\nkind = \"x\"\nsession = \"k-router\"\n\
         [[root.tabs]]\ntitle = \"switch\"\nkind = \"x\"\nsession = \"k-switch\"\n",
    )
    .expect("write");

    let mut app = started(&dir);

    assert!(app.windows.windows_offering_restore().is_empty());
    let main = app.windows.main_window();
    accept(&mut app, main);
    assert_eq!(titles(&app, main), ["router", "switch"]);
}
