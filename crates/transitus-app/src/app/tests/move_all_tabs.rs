//! Move all tabs to window from the tab menu: every tab of the tile lands in the target window
//! in its original order.

use super::*;
use crate::workspace::{Content, Tab};

fn open(app: &mut App, title: &str) -> TabId {
    let content = Content::Placeholder { kind: "x".into() };
    app.windows.open_session(title, None, content).0.tab
}

fn titles(app: &App, window: window::Id) -> Vec<String> {
    app.windows
        .workspace(window)
        .expect("workspace")
        .tabs()
        .map(|tab| Tab::title(tab).to_owned())
        .collect()
}

#[test]
fn move_all_tabs_to_window_moves_the_whole_tile_in_order_and_leaves_the_main_window_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let (first, _second, _third) = (
        open(&mut app, "a"),
        open(&mut app, "b"),
        open(&mut app, "c"),
    );
    let apart = open(&mut app, "apart");
    let _ = app.tab_action(apart, TabAction::MoveToNewWindow);
    let other = app.windows.find_tab(apart).expect("moved");
    assert_ne!(other, main);

    let _ = app.tab_action(first, TabAction::MoveAllToWindow(other));

    assert_eq!(titles(&app, other), ["apart", "Terminal 1", "a", "b", "c"]);
    assert!(titles(&app, main).is_empty());
}
