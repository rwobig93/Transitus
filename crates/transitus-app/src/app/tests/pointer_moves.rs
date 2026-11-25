use transitus_display::LocalInput;

use super::*;
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::workspace::Content;

/// What `message` makes of display `tab` in the main window, sent to the app.
fn to_display(
    app: &mut App,
    tab: TabId,
    message: impl FnOnce(&RemoteDisplay) -> remote_display::Message,
) {
    let main = app.windows.main_window();
    let message = app
        .windows
        .workspace_mut(main)
        .and_then(|workspace| workspace.display_mut(tab))
        .map(|display| message(display))
        .expect("display");
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::RemoteDisplay(message),
    )));
}

#[test]
fn a_pointer_move_over_a_display_skips_the_catch_up_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let content = Content::RemoteDisplay(Box::new(RemoteDisplay::blank()));
    let tab = app.windows.open_session("desk", None, content).0.tab;
    to_display(&mut app, tab, RemoteDisplay::click_message);

    let before = app.update_timing.catch_ups;
    for x in 1..30 {
        to_display(&mut app, tab, |display| {
            display.input_message(LocalInput::PointerMoved { x, y: 1 })
        });
    }
    assert_eq!(
        app.update_timing.catch_ups, before,
        "the moves only reach the display and its session"
    );

    let _ = app.update(Message::ToolbarFocused(false));
    assert_eq!(
        app.update_timing.catch_ups,
        before + 1,
        "any other message runs them"
    );
}
