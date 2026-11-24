use super::*;
use crate::widgets::remote_display::RemoteDisplay;
use crate::workspace::{Action, Content};

fn display_tab(app: &mut App) -> TabId {
    let content = Content::RemoteDisplay(Box::new(RemoteDisplay::blank()));
    app.windows.open_session("desk", None, content).0.tab
}

fn holds_keyboard(app: &mut App, tab: TabId) -> bool {
    let main = app.windows.main_window();
    app.windows
        .workspace_mut(main)
        .and_then(|workspace| workspace.display_mut(tab))
        .is_some_and(|display| display.has_keyboard())
}

fn click_display(app: &mut App, tab: TabId) {
    let main = app.windows.main_window();
    let click = app
        .windows
        .workspace_mut(main)
        .and_then(|workspace| workspace.display_mut(tab))
        .map(|display| display.click_message())
        .expect("display");
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::RemoteDisplay(click),
    )));
}

/// A toolbar control that kept the keyboard (the connect bar or an icon button) across the click.
fn stale_toolbar_focus(app: &mut App) {
    let _ = app.update(Message::ToolbarFocused(true));
    assert!(app.toolbar_has_focus());
}

#[test]
fn a_click_on_a_display_takes_the_keyboard_from_a_stale_toolbar_focus() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let tab = display_tab(&mut app);
    stale_toolbar_focus(&mut app);

    click_display(&mut app, tab);

    assert!(holds_keyboard(&mut app, tab));
    assert!(
        !app.toolbar_has_focus(),
        "the click moved focus off the toolbar"
    );
}

#[test]
fn the_claim_chord_takes_the_keyboard_from_a_stale_toolbar_focus() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let tab = display_tab(&mut app);
    stale_toolbar_focus(&mut app);

    let main = app.windows.main_window();
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::Action(Action::DisplayKeyboard),
    )));

    assert!(holds_keyboard(&mut app, tab));
    assert!(!app.toolbar_has_focus());
}

#[test]
fn a_click_on_a_display_takes_the_keyboard_from_a_focused_connect_bar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let tab = display_tab(&mut app);
    let _ = app.connect_bar.focus::<Message>();
    assert!(app.toolbar_has_focus());

    click_display(&mut app, tab);

    assert!(holds_keyboard(&mut app, tab));
    assert!(!app.toolbar_has_focus());
}

fn press_pill(app: &mut App, message: Message) {
    let _ = app.update(message);
}

#[test]
fn the_capture_pill_of_an_rdp_or_vnc_tab_takes_and_releases_its_keyboard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let background = display_tab(&mut app);
    let front = display_tab(&mut app);
    let pills = [
        |tab| Message::Rdp(rdp_session::Message::Bar(tab, BarAction::ToggleKeyboard)),
        |tab| Message::Vnc(crate::vnc::Message::ToggleKeyboard { tab }),
    ];
    for pill in pills {
        assert!(!holds_keyboard(&mut app, background));
        press_pill(&mut app, pill(background));
        assert!(holds_keyboard(&mut app, background), "the pill claims");
        assert!(!holds_keyboard(&mut app, front));

        press_pill(&mut app, pill(background));
        assert!(!holds_keyboard(&mut app, background), "the pill releases");
    }
}
