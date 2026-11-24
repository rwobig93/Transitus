use super::*;
use crate::widgets::remote_display::RemoteDisplay;
use crate::workspace::Content;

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
        let _ = app.update(pill(background));
        assert!(holds_keyboard(&mut app, background), "the pill claims");
        assert!(!holds_keyboard(&mut app, front));

        let _ = app.update(pill(background));
        assert!(!holds_keyboard(&mut app, background), "the pill releases");
    }
}
