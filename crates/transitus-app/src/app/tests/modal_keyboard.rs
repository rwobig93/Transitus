use super::*;

pub(super) fn main_terminal_focused(app: &App) -> bool {
    app.windows
        .main_workspace()
        .and_then(crate::workspace::Workspace::active_tab)
        .and_then(|tab| tab.content().terminal())
        .is_some_and(crate::widgets::terminal::Terminal::is_focused)
}

fn main_tabs(app: &App) -> usize {
    app.windows
        .main_workspace()
        .map_or(0, |workspace| workspace.tabs().count())
}

#[test]
fn a_modal_silences_the_workspace_and_panel_shortcuts_until_it_closes() {
    use crate::workspace::test_support::{close_tab_chord, deliver, key_press};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());
    let main = app.windows.main_window();
    let f6 = key_press(
        iced::keyboard::Key::Named(iced::keyboard::key::Named::F6),
        iced::keyboard::Modifiers::empty(),
        None,
    );
    let heard = |app: &App| {
        let panels = deliver(app.panels_subscription(), main, std::slice::from_ref(&f6));
        let workspace = app.windows.main_workspace().expect("central");
        let shortcuts = deliver(workspace.subscription(), main, &[close_tab_chord()]);
        (panels.len(), shortcuts.len())
    };
    assert!(main_terminal_focused(&app));
    assert_eq!(heard(&app), (1, 1), "F6 and Ctrl+Shift+W are heard");

    open_modal(&mut app);
    assert!(!main_terminal_focused(&app));
    assert!(
        app.windows
            .workspaces()
            .all(|(_, workspace)| !workspace.has_keyboard_focus())
    );
    assert_eq!(heard(&app), (0, 0), "nothing acts behind the dialog");
    let tabs = main_tabs(&app);
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::Action(crate::workspace::Action::CloseTab),
    )));
    assert_eq!(main_tabs(&app), tabs, "a shortcut in flight is dropped");

    close_modal(&mut app);
    assert!(
        main_terminal_focused(&app),
        "closing hands the keyboard back without a click"
    );
    assert_eq!(heard(&app), (1, 1));
}

#[test]
fn a_connection_prompt_takes_the_keyboard_like_the_editors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    assert!(!app.modal_open());

    // What a double click in the tree runs (`route_session_tree`); then any message, here
    // an unrelated one, re-derives the keyboard owner.
    let _ = app.session_tree_action(session_tree::Action::Connect(
        transitus_core::model::SessionId::random(),
    ));
    let _ = app.update(Message::SystemThemeMode(Mode::None));

    assert!(app.sessions.has_prompt(), "a prompt is up");
    assert!(!main_terminal_focused(&app));
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Modal);
}
