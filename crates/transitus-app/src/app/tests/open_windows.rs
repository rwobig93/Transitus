use super::dialogs_in_one_window::session_windows;
use super::tab_context_menu::app_with_links;
use super::*;

pub(super) fn pick_mode(app: &mut App, mode: WindowMode) {
    let _ = app.update(Message::Settings(
        settings_screen::Message::WindowModeSelected(mode),
    ));
}

#[test]
fn the_window_mode_switches_through_the_settings_route_with_confirmation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    assert_eq!(app.windows.mode(), WindowMode::Central);

    pick_mode(&mut app, WindowMode::SessionList);
    assert_eq!(app.windows.pending_switch(), Some(WindowMode::SessionList));
    assert!(app.modal_open(), "the question is a blocking popup");
    let _ = app.update(Message::OpenSettings);
    drop(app.view(app.windows.main_window()));

    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    assert!(!app.modal_open());
    assert_eq!(app.windows.mode(), WindowMode::SessionList);
    assert_eq!(
        app.settings.effective().window_mode,
        WindowMode::SessionList
    );
    for window in app.windows.registry().ids().collect::<Vec<_>>() {
        drop(app.view(window));
    }
    drop(app.subscription());

    pick_mode(&mut app, WindowMode::Central);
    assert_eq!(
        app.windows.mode(),
        WindowMode::Central,
        "nothing to confirm"
    );
    assert_eq!(
        app.windows.registry().len(),
        2,
        "the main window and the open settings window"
    );
}

#[test]
fn a_locked_window_mode_cannot_be_switched_through_the_message_route() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(
        &dir,
        LockedFields {
            window_mode: true,
            ..LockedFields::default()
        },
    );

    pick_mode(&mut app, WindowMode::SessionList);

    assert_eq!(app.windows.pending_switch(), None);
    assert_eq!(app.windows.mode(), WindowMode::Central);
}

#[test]
fn a_focused_panel_keeps_keys_from_the_terminal_until_the_workspace_is_clicked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let keyboard = |app: &App| {
        app.windows
            .main_workspace()
            .map(crate::workspace::Workspace::has_keyboard_focus)
    };
    assert_eq!(keyboard(&app), Some(true));

    let _ = app.update(Message::Panels(panels::Message::FocusNext));
    assert!(app.panels.dock().focus().is_some(), "F6 focused the tree");
    assert_eq!(keyboard(&app), Some(false));

    let pane = app
        .windows
        .main_workspace()
        .expect("central")
        .focused_pane();
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        crate::workspace::Message::Focus(pane),
    )));
    assert!(app.panels.dock().focus().is_none());
    assert_eq!(keyboard(&app), Some(true));
}

/// What the main terminal wrote to its session.
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl Written {
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().expect("recorder").clone()
    }
}

impl crate::widgets::terminal::InputSink for Written {
    fn send(&mut self, bytes: &[u8]) {
        self.0.lock().expect("recorder").extend_from_slice(bytes);
    }
}

/// Finds the bounds of one focusable widget.
struct FindField {
    id: iced::advanced::widget::Id,
    found: Option<iced::Rectangle>,
}

impl iced::advanced::widget::Operation for FindField {
    fn focusable(
        &mut self,
        id: Option<&iced::advanced::widget::Id>,
        bounds: iced::Rectangle,
        _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
    ) {
        if id == Some(&self.id) {
            self.found = Some(bounds);
        }
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

/// The main window of an app whose terminal records its output, driven through its real
/// view: pointer and key events go in, what the view published goes back into the app.
struct Typing {
    app: App,
    cache: iced_runtime::user_interface::Cache,
    written: Written,
    _dir: tempfile::TempDir,
}

impl Typing {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_in(&dir, LockedFields::default());
        let written = Written::default();
        let main = app.windows.main_window();
        let workspace = app.windows.workspace_mut(main).expect("main workspace");
        let tab = workspace.active_tab().map(workspace::Tab::id).expect("tab");
        workspace
            .terminal_mut(tab)
            .expect("terminal")
            .set_input_sink(Box::new(written.clone()));
        Self {
            app,
            cache: iced_runtime::user_interface::Cache::default(),
            written,
            _dir: dir,
        }
    }

    fn send(&mut self, events: &[iced::Event], at: iced::Point) -> Vec<String> {
        let main = self.app.windows.main_window();
        let cache = std::mem::take(&mut self.cache);
        let mut probe = crate::panels::focus_probe::Probe::with_cache(self.app.view(main), cache);
        let messages = probe.send_at(events, at);
        self.cache = probe.into_cache();
        let shown = messages.iter().map(|m| format!("{m:?}")).collect();
        for message in messages {
            let _ = self.app.update(message);
        }
        shown
    }

    /// The middle of the focusable widget `id` in the main window.
    fn centre_of(&self, id: &'static str) -> iced::Point {
        let main = self.app.windows.main_window();
        let mut find = FindField {
            id: iced::advanced::widget::Id::new(id),
            found: None,
        };
        crate::panels::focus_probe::Probe::new(self.app.view(main)).operate(&mut find);
        find.found.expect("the field is on screen").center()
    }

    fn click(&mut self, at: iced::Point) -> Vec<String> {
        let button = iced::mouse::Button::Left;
        self.send(
            &[
                iced::Event::Mouse(iced::mouse::Event::CursorMoved { position: at }),
                iced::Event::Mouse(iced::mouse::Event::ButtonPressed(button)),
                iced::Event::Mouse(iced::mouse::Event::ButtonReleased(button)),
            ],
            at,
        )
    }

    fn type_a(&mut self, at: iced::Point) -> Vec<String> {
        let key = iced::keyboard::Key::Character("a".into());
        let typed = crate::workspace::test_support::key_press(
            key,
            iced::keyboard::Modifiers::empty(),
            Some("a"),
        );
        self.send(&[typed], at)
    }

    fn terminal_has_keys(&self) -> bool {
        self.app
            .windows
            .main_workspace()
            .is_some_and(crate::workspace::Workspace::has_keyboard_focus)
    }
}

#[test]
fn typing_in_a_strip_field_or_the_drawer_editor_never_reaches_the_session() {
    use crate::automation::panel::ScriptsPanel;
    use crate::panels::command_panel::CommandPanel;

    let cases = [
        (
            CommandPanel::panel_id(),
            "command-panel-input",
            true,
            "Edit(",
        ),
        (
            CommandPanel::panel_id(),
            "command-panel-bar-input",
            false,
            "InputChanged",
        ),
        (
            ScriptsPanel::panel_id(),
            "scripts-bar-filter",
            false,
            "FilterChanged",
        ),
    ];
    for (panel, field, drawer, edit) in cases {
        let mut ui = Typing::new();
        if drawer {
            let _ = ui.app.panels.open_drawer(&panel);
        } else {
            let _ = ui.app.update(Message::Panels(panels::Message::TabActivated(
                panel.clone(),
            )));
        }
        assert!(
            ui.terminal_has_keys(),
            "{field}: the terminal starts with the keys"
        );
        let field_at = ui.centre_of(field);

        ui.click(field_at);
        assert!(ui.app.panels.holds_keyboard(), "{field}");
        assert!(
            !ui.terminal_has_keys(),
            "{field}: clicking the field takes the keys"
        );
        assert_eq!(
            ui.app.panels.dock().drawer().is_some(),
            drawer,
            "{field}: clicking never opens or closes the drawer"
        );

        let published = ui.type_a(field_at);
        assert!(
            published.iter().any(|m| m.contains(edit)),
            "{field}: the field takes the key: {published:?}"
        );
        assert_eq!(
            ui.written.bytes(),
            b"",
            "{field}: nothing reached the session"
        );

        let terminal_at = iced::Point::new(450.0, 300.0);
        ui.click(terminal_at);
        assert!(
            !ui.app.panels.holds_keyboard(),
            "{field}: the terminal click wins"
        );
        assert!(ui.terminal_has_keys(), "{field}");
        let published = ui.type_a(terminal_at);
        assert_eq!(
            ui.written.bytes(),
            b"a",
            "{field}: the session has the keys back"
        );
        assert!(
            !published
                .iter()
                .any(|m| m.contains("Automation") || m.contains("CommandPanel")),
            "{field}: the field no longer takes keys: {published:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resetting_the_window_mode_switches_like_choosing_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    session_windows(&mut app, ["alpha", "bravo"]);
    assert_eq!(app.windows.mode(), WindowMode::SessionList);

    let _ = app.update(Message::Settings(settings_screen::Message::ResetRow(
        settings_screen::RowId::WindowMode,
    )));

    assert_eq!(app.windows.mode(), WindowMode::Central);
    assert_eq!(
        app.settings.effective().window_mode,
        WindowMode::Central,
        "saved"
    );
}
