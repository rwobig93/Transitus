use super::*;

/// The items of the View menu as its view reports them: label and box state.
pub(super) fn view_menu_items(app: &App) -> Vec<(String, Option<bool>)> {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::context_menu::MenuNode;

    collect::<MenuNode, Message>(app.view_button())
        .into_iter()
        .filter_map(|node| match node {
            MenuNode::Item { label, checked, .. } => Some((label, checked)),
            MenuNode::Menu { .. } => None,
        })
        .collect()
}

/// Picks item `index` of the open View menu with the keyboard and gives the app what the
/// menu published.
pub(super) fn pick_view_item(app: &mut App, index: usize) {
    use iced::keyboard::key::Named;

    use crate::panels::focus_probe::Probe;

    let sent = {
        let mut probe = Probe::new(app.view_button());
        for _ in 0..index {
            assert!(probe.tap(Named::ArrowDown).is_empty());
        }
        probe.tap(Named::Enter)
    };
    for message in sent {
        let _ = app.update(message);
    }
}

fn saved_layout(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(dir.path().join("panel-layout.toml")).expect("the layout file")
}

fn view_item_row(label: &str, shown: bool) -> (String, Option<bool>) {
    (label.to_owned(), Some(shown))
}

#[test]
fn the_view_menu_toggles_each_part_and_saves_the_choice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    let labels = [
        strings::VIEW_MENU_SESSION_LIST,
        strings::VIEW_MENU_DRAWER,
        strings::VIEW_MENU_STATUS_BAR,
        strings::VIEW_MENU_SESSION_HISTORY,
    ];
    let _ = app.update(Message::OpenViewMenu);
    assert!(app.view_menu.is_open());
    assert_eq!(
        view_menu_items(&app),
        labels
            .map(|label| view_item_row(label, true))
            .into_iter()
            .chain([view_item_row(strings::VIEW_MENU_KEYMAPS, false)])
            .collect::<Vec<_>>()
    );

    let parts = [
        (ViewItem::SessionList, "session_list = false"),
        (ViewItem::Drawer, "drawer = false"),
        (ViewItem::StatusBar, "status_bar = false"),
        (ViewItem::SessionHistory, "session_history = false"),
    ];
    for (index, (item, saved)) in parts.into_iter().enumerate() {
        let _ = app.update(Message::OpenViewMenu);
        pick_view_item(&mut app, index);

        assert!(!app.panels.view_prefs().shows(item), "{item:?}");
        assert!(!app.view_menu.is_open(), "{item:?}: the pick closes it");
        let text = saved_layout(&dir);
        assert!(text.contains(saved), "{item:?}: {text}");
    }

    let _ = app.update(Message::OpenViewMenu);
    assert_eq!(
        view_menu_items(&app),
        labels
            .map(|label| view_item_row(label, false))
            .into_iter()
            .chain([view_item_row(strings::VIEW_MENU_KEYMAPS, false)])
            .collect::<Vec<_>>()
    );
    pick_view_item(&mut app, 1);
    assert!(app.panels.view_prefs().shows(ViewItem::Drawer));
    assert!(saved_layout(&dir).contains("drawer = true"));
}

#[test]
fn closing_the_view_menu_gives_focus_back_to_the_view_button() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = app.update(Message::OpenViewMenu);

    let closed = app.update(Message::CloseViewMenu);

    assert!(!app.view_menu.is_open());
    assert_eq!(closed.units(), 1, "only the focus request");
}

#[test]
fn in_session_list_mode_the_view_menu_offers_only_the_status_bar_and_the_history() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    assert_eq!(app.windows.mode(), WindowMode::SessionList);

    let _ = app.update(Message::OpenViewMenu);

    assert_eq!(
        view_menu_items(&app),
        [
            view_item_row(strings::VIEW_MENU_STATUS_BAR, true),
            view_item_row(strings::VIEW_MENU_SESSION_HISTORY, true),
            view_item_row(strings::VIEW_MENU_KEYMAPS, false),
        ],
        "the session list and the drawer are absent, not disabled"
    );
    pick_view_item(&mut app, 0);
    assert!(!app.panels.view_prefs().shows(ViewItem::StatusBar));
    assert!(saved_layout(&dir).contains("status_bar = false"));
}

#[test]
fn the_session_history_and_its_divider_show_in_both_modes_until_the_view_menu_hides_them() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    app.restore_tree_history(dir.path());
    let has_divider = |app: &App| {
        collect::<ControlName, Message>(app.main_view(app.active_theme().terminal_theme()))
            .iter()
            .any(|control| control.name == strings::SESSION_HISTORY_SPLIT_NAME)
    };
    assert!(has_divider(&app));

    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::SessionHistory,
    )));
    assert!(!has_divider(&app), "the tree takes the whole list");
    assert!(saved_layout(&dir).contains("session_history = false"));

    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    assert!(!has_divider(&app));
    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::SessionHistory,
    )));
    assert!(has_divider(&app), "shown in the session list mode too");
}

#[test]
fn a_finished_divider_move_saves_the_history_share_and_the_next_start_uses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.panels.load_persisted(dir.path());
    let moved = |fraction, finished| {
        Message::SessionTree(session_tree::Message::HistoryResized(
            crate::widgets::split::SplitChange { fraction, finished },
        ))
    };

    let _ = app.update(moved(0.5, false));
    assert_eq!(app.panels.history_split(), 0.25, "not while dragging");
    let _ = app.update(moved(0.6, true));
    assert!((app.panels.history_split() - 0.4).abs() < 1e-6);
    assert!(saved_layout(&dir).contains("history_split = "));

    let mut next = app_in(&dir, LockedFields::default());
    next.panels.load_persisted(dir.path());
    next.restore_tree_history(dir.path());
    let tree = next
        .panels
        .host::<SessionTree>(&SessionTree::panel_id())
        .expect("the tree");
    assert!((tree.history_split() - 0.4).abs() < 1e-6);
}

#[test]
fn hiding_a_part_removes_it_from_the_main_window() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let tabs = |app: &App| -> Vec<String> {
        collect::<ControlName, Message>(app.main_view(app.active_theme().terminal_theme()))
            .into_iter()
            .map(|control| control.name)
            .collect()
    };
    let shows_status = |app: &App| status_strips(app, main) > 0;
    let toggle = |app: &mut App, item| {
        let _ = app.update(Message::Panels(panels::Message::ToggleView(item)));
    };
    let sessions = strings::SESSION_HEADER_UNPIN.to_owned();
    let drawer = strings::COMMAND_PANEL_TITLE.to_owned();
    assert!(
        tabs(&app).contains(&sessions) && tabs(&app).contains(&drawer),
        "{:?}",
        tabs(&app)
    );
    assert!(shows_status(&app));

    toggle(&mut app, ViewItem::SessionList);
    assert!(!tabs(&app).contains(&sessions), "no session list");
    assert!(tabs(&app).contains(&drawer));

    toggle(&mut app, ViewItem::Drawer);
    assert!(!tabs(&app).contains(&drawer), "no bottom strip");
    assert!(shows_status(&app));

    toggle(&mut app, ViewItem::StatusBar);
    assert!(!shows_status(&app));
    toggle(&mut app, ViewItem::SessionList);
    assert!(tabs(&app).contains(&sessions), "shown again");
}

/// How far the window frame's border keeps its content from the window edge.
const WINDOW_BORDER: f32 = 2.0;

/// Counts the containers of the status bar's height at the bottom edge of a window of `size`.
struct StatusStrips {
    size: iced::Size,
    found: usize,
}

impl iced::advanced::widget::Operation for StatusStrips {
    fn container(&mut self, _: Option<&iced::advanced::widget::Id>, bounds: iced::Rectangle) {
        if bounds.height == layout::STATUS_BAR_HEIGHT
            && bounds.y + bounds.height >= self.size.height - WINDOW_BORDER
        {
            self.found += 1;
        }
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

/// How many status bar strips `window` draws at its bottom edge.
fn status_strips(app: &App, window: window::Id) -> usize {
    use crate::panels::focus_probe::Probe;

    let mut strips = StatusStrips {
        size: iced::Size::new(900.0, 700.0),
        found: 0,
    };
    Probe::new(app.view(window)).operate(&mut strips);
    strips.found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_window_follows_the_status_bar_choice_and_has_no_view_button() {
    use crate::credential_origin::probe::texts;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let has_view_button = |app: &App, window| {
        collect::<ControlName, Message>(app.view(window))
            .iter()
            .any(|control| control.name == strings::NAV_VIEW)
    };
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let tab = quick_telnet(&mut app, 23);
    let window = app.windows.find_tab(tab).expect("the tab's window");
    assert_ne!(window, main);
    let strips = |app: &App| status_strips(app, window);
    assert!(strips(&app) > 0, "the status bar of the window");
    assert!(!has_view_button(&app, window));
    assert!(has_view_button(&app, main));

    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::StatusBar,
    )));

    assert!(
        !texts(app.view(window))
            .iter()
            .any(|text| text.contains("Telnet")),
        "the status bar is gone; only the warnings pill strip is left"
    );
}

/// The focusable controls of `window` in tab order with their bounds.
#[derive(Default)]
pub(super) struct FocusOrder(Vec<(Option<iced::advanced::widget::Id>, iced::Rectangle)>);

impl iced::advanced::widget::Operation for FocusOrder {
    fn focusable(
        &mut self,
        id: Option<&iced::advanced::widget::Id>,
        bounds: iced::Rectangle,
        _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
    ) {
        self.0.push((id.cloned(), bounds));
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

pub(super) fn focus_order(app: &App, window: window::Id) -> FocusOrder {
    let mut order = FocusOrder::default();
    crate::panels::focus_probe::Probe::new(app.view(window)).operate(&mut order);
    order
}

impl FocusOrder {
    pub(super) fn position(&self, id: &'static str) -> Option<usize> {
        let id = iced::advanced::widget::Id::new(id);
        self.0
            .iter()
            .position(|(found, _)| found.as_ref() == Some(&id))
    }

    pub(super) fn bounds(&self, id: &'static str) -> Option<iced::Rectangle> {
        self.position(id).map(|at| self.0[at].1)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_status_bar_moves_the_pill_to_the_toolbar_before_the_view_button() {
    use crate::credential_origin::probe::texts;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let pill = strings::session_warnings_pill(1);
    let count = |app: &App| {
        texts(app.view(main))
            .iter()
            .filter(|text| **text == pill)
            .count()
    };
    let focus = |app: &App| focus_order(app, main);
    assert_eq!(count(&app), 0, "no session tab, no pill");

    let tab = quick_telnet(&mut app, 23);
    assert_eq!(count(&app), 1);
    assert!(status_strips(&app, main) > 0);
    let shown = focus(&app);
    let at = shown.bounds(status_bar::WARNINGS_PILL).expect("the pill");
    assert!(at.y > 400.0, "the pill is in the status bar: {at:?}");

    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::StatusBar,
    )));

    assert_eq!(status_strips(&app, main), 0, "the status strip is gone");
    assert_eq!(count(&app), 1, "never both");
    let hidden = focus(&app);
    let at = hidden.bounds(status_bar::WARNINGS_PILL).expect("the pill");
    assert!(
        at.y < layout::TOOLBAR_HEIGHT + 2.0,
        "the toolbar holds it: {at:?}"
    );
    assert!(
        hidden.position(status_bar::WARNINGS_PILL) < hidden.position(layout::VIEW_BUTTON),
        "before the View button in the tab order"
    );
    assert!(hidden.position(layout::VIEW_BUTTON).is_some());

    let mut narrow = FocusOrder::default();
    crate::panels::focus_probe::Probe::sized(app.view(main), iced::Size::new(700.0, 500.0))
        .operate(&mut narrow);
    for id in [status_bar::WARNINGS_PILL, layout::VIEW_BUTTON] {
        let at = narrow.bounds(id).expect(id);
        assert!(
            at.x >= 0.0 && at.x + at.width <= 700.0,
            "{id} stays inside at 700: {at:?}"
        );
    }

    let _ = app.update(Message::OpenSessionWarnings(tab));
    assert_eq!(
        warnings_windows(&app).len(),
        1,
        "the toolbar pill opens the window"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_status_bar_without_warnings_shows_no_pill_in_the_toolbar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let (_plain, _received) = main_terminal(&mut app);
    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::StatusBar,
    )));

    assert!(
        focus_order(&app, main)
            .position(status_bar::WARNINGS_PILL)
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_window_without_its_status_bar_keeps_a_pill_strip_while_its_tab_has_warnings() {
    use crate::credential_origin::probe::texts;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let tab = quick_telnet(&mut app, 23);
    let window = app.windows.find_tab(tab).expect("the tab's window");
    assert_ne!(window, main);
    let pill = strings::session_warnings_pill(1);

    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::StatusBar,
    )));

    assert!(status_strips(&app, window) > 0, "the pill strip");
    let shown = texts(app.view(window));
    assert!(shown.contains(&pill), "{shown:?}");
    assert!(
        !shown.iter().any(|text| text.contains("Telnet")),
        "no status bar content, only the pill: {shown:?}"
    );
    let order = focus_order(&app, window);
    let at = order.bounds(status_bar::WARNINGS_PILL).expect("the pill");
    assert!(
        at.x + at.width > 800.0,
        "at the right edge of the strip: {at:?}"
    );
    let _ = app.update(Message::OpenSessionWarnings(tab));
    assert_eq!(
        warnings_windows(&app).len(),
        1,
        "the strip pill opens the window"
    );

    let plain = {
        let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
            "alice@files:22",
            "SFTP",
            std::sync::Arc::new(crate::file_browser::OsFs),
            None,
        )));
        app.windows.open_session("files", None, files).0
    };
    assert_eq!(
        status_strips(&app, plain.window),
        0,
        "no warnings, no strip: the tabs have the full height"
    );

    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::StatusBar,
    )));
    assert!(
        texts(app.view(window)).contains(&pill),
        "with the status bar shown the pill is in it"
    );
}

#[test]
fn the_view_chord_opens_the_menu_from_the_main_window_only_and_not_over_a_modal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();

    let _ = app.update(Message::Chrome(Some(window::Id::unique()), Chord::View));
    assert!(!app.view_menu.is_open(), "another window has no toolbar");

    open_modal(&mut app);
    let _ = app.update(Message::Chrome(Some(main), Chord::View));
    assert!(!app.view_menu.is_open(), "a dialog covers the chord");
    close_modal(&mut app);

    let _ = app.update(Message::Chrome(Some(main), Chord::View));
    assert!(app.view_menu.is_open());
}

#[test]
fn a_menu_opened_by_the_chord_hands_the_keyboard_to_the_workspace_when_it_closes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let _ = app.update(Message::Panels(panels::Message::FocusNext));
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);

    let _ = app.update(Message::Chrome(Some(main), Chord::View));
    let _ = app.update(Message::CloseViewMenu);

    assert!(!app.view_menu.is_open());
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    assert!(main_terminal_focused(&app));
}

#[test]
fn a_menu_opened_by_the_button_leaves_the_keyboard_with_the_panel_when_it_closes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let _ = app.update(Message::Chrome(Some(main), Chord::View));
    let _ = app.update(Message::CloseViewMenu);
    let _ = app.update(Message::Panels(panels::Message::FocusNext));
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);

    let _ = app.update(Message::OpenViewMenu);
    let closed = app.update(Message::CloseViewMenu);

    assert_eq!(closed.units(), 1, "only the focus request for the button");
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Panel);
}

#[test]
fn the_connect_confirmation_setting_reaches_the_session_tree_at_start_and_on_a_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = |above: u32| {
        transitus_core::settings::open_store(dir.path())
            .expect("open store")
            .update::<(), transitus_core::settings::SettingsError, _>(|current| {
                let mut user = current
                    .map(transitus_core::storage::Loaded::into_value)
                    .unwrap_or_default();
                user.connect_confirm_above = above;
                Ok((user, ()))
            })
            .expect("save the setting");
    };
    let limit = |app: &App| {
        app.panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .expect("the session tree")
            .confirm_connect_above()
    };
    store(9);
    let mut app = app_in(&dir, LockedFields::default());
    assert_eq!(limit(&app), 9, "the stored value at start");

    // Any settings message reads the resolved settings again, a policy value included.
    store(2);
    let _ = app.update(Message::Settings(
        settings_screen::Message::TooltipDelaySubmitted,
    ));

    assert_eq!(limit(&app), 2);
}
