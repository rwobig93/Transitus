//! The context menu of a tab: Disconnect, Reconnect, Send action (a submenu of key chords for an
//! RDP or VNC desktop), Properties, Close and the bulk closes.
//!
//! A right press on any tab (not only the active one) or the Menu key or Shift+F10 on a tab
//! that has keyboard focus opens it. [`TabMenu`] holds the one open menu and what its items
//! allow; the host sets the latter with [`Workspace::set_open_tab_menu`] after every update,
//! because it alone knows whether a tab's session is connected or saved. Close and the bulk
//! closes (to the right, to the left, the other tabs of the tile) are handled by the workspace,
//! which also knows whether they have a tab to close; the other actions are reported as
//! [`Event::TabAction`] for the host.
//!
//! [`Workspace::set_open_tab_menu`]: super::Workspace::set_open_tab_menu
//! [`Event::TabAction`]: super::Event::TabAction

use iced::advanced::widget::Id;
use iced::window;
use iced::{Point, Task};

use super::Message;
use super::content::TabId;
use crate::strings;
use crate::widgets::context_menu::{ContextMenuState, MenuEntry, MenuItem, Submenu};
use transitus_display::KeyCombo;

/// What the tab menu can do to a tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabAction {
    Disconnect,
    Reconnect,
    /// Opens the one-time connect dialog for the saved session of the tab.
    OneTimeConnect,
    Properties,
    /// Saves the tab's ad-hoc session as a saved one, through the session editor.
    ConvertToSaved,
    /// Moves the tab into a window of its own.
    MoveToNewWindow,
    /// Moves the tab into another open window (the Move to window submenu).
    MoveToWindow(window::Id),
    /// Moves every tab of the tab's tile into another open window, keeping their order.
    MoveAllToWindow(window::Id),
    Close,
    CloseRight,
    CloseLeft,
    CloseOthers,
    /// Sends a key chord to the remote desktop of an RDP or VNC tab (the Send action submenu).
    Send(KeyCombo),
}

impl TabAction {
    /// The actions in the order the menu lists them; Send action follows Reconnect as a submenu.
    pub const ALL: [Self; 10] = [
        Self::Disconnect,
        Self::Reconnect,
        Self::OneTimeConnect,
        Self::Properties,
        Self::ConvertToSaved,
        Self::MoveToNewWindow,
        Self::Close,
        Self::CloseRight,
        Self::CloseLeft,
        Self::CloseOthers,
    ];

    /// The actions that close several tabs of the tile.
    pub const BULK_CLOSE: [Self; 3] = [Self::CloseRight, Self::CloseLeft, Self::CloseOthers];

    /// The tabs this action closes when run on `tab`, given the tabs of its tile left to right.
    /// Empty for the other actions, for a tab that is not in `order`, and when no tab qualifies.
    pub fn bulk_close(self, order: &[TabId], tab: TabId) -> Vec<TabId> {
        let Some(at) = order.iter().position(|id| *id == tab) else {
            return Vec::new();
        };
        match self {
            Self::CloseRight => order[at + 1..].to_vec(),
            Self::CloseLeft => order[..at].to_vec(),
            Self::CloseOthers => order.iter().copied().filter(|id| *id != tab).collect(),
            Self::Disconnect
            | Self::Reconnect
            | Self::OneTimeConnect
            | Self::Properties
            | Self::ConvertToSaved
            | Self::MoveToNewWindow
            | Self::MoveToWindow(_)
            | Self::MoveAllToWindow(_)
            | Self::Close
            | Self::Send(_) => Vec::new(),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Disconnect => strings::TAB_MENU_DISCONNECT,
            Self::Reconnect => strings::TAB_MENU_RECONNECT,
            Self::OneTimeConnect => strings::ONE_TIME_CONNECT_LABEL,
            Self::Properties => strings::TAB_MENU_PROPERTIES,
            Self::ConvertToSaved => strings::TAB_MENU_CONVERT_TO_SAVED,
            Self::MoveToNewWindow => strings::TAB_MENU_MOVE_TO_NEW_WINDOW,
            Self::MoveToWindow(_) => strings::TAB_MENU_MOVE_TO_WINDOW,
            Self::MoveAllToWindow(_) => strings::TAB_MENU_MOVE_ALL_TO_WINDOW,
            Self::Close => strings::TAB_MENU_CLOSE,
            Self::CloseRight => strings::TAB_MENU_CLOSE_RIGHT,
            Self::CloseLeft => strings::TAB_MENU_CLOSE_LEFT,
            Self::CloseOthers => strings::TAB_MENU_CLOSE_OTHERS,
            Self::Send(combo) => strings::key_combo_label(combo),
        }
    }

    /// Why the action can be unavailable, where the label alone does not say.
    fn disabled_reason(self) -> Option<&'static str> {
        match self {
            Self::OneTimeConnect => Some(strings::TAB_MENU_ONE_TIME_UNSAVED),
            Self::Properties => Some(strings::TAB_MENU_PROPERTIES_QUICK),
            Self::MoveToNewWindow => Some(strings::TAB_MENU_MOVE_ONLY_TAB),
            Self::MoveToWindow(_) | Self::MoveAllToWindow(_) => {
                Some(strings::TAB_MENU_MOVE_NO_WINDOW)
            }
            Self::Disconnect
            | Self::Reconnect
            | Self::ConvertToSaved
            | Self::Close
            | Self::CloseRight
            | Self::CloseLeft
            | Self::CloseOthers
            | Self::Send(_) => None,
        }
    }

    /// Whether the menu leaves the row out, instead of showing it disabled, while the action is
    /// not on.
    fn hidden_when_off(self) -> bool {
        self == Self::ConvertToSaved
    }
}

/// Which actions the menu of one tab offers. Close is on unless turned off; the bulk closes are
/// off until the workspace, which knows the tile, allows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TabMenuState {
    disconnect: bool,
    reconnect: bool,
    one_time_connect: bool,
    properties: bool,
    convert_to_saved: bool,
    move_to_new_window: bool,
    /// Every window of Move to window and Move all tabs to window together.
    move_to_window: bool,
    close: bool,
    close_right: bool,
    close_left: bool,
    close_others: bool,
    /// Every chord of Send action together.
    send_keys: bool,
}

impl Default for TabMenuState {
    /// Only Close: what a tab with no session offers.
    fn default() -> Self {
        Self {
            disconnect: false,
            reconnect: false,
            one_time_connect: false,
            properties: false,
            convert_to_saved: false,
            move_to_new_window: false,
            move_to_window: false,
            close: true,
            close_right: false,
            close_left: false,
            close_others: false,
            send_keys: false,
        }
    }
}

impl TabMenuState {
    /// This state with `action` allowed or not.
    #[must_use]
    pub fn allowing(mut self, action: TabAction, allowed: bool) -> Self {
        match action {
            TabAction::Disconnect => self.disconnect = allowed,
            TabAction::Reconnect => self.reconnect = allowed,
            TabAction::OneTimeConnect => self.one_time_connect = allowed,
            TabAction::Properties => self.properties = allowed,
            TabAction::ConvertToSaved => self.convert_to_saved = allowed,
            TabAction::MoveToNewWindow => self.move_to_new_window = allowed,
            TabAction::MoveToWindow(_) | TabAction::MoveAllToWindow(_) => {
                self.move_to_window = allowed;
            }
            TabAction::Close => self.close = allowed,
            TabAction::CloseRight => self.close_right = allowed,
            TabAction::CloseLeft => self.close_left = allowed,
            TabAction::CloseOthers => self.close_others = allowed,
            TabAction::Send(_) => self.send_keys = allowed,
        }
        self
    }

    pub fn enabled(self, action: TabAction) -> bool {
        match action {
            TabAction::Disconnect => self.disconnect,
            TabAction::Reconnect => self.reconnect,
            TabAction::OneTimeConnect => self.one_time_connect,
            TabAction::Properties => self.properties,
            TabAction::ConvertToSaved => self.convert_to_saved,
            TabAction::MoveToNewWindow => self.move_to_new_window,
            TabAction::MoveToWindow(_) | TabAction::MoveAllToWindow(_) => self.move_to_window,
            TabAction::Close => self.close,
            TabAction::CloseRight => self.close_right,
            TabAction::CloseLeft => self.close_left,
            TabAction::CloseOthers => self.close_others,
            TabAction::Send(_) => self.send_keys,
        }
    }
}

/// A menu that is open, and the tab it belongs to.
#[derive(Debug)]
struct Open {
    tab: TabId,
    state: ContextMenuState,
    allowed: TabMenuState,
    /// The windows the tab can move to, for the Move to window submenu.
    move_targets: Vec<(window::Id, String)>,
    /// Opened from the keyboard, so the tab's key region gets focus back when it closes.
    keyboard: bool,
}

/// The tab menu of a workspace: the one open menu.
#[derive(Debug)]
pub struct TabMenu {
    open: Option<Open>,
    /// The state of every menu that is not open.
    closed: ContextMenuState,
}

impl Default for TabMenu {
    fn default() -> Self {
        Self {
            open: None,
            closed: ContextMenuState::new(Id::new("workspace-tab-menu-closed")),
        }
    }
}

impl TabMenu {
    /// The widget id of the focusable region of `tab`, which gets focus back when a menu opened
    /// from the keyboard closes.
    pub fn key_id(tab: TabId) -> Id {
        Id::from(format!("workspace-tab-key-{}", tab.get()))
    }

    /// The tab whose menu is open.
    pub fn tab(&self) -> Option<TabId> {
        self.open.as_ref().map(|open| open.tab)
    }

    /// Sets what the open menu's items allow; the closed menus have no items to set.
    pub fn set_allowed(&mut self, allowed: TabMenuState) {
        if let Some(open) = &mut self.open {
            open.allowed = allowed;
        }
    }

    /// Sets the windows the open menu can move its tab to, in the order listed.
    pub fn set_move_targets(&mut self, targets: Vec<(window::Id, String)>) {
        if let Some(open) = &mut self.open {
            open.move_targets = targets;
        }
    }

    /// Opens the menu of `tab` at `at`, relative to the tab. Until the host says otherwise only
    /// Close is on.
    pub fn open_at(&mut self, tab: TabId, at: Point) {
        let mut state = ContextMenuState::new(Self::key_id(tab));
        state.open_at(at);
        self.open = Some(Open {
            tab,
            state,
            allowed: TabMenuState::default(),
            move_targets: Vec::new(),
            keyboard: false,
        });
    }

    /// Opens the menu of `tab` below the tab, as the keyboard does.
    pub fn open_on_content(&mut self, tab: TabId) {
        let mut state = ContextMenuState::new(Self::key_id(tab));
        state.open_on_content();
        self.open = Some(Open {
            tab,
            state,
            allowed: TabMenuState::default(),
            move_targets: Vec::new(),
            keyboard: true,
        });
    }

    /// Drops the open menu without a focus change, because its tab is gone.
    pub fn forget(&mut self) {
        self.open = None;
    }

    /// Closes the menu. After a menu opened from the keyboard the task gives focus back to the
    /// tab; after one opened by a click nothing takes focus, so the terminal keeps the keyboard.
    pub fn close(&mut self) -> Task<Message> {
        match self.open.take() {
            Some(Open {
                mut state,
                keyboard: true,
                ..
            }) => state.close(),
            _ => Task::none(),
        }
    }

    /// The state to draw `tab`'s menu with: the open one, or a closed one.
    pub fn state_for(&self, tab: TabId) -> &ContextMenuState {
        match &self.open {
            Some(open) if open.tab == tab => &open.state,
            _ => &self.closed,
        }
    }

    /// The items of `tab`'s menu; none unless it is open.
    pub fn entries(&self, tab: TabId) -> Vec<MenuEntry<Message>> {
        let Some(open) = self.open.as_ref().filter(|open| open.tab == tab) else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        for action in TabAction::ALL {
            if action.hidden_when_off() && !open.allowed.enabled(action) {
                continue;
            }
            if action == TabAction::BULK_CLOSE[0] {
                entries.push(MenuEntry::Separator);
            }
            let item = MenuItem::new(action.label(), Message::TabAction(tab, action));
            entries.push(
                match (open.allowed.enabled(action), action.disabled_reason()) {
                    (true, _) => item.into(),
                    (false, Some(reason)) => item.enabled(false).disabled_reason(reason).into(),
                    (false, None) => item.enabled(false).into(),
                },
            );
            if action == TabAction::Reconnect {
                entries.push(Self::send_menu(tab, open.allowed));
            }
            if action == TabAction::MoveToNewWindow {
                entries.push(Self::move_menu(
                    tab,
                    open,
                    strings::TAB_MENU_MOVE_TO_WINDOW,
                    TabAction::MoveToWindow,
                ));
                entries.push(Self::move_menu(
                    tab,
                    open,
                    strings::TAB_MENU_MOVE_ALL_TO_WINDOW,
                    TabAction::MoveAllToWindow,
                ));
            }
        }
        entries
    }

    /// A row labelled `label` and its submenu of windows, on while another window is open; each
    /// window runs the action `action` makes for it.
    fn move_menu(
        tab: TabId,
        open: &Open,
        label: &'static str,
        action: fn(window::Id) -> TabAction,
    ) -> MenuEntry<Message> {
        let windows = open
            .move_targets
            .iter()
            .map(|(id, title)| {
                MenuItem::new(title.clone(), Message::TabAction(tab, action(*id))).into()
            })
            .collect();
        let menu = Submenu::new(label, windows);
        if open.allowed.move_to_window {
            menu.into()
        } else {
            menu.enabled(false)
                .disabled_reason(strings::TAB_MENU_MOVE_NO_WINDOW)
                .into()
        }
    }

    /// The Send action row and its submenu of key chords, on for a connected RDP or VNC tab.
    fn send_menu(tab: TabId, allowed: TabMenuState) -> MenuEntry<Message> {
        let chords = KeyCombo::ALL
            .into_iter()
            .map(|combo| {
                let action = TabAction::Send(combo);
                MenuItem::new(action.label(), Message::TabAction(tab, action)).into()
            })
            .collect();
        let menu = Submenu::new(strings::TAB_MENU_SEND, chords);
        if allowed.enabled(TabAction::Send(KeyCombo::CtrlAltDel)) {
            menu.into()
        } else {
            menu.enabled(false)
                .disabled_reason(strings::TAB_MENU_SEND_UNAVAILABLE)
                .into()
        }
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use iced::widget::{space, text};

    use super::*;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::context_menu::{MenuNode, context_menu};
    use crate::widgets::key_button::test_support::{Ui, build, key_event, send};

    fn tab(n: u64) -> TabId {
        TabId::test(n)
    }

    /// The items of the menu of `tab` as its view reports them.
    fn shown(menu: &TabMenu, tab: TabId) -> Vec<MenuNode> {
        let view = context_menu(text("tab"), menu.entries(tab), menu.state_for(tab));
        collect::<MenuNode, Message>(view.into())
            .into_iter()
            .filter(|node| matches!(node, MenuNode::Item { .. }))
            .collect()
    }

    fn item(label: &str, enabled: bool, reason: Option<&str>) -> MenuNode {
        MenuNode::Item {
            label: label.to_owned(),
            enabled,
            reason: reason.map(str::to_owned),
            checked: None,
        }
    }

    #[test]
    fn a_state_offers_only_close_until_actions_are_allowed() {
        let state = TabMenuState::default();
        for action in TabAction::ALL {
            assert_eq!(
                state.enabled(action),
                action == TabAction::Close,
                "{action:?}"
            );
        }

        let state = state
            .allowing(TabAction::Reconnect, true)
            .allowing(TabAction::Close, false);

        assert!(state.enabled(TabAction::Reconnect));
        assert!(!state.enabled(TabAction::Disconnect));
        assert!(!state.enabled(TabAction::Close));
    }

    #[test]
    fn one_time_connect_follows_reconnect_and_is_off_with_a_reason_until_allowed() {
        let mut menu = TabMenu::default();
        menu.open_at(tab(1), Point::ORIGIN);
        assert!(!TabMenuState::default().enabled(TabAction::OneTimeConnect));
        let off = item(
            strings::ONE_TIME_CONNECT_LABEL,
            false,
            Some(strings::TAB_MENU_ONE_TIME_UNSAVED),
        );
        assert!(shown(&menu, tab(1)).contains(&off));

        menu.set_allowed(TabMenuState::default().allowing(TabAction::OneTimeConnect, true));

        let rows = shown(&menu, tab(1));
        assert!(rows.contains(&item(strings::ONE_TIME_CONNECT_LABEL, true, None)));
        assert!(!rows.contains(&off));
    }

    #[test]
    fn only_the_open_tab_has_items_and_they_follow_what_is_allowed() {
        let mut menu = TabMenu::default();
        assert!(shown(&menu, tab(1)).is_empty(), "closed");

        menu.open_at(tab(1), Point::ORIGIN);
        menu.set_allowed(TabMenuState::default().allowing(TabAction::Disconnect, true));

        assert!(shown(&menu, tab(2)).is_empty(), "another tab's menu");
        assert_eq!(
            shown(&menu, tab(1)),
            [
                item(strings::TAB_MENU_DISCONNECT, true, None),
                item(strings::TAB_MENU_RECONNECT, false, None),
                item(
                    strings::TAB_MENU_SEND,
                    false,
                    Some(strings::TAB_MENU_SEND_UNAVAILABLE)
                ),
                item(
                    strings::ONE_TIME_CONNECT_LABEL,
                    false,
                    Some(strings::TAB_MENU_ONE_TIME_UNSAVED)
                ),
                item(
                    strings::TAB_MENU_PROPERTIES,
                    false,
                    Some(strings::TAB_MENU_PROPERTIES_QUICK)
                ),
                item(
                    strings::TAB_MENU_MOVE_TO_NEW_WINDOW,
                    false,
                    Some(strings::TAB_MENU_MOVE_ONLY_TAB)
                ),
                item(
                    strings::TAB_MENU_MOVE_TO_WINDOW,
                    false,
                    Some(strings::TAB_MENU_MOVE_NO_WINDOW)
                ),
                item(
                    strings::TAB_MENU_MOVE_ALL_TO_WINDOW,
                    false,
                    Some(strings::TAB_MENU_MOVE_NO_WINDOW)
                ),
                item(strings::TAB_MENU_CLOSE, true, None),
                item(strings::TAB_MENU_CLOSE_RIGHT, false, None),
                item(strings::TAB_MENU_CLOSE_LEFT, false, None),
                item(strings::TAB_MENU_CLOSE_OTHERS, false, None),
            ]
        );
    }

    #[test]
    fn move_to_new_window_follows_properties_and_its_state_decides_whether_it_is_on() {
        let mut menu = TabMenu::default();
        menu.open_at(tab(1), Point::ORIGIN);
        menu.set_allowed(TabMenuState::default().allowing(TabAction::MoveToNewWindow, true));

        let rows = shown(&menu, tab(1));

        let at = rows
            .iter()
            .position(|row| {
                *row == item(
                    strings::TAB_MENU_PROPERTIES,
                    false,
                    Some(strings::TAB_MENU_PROPERTIES_QUICK),
                )
            })
            .expect("Properties");
        assert_eq!(
            rows[at + 1],
            item(strings::TAB_MENU_MOVE_TO_NEW_WINDOW, true, None)
        );
        assert_eq!(rows[at + 4], item(strings::TAB_MENU_CLOSE, true, None));
        assert!(!TabMenuState::default().enabled(TabAction::MoveToNewWindow));
    }

    #[test]
    fn move_to_window_lists_the_targets_and_is_off_with_a_reason_when_there_are_none() {
        let (first, second) = (window::Id::unique(), window::Id::unique());
        let mut menu = TabMenu::default();
        menu.open_on_content(tab(1));
        menu.set_allowed(
            TabMenuState::default()
                .allowing(TabAction::MoveToWindow(first), true)
                .allowing(TabAction::Close, false),
        );
        menu.set_move_targets(vec![(first, "One".to_owned()), (second, "Two".to_owned())]);

        let shown = submenu_nodes(&menu, tab(1), 6);
        assert!(shown.contains(&item(strings::TAB_MENU_MOVE_TO_WINDOW, true, None)));
        let state = menu.state_for(tab(1)).clone();
        let mut ui = build(
            context_menu(
                space().width(80.0).height(20.0),
                menu.entries(tab(1)),
                &state,
            )
            .on_close(Message::TabMenuClose)
            .into(),
        );
        assert!(
            press(&mut ui, Named::ArrowRight).is_empty(),
            "opens Move to window"
        );
        assert!(press(&mut ui, Named::ArrowDown).is_empty());
        assert_eq!(
            press(&mut ui, Named::Enter),
            [
                Message::TabAction(tab(1), TabAction::MoveToWindow(second)),
                Message::TabMenuClose
            ]
            .map(|message| format!("{message:?}")),
            "the second window is the second row"
        );

        menu.set_allowed(TabMenuState::default());
        menu.set_move_targets(Vec::new());
        let shown = submenu_nodes(&menu, tab(1), 6);
        assert!(shown.contains(&item(
            strings::TAB_MENU_MOVE_TO_WINDOW,
            false,
            Some(strings::TAB_MENU_MOVE_NO_WINDOW)
        )));
    }

    /// The nodes of the entry at `index` of `tab`'s menu, which must be a submenu.
    fn submenu_nodes(menu: &TabMenu, tab: TabId, index: usize) -> Vec<MenuNode> {
        let entries = menu.entries(tab);
        let Some(MenuEntry::Submenu(submenu)) = entries.get(index) else {
            panic!("no submenu at {index}: {entries:?}");
        };
        collect::<MenuNode, Message>(
            context_menu(
                text("tab"),
                vec![submenu.clone().into()],
                menu.state_for(tab),
            )
            .into(),
        )
    }

    #[test]
    fn the_bulk_closes_follow_close_behind_a_separator() {
        let mut menu = TabMenu::default();
        menu.open_at(tab(1), Point::ORIGIN);

        let rows: Vec<bool> = menu
            .entries(tab(1))
            .iter()
            .map(|entry| matches!(entry, MenuEntry::Separator))
            .collect();

        assert_eq!(
            rows,
            [
                false, false, false, false, false, false, false, false, false, true, false, false,
                false
            ]
        );
    }

    #[test]
    fn a_bulk_close_names_the_tabs_of_the_tile_on_its_side_of_the_tab() {
        let order = [tab(1), tab(2), tab(3)];

        assert_eq!(TabAction::CloseRight.bulk_close(&order, tab(2)), [tab(3)]);
        assert_eq!(TabAction::CloseLeft.bulk_close(&order, tab(2)), [tab(1)]);
        assert_eq!(
            TabAction::CloseOthers.bulk_close(&order, tab(2)),
            [tab(1), tab(3)]
        );
        assert!(TabAction::CloseRight.bulk_close(&order, tab(3)).is_empty());
        assert!(TabAction::CloseLeft.bulk_close(&order, tab(1)).is_empty());
        assert!(
            TabAction::CloseOthers
                .bulk_close(&[tab(1)], tab(1))
                .is_empty()
        );
        assert!(TabAction::CloseOthers.bulk_close(&order, tab(9)).is_empty());
        assert!(TabAction::Close.bulk_close(&order, tab(2)).is_empty());
    }

    #[test]
    fn convert_to_saved_is_left_out_until_allowed_and_then_follows_properties() {
        let mut menu = TabMenu::default();
        menu.open_at(tab(1), Point::ORIGIN);
        let convert = item(strings::TAB_MENU_CONVERT_TO_SAVED, true, None);
        let disabled = item(strings::TAB_MENU_CONVERT_TO_SAVED, false, None);
        let before = shown(&menu, tab(1));
        assert!(!before.contains(&convert) && !before.contains(&disabled));

        menu.set_allowed(TabMenuState::default().allowing(TabAction::ConvertToSaved, true));

        let rows = shown(&menu, tab(1));
        let at = rows
            .iter()
            .position(|row| *row == convert)
            .expect("offered");
        assert_eq!(
            rows[at - 1],
            item(
                strings::TAB_MENU_PROPERTIES,
                false,
                Some(strings::TAB_MENU_PROPERTIES_QUICK)
            )
        );
    }

    #[test]
    fn a_menu_just_opened_offers_only_close() {
        let mut menu = TabMenu::default();

        menu.open_on_content(tab(1));

        let enabled: Vec<bool> = shown(&menu, tab(1))
            .iter()
            .map(|node| matches!(node, MenuNode::Item { enabled: true, .. }))
            .collect();
        assert_eq!(
            enabled,
            [
                false, false, false, false, false, false, false, false, true, false, false, false
            ]
        );
    }

    #[test]
    fn only_a_menu_opened_from_the_keyboard_refocuses_its_tab() {
        let mut clicked = TabMenu::default();
        clicked.open_at(tab(1), Point::ORIGIN);
        let mut keyed = TabMenu::default();
        keyed.open_on_content(tab(1));

        assert_eq!(
            clicked.close().units(),
            0,
            "the terminal keeps the keyboard"
        );
        assert_eq!(keyed.close().units(), 1, "focus goes back to the tab");
        assert_eq!(clicked.tab(), None);
        assert_eq!(keyed.tab(), None);
    }

    #[test]
    fn send_action_lists_every_chord_for_the_tab_once_allowed() {
        let mut menu = TabMenu::default();
        menu.open_at(tab(1), Point::ORIGIN);
        menu.set_allowed(TabMenuState::default().allowing(TabAction::Send(KeyCombo::Esc), true));
        assert!(
            KeyCombo::ALL
                .iter()
                .all(|&combo| menu_allows(&menu, TabAction::Send(combo))),
            "one switch for every chord"
        );
        let entries = menu.entries(tab(1));
        let Some(MenuEntry::Submenu(send)) = entries.get(2) else {
            panic!("Send action follows Reconnect: {entries:?}");
        };
        let shown = collect::<MenuNode, Message>(
            context_menu(
                text("tab"),
                vec![send.clone().into()],
                menu.state_for(tab(1)),
            )
            .into(),
        );
        assert!(shown.contains(&item(strings::TAB_MENU_SEND, true, None)));

        let mut keyed = TabMenu::default();
        keyed.open_on_content(tab(1));
        keyed.set_allowed(
            TabMenuState::default()
                .allowing(TabAction::Send(KeyCombo::CtrlAltDel), true)
                .allowing(TabAction::Close, false),
        );
        let state = keyed.state_for(tab(1)).clone();
        for (index, combo) in KeyCombo::ALL.into_iter().enumerate() {
            let mut ui = build(
                context_menu(
                    space().width(80.0).height(20.0),
                    keyed.entries(tab(1)),
                    &state,
                )
                .on_close(Message::TabMenuClose)
                .into(),
            );
            assert!(
                press(&mut ui, Named::ArrowRight).is_empty(),
                "opens Send action"
            );
            for _ in 0..index {
                assert!(press(&mut ui, Named::ArrowDown).is_empty());
            }
            assert_eq!(
                press(&mut ui, Named::Enter),
                [
                    Message::TabAction(tab(1), TabAction::Send(combo)),
                    Message::TabMenuClose
                ]
                .map(|message| format!("{message:?}")),
                "{combo:?}"
            );
        }
    }

    fn menu_allows(menu: &TabMenu, action: TabAction) -> bool {
        menu.open
            .as_ref()
            .is_some_and(|open| open.allowed.enabled(action))
    }

    /// Presses `key` on an open menu; the messages it published, as their debug text.
    fn press(ui: &mut Ui<Message>, key: Named) -> Vec<String> {
        send(ui, &[key_event(true, key, false)], None)
            .iter()
            .map(|message| format!("{message:?}"))
            .collect()
    }
}
