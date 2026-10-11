//! The terminal's context menu: Copy, Paste, Select all, Clear scrollback and, over a link,
//! Open link.
//!
//! The menu wraps the input layer (`Terminal::view`). A right press opens it only where the
//! input layer leaves the press alone: with mouse tracking on the press is encoded for the host
//! and Shift+right press opens the menu instead; the Menu key opens it at the cursor cell (it is
//! not a key the host ever receives, unlike Shift+F10, which stays the host's). Every item is a
//! terminal message, so Copy and Paste go through the same paths as their keys, and Open link
//! asks the security gate as a Ctrl+click does.

use iced::advanced::widget::Id;
use iced::{Point, Rectangle};

use super::{Kind, Message, TerminalId};
use crate::strings;
use crate::widgets::context_menu::{ContextMenuState, MenuEntry, MenuItem};

/// What the entries depend on in the terminal.
#[derive(Clone, Copy, Debug)]
pub(super) struct MenuFacts {
    pub selection: bool,
    pub scrollback: bool,
}

/// The state of the menu: whether it is open and the link it was opened over.
#[derive(Debug)]
pub(super) struct TerminalMenu {
    state: ContextMenuState,
    /// The link under the pointer or the cursor when the menu opened, as (absolute row, column).
    link: Option<(u64, usize)>,
}

impl TerminalMenu {
    pub fn new() -> Self {
        Self {
            // The terminal keeps keyboard focus through the menu, so nothing is refocused.
            state: ContextMenuState::new(Id::new("terminal-menu")),
            link: None,
        }
    }

    pub fn state(&self) -> &ContextMenuState {
        &self.state
    }

    pub fn is_open(&self) -> bool {
        self.state.is_open()
    }

    pub fn link(&self) -> Option<(u64, usize)> {
        self.link
    }

    pub fn open_at(&mut self, at: Point, link: Option<(u64, usize)>) {
        self.link = link;
        self.state.open_at(at);
    }

    pub fn open_anchored(&mut self, anchor: Rectangle, link: Option<(u64, usize)>) {
        self.link = link;
        self.state.open_anchored(anchor);
    }

    pub fn close(&mut self) {
        self.link = None;
        drop(self.state.close::<()>());
    }

    /// The items for the menu as it is now; none while it is closed.
    pub fn entries(&self, id: TerminalId, facts: MenuFacts) -> Vec<MenuEntry<Message>> {
        if !self.is_open() {
            return Vec::new();
        }
        let message = |kind| Message { id, kind };
        let mut entries = vec![
            MenuItem::new(strings::TERMINAL_MENU_COPY, message(Kind::Copy))
                .shortcut(strings::TERMINAL_MENU_COPY_KEYS)
                .enabled(facts.selection)
                .disabled_reason(strings::TERMINAL_MENU_NO_SELECTION)
                .into(),
            MenuItem::new(strings::TERMINAL_MENU_PASTE, message(Kind::MenuPaste))
                .shortcut(strings::TERMINAL_MENU_PASTE_KEYS)
                .into(),
            MenuItem::new(strings::TERMINAL_MENU_SELECT_ALL, message(Kind::SelectAll)).into(),
            MenuItem::new(
                strings::TERMINAL_MENU_CLEAR_SCROLLBACK,
                message(Kind::ClearScrollback),
            )
            .enabled(facts.scrollback)
            .disabled_reason(strings::TERMINAL_MENU_NO_SCROLLBACK)
            .into(),
        ];
        if self.link.is_some() {
            entries.push(MenuEntry::Separator);
            entries.push(
                MenuItem::new(
                    strings::TERMINAL_MENU_OPEN_LINK,
                    message(Kind::MenuOpenLink),
                )
                .into(),
            );
        }
        entries
    }
}
