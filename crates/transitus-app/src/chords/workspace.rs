//! The workspace's chords, which act on the tabs and tiles of the focused tile.

use iced::keyboard::key::Named;
use iced::keyboard::{self, Key};
use iced::widget::pane_grid::{Axis, Direction};

use crate::strings;

/// Keyboard actions on the focused tile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    NewTab,
    CloseTab,
    NextTab,
    PreviousTab,
    Focus(Direction),
    Split(Axis),
    ToggleMaximize,
    /// Ctrl+Shift+K: the remote display of the focused tile takes the keyboard, or gives it
    /// back when it holds it. Does nothing for a terminal tile.
    DisplayKeyboard,
}

impl Action {
    /// Every action, in the order the keyboard shortcuts window lists them.
    pub const ALL: [Self; 12] = [
        Self::NewTab,
        Self::CloseTab,
        Self::NextTab,
        Self::PreviousTab,
        Self::Split(Axis::Vertical),
        Self::Split(Axis::Horizontal),
        Self::ToggleMaximize,
        Self::Focus(Direction::Left),
        Self::Focus(Direction::Right),
        Self::Focus(Direction::Up),
        Self::Focus(Direction::Down),
        Self::DisplayKeyboard,
    ];

    /// The keys of the action's chord ([`chord_action`]), as shown to the user.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NewTab => "Ctrl+Shift+T",
            Self::CloseTab => "Ctrl+Shift+W",
            Self::NextTab => "Ctrl+Tab",
            Self::PreviousTab => "Ctrl+Shift+Tab",
            Self::Split(Axis::Vertical) => "Ctrl+Shift+E",
            Self::Split(Axis::Horizontal) => "Ctrl+Shift+O",
            Self::ToggleMaximize => "Ctrl+Shift+X",
            Self::Focus(Direction::Left) => "Alt+Shift+Left",
            Self::Focus(Direction::Right) => "Alt+Shift+Right",
            Self::Focus(Direction::Up) => "Alt+Shift+Up",
            Self::Focus(Direction::Down) => "Alt+Shift+Down",
            Self::DisplayKeyboard => "Ctrl+Shift+K",
        }
    }

    /// What the action does.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::NewTab => strings::KEYMAP_NEW_TAB,
            Self::CloseTab => strings::KEYMAP_CLOSE_TAB,
            Self::NextTab => strings::KEYMAP_NEXT_TAB,
            Self::PreviousTab => strings::KEYMAP_PREVIOUS_TAB,
            Self::Split(Axis::Vertical) => strings::KEYMAP_SPLIT_SIDE_BY_SIDE,
            Self::Split(Axis::Horizontal) => strings::KEYMAP_SPLIT_ABOVE_BELOW,
            Self::ToggleMaximize => strings::KEYMAP_TOGGLE_MAXIMIZE,
            Self::Focus(Direction::Left) => strings::KEYMAP_FOCUS_LEFT,
            Self::Focus(Direction::Right) => strings::KEYMAP_FOCUS_RIGHT,
            Self::Focus(Direction::Up) => strings::KEYMAP_FOCUS_UP,
            Self::Focus(Direction::Down) => strings::KEYMAP_FOCUS_DOWN,
            Self::DisplayKeyboard => strings::KEYMAP_DISPLAY_KEYBOARD,
        }
    }
}

/// The action a key with these modifiers is the chord of, whether pressed or repeated. The one
/// definition of the workspace chords: `workspace::shortcut` acts on it and the terminal's reserved keys
/// ([`Reserved`](super::Reserved)) ask it, so a chord added here is never also sent to a remote host.
pub fn chord_action(key: &Key, modifiers: keyboard::Modifiers) -> Option<Action> {
    let chord = modifiers.control() && modifiers.shift() && !modifiers.alt() && !modifiers.logo();
    let focus_chord =
        modifiers.alt() && modifiers.shift() && !modifiers.control() && !modifiers.logo();
    let tab_chord = modifiers.control() && !modifiers.alt() && !modifiers.logo();
    match key {
        Key::Character(c) if chord => match c.to_lowercase().as_str() {
            "t" => Some(Action::NewTab),
            "w" => Some(Action::CloseTab),
            "e" => Some(Action::Split(Axis::Vertical)),
            "o" => Some(Action::Split(Axis::Horizontal)),
            "x" => Some(Action::ToggleMaximize),
            "k" => Some(Action::DisplayKeyboard),
            _ => None,
        },
        Key::Named(Named::Tab) if tab_chord && modifiers.shift() => Some(Action::PreviousTab),
        Key::Named(Named::Tab) if tab_chord => Some(Action::NextTab),
        Key::Named(Named::ArrowLeft) if focus_chord => Some(Action::Focus(Direction::Left)),
        Key::Named(Named::ArrowRight) if focus_chord => Some(Action::Focus(Direction::Right)),
        Key::Named(Named::ArrowUp) if focus_chord => Some(Action::Focus(Direction::Up)),
        Key::Named(Named::ArrowDown) if focus_chord => Some(Action::Focus(Direction::Down)),
        _ => None,
    }
}
