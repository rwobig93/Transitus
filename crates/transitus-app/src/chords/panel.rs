//! The panel framework's chords, and the slots and headings they name.

use iced::Point;
use iced::keyboard::key::Named;
use iced::keyboard::{self, Key};

use crate::strings;

/// A side of the workspace that hosts panels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Slot {
    Left,
    Bottom,
}

impl Slot {
    pub const ALL: [Slot; 2] = [Slot::Left, Slot::Bottom];

    /// Size of a slot's docked area the first time the app runs.
    pub const fn default_size(self) -> f32 {
        match self {
            Slot::Left => 220.0,
            Slot::Bottom => 140.0,
        }
    }

    pub const fn min_size(self) -> f32 {
        match self {
            Slot::Left => 120.0,
            Slot::Bottom => 80.0,
        }
    }

    pub const fn max_size(self) -> f32 {
        match self {
            Slot::Left => 640.0,
            Slot::Bottom => 480.0,
        }
    }

    /// Puts `size` into this slot's bounds; a value that is not a positive finite number
    /// becomes the default size.
    pub fn clamp_size(self, size: f32) -> f32 {
        if size.is_finite() && size > 0.0 {
            size.clamp(self.min_size(), self.max_size())
        } else {
            self.default_size()
        }
    }

    /// The component of a pointer position along the axis this slot resizes on.
    pub fn resize_axis(self, position: Point) -> f32 {
        match self {
            Slot::Left => position.x,
            Slot::Bottom => position.y,
        }
    }

    /// How moving the slot's divider towards `heading` changes its size: `1.0` grows it, `-1.0`
    /// shrinks it, `None` when the divider does not move that way (the left slot's divider moves
    /// left and right only, the bottom slot's up and down). Matches the drag: a left slot grows
    /// as its divider moves right, the bottom slot as its divider moves up.
    pub fn resize_sign(self, heading: Heading) -> Option<f32> {
        match (self, heading) {
            (Slot::Left, Heading::Right) => Some(1.0),
            (Slot::Left, Heading::Left) => Some(-1.0),
            (Slot::Bottom, Heading::Up) => Some(1.0),
            (Slot::Bottom, Heading::Down) => Some(-1.0),
            _ => None,
        }
    }
}

/// The way a slot's divider is moved from the keyboard (the arrow key pressed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heading {
    Left,
    Right,
    Up,
    Down,
}

/// The panel framework's keyboard chords, without the Escape that closes an overlay (that one
/// depends on whether a widget used the key). One definition: `panels::shortcut` acts on it and the
/// terminal's reserved keys ([`Reserved`](super::Reserved)) ask it, so a chord added here is never also sent
/// to a remote host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chord {
    /// Move a slot's divider.
    Resize(Heading),
    /// Show or hide a slot.
    ToggleSlot(Slot),
    FocusNext,
    FocusPrevious,
}

impl Chord {
    /// The chord a key stands for; key repeat and focus status play no part.
    pub fn of(key: &Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        let Key::Named(named) = key else { return None };
        let slot_chord = modifiers.control() && modifiers.alt() && !modifiers.shift();
        let resize_chord =
            modifiers.control() && modifiers.alt() && modifiers.shift() && !modifiers.logo();
        let plain = !modifiers.control() && !modifiers.alt() && !modifiers.logo();
        match named {
            Named::ArrowLeft if resize_chord => Some(Self::Resize(Heading::Left)),
            Named::ArrowRight if resize_chord => Some(Self::Resize(Heading::Right)),
            Named::ArrowUp if resize_chord => Some(Self::Resize(Heading::Up)),
            Named::ArrowDown if resize_chord => Some(Self::Resize(Heading::Down)),
            Named::ArrowLeft if slot_chord => Some(Self::ToggleSlot(Slot::Left)),
            Named::ArrowDown if slot_chord => Some(Self::ToggleSlot(Slot::Bottom)),
            Named::F6 if plain && modifiers.shift() => Some(Self::FocusPrevious),
            Named::F6 if plain => Some(Self::FocusNext),
            _ => None,
        }
    }

    /// Every chord, in the order the keyboard shortcuts window lists them.
    pub const ALL: [Self; 8] = [
        Self::ToggleSlot(Slot::Left),
        Self::ToggleSlot(Slot::Bottom),
        Self::FocusNext,
        Self::FocusPrevious,
        Self::Resize(Heading::Left),
        Self::Resize(Heading::Right),
        Self::Resize(Heading::Up),
        Self::Resize(Heading::Down),
    ];

    /// The keys of the chord ([`Self::of`]), as shown to the user.
    pub const fn label(self) -> &'static str {
        match self {
            Self::ToggleSlot(Slot::Left) => "Ctrl+Alt+Left",
            Self::ToggleSlot(Slot::Bottom) => "Ctrl+Alt+Down",
            Self::FocusNext => "F6",
            Self::FocusPrevious => "Shift+F6",
            Self::Resize(Heading::Left) => "Ctrl+Alt+Shift+Left",
            Self::Resize(Heading::Right) => "Ctrl+Alt+Shift+Right",
            Self::Resize(Heading::Up) => "Ctrl+Alt+Shift+Up",
            Self::Resize(Heading::Down) => "Ctrl+Alt+Shift+Down",
        }
    }

    /// What the chord does.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::ToggleSlot(Slot::Left) => strings::KEYMAP_TOGGLE_SESSION_LIST,
            Self::ToggleSlot(Slot::Bottom) => strings::KEYMAP_TOGGLE_DRAWER,
            Self::FocusNext => strings::KEYMAP_FOCUS_NEXT_REGION,
            Self::FocusPrevious => strings::KEYMAP_FOCUS_PREVIOUS_REGION,
            Self::Resize(Heading::Left) => strings::KEYMAP_RESIZE_LEFT,
            Self::Resize(Heading::Right) => strings::KEYMAP_RESIZE_RIGHT,
            Self::Resize(Heading::Up) => strings::KEYMAP_RESIZE_UP,
            Self::Resize(Heading::Down) => strings::KEYMAP_RESIZE_DOWN,
        }
    }
}
