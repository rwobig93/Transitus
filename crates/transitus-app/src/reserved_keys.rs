//! The keys the app keeps for itself (plan item 12-51).
//!
//! A focused terminal turns almost every key into bytes for the remote host, and the app's
//! shortcuts are listened for by subscriptions that see the same key events. Without a shared
//! list a chord would do both: Ctrl+Shift+A would open the profile editors and send `^A`,
//! Ctrl+Shift+D would disconnect and send EOF, Alt+Shift+Left would move the tile focus and
//! type an escape sequence. [`Reserved::of`] is that list, and the terminal drops every key it
//! names (`widgets::terminal::input::event_action`).
//!
//! There is no second table to keep in step. Each shortcut family owns one predicate that both
//! its subscription and this list call:
//!
//! | Family | Predicate | Chords |
//! |--------|-----------|--------|
//! | Workspace | `workspace::chord_action` | Ctrl+Shift+T/W/E/O/X/L/K, Ctrl+Tab and Ctrl+Shift+Tab, Alt+Shift+Arrows |
//! | Chrome | `chrome_keys::Chord::of` | Ctrl+Shift+P/B/A/R/D/F and Alt+R |
//! | Panels | `panels::Chord::of` | Ctrl+Alt+Left/Down, Ctrl+Alt+Shift+Arrows, F6 and Shift+F6 |
//!
//! A chord added to one of those predicates is reserved with no further edit. A new family
//! (a new shortcut subscription with its own matcher) adds a variant and an arm to [`Reserved`];
//! the exhaustive test in `widgets::terminal::input` fails until it does, because it tries
//! every key and modifier combination against each family's subscription matcher and requires
//! the terminal to ignore the ones that match.
//!
//! What stays with the terminal: Ctrl+Shift+C and Ctrl+Shift+V (copy and paste), Ctrl+Insert,
//! Shift+Insert, and Ctrl+Shift+Enter, the chord that accepts a clipboard prompt, which is
//! only looked at while a prompt is open and before this list is asked. Escape that closes a
//! panel overlay is not reserved: the terminal uses Escape.
//!
//! A remote display that holds the keyboard asks the same list (12-49,
//! `widgets::remote_display`): it sends every key except these, so Ctrl+Shift+K, F6, Ctrl+Tab
//! and the focus chords always get the user out of it. Unlike a terminal it does keep
//! Ctrl+Shift+C and Ctrl+Shift+V for the remote side, which has no selection to copy.
//! Ctrl+Alt+Enter (full screen) is the display's own and is never sent either. The per-monitor
//! windows have no app to act on the chords and send them all but Ctrl+Alt+Enter.
//!
//! Chords that remote programs bind (tmux, vim: Ctrl+Tab, Ctrl+Shift+T) stay reserved on
//! purpose; a user who needs them on the host has no way to type them there. Alt+R is the one
//! chord a terminal could have used (nano M-R, readline M-r) and stays reserved on purpose too.

use iced::keyboard::{Key, Modifiers};

use crate::{chrome_keys, panels, workspace};

/// A key press the app handles itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reserved {
    Workspace(workspace::Action),
    Chrome(chrome_keys::Chord),
    Panel(panels::Chord),
}

impl Reserved {
    /// The reserved chord this key with these modifiers is, whether pressed or repeated.
    pub fn of(key: &Key, modifiers: Modifiers) -> Option<Self> {
        workspace::chord_action(key, modifiers)
            .map(Self::Workspace)
            .or_else(|| chrome_keys::Chord::of(key, modifiers).map(Self::Chrome))
            .or_else(|| panels::Chord::of(key, modifiers).map(Self::Panel))
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::*;

    #[test]
    fn the_terminals_own_keys_are_not_reserved() {
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;
        let chars = |s: &str| Key::Character(s.into());
        for (key, modifiers) in [
            (chars("c"), ctrl_shift),
            (chars("C"), ctrl_shift),
            (chars("v"), ctrl_shift),
            (chars("V"), ctrl_shift),
            (Key::Named(Named::Insert), Modifiers::CTRL),
            (Key::Named(Named::Insert), Modifiers::SHIFT),
            // The accept chord of a clipboard prompt.
            (Key::Named(Named::Enter), ctrl_shift),
            (Key::Named(Named::Escape), Modifiers::empty()),
            (Key::Named(Named::Tab), Modifiers::empty()),
            (Key::Named(Named::Tab), Modifiers::SHIFT),
        ] {
            assert_eq!(
                Reserved::of(&key, modifiers),
                None,
                "{key:?} with {modifiers:?}"
            );
        }
    }

    #[test]
    fn the_known_chords_are_reserved() {
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;
        let ctrl_alt_shift = Modifiers::CTRL | Modifiers::ALT | Modifiers::SHIFT;
        let mut chords: Vec<(Key, Modifiers)> = "twexolpbardfk"
            .chars()
            .map(|c| (Key::Character(c.to_string().as_str().into()), ctrl_shift))
            .collect();
        chords.extend([
            (Key::Character("r".into()), Modifiers::ALT),
            (Key::Character("R".into()), Modifiers::ALT),
            (Key::Named(Named::Tab), Modifiers::CTRL),
            (Key::Named(Named::Tab), ctrl_shift),
            (Key::Named(Named::F6), Modifiers::empty()),
            (Key::Named(Named::F6), Modifiers::SHIFT),
        ]);
        for named in [
            Named::ArrowLeft,
            Named::ArrowRight,
            Named::ArrowUp,
            Named::ArrowDown,
        ] {
            chords.push((Key::Named(named), Modifiers::ALT | Modifiers::SHIFT));
            chords.push((Key::Named(named), ctrl_alt_shift));
        }
        for named in [Named::ArrowLeft, Named::ArrowDown] {
            chords.push((Key::Named(named), Modifiers::CTRL | Modifiers::ALT));
        }
        for (key, modifiers) in chords {
            assert!(
                Reserved::of(&key, modifiers).is_some(),
                "{key:?} with {modifiers:?}"
            );
        }
    }

    #[test]
    fn the_connect_bar_chord_is_alt_r_alone() {
        let chars = |s: &str| Key::Character(s.into());
        for (key, modifiers) in [
            (chars("r"), Modifiers::CTRL | Modifiers::ALT),
            (chars("r"), Modifiers::ALT | Modifiers::SHIFT),
            (chars("q"), Modifiers::CTRL | Modifiers::SHIFT),
            (chars("q"), Modifiers::ALT),
        ] {
            assert_eq!(
                Reserved::of(&key, modifiers),
                None,
                "{key:?} with {modifiers:?}"
            );
        }
    }
}
