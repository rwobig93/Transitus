//! The keys the app keeps for itself.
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
//! | Workspace | `workspace::chord_action` | Ctrl+Shift+T/W/E/O/X/K, Ctrl+Tab and Ctrl+Shift+Tab, Alt+Shift+Arrows |
//! | Chrome | `chrome_keys::Chord::of` | Ctrl+Shift+P/B/A/R/D/F and the connect bar chord: Alt+R, Ctrl+Shift+G or none (the user's choice) |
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
//! A remote display that holds the keyboard asks the same list (remote display keyboard capture,
//! `widgets::remote_display`): it sends every key except these, so Ctrl+Shift+K, F6, Ctrl+Tab
//! and the focus chords always get the user out of it. Unlike a terminal it does keep
//! Ctrl+Shift+C and Ctrl+Shift+V for the remote side, which has no selection to copy.
//! Ctrl+Alt+Enter (full screen) is the display's own and is never sent either. The per-monitor
//! windows have no app to act on the chords and send them all but Ctrl+Alt+Enter.
//!
//! Chords that remote programs bind (tmux, vim: Ctrl+Tab, Ctrl+Shift+T) stay reserved on
//! purpose; a user who needs them on the host has no way to type them there. Alt+R is the one
//! chord a terminal could have used (nano M-R, readline M-r). It stays reserved by default, and
//! the connect bar chord setting (`ConnectBarChord`) can move it to Ctrl+Shift+G or turn it off,
//! which gives Alt+R to terminals and remote displays and reserves no connect bar chord at all.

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
    use transitus_core::settings::ConnectBarChord;

    use super::*;
    use crate::chrome_keys::ConnectBarChordSetting;

    #[test]
    fn the_terminals_own_keys_are_not_reserved() {
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;
        let chars = |s: &str| Key::Character(s.into());
        for (key, modifiers) in [
            (chars("c"), ctrl_shift),
            (chars("C"), ctrl_shift),
            (chars("v"), ctrl_shift),
            (chars("V"), ctrl_shift),
            // Once the tile name chord; a terminal now receives it.
            (chars("l"), ctrl_shift),
            (chars("L"), ctrl_shift),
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
        let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;
        let ctrl_alt_shift = Modifiers::CTRL | Modifiers::ALT | Modifiers::SHIFT;
        let mut chords: Vec<(Key, Modifiers)> = "twexopbardfk"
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
    fn the_connect_bar_chord_is_alt_r_alone_by_default() {
        let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
        let chars = |s: &str| Key::Character(s.into());
        for (key, modifiers) in [
            (chars("r"), Modifiers::CTRL | Modifiers::ALT),
            (chars("r"), Modifiers::ALT | Modifiers::SHIFT),
            (chars("q"), Modifiers::CTRL | Modifiers::SHIFT),
            (chars("g"), Modifiers::CTRL | Modifiers::SHIFT),
            (chars("q"), Modifiers::ALT),
        ] {
            assert_eq!(
                Reserved::of(&key, modifiers),
                None,
                "{key:?} with {modifiers:?}"
            );
        }
    }

    #[test]
    fn the_reserved_table_follows_the_connect_bar_chord() {
        let chars = |s: &str| Key::Character(s.into());
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;
        let connect_bar = Some(Reserved::Chrome(chrome_keys::Chord::ConnectBar));
        for (choice, alt_r, ctrl_shift_g) in [
            (ConnectBarChord::AltR, connect_bar, None),
            (ConnectBarChord::CtrlShift, None, connect_bar),
            (ConnectBarChord::Off, None, None),
        ] {
            let _setting = ConnectBarChordSetting::scoped(choice);
            for letter in ["r", "R"] {
                assert_eq!(
                    Reserved::of(&chars(letter), Modifiers::ALT),
                    alt_r,
                    "Alt+{letter} under {choice:?}"
                );
            }
            for letter in ["g", "G"] {
                assert_eq!(
                    Reserved::of(&chars(letter), ctrl_shift),
                    ctrl_shift_g,
                    "Ctrl+Shift+{letter} under {choice:?}"
                );
            }
            assert_eq!(
                Reserved::of(&chars("r"), ctrl_shift),
                Some(Reserved::Chrome(chrome_keys::Chord::Reconnect)),
                "Ctrl+Shift+R stays Reconnect under {choice:?}"
            );
        }
    }

    #[test]
    fn the_ctrl_shift_connect_bar_letter_is_in_no_other_family() {
        let letter = chrome_keys::CONNECT_BAR_CTRL_SHIFT_LETTER.to_string();
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;
        for key in [letter.clone(), letter.to_uppercase()] {
            let key = Key::Character(key.as_str().into());
            assert_eq!(workspace::chord_action(&key, ctrl_shift), None, "workspace");
            assert_eq!(panels::Chord::of(&key, ctrl_shift), None, "panels");
        }
        for chord in chrome_keys::Chord::ALL
            .into_iter()
            .filter(|chord| *chord != chrome_keys::Chord::ConnectBar)
        {
            assert_ne!(
                chord.letter_with(ConnectBarChord::CtrlShift).to_string(),
                letter,
                "{chord:?}"
            );
        }
        assert!(!matches!(letter.as_str(), "c" | "v"), "copy and paste");
    }
}
