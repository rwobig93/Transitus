//! Keyboard shortcuts for the window chrome outside the panels and the workspace (plan item
//! 12-44): the toolbar's Settings, Profile editors and connect bar, the main workspace, and the session
//! status bar's Reconnect, Disconnect and SFTP actions.
//!
//! The chrome's buttons are focusable (`widgets::key_button`), but Tab does not reach them
//! while a terminal owns the keyboard (Tab belongs to the host there, see `dialogs::focus`), so
//! each action also has a chord that works wherever the keyboard is.
//!
//! | Keys | Action |
//! |------|--------|
//! | Ctrl+Shift+P | Open the settings window, or focus it when it is open (from any window) |
//! | Ctrl+Shift+B | Focus the main window's workspace (and the keyboard to its terminal), from any window |
//! | Ctrl+Shift+A | Open the profile editors |
//! | Ctrl+Shift+R | Reconnect the session of the active tab (when its bar offers Reconnect) |
//! | Ctrl+Shift+D | Disconnect the session of the active tab (when its bar offers Disconnect) |
//! | Ctrl+Shift+F | Open or close the SFTP panel of the active SSH tab (when its bar offers it) |
//! | Alt+R | The connect bar: focus the toolbar's in the main window, open the focused tile's connect prompt in a window without a toolbar |
//!
//! The family is the workspace's (Ctrl+Shift+letter, `workspace::shortcut`) and no letter is
//! shared with it or with the terminal's copy and paste. Alt+R is the one Alt chord and needs
//! Alt without Ctrl, so AltGr (Ctrl+Alt on Windows) cannot trigger it. `App` drops the chords while a modal dialog is open (12-43),
//! and a chord that names an action the status bar does not offer in the session's state does
//! nothing (`session::status_bar::offered_actions`).
//!
//! # The terminal must not also send them
//!
//! A chord handled here must not reach the remote host as well. [`Chord::of`] (built on
//! [`Chord::from_letter`]) is the predicate for that: `reserved_keys` lists it with the
//! workspace and panel chords, and the terminal sends none of them (plan item 12-51).

use iced::keyboard::{self, Key};
use iced::{Subscription, event, window};

use crate::session::status_bar::BarAction;
use crate::windows::FromWindow;

/// A chrome shortcut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chord {
    Settings,
    Workspace,
    ProfileEditors,
    Reconnect,
    Disconnect,
    Sftp,
    ConnectBar,
}

impl Chord {
    pub const ALL: [Chord; 7] = [
        Chord::Settings,
        Chord::Workspace,
        Chord::ProfileEditors,
        Chord::Reconnect,
        Chord::Disconnect,
        Chord::Sftp,
        Chord::ConnectBar,
    ];

    /// The letter that, with this chord's modifiers, makes it.
    pub const fn letter(self) -> char {
        match self {
            Chord::Settings => 'p',
            Chord::Workspace => 'b',
            Chord::ProfileEditors => 'a',
            Chord::Reconnect => 'r',
            Chord::Disconnect => 'd',
            Chord::Sftp => 'f',
            Chord::ConnectBar => 'r',
        }
    }

    /// Whether the chord is Alt plus its letter instead of Ctrl+Shift plus its letter.
    pub const fn uses_alt(self) -> bool {
        matches!(self, Chord::ConnectBar)
    }

    /// The chord as shown to the user.
    pub const fn label(self) -> &'static str {
        match self {
            Chord::Settings => "Ctrl+Shift+P",
            Chord::Workspace => "Ctrl+Shift+B",
            Chord::ProfileEditors => "Ctrl+Shift+A",
            Chord::Reconnect => "Ctrl+Shift+R",
            Chord::Disconnect => "Ctrl+Shift+D",
            Chord::Sftp => "Ctrl+Shift+F",
            Chord::ConnectBar => "Alt+R",
        }
    }

    /// The chord a key press stands for: exactly the chord's own modifiers (Alt alone for an
    /// Alt chord, otherwise Ctrl and Shift without Alt; never Logo) with its letter, in either
    /// case.
    pub fn from_letter(
        letter: &str,
        ctrl: bool,
        shift: bool,
        alt: bool,
        logo: bool,
    ) -> Option<Self> {
        if logo {
            return None;
        }
        let mut chars = letter.chars();
        let letter = chars.next()?.to_ascii_lowercase();
        if chars.next().is_some() {
            return None;
        }
        Self::ALL.into_iter().find(|chord| {
            let modifiers = if chord.uses_alt() {
                alt && !ctrl && !shift
            } else {
                ctrl && shift && !alt
            };
            modifiers && chord.letter() == letter
        })
    }

    /// The chord a key with these modifiers stands for, whether pressed or repeated.
    pub fn of(key: &Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        let Key::Character(letter) = key else {
            return None;
        };
        Self::from_letter(
            letter.as_str(),
            modifiers.control(),
            modifiers.shift(),
            modifiers.alt(),
            modifiers.logo(),
        )
    }

    /// The chord a keyboard event stands for. Key repeat never counts: holding the keys must
    /// not reconnect or toggle again and again.
    pub fn from_event(event: &keyboard::Event) -> Option<Self> {
        let keyboard::Event::KeyPressed {
            key,
            modifiers,
            repeat: false,
            ..
        } = event
        else {
            return None;
        };
        Self::of(key, *modifiers)
    }

    /// The status bar action this chord triggers, for the session chords.
    pub const fn bar_action(self) -> Option<BarAction> {
        match self {
            Chord::Reconnect => Some(BarAction::Reconnect),
            Chord::Disconnect => Some(BarAction::Disconnect),
            Chord::Sftp => Some(BarAction::Sftp),
            Chord::Settings | Chord::Workspace | Chord::ProfileEditors | Chord::ConnectBar => None,
        }
    }

    /// Whether this chord acts on the main window's chrome only (Settings and Workspace work
    /// from any window; the session chords act on the window the keys were pressed in: its
    /// session, or its connect prompt).
    pub const fn is_main_window_only(self) -> bool {
        matches!(self, Chord::ProfileEditors)
    }
}

/// The chrome chords of every window, each tagged with the window it was pressed in.
pub fn subscription() -> Subscription<FromWindow<Chord>> {
    event::listen_with(key_event)
}

fn key_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Chord>> {
    match event {
        iced::Event::Keyboard(event) => {
            Chord::from_event(&event).map(|chord| (Some(window), chord))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::{Location, Modifiers, key};

    use super::*;

    fn press(letter: &str, modifiers: Modifiers, repeat: bool) -> keyboard::Event {
        let key = Key::Character(letter.into());
        keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers,
            text: None,
            repeat,
        }
    }

    const CTRL_SHIFT: Modifiers = Modifiers::CTRL.union(Modifiers::SHIFT);

    /// The one modifier set that makes `chord`.
    fn own_modifiers(chord: Chord) -> Modifiers {
        if chord.uses_alt() {
            Modifiers::ALT
        } else {
            CTRL_SHIFT
        }
    }

    #[test]
    fn each_chord_is_its_own_modifiers_and_its_letter_in_either_case() {
        let expected = [
            ("p", Chord::Settings),
            ("b", Chord::Workspace),
            ("a", Chord::ProfileEditors),
            ("r", Chord::Reconnect),
            ("d", Chord::Disconnect),
            ("f", Chord::Sftp),
            ("r", Chord::ConnectBar),
        ];
        for (letter, chord) in expected {
            let modifiers = own_modifiers(chord);
            assert_eq!(
                Chord::from_event(&press(letter, modifiers, false)),
                Some(chord)
            );
            assert_eq!(
                Chord::from_event(&press(&letter.to_uppercase(), modifiers, false)),
                Some(chord),
                "Shift or Caps Lock makes the letter upper case"
            );
            assert_eq!(chord.letter().to_string(), letter);
        }
        assert_eq!(
            expected.len(),
            Chord::ALL.len(),
            "every chord is covered here"
        );
        assert_eq!(Chord::ConnectBar.label(), "Alt+R");
        for chord in Chord::ALL {
            let label = chord.label();
            assert!(label.to_lowercase().ends_with(chord.letter()), "{label}");
            assert_eq!(label.starts_with("Alt+"), chord.uses_alt(), "{label}");
        }
    }

    #[test]
    fn other_modifiers_repeat_and_other_keys_are_not_chords() {
        let ctrl_alt = Modifiers::CTRL | Modifiers::ALT;
        for chord in Chord::ALL {
            let letter = chord.letter().to_string();
            for modifiers in [
                Modifiers::empty(),
                Modifiers::CTRL,
                Modifiers::SHIFT,
                Modifiers::ALT | Modifiers::SHIFT,
                ctrl_alt,
                ctrl_alt | Modifiers::SHIFT,
                Modifiers::ALT | Modifiers::LOGO,
                CTRL_SHIFT | Modifiers::LOGO,
            ] {
                let found = Chord::from_event(&press(&letter, modifiers, false));
                assert_ne!(found, Some(chord), "{chord:?} with {modifiers:?}");
            }
            let own = own_modifiers(chord);
            assert_eq!(
                Chord::from_event(&press(&letter, own, true)),
                None,
                "a held key does not repeat the action"
            );
            assert_eq!(
                Chord::from_event(&press(&letter, own | Modifiers::LOGO, false)),
                None,
                "{chord:?} with Logo"
            );
        }
        // Alt+R and Ctrl+Shift+R share a letter and stay apart by their modifiers.
        assert_eq!(
            Chord::from_event(&press("r", CTRL_SHIFT, false)),
            Some(Chord::Reconnect)
        );
        assert_eq!(
            Chord::from_event(&press("r", Modifiers::ALT, false)),
            Some(Chord::ConnectBar)
        );
        assert_eq!(
            Chord::from_event(&press("r", Modifiers::CTRL | Modifiers::ALT, false)),
            None,
            "AltGr on Windows is Ctrl+Alt"
        );
        assert_eq!(
            Chord::from_event(&press("q", CTRL_SHIFT, false)),
            None,
            "Ctrl+Shift+Q no longer opens the connect bar"
        );
        assert_eq!(Chord::from_event(&press("q", Modifiers::ALT, false)), None);
        for other in ["t", "w", "c", "v", "x", "pp", ""] {
            for modifiers in [CTRL_SHIFT, Modifiers::ALT] {
                assert_eq!(
                    Chord::from_event(&press(other, modifiers, false)),
                    None,
                    "{other:?}"
                );
            }
        }
    }

    #[test]
    fn no_chord_letter_is_taken_by_the_workspace_or_the_terminal() {
        use crate::{panels, workspace};

        let mut keys = Vec::new();
        for chord in Chord::ALL {
            let letter = chord.letter();
            let key = (letter, chord.uses_alt());
            assert!(!keys.contains(&key), "{letter} is used twice");
            keys.push(key);
            let probe = press(&letter.to_string(), own_modifiers(chord), false);
            assert_eq!(
                workspace::shortcut(&probe),
                None,
                "{chord:?} clashes with a workspace chord"
            );
            let keyboard::Event::KeyPressed { key, modifiers, .. } = &probe else {
                unreachable!()
            };
            assert_eq!(
                panels::Chord::of(key, *modifiers),
                None,
                "{chord:?} clashes with a panel chord"
            );
            // Copy and paste.
            assert!(!matches!(letter, 'c' | 'v'));
        }
    }

    #[test]
    fn only_the_session_chords_name_a_status_bar_action() {
        let actions: Vec<_> = Chord::ALL.into_iter().map(Chord::bar_action).collect();
        assert_eq!(
            actions,
            [
                None,
                None,
                None,
                Some(BarAction::Reconnect),
                Some(BarAction::Disconnect),
                Some(BarAction::Sftp),
                None,
            ]
        );
        for chord in Chord::ALL {
            assert_eq!(
                chord.is_main_window_only(),
                chord == Chord::ProfileEditors,
                "{chord:?}: only the profile editors need the main window's toolbar"
            );
        }
    }
}
