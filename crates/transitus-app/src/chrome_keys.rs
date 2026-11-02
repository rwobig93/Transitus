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
//! | Ctrl+Shift+M | Open the main window's View menu (from the main window only) |
//! | Ctrl+Shift+R | Reconnect the session of the active tab (when its bar offers Reconnect) |
//! | Ctrl+Shift+D | Disconnect the session of the active tab (when its bar offers Disconnect) |
//! | Ctrl+Shift+F | Open or close the SFTP panel of the active SSH tab (when its bar offers it) |
//! | Alt+R, Ctrl+Shift+G or none | The connect bar: focus the toolbar's in the main window, open the focused tile's connect prompt in a window without a toolbar |
//!
//! The family is the workspace's (Ctrl+Shift+letter, `workspace::shortcut`) and no letter is
//! shared with it or with the terminal's copy and paste. The connect bar chord is the user's
//! choice ([`ConnectBarChord`], [`ConnectBarChordSetting`]): Alt+R (the default, the one Alt
//! chord, which needs Alt without Ctrl so AltGr, Ctrl+Alt on Windows, cannot trigger it),
//! Ctrl+Shift+[`CONNECT_BAR_CTRL_SHIFT_LETTER`] (G, for go; a test proves no other family uses
//! it), or none, which reserves nothing and gives Alt+R to terminals and remote displays (the
//! toolbar's Connect button and F6 stay). `App` drops the chords while a modal dialog is open
//! (12-43), and a chord that names an action the status bar does not offer in the session's
//! state does nothing (`session::status_bar::offered_actions`).
//!
//! # The terminal must not also send them
//!
//! A chord handled here must not reach the remote host as well. [`Chord::of`] (built on
//! [`Chord::from_letter`]) is the predicate for that: `reserved_keys` lists it with the
//! workspace and panel chords, and the terminal sends none of them (plan item 12-51).

#[cfg(test)]
use std::cell::Cell;
#[cfg(not(test))]
use std::sync::atomic::{AtomicU8, Ordering};

use iced::keyboard::{self, Key};
use iced::{Subscription, event, window};
use transitus_core::settings::ConnectBarChord;

use crate::session::status_bar::BarAction;
use crate::strings;
use crate::windows::FromWindow;

/// The letter of the connect bar chord under [`ConnectBarChord::CtrlShift`]. Free in the
/// workspace, chrome, panel and terminal families (see the tests here and in `reserved_keys`) and
/// not a common desktop chord, unlike U, Q, N and S.
pub const CONNECT_BAR_CTRL_SHIFT_LETTER: char = 'g';

/// The letter of the connect bar chord under [`ConnectBarChord::AltR`].
const CONNECT_BAR_ALT_LETTER: char = 'r';

#[cfg(not(test))]
static CONNECT_BAR_CHORD: AtomicU8 = AtomicU8::new(ConnectBarChordSetting::ALT_R);

// Each test runs on a thread of its own and sees only the choice it set itself.
#[cfg(test)]
thread_local! {
    static CONNECT_BAR_CHORD: Cell<u8> = const { Cell::new(ConnectBarChordSetting::ALT_R) };
}

/// The "connect bar chord" setting, read by every matcher of [`Chord`]; set from the settings
/// like the tooltip delay.
pub struct ConnectBarChordSetting;

impl ConnectBarChordSetting {
    const ALT_R: u8 = 0;
    const CTRL_SHIFT: u8 = 1;
    const OFF: u8 = 2;

    /// Applies the choice to every window (on settings load and change).
    pub fn set_global(choice: ConnectBarChord) {
        let stored = match choice {
            ConnectBarChord::AltR => Self::ALT_R,
            ConnectBarChord::CtrlShift => Self::CTRL_SHIFT,
            ConnectBarChord::Off => Self::OFF,
        };
        #[cfg(not(test))]
        CONNECT_BAR_CHORD.store(stored, Ordering::Relaxed);
        #[cfg(test)]
        CONNECT_BAR_CHORD.set(stored);
    }

    pub fn current() -> ConnectBarChord {
        #[cfg(not(test))]
        let stored = CONNECT_BAR_CHORD.load(Ordering::Relaxed);
        #[cfg(test)]
        let stored = CONNECT_BAR_CHORD.get();
        match stored {
            Self::CTRL_SHIFT => ConnectBarChord::CtrlShift,
            Self::OFF => ConnectBarChord::Off,
            _ => ConnectBarChord::AltR,
        }
    }

    /// Sets the choice for the calling test thread and puts the default back when the guard
    /// drops.
    #[cfg(test)]
    pub(crate) fn scoped(choice: ConnectBarChord) -> ScopedChoice {
        Self::set_global(choice);
        ScopedChoice
    }
}

/// Restores the default connect bar chord on drop; see [`ConnectBarChordSetting::scoped`].
#[cfg(test)]
pub(crate) struct ScopedChoice;

#[cfg(test)]
impl Drop for ScopedChoice {
    fn drop(&mut self) {
        ConnectBarChordSetting::set_global(ConnectBarChord::default());
    }
}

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
    View,
}

impl Chord {
    pub const ALL: [Chord; 8] = [
        Chord::Settings,
        Chord::Workspace,
        Chord::ProfileEditors,
        Chord::Reconnect,
        Chord::Disconnect,
        Chord::Sftp,
        Chord::ConnectBar,
        Chord::View,
    ];

    /// The letter that, with this chord's modifiers, makes it, under `connect`. A connect bar
    /// that is off keeps its Alt+R letter, but [`Chord::is_enabled_with`] is false for it.
    pub const fn letter_with(self, connect: ConnectBarChord) -> char {
        match self {
            Chord::Settings => 'p',
            Chord::Workspace => 'b',
            Chord::ProfileEditors => 'a',
            Chord::View => 'm',
            Chord::Reconnect => 'r',
            Chord::Disconnect => 'd',
            Chord::Sftp => 'f',
            Chord::ConnectBar => match connect {
                ConnectBarChord::CtrlShift => CONNECT_BAR_CTRL_SHIFT_LETTER,
                ConnectBarChord::AltR | ConnectBarChord::Off => CONNECT_BAR_ALT_LETTER,
            },
        }
    }

    /// Whether the chord is Alt plus its letter instead of Ctrl+Shift plus its letter, under the
    /// current setting.
    pub fn uses_alt(self) -> bool {
        self.uses_alt_with(ConnectBarChordSetting::current())
    }

    /// [`Chord::uses_alt`] under `connect`.
    pub const fn uses_alt_with(self, connect: ConnectBarChord) -> bool {
        matches!(self, Chord::ConnectBar) && matches!(connect, ConnectBarChord::AltR)
    }

    /// Whether any keys make the chord under `connect`: only the connect bar can be off.
    pub const fn is_enabled_with(self, connect: ConnectBarChord) -> bool {
        !matches!(self, Chord::ConnectBar) || !matches!(connect, ConnectBarChord::Off)
    }

    /// The chord as shown to the user, under the current setting; `None` for a chord that is off.
    pub fn label(self) -> Option<&'static str> {
        self.label_with(ConnectBarChordSetting::current())
    }

    /// [`Chord::label`] under `connect`.
    pub const fn label_with(self, connect: ConnectBarChord) -> Option<&'static str> {
        Some(match self {
            Chord::Settings => "Ctrl+Shift+P",
            Chord::Workspace => "Ctrl+Shift+B",
            Chord::ProfileEditors => "Ctrl+Shift+A",
            Chord::View => "Ctrl+Shift+M",
            Chord::Reconnect => "Ctrl+Shift+R",
            Chord::Disconnect => "Ctrl+Shift+D",
            Chord::Sftp => "Ctrl+Shift+F",
            Chord::ConnectBar => match connect {
                ConnectBarChord::AltR => "Alt+R",
                ConnectBarChord::CtrlShift => "Ctrl+Shift+G",
                ConnectBarChord::Off => return None,
            },
        })
    }

    /// What the chord does.
    pub const fn describe(self) -> &'static str {
        match self {
            Chord::Settings => strings::KEYMAP_SETTINGS,
            Chord::Workspace => strings::KEYMAP_WORKSPACE,
            Chord::ProfileEditors => strings::KEYMAP_PROFILE_EDITORS,
            Chord::View => strings::KEYMAP_VIEW_MENU,
            Chord::Reconnect => strings::KEYMAP_RECONNECT,
            Chord::Disconnect => strings::KEYMAP_DISCONNECT,
            Chord::Sftp => strings::KEYMAP_SFTP,
            Chord::ConnectBar => strings::KEYMAP_CONNECT_BAR,
        }
    }

    /// The chord a key press stands for under the current setting: exactly the chord's own
    /// modifiers (Alt alone for an Alt chord, otherwise Ctrl and Shift without Alt; never Logo)
    /// with its letter, in either case.
    pub fn from_letter(
        letter: &str,
        ctrl: bool,
        shift: bool,
        alt: bool,
        logo: bool,
    ) -> Option<Self> {
        Self::from_letter_with(
            ConnectBarChordSetting::current(),
            letter,
            ctrl,
            shift,
            alt,
            logo,
        )
    }

    /// [`Chord::from_letter`] under `connect`; a connect bar that is off matches nothing.
    pub fn from_letter_with(
        connect: ConnectBarChord,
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
            let modifiers = if chord.uses_alt_with(connect) {
                alt && !ctrl && !shift
            } else {
                ctrl && shift && !alt
            };
            chord.is_enabled_with(connect) && modifiers && chord.letter_with(connect) == letter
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
            Chord::Settings
            | Chord::Workspace
            | Chord::ProfileEditors
            | Chord::ConnectBar
            | Chord::View => None,
        }
    }

    /// Whether this chord acts on the main window's chrome only (Settings and Workspace work
    /// from any window; the session chords act on the window the keys were pressed in: its
    /// session, or its connect prompt).
    pub const fn is_main_window_only(self) -> bool {
        matches!(self, Chord::ProfileEditors | Chord::View)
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
        let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
        let expected = [
            ("p", Chord::Settings),
            ("b", Chord::Workspace),
            ("a", Chord::ProfileEditors),
            ("r", Chord::Reconnect),
            ("d", Chord::Disconnect),
            ("f", Chord::Sftp),
            ("r", Chord::ConnectBar),
            ("m", Chord::View),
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
            assert_eq!(chord.letter_with(ConnectBarChord::AltR).to_string(), letter);
        }
        assert_eq!(
            expected.len(),
            Chord::ALL.len(),
            "every chord is covered here"
        );
        for chord in Chord::ALL {
            let label = chord.label().expect("every chord is on by default");
            assert!(
                label
                    .to_lowercase()
                    .ends_with(chord.letter_with(ConnectBarChord::AltR)),
                "{label}"
            );
            assert_eq!(label.starts_with("Alt+"), chord.uses_alt(), "{label}");
        }
    }

    #[test]
    fn other_modifiers_repeat_and_other_keys_are_not_chords() {
        let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
        let ctrl_alt = Modifiers::CTRL | Modifiers::ALT;
        for chord in Chord::ALL {
            let letter = chord.letter_with(ConnectBarChord::AltR).to_string();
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

        for connect in CHOICES {
            let mut keys = Vec::new();
            for chord in Chord::ALL
                .into_iter()
                .filter(|chord| chord.is_enabled_with(connect))
            {
                let letter = chord.letter_with(connect);
                let key = (letter, chord.uses_alt_with(connect));
                assert!(
                    !keys.contains(&key),
                    "{letter} is used twice under {connect:?}"
                );
                keys.push(key);
                let modifiers = if chord.uses_alt_with(connect) {
                    Modifiers::ALT
                } else {
                    CTRL_SHIFT
                };
                let probe = press(&letter.to_string(), modifiers, false);
                assert_eq!(
                    workspace::shortcut(&probe),
                    None,
                    "{chord:?} clashes with a workspace chord under {connect:?}"
                );
                let keyboard::Event::KeyPressed { key, modifiers, .. } = &probe else {
                    unreachable!()
                };
                assert_eq!(
                    panels::Chord::of(key, *modifiers),
                    None,
                    "{chord:?} clashes with a panel chord under {connect:?}"
                );
                // Copy and paste.
                assert!(!matches!(letter, 'c' | 'v'));
            }
        }
    }

    const CHOICES: [ConnectBarChord; 3] = [
        ConnectBarChord::AltR,
        ConnectBarChord::CtrlShift,
        ConnectBarChord::Off,
    ];

    /// What the connect bar's own keys make under `connect`, in either letter case.
    fn connect_bar_keys(connect: ConnectBarChord) -> Vec<(&'static str, Modifiers)> {
        let mut keys = Vec::new();
        for (letter, modifiers) in [
            ("r", Modifiers::ALT),
            ("R", Modifiers::ALT),
            ("g", CTRL_SHIFT),
            ("G", CTRL_SHIFT),
        ] {
            if Chord::from_letter_with(
                connect,
                letter,
                modifiers.control(),
                modifiers.shift(),
                modifiers.alt(),
                false,
            ) == Some(Chord::ConnectBar)
            {
                keys.push((letter, modifiers));
            }
        }
        keys
    }

    #[test]
    fn the_connect_bar_chord_follows_the_setting() {
        assert_eq!(
            connect_bar_keys(ConnectBarChord::AltR),
            [("r", Modifiers::ALT), ("R", Modifiers::ALT)],
            "Alt+R only"
        );
        assert_eq!(
            connect_bar_keys(ConnectBarChord::CtrlShift),
            [("g", CTRL_SHIFT), ("G", CTRL_SHIFT)],
            "Ctrl+Shift+G only"
        );
        assert!(connect_bar_keys(ConnectBarChord::Off).is_empty(), "nothing");
        assert_eq!(CONNECT_BAR_CTRL_SHIFT_LETTER, 'g');

        let connect_bar = Chord::ConnectBar;
        assert_eq!(connect_bar.label_with(ConnectBarChord::AltR), Some("Alt+R"));
        assert_eq!(
            connect_bar.label_with(ConnectBarChord::CtrlShift),
            Some("Ctrl+Shift+G")
        );
        assert_eq!(connect_bar.label_with(ConnectBarChord::Off), None);
        assert!(connect_bar.uses_alt_with(ConnectBarChord::AltR));
        assert!(!connect_bar.uses_alt_with(ConnectBarChord::CtrlShift));
        for connect in CHOICES {
            for chord in Chord::ALL.into_iter().filter(|c| *c != connect_bar) {
                assert!(chord.is_enabled_with(connect), "{chord:?}");
                assert_eq!(chord.label_with(connect), chord.label_with(CHOICES[0]));
            }
        }
        // Reconnect keeps Ctrl+Shift+R and Alt+R is nobody's under Off.
        assert_eq!(
            Chord::from_letter_with(ConnectBarChord::Off, "r", true, true, false, false),
            Some(Chord::Reconnect)
        );
        assert_eq!(
            Chord::from_letter_with(ConnectBarChord::Off, "r", false, false, true, false),
            None
        );
        assert_eq!(
            Chord::from_letter_with(ConnectBarChord::CtrlShift, "r", false, false, true, false),
            None
        );
    }

    #[test]
    fn the_setting_reaches_the_matchers_that_read_key_events() {
        for connect in CHOICES {
            let _setting = ConnectBarChordSetting::scoped(connect);
            assert_eq!(ConnectBarChordSetting::current(), connect);
            for (letter, modifiers) in [
                ("r", Modifiers::ALT),
                ("R", Modifiers::ALT),
                ("g", CTRL_SHIFT),
                ("G", CTRL_SHIFT),
            ] {
                let expected = connect_bar_keys(connect).contains(&(letter, modifiers));
                assert_eq!(
                    Chord::from_event(&press(letter, modifiers, false)) == Some(Chord::ConnectBar),
                    expected,
                    "{letter} with {modifiers:?} under {connect:?}"
                );
                assert_eq!(
                    Chord::from_event(&press(letter, modifiers, true)),
                    None,
                    "a held key never repeats"
                );
            }
            assert_eq!(
                Chord::ConnectBar.label(),
                Chord::ConnectBar.label_with(connect)
            );
            assert_eq!(
                Chord::ConnectBar.uses_alt(),
                connect == ConnectBarChord::AltR
            );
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
                None,
            ]
        );
        for chord in Chord::ALL {
            assert_eq!(
                chord.is_main_window_only(),
                matches!(chord, Chord::ProfileEditors | Chord::View),
                "{chord:?}: only the profile editors and the View menu need the main window's toolbar"
            );
        }
    }

    #[test]
    fn a_test_thread_sees_only_the_chord_choice_it_set() {
        use std::sync::{Arc, Barrier};

        let barrier = Arc::new(Barrier::new(2));
        let reads = |choice: ConnectBarChord| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let _setting = ConnectBarChordSetting::scoped(choice);
                // Both threads have set their choice before either reads.
                barrier.wait();
                ConnectBarChordSetting::current()
            })
        };
        let (alt, off) = (reads(ConnectBarChord::AltR), reads(ConnectBarChord::Off));

        assert_eq!(alt.join().expect("thread"), ConnectBarChord::AltR);
        assert_eq!(off.join().expect("thread"), ConnectBarChord::Off);
    }
}
