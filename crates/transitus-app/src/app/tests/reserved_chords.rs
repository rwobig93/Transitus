//! The terminal against the app's real shortcut subscriptions.

use iced::keyboard::key::{Named, NativeCode, Physical};
use iced::keyboard::{self, Location, Modifiers};
use transitus_core::settings::ConnectBarChord;

use crate::chrome_keys::{self, ConnectBarChordSetting};
use crate::widgets::terminal::key_probe::{KeyAction, KeyContext, KeyModes, event_action};
use crate::{panels, workspace};

const NORMAL: KeyModes = KeyModes {
    app_cursor: false,
    app_keypad: false,
    newline: false,
};

fn key_event(key: keyboard::Key, modifiers: Modifiers, repeat: bool) -> keyboard::Event {
    let text = match &key {
        keyboard::Key::Character(c) => Some(c.as_str().into()),
        _ => None,
    };
    keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: Physical::Unidentified(NativeCode::Unidentified),
        location: Location::Standard,
        modifiers,
        text,
        repeat,
    }
}

fn character(s: &str) -> keyboard::Key {
    keyboard::Key::Character(s.into())
}

/// Every key a shortcut could use: letters in both cases, digits, punctuation, and the
/// named keys shortcuts are made of.
fn candidate_keys() -> Vec<keyboard::Key> {
    let characters = ('a'..='z')
        .flat_map(|c| [c.to_string(), c.to_ascii_uppercase().to_string()])
        .chain(('0'..='9').map(|c| c.to_string()))
        .chain(
            [
                " ", ",", ".", "/", ";", "'", "[", "]", "\\", "-", "=", "`", "+",
            ]
            .map(str::to_owned),
        )
        .map(|s| character(&s));
    let named = [
        Named::Tab,
        Named::Enter,
        Named::Escape,
        Named::Space,
        Named::Backspace,
        Named::Delete,
        Named::Insert,
        Named::Home,
        Named::End,
        Named::PageUp,
        Named::PageDown,
        Named::ArrowLeft,
        Named::ArrowRight,
        Named::ArrowUp,
        Named::ArrowDown,
        Named::F1,
        Named::F2,
        Named::F3,
        Named::F4,
        Named::F5,
        Named::F6,
        Named::F7,
        Named::F8,
        Named::F9,
        Named::F10,
        Named::F11,
        Named::F12,
    ]
    .map(keyboard::Key::Named);
    characters.chain(named).collect()
}

/// Every combination of Ctrl, Shift, Alt and Logo.
fn all_modifiers() -> Vec<Modifiers> {
    let flags = [
        Modifiers::CTRL,
        Modifiers::SHIFT,
        Modifiers::ALT,
        Modifiers::LOGO,
    ];
    (0..16usize)
        .map(|bits| {
            flags
                .iter()
                .enumerate()
                .filter(|(bit, _)| bits & (1 << bit) != 0)
                .fold(Modifiers::empty(), |all, (_, flag)| all | *flag)
        })
        .collect()
}

/// Whatever a shortcut subscription acts on, the terminal neither sends nor captures, for
/// every key and modifier combination. The matchers asked here are the ones the
/// subscriptions call (`workspace::shortcut`, `chords::chrome::Chord::from_event`,
/// `panels::shortcut`), not the predicates [`Reserved`](crate::chords::Reserved) is built on, so a shortcut added
/// to a family's table without being reserved fails here, and so does a new family that
/// `Reserved` does not list yet (add its matcher to `app_acts_on`).
#[test]
fn nothing_a_shortcut_subscription_acts_on_reaches_the_host() {
    let app_acts_on = |event: &keyboard::Event| {
        workspace::shortcut(event).is_some()
            || chrome_keys::Chord::from_event(event).is_some()
            || panels::shortcut(event, iced::event::Status::Ignored)
                .is_some_and(|message| !matches!(message, panels::Message::DismissOverlay))
    };
    for connect in [
        ConnectBarChord::AltR,
        ConnectBarChord::CtrlShift,
        ConnectBarChord::Off,
    ] {
        let _setting = ConnectBarChordSetting::scoped(connect);
        let mut reserved = 0;
        for key in candidate_keys() {
            for modifiers in all_modifiers() {
                let event = key_event(key.clone(), modifiers, false);
                if app_acts_on(&event) {
                    reserved += 1;
                    assert_eq!(
                        event_action(&event, NORMAL, KeyContext::default()),
                        Some(KeyAction::Ignore),
                        "{key:?} with {modifiers:?} is a shortcut under {connect:?} and must not reach the host"
                    );
                    // A held key is not sent either.
                    assert_eq!(
                        event_action(
                            &key_event(key.clone(), modifiers, true),
                            NORMAL,
                            KeyContext::default()
                        ),
                        Some(KeyAction::Ignore),
                        "{key:?} with {modifiers:?} repeating"
                    );
                }
            }
        }
        // Six workspace and six chrome letters in two cases, the connect bar chord in two
        // cases unless it is off, two Tab chords, four focus arrows, four resize arrows, three
        // slot arrows and two F6 chords.
        let connect_bar = if connect == ConnectBarChord::Off {
            0
        } else {
            2
        };
        assert!(
            reserved >= 12 * 2 + connect_bar + 2 + 4 + 4 + 3 + 2,
            "{reserved} chords under {connect:?}"
        );
    }
}
