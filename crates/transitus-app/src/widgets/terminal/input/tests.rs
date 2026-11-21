use iced::keyboard::key::{Code, Named, Physical};
use iced::keyboard::{self, Location, Modifiers};
use iced::{Point, Rectangle};
use std::time::{Duration, Instant};
use transitus_core::model::DEFAULT_WORD_DELIMITERS;
use transitus_core::settings::ConnectBarChord;
use transitus_term::csi::{MouseEncoding, MouseTracking};
use transitus_term::grid::Grid;
use transitus_term::parser::TermParser;
use transitus_term::reply::NullReply;
use transitus_term::scrollback::Scrollback;
use transitus_term::security_gate::EscapePolicy;

use super::super::clipboard::PromptKey;
use super::*;
use crate::chrome_keys::ConnectBarChordSetting;
use crate::reserved_keys::Reserved;

const CTRL: Mods = Mods {
    ctrl: true,
    ..Mods::NONE
};
const SHIFT: Mods = Mods {
    shift: true,
    ..Mods::NONE
};
const ALT: Mods = Mods {
    alt: true,
    ..Mods::NONE
};
const CTRL_SHIFT: Mods = Mods {
    ctrl: true,
    shift: true,
    ..Mods::NONE
};
const CTRL_ALT: Mods = Mods {
    ctrl: true,
    alt: true,
    ..Mods::NONE
};
const ALL: Mods = Mods {
    shift: true,
    alt: true,
    ctrl: true,
    logo: false,
};

const NORMAL: KeyModes = KeyModes {
    app_cursor: false,
    app_keypad: false,
    newline: false,
};
const APP: KeyModes = KeyModes {
    app_cursor: true,
    app_keypad: true,
    newline: false,
};

fn named(key: NamedKey, mods: Mods) -> KeyInput {
    KeyInput {
        key: Key::Named(key),
        mods,
        text: None,
    }
}

fn pad(key: KeypadKey, text: Option<&str>) -> KeyInput {
    KeyInput {
        key: Key::Keypad(key),
        mods: Mods::NONE,
        text: text.map(str::to_owned),
    }
}

fn chr(latin: char, text: Option<&str>, mods: Mods) -> KeyInput {
    KeyInput {
        key: Key::Char { latin: Some(latin) },
        mods,
        text: text.map(str::to_owned),
    }
}

fn enc(input: &KeyInput, modes: KeyModes) -> Vec<u8> {
    encode_key(input, modes).unwrap_or_default()
}

/// Cursor and editing keys: (key, normal, application cursor mode). xterm ctlseqs,
/// "PC-Style Function Keys".
#[test]
fn cursor_and_editing_keys_follow_decckm() {
    let table: &[(NamedKey, &[u8], &[u8])] = &[
        (NamedKey::Up, b"\x1b[A", b"\x1bOA"),
        (NamedKey::Down, b"\x1b[B", b"\x1bOB"),
        (NamedKey::Right, b"\x1b[C", b"\x1bOC"),
        (NamedKey::Left, b"\x1b[D", b"\x1bOD"),
        (NamedKey::Home, b"\x1b[H", b"\x1bOH"),
        (NamedKey::End, b"\x1b[F", b"\x1bOF"),
        (NamedKey::Insert, b"\x1b[2~", b"\x1b[2~"),
        (NamedKey::Delete, b"\x1b[3~", b"\x1b[3~"),
        (NamedKey::PageUp, b"\x1b[5~", b"\x1b[5~"),
        (NamedKey::PageDown, b"\x1b[6~", b"\x1b[6~"),
        (NamedKey::Enter, b"\r", b"\r"),
        (NamedKey::Tab, b"\t", b"\t"),
        (NamedKey::Backspace, b"\x7f", b"\x7f"),
        (NamedKey::Escape, b"\x1b", b"\x1b"),
    ];
    for (key, normal, app) in table {
        assert_eq!(enc(&named(*key, Mods::NONE), NORMAL), *normal, "{key:?}");
        assert_eq!(enc(&named(*key, Mods::NONE), APP), *app, "{key:?} app");
    }
}

/// Modified keys always use the CSI form with xterm's parameter, in either mode.
#[test]
fn modifiers_use_the_xterm_parameter() {
    let table: &[(NamedKey, Mods, &[u8])] = &[
        (NamedKey::Up, SHIFT, b"\x1b[1;2A"),
        (NamedKey::Up, ALT, b"\x1b[1;3A"),
        (NamedKey::Left, CTRL, b"\x1b[1;5D"),
        (NamedKey::Right, CTRL_SHIFT, b"\x1b[1;6C"),
        (NamedKey::Home, CTRL_ALT, b"\x1b[1;7H"),
        (NamedKey::End, ALL, b"\x1b[1;8F"),
        (NamedKey::Delete, CTRL, b"\x1b[3;5~"),
        (NamedKey::PageUp, ALT, b"\x1b[5;3~"),
        (NamedKey::F(1), SHIFT, b"\x1b[1;2P"),
        (NamedKey::F(4), CTRL, b"\x1b[1;5S"),
        (NamedKey::F(5), CTRL, b"\x1b[15;5~"),
        (NamedKey::F(12), ALT, b"\x1b[24;3~"),
        (NamedKey::Tab, SHIFT, b"\x1b[Z"),
        (NamedKey::Enter, ALT, b"\x1b\r"),
        (NamedKey::Backspace, CTRL, b"\x08"),
        (NamedKey::Backspace, ALT, b"\x1b\x7f"),
        (NamedKey::Escape, ALT, b"\x1b\x1b"),
    ];
    for (key, mods, expected) in table {
        for modes in [NORMAL, APP] {
            assert_eq!(
                enc(&named(*key, *mods), modes),
                *expected,
                "{key:?} {mods:?}"
            );
        }
    }
}

#[test]
fn function_keys_match_xterm() {
    let expected: [&[u8]; 12] = [
        b"\x1bOP",
        b"\x1bOQ",
        b"\x1bOR",
        b"\x1bOS",
        b"\x1b[15~",
        b"\x1b[17~",
        b"\x1b[18~",
        b"\x1b[19~",
        b"\x1b[20~",
        b"\x1b[21~",
        b"\x1b[23~",
        b"\x1b[24~",
    ];
    for (i, bytes) in expected.iter().enumerate() {
        let key = NamedKey::F(i as u8 + 1);
        assert_eq!(enc(&named(key, Mods::NONE), NORMAL), *bytes, "F{}", i + 1);
    }
    // F13-F24 are Shift+F1-F12 (xterm terminfo kf13..kf24).
    assert_eq!(
        enc(&named(NamedKey::F(13), Mods::NONE), NORMAL),
        b"\x1b[1;2P"
    );
    assert_eq!(
        enc(&named(NamedKey::F(17), Mods::NONE), NORMAL),
        b"\x1b[15;2~"
    );
    assert_eq!(enc(&named(NamedKey::F(24), CTRL), NORMAL), b"\x1b[24;6~");
    assert_eq!(
        encode_key(&named(NamedKey::F(25), Mods::NONE), NORMAL),
        None
    );
}

/// Keypad: (key, numeric mode, application mode). xterm ctlseqs, "VT100 Application
/// keypad" (SS3 p..y for digits).
#[test]
fn keypad_follows_deckpam() {
    let table: &[(KeypadKey, &[u8], &[u8])] = &[
        (KeypadKey::Digit(0), b"0", b"\x1bOp"),
        (KeypadKey::Digit(1), b"1", b"\x1bOq"),
        (KeypadKey::Digit(5), b"5", b"\x1bOu"),
        (KeypadKey::Digit(9), b"9", b"\x1bOy"),
        (KeypadKey::Decimal, b".", b"\x1bOn"),
        (KeypadKey::Enter, b"\r", b"\x1bOM"),
        (KeypadKey::Add, b"+", b"\x1bOk"),
        (KeypadKey::Subtract, b"-", b"\x1bOm"),
        (KeypadKey::Multiply, b"*", b"\x1bOj"),
        (KeypadKey::Divide, b"/", b"\x1bOo"),
        (KeypadKey::Equal, b"=", b"\x1bOX"),
        (KeypadKey::Comma, b",", b"\x1bOl"),
    ];
    for (key, numeric, app) in table {
        assert_eq!(enc(&pad(*key, None), NORMAL), *numeric, "{key:?}");
        assert_eq!(enc(&pad(*key, None), APP), *app, "{key:?} app");
    }
    // Numeric mode sends what the layout produced (a decimal comma).
    assert_eq!(enc(&pad(KeypadKey::Decimal, Some(",")), NORMAL), b",");
    let lnm = KeyModes {
        newline: true,
        ..NORMAL
    };
    assert_eq!(enc(&pad(KeypadKey::Enter, None), lnm), b"\r\n");
    assert_eq!(enc(&named(NamedKey::Enter, Mods::NONE), lnm), b"\r\n");
}

#[test]
fn characters_with_ctrl_and_alt() {
    let table: &[(KeyInput, &[u8])] = &[
        (chr('a', Some("a"), Mods::NONE), b"a"),
        (chr('a', Some("A"), SHIFT), b"A"),
        (chr('c', Some("\u{3}"), CTRL), b"\x03"),
        (chr('c', None, CTRL_SHIFT), b"\x03"),
        (chr('z', None, CTRL), b"\x1a"),
        (chr(' ', Some(" "), CTRL), b"\x00"),
        (chr('2', None, CTRL), b"\x00"),
        (chr('[', None, CTRL), b"\x1b"),
        (chr('\\', None, CTRL), b"\x1c"),
        (chr(']', None, CTRL), b"\x1d"),
        (chr('6', None, CTRL_SHIFT), b"\x1e"),
        (chr('-', None, CTRL), b"\x1f"),
        (chr('/', None, CTRL), b"\x1f"),
        (chr('8', None, CTRL), b"\x7f"),
        (chr('1', Some("1"), CTRL), b"1"),
        (chr('x', Some("x"), ALT), b"\x1bx"),
        (chr(' ', Some(" "), ALT), b"\x1b "),
        (chr('a', Some("a"), CTRL_ALT), b"\x1b\x01"),
        // AltGr (Ctrl+Alt on Windows) producing another character sends that character.
        (chr('q', Some("@"), CTRL_ALT), b"@"),
        (chr('e', Some("\u{20ac}"), CTRL_ALT), "\u{20ac}".as_bytes()),
        (
            KeyInput {
                key: Key::Char { latin: None },
                mods: Mods::NONE,
                text: Some("\u{4e2d}".to_owned()),
            },
            "\u{4e2d}".as_bytes(),
        ),
    ];
    for (input, expected) in table {
        assert_eq!(enc(input, NORMAL), *expected, "{input:?}");
    }
    let logo = chr(
        'l',
        Some("l"),
        Mods {
            logo: true,
            ..Mods::NONE
        },
    );
    assert_eq!(
        encode_key(&logo, NORMAL),
        None,
        "Super combinations stay with the OS"
    );
    assert_eq!(encode_key(&chr('a', None, Mods::NONE), NORMAL), None);
}

#[test]
fn local_shortcuts_and_reserved_panel_keys() {
    let ctx = KeyContext::default();
    let act = |input: KeyInput, ctx| key_action(&input, NORMAL, ctx);
    assert_eq!(act(chr('c', None, CTRL_SHIFT), ctx), KeyAction::Copy);
    assert_eq!(act(chr('v', None, CTRL_SHIFT), ctx), KeyAction::Paste);
    assert_eq!(act(named(NamedKey::Insert, CTRL), ctx), KeyAction::Copy);
    assert_eq!(act(named(NamedKey::Insert, SHIFT), ctx), KeyAction::Paste);
    assert_eq!(
        act(chr('c', Some("\u{3}"), CTRL), ctx),
        KeyAction::Send(vec![3]),
        "plain Ctrl+C interrupts"
    );
    assert_eq!(
        act(named(NamedKey::PageUp, SHIFT), ctx),
        KeyAction::ScrollPage(-1)
    );
    assert_eq!(
        act(named(NamedKey::PageDown, SHIFT), ctx),
        KeyAction::ScrollPage(1)
    );
    let alt_screen = KeyContext {
        alt_screen: true,
        ..ctx
    };
    assert_eq!(
        act(named(NamedKey::PageUp, SHIFT), alt_screen),
        KeyAction::Send(b"\x1b[5;2~".to_vec()),
        "full-screen apps get Shift+PageUp"
    );
    let pasting = KeyContext {
        pasting: true,
        ..ctx
    };
    assert_eq!(
        act(named(NamedKey::Escape, Mods::NONE), pasting),
        KeyAction::CancelPaste
    );
    assert_eq!(
        act(named(NamedKey::Escape, Mods::NONE), ctx),
        KeyAction::Send(vec![ESC])
    );
}

fn key_event(key: keyboard::Key, modifiers: Modifiers, repeat: bool) -> keyboard::Event {
    let text = match &key {
        keyboard::Key::Character(c) => Some(c.as_str().into()),
        _ => None,
    };
    keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: Physical::Unidentified(iced::keyboard::key::NativeCode::Unidentified),
        location: Location::Standard,
        modifiers,
        text,
        repeat,
    }
}

fn event_result(key: keyboard::Key, modifiers: Modifiers) -> Option<KeyAction> {
    event_action(
        &key_event(key, modifiers, false),
        NORMAL,
        KeyContext::default(),
    )
}

fn character(s: &str) -> keyboard::Key {
    keyboard::Key::Character(s.into())
}

const ICED_CTRL_SHIFT: Modifiers = Modifiers::CTRL.union(Modifiers::SHIFT);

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
/// subscriptions call (`workspace::shortcut`, `chrome_keys::Chord::from_event`,
/// `panels::shortcut`), not the predicates `reserved_keys` is built on, so a shortcut added
/// to a family's table without being reserved fails here, and so does a new family that
/// `Reserved` does not list yet (add its matcher to `app_acts_on`).
#[test]
fn nothing_a_shortcut_subscription_acts_on_reaches_the_host() {
    use crate::{chrome_keys, panels, workspace};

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

#[test]
fn alt_r_reaches_the_host_unless_it_is_the_connect_bar_chord() {
    let ctrl_shift_g = || event_result(character("g"), ICED_CTRL_SHIFT);
    for (connect, alt_r) in [
        (ConnectBarChord::AltR, KeyAction::Ignore),
        (ConnectBarChord::CtrlShift, KeyAction::Send(b"r".to_vec())),
        (ConnectBarChord::Off, KeyAction::Send(b"r".to_vec())),
    ] {
        let _setting = ConnectBarChordSetting::scoped(connect);
        for letter in ["r", "R"] {
            let expected = match (&alt_r, letter) {
                (KeyAction::Send(_), "R") => KeyAction::Send(b"R".to_vec()),
                _ => alt_r.clone(),
            };
            assert_eq!(
                event_result(character(letter), Modifiers::ALT),
                Some(expected),
                "Alt+{letter} under {connect:?}"
            );
        }
        // Ctrl+Shift+G is dropped only while it is the connect bar chord.
        assert_eq!(
            ctrl_shift_g(),
            if connect == ConnectBarChord::CtrlShift {
                Some(KeyAction::Ignore)
            } else {
                Some(KeyAction::Send(b"".to_vec()))
            },
            "Ctrl+Shift+G under {connect:?}"
        );
    }
}

#[test]
fn every_named_chord_is_ignored_by_a_focused_terminal() {
    let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
    let ctrl_alt_shift = Modifiers::CTRL | Modifiers::ALT | Modifiers::SHIFT;
    let mut chords: Vec<(keyboard::Key, Modifiers)> = "twexopbardfk"
        .chars()
        .flat_map(|c| {
            [
                (character(&c.to_string()), ICED_CTRL_SHIFT),
                (
                    character(&c.to_ascii_uppercase().to_string()),
                    ICED_CTRL_SHIFT,
                ),
            ]
        })
        .collect();
    chords.extend([
        (character("r"), Modifiers::ALT),
        (character("R"), Modifiers::ALT),
        (keyboard::Key::Named(Named::Tab), Modifiers::CTRL),
        (keyboard::Key::Named(Named::Tab), ICED_CTRL_SHIFT),
        (keyboard::Key::Named(Named::F6), Modifiers::empty()),
        (keyboard::Key::Named(Named::F6), Modifiers::SHIFT),
    ]);
    for named in [
        Named::ArrowLeft,
        Named::ArrowRight,
        Named::ArrowUp,
        Named::ArrowDown,
    ] {
        chords.push((
            keyboard::Key::Named(named),
            Modifiers::ALT | Modifiers::SHIFT,
        ));
        chords.push((keyboard::Key::Named(named), ctrl_alt_shift));
    }
    for named in [Named::ArrowLeft, Named::ArrowDown] {
        chords.push((
            keyboard::Key::Named(named),
            Modifiers::CTRL | Modifiers::ALT,
        ));
    }
    for (key, modifiers) in chords {
        assert_eq!(
            event_result(key.clone(), modifiers),
            Some(KeyAction::Ignore),
            "{key:?} with {modifiers:?}"
        );
    }
}

#[test]
fn unreserved_keys_still_encode_as_before() {
    let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
    let sends = |key: keyboard::Key, modifiers: Modifiers, bytes: &[u8]| {
        assert_eq!(
            event_result(key.clone(), modifiers),
            Some(KeyAction::Send(bytes.to_vec())),
            "{key:?} with {modifiers:?}"
        );
    };
    // Ctrl+Shift combinations that no shortcut uses keep their control codes.
    sends(character("g"), ICED_CTRL_SHIFT, b"\x07");
    sends(character("n"), ICED_CTRL_SHIFT, b"\x0e");
    sends(character("z"), ICED_CTRL_SHIFT, b"\x1a");
    // Copy and paste keep their local meaning.
    for (letter, action) in [("c", KeyAction::Copy), ("v", KeyAction::Paste)] {
        assert_eq!(
            event_result(character(letter), ICED_CTRL_SHIFT),
            Some(action)
        );
    }
    // Without Shift the same letters are plain Ctrl codes.
    sends(character("a"), Modifiers::CTRL, b"\x01");
    sends(character("d"), Modifiers::CTRL, b"\x04");
    sends(character("t"), Modifiers::CTRL, b"\x14");
    // Chords that only look like the reserved ones.
    sends(
        character("r"),
        Modifiers::CTRL | Modifiers::ALT,
        b"\x1b\x12",
    );
    sends(character("r"), Modifiers::ALT | Modifiers::SHIFT, b"\x1br");
    sends(character("q"), ICED_CTRL_SHIFT, b"\x11");
    sends(character("q"), Modifiers::ALT, b"\x1bq");
    sends(
        keyboard::Key::Named(Named::F6),
        Modifiers::CTRL,
        b"\x1b[17;5~",
    );
    sends(
        keyboard::Key::Named(Named::ArrowUp),
        Modifiers::CTRL | Modifiers::ALT,
        b"\x1b[1;7A",
    );
    sends(
        keyboard::Key::Named(Named::ArrowRight),
        Modifiers::CTRL | Modifiers::ALT,
        b"\x1b[1;7C",
    );
    sends(
        keyboard::Key::Named(Named::ArrowLeft),
        Modifiers::SHIFT,
        b"\x1b[1;2D",
    );
    sends(
        keyboard::Key::Named(Named::Tab),
        Modifiers::SHIFT,
        b"\x1b[Z",
    );
    sends(keyboard::Key::Named(Named::Tab), Modifiers::empty(), b"\t");
    // The clipboard prompt's accept chord is handled before this list is asked, and when no
    // prompt is open it stays an Enter.
    sends(keyboard::Key::Named(Named::Enter), ICED_CTRL_SHIFT, b"\r");
    // Only key presses are keys.
    assert_eq!(
        event_action(
            &keyboard::Event::ModifiersChanged(ICED_CTRL_SHIFT),
            NORMAL,
            KeyContext::default()
        ),
        None
    );
}

#[test]
fn a_prompt_is_answered_with_the_armed_chord_even_though_chords_are_reserved() {
    // `on_keyboard` hands every key to the prompt first and returns, so the reserved list
    // is never asked while one is open; the chord it answers with is not reserved either.
    assert_eq!(
        super::super::clipboard::ACCEPT_CHORD,
        "Ctrl+Shift+Enter",
        "the accept chord this test is about"
    );
    assert_eq!(
        Reserved::of(&keyboard::Key::Named(Named::Enter), ICED_CTRL_SHIFT),
        None
    );
    assert_eq!(
        prompt_key(&keyboard::Key::Named(Named::Enter), ICED_CTRL_SHIFT),
        Some(PromptKey::Enter { chord: true })
    );
}

#[test]
fn iced_key_events_convert() {
    let convert = |key: keyboard::Key,
                   modified: keyboard::Key,
                   code: Code,
                   location: Location,
                   modifiers: Modifiers,
                   text: Option<&str>| {
        key_input(
            &key,
            &modified,
            Physical::Code(code),
            location,
            modifiers,
            text,
        )
    };
    let c = |s: &str| keyboard::Key::Character(s.into());
    let n = keyboard::Key::Named;

    let a = convert(
        c("a"),
        c("A"),
        Code::KeyA,
        Location::Standard,
        Modifiers::SHIFT,
        Some("A"),
    )
    .expect("a");
    assert_eq!(a.key, Key::Char { latin: Some('a') });
    assert_eq!((a.mods, a.text.as_deref()), (SHIFT, Some("A")));

    // Cyrillic layout: Ctrl combinations use the physical key's Latin letter.
    let cyr = convert(
        c("\u{441}"),
        c("\u{441}"),
        Code::KeyC,
        Location::Standard,
        Modifiers::CTRL,
        None,
    )
    .expect("c");
    assert_eq!(enc(&cyr, NORMAL), b"\x03");

    let five = convert(
        c("5"),
        c("5"),
        Code::Numpad5,
        Location::Numpad,
        Modifiers::empty(),
        Some("5"),
    )
    .expect("5");
    assert_eq!(five.key, Key::Keypad(KeypadKey::Digit(5)));
    // NumLock off: the keypad 8 is an up arrow.
    let up = convert(
        n(Named::ArrowUp),
        n(Named::ArrowUp),
        Code::Numpad8,
        Location::Numpad,
        Modifiers::empty(),
        None,
    )
    .expect("up");
    assert_eq!(up.key, Key::Named(NamedKey::Up));
    let enter = convert(
        n(Named::Enter),
        n(Named::Enter),
        Code::NumpadEnter,
        Location::Numpad,
        Modifiers::empty(),
        Some("\r"),
    )
    .expect("enter");
    assert_eq!(enter.key, Key::Keypad(KeypadKey::Enter));

    let space = convert(
        n(Named::Space),
        n(Named::Space),
        Code::Space,
        Location::Standard,
        Modifiers::CTRL,
        None,
    )
    .expect("space");
    assert_eq!(enc(&space, NORMAL), b"\x00");

    assert_eq!(
        convert(
            n(Named::Shift),
            n(Named::Shift),
            Code::ShiftLeft,
            Location::Left,
            Modifiers::SHIFT,
            None
        ),
        None
    );
}

fn report(action: MouseAction, row: usize, col: usize, mods: Mods) -> MouseReport {
    MouseReport {
        action,
        row,
        col,
        mods,
    }
}

/// (event, tracking, encoding, expected). xterm ctlseqs, "Mouse Tracking".
#[test]
fn mouse_reports_match_xterm() {
    use MouseAction::{Motion, Press, Release};
    use MouseButton::*;
    use MouseEncoding as E;
    use MouseTracking as T;
    let at = |action, mods| report(action, 4, 9, mods); // x=10, y=5
    let table: Vec<(MouseReport, T, E, Option<&[u8]>)> = vec![
        // SGR: button number kept on release, final m.
        (
            at(Press(Left), Mods::NONE),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<0;10;5M"),
        ),
        (
            at(Release(Left), Mods::NONE),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<0;10;5m"),
        ),
        (
            at(Press(Right), Mods::NONE),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<2;10;5M"),
        ),
        (
            at(Press(Middle), CTRL),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<17;10;5M"),
        ),
        (
            at(Press(Left), SHIFT),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<4;10;5M"),
        ),
        (
            at(Press(Left), ALT),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<8;10;5M"),
        ),
        (
            at(Press(WheelUp), Mods::NONE),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<64;10;5M"),
        ),
        (
            at(Press(WheelDown), Mods::NONE),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<65;10;5M"),
        ),
        (
            at(Press(WheelLeft), Mods::NONE),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<66;10;5M"),
        ),
        (
            at(Press(WheelRight), Mods::NONE),
            T::Normal,
            E::Sgr,
            Some(b"\x1b[<67;10;5M"),
        ),
        (at(Release(WheelUp), Mods::NONE), T::Normal, E::Sgr, None),
        // Motion: 1000 never, 1002 only with a button held, 1003 always.
        (at(Motion(Some(Left)), Mods::NONE), T::Normal, E::Sgr, None),
        (
            at(Motion(Some(Left)), Mods::NONE),
            T::ButtonEvent,
            E::Sgr,
            Some(b"\x1b[<32;10;5M"),
        ),
        (at(Motion(None), Mods::NONE), T::ButtonEvent, E::Sgr, None),
        (
            at(Motion(None), Mods::NONE),
            T::AnyEvent,
            E::Sgr,
            Some(b"\x1b[<35;10;5M"),
        ),
        (
            at(Motion(Some(Right)), CTRL),
            T::AnyEvent,
            E::Sgr,
            Some(b"\x1b[<50;10;5M"),
        ),
        // Default encoding: 32 + value bytes, release is button 3.
        (
            at(Press(Left), Mods::NONE),
            T::Normal,
            E::Default,
            Some(b"\x1b[M *%"),
        ),
        (
            at(Release(Left), Mods::NONE),
            T::Normal,
            E::Default,
            Some(b"\x1b[M#*%"),
        ),
        (
            at(Press(WheelUp), Mods::NONE),
            T::Normal,
            E::Default,
            Some(b"\x1b[M`*%"),
        ),
        // X10 (9): presses only, no modifiers, no wheel.
        (
            at(Press(Left), CTRL),
            T::X10,
            E::Default,
            Some(b"\x1b[M *%"),
        ),
        (at(Release(Left), Mods::NONE), T::X10, E::Default, None),
        (at(Press(WheelUp), Mods::NONE), T::X10, E::Default, None),
        // urxvt (1015): decimal, 32 + value, release is button 3.
        (
            at(Press(Left), Mods::NONE),
            T::Normal,
            E::Urxvt,
            Some(b"\x1b[32;10;5M"),
        ),
        (
            at(Release(Left), Mods::NONE),
            T::Normal,
            E::Urxvt,
            Some(b"\x1b[35;10;5M"),
        ),
        // Off: nothing.
        (at(Press(Left), Mods::NONE), T::Off, E::Sgr, None),
    ];
    for (event, tracking, encoding, expected) in table {
        assert_eq!(
            encode_mouse(&event, tracking, encoding).as_deref(),
            expected,
            "{event:?} {tracking:?} {encoding:?}"
        );
    }
}

#[test]
fn legacy_mouse_encodings_have_coordinate_limits() {
    let far = |col| report(MouseAction::Press(MouseButton::Left), 0, col, Mods::NONE);
    // Default: 32 + 223 = 255 is the last encodable column.
    assert_eq!(
        encode_mouse(&far(222), MouseTracking::Normal, MouseEncoding::Default),
        Some(b"\x1b[M \xff!".to_vec())
    );
    assert_eq!(
        encode_mouse(&far(223), MouseTracking::Normal, MouseEncoding::Default),
        None
    );
    // UTF-8 (1005): columns past 95 become two-byte characters.
    let utf8 =
        encode_mouse(&far(299), MouseTracking::Normal, MouseEncoding::Utf8).expect("in range");
    assert_eq!(
        utf8,
        [b"\x1b[M ".as_slice(), "\u{14c}".as_bytes(), b"!"].concat()
    );
    assert_eq!(
        encode_mouse(&far(2015), MouseTracking::Normal, MouseEncoding::Utf8),
        None
    );
    // SGR has no limit.
    assert_eq!(
        encode_mouse(&far(999), MouseTracking::Normal, MouseEncoding::Sgr),
        Some(b"\x1b[<0;1000;1M".to_vec())
    );
}

#[test]
fn a_pad_zooms_one_notch_per_three_rows_of_movement_and_keeps_the_remainder() {
    let mut wheel = WheelAccumulator::default();
    assert_eq!(wheel.notches(WheelDelta::Lines(1.0), 16.0), 1);
    assert_eq!(wheel.notches(WheelDelta::Lines(-2.0), 16.0), -2);
    assert_eq!(wheel.notches(WheelDelta::Pixels(32.0), 16.0), 0, "two rows");
    assert_eq!(
        wheel.notches(WheelDelta::Pixels(16.0), 16.0),
        1,
        "the third row"
    );
}

#[test]
fn ctrl_zero_alone_is_the_zoom_reset_chord() {
    let zero = || keyboard::Key::Character("0".into());
    assert!(is_zoom_reset(&key_event(zero(), Modifiers::CTRL, false)));
    for other in [
        Modifiers::empty(),
        ICED_CTRL_SHIFT,
        Modifiers::CTRL.union(Modifiers::ALT),
    ] {
        assert!(
            !is_zoom_reset(&key_event(zero(), other, false)),
            "{other:?}"
        );
    }
    let one = keyboard::Key::Character("1".into());
    assert!(!is_zoom_reset(&key_event(one, Modifiers::CTRL, false)));
}

#[test]
fn wheel_deltas_accumulate_into_rows() {
    let mut wheel = WheelAccumulator::default();
    assert_eq!(wheel.rows(WheelDelta::Lines(1.0), 16.0), 3);
    assert_eq!(wheel.rows(WheelDelta::Lines(-1.0), 16.0), -3);
    assert_eq!(wheel.rows(WheelDelta::Pixels(10.0), 16.0), 0);
    assert_eq!(
        wheel.rows(WheelDelta::Pixels(10.0), 16.0),
        1,
        "fractions carry"
    );
    assert_eq!(
        wheel.rows(WheelDelta::Pixels(-4.0), 16.0),
        0,
        "direction change drops the carry"
    );
    assert_eq!(wheel.rows(WheelDelta::Lines(f32::NAN), 16.0), 0);
}

#[test]
fn autoscroll_speeds_up_with_distance_and_is_capped() {
    // One row right at the edge, one more per cell of distance; the sign is the side.
    assert_eq!(autoscroll_rows(0.0, 16.0), 0);
    assert_eq!(autoscroll_rows(1.0, 16.0), 1);
    assert_eq!(autoscroll_rows(15.9, 16.0), 1);
    assert_eq!(autoscroll_rows(16.0, 16.0), 2);
    assert_eq!(autoscroll_rows(-48.0, 16.0), -4);
    assert_eq!(autoscroll_rows(10_000.0, 16.0), AUTOSCROLL_MAX_ROWS);
    assert_eq!(autoscroll_rows(-10_000.0, 16.0), -AUTOSCROLL_MAX_ROWS);
    for bad in [f32::NAN, f32::INFINITY] {
        assert_eq!(autoscroll_rows(bad, 16.0), 0);
    }
    for bad in [0.0, -16.0, f32::NAN] {
        assert_eq!(autoscroll_rows(20.0, bad), 0);
    }
}

#[test]
fn horizontal_wheel_buttons_encode_in_the_modern_and_legacy_encodings() {
    let at = |button| MouseReport {
        action: MouseAction::Press(button),
        row: 1,
        col: 2,
        mods: Mods::NONE,
    };
    let encode = |button, encoding| encode_mouse(&at(button), MouseTracking::Normal, encoding);
    assert_eq!(
        encode(MouseButton::WheelLeft, MouseEncoding::Sgr),
        Some(b"\x1b[<66;3;2M".to_vec())
    );
    assert_eq!(
        encode(MouseButton::WheelRight, MouseEncoding::Sgr),
        Some(b"\x1b[<67;3;2M".to_vec())
    );
    assert_eq!(
        encode(MouseButton::WheelLeft, MouseEncoding::Default),
        Some(b"\x1b[Mb#\"".to_vec())
    );
    assert_eq!(
        encode(MouseButton::WheelRight, MouseEncoding::Default),
        Some(b"\x1b[Mc#\"".to_vec())
    );
}

#[test]
fn clicks_count_up_to_three_on_the_same_cell() {
    let mut clicks = ClickTracker::default();
    let t0 = Instant::now();
    assert_eq!(clicks.press(t0, 1, 1), 1);
    assert_eq!(clicks.press(t0 + Duration::from_millis(100), 1, 1), 2);
    assert_eq!(clicks.press(t0 + Duration::from_millis(200), 1, 1), 3);
    assert_eq!(clicks.press(t0 + Duration::from_millis(300), 1, 1), 1);
    assert_eq!(
        clicks.press(t0 + Duration::from_millis(350), 1, 2),
        1,
        "moved"
    );
    assert_eq!(
        clicks.press(t0 + Duration::from_secs(2), 1, 2),
        1,
        "too slow"
    );
}

#[test]
fn pointer_positions_map_to_cells_and_edges() {
    let geometry = CellGeometry {
        cell_width: 12.0,
        cell_height: 24.0,
        padding: 6.0,
        scale: 1.5,
        rows: 10,
        cols: 20,
    };
    // Logical (10, 20) -> physical (15, 30) -> grid (9, 24) -> cell (0.75, 1.0).
    assert_eq!(
        geometry.pointer_cell(Point::new(10.0, 20.0), false),
        Some(PointerCell {
            row: 1,
            col: 0,
            boundary: 1
        })
    );
    assert_eq!(geometry.pointer_cell(Point::new(1.0, 1.0), false), None);
    assert_eq!(
        geometry.pointer_cell(Point::new(-50.0, 900.0), true),
        Some(PointerCell {
            row: 9,
            col: 0,
            boundary: 0
        })
    );
    assert_eq!(geometry.pointer_cell(Point::new(f32::NAN, 1.0), true), None);
    assert_eq!(
        geometry.cell_rect(3, 5, 2),
        Rectangle {
            x: 44.0,
            y: 52.0,
            width: 16.0,
            height: 16.0
        }
    );
}

fn parser(cols: usize, text: &str) -> TermParser {
    let mut parser = TermParser::new(
        Grid::new(4, cols),
        Scrollback::default(),
        Box::new(EscapePolicy::default()),
        Box::new(NullReply),
    );
    parser.feed(text.as_bytes());
    parser
}

fn point(abs: u64, col: usize) -> HistoryPoint {
    HistoryPoint {
        abs,
        col,
        boundary: col,
    }
}

fn selected(parser: &TermParser, span: Span) -> String {
    let (grid, sb) = (parser.grid(), parser.scrollback());
    if span.block {
        return block_text(grid, sb, &span);
    }
    let mut grid = grid.clone();
    let start = grid
        .anchor_at(sb, span.start.0, span.start.1)
        .expect("start");
    let end = grid.anchor_at(sb, span.end.0, span.end.1).expect("end");
    grid.set_selection(Some(transitus_term::selection::Selection::new(start, end)));
    grid.selection_text(sb).expect("text")
}

#[test]
fn double_click_selects_words_across_soft_wraps() {
    // 10 columns: "see host.example:22 now" wraps after "see host." .
    let parser = parser(10, "see host.example:22 now, ok");
    let (grid, sb) = (parser.grid(), parser.scrollback());
    let delimiters = LEGACY_WORD_DELIMITERS;
    let word = |abs, col| {
        let at = point(abs, col);
        let span = span(grid, sb, SelectMode::Word, at, at, delimiters).expect("span");
        selected(&parser, span)
    };
    assert_eq!(word(0, 1), "see");
    assert_eq!(
        word(0, 6),
        "host.example:22",
        "wrapped word, colon included in the legacy set"
    );
    assert_eq!(word(1, 3), "host.example:22");
    assert_eq!(word(2, 3), ",", "delimiters select alone");
    assert_eq!(word(0, 3), " ");
    // Dragging from one word to another selects both whole.
    let drag = span(
        grid,
        sb,
        SelectMode::Word,
        point(0, 1),
        point(2, 1),
        delimiters,
    )
    .expect("span");
    assert_eq!(selected(&parser, drag), "see host.example:22 now");
}

/// The word a double-click at `col` of a one-line `text` selects with `delimiters`.
fn word_at(text: &str, col: usize, delimiters: &str) -> String {
    let parser = parser(80, text);
    let (grid, sb) = (parser.grid(), parser.scrollback());
    let (start, end) = word_span(grid, sb, 0, col, delimiters).expect("word");
    let span = Span {
        start,
        end,
        block: false,
    };
    selected(&parser, span)
}

#[test]
fn word_span_with_the_default_set_stops_at_colons_commas_quotes_and_angle_brackets() {
    let delimiters = DEFAULT_WORD_DELIMITERS;
    let text = "ssh root@db.lab:2222 a,b \"q\" <x> ~/my-dir/file_v1.2";
    let at = |needle: &str| text.find(needle).expect(needle);
    assert_eq!(word_at(text, at("db"), delimiters), "db.lab");
    assert_eq!(word_at(text, at("2222"), delimiters), "2222");
    assert_eq!(word_at(text, at(":"), delimiters), ":");
    assert_eq!(word_at(text, at("a,"), delimiters), "a");
    assert_eq!(word_at(text, at(",b") + 1, delimiters), "b");
    assert_eq!(word_at(text, at("\"q"), delimiters), "\"");
    assert_eq!(word_at(text, at("q\""), delimiters), "q");
    assert_eq!(word_at(text, at("<x"), delimiters), "<");
    assert_eq!(word_at(text, at("x>"), delimiters), "x");
    assert_eq!(
        word_at(text, at("my-dir"), delimiters),
        "/my-dir/file_v1.2",
        "- . / _ stay in words"
    );
    assert_eq!(
        word_at("host:port", 0, LEGACY_WORD_DELIMITERS),
        "host:port",
        "the legacy set keeps host:port whole"
    );
}

#[test]
fn word_span_follows_a_custom_set_and_whitespace_always_ends_a_word() {
    assert_eq!(word_at("a-b c.d", 0, "-"), "a");
    assert_eq!(word_at("a-b c.d", 2, "-"), "b");
    assert_eq!(word_at("a-b c.d", 4, "-"), "c.d");
    assert_eq!(
        word_at("a,b:c d", 0, ""),
        "a,b:c",
        "no delimiters, only whitespace"
    );
    assert_eq!(word_at("a\tb", 0, "x"), "a");
}

#[test]
fn triple_click_selects_the_logical_line() {
    let parser = parser(10, "first line that wraps\r\nsecond");
    let (grid, sb) = (parser.grid(), parser.scrollback());
    let line = |from, to| span(grid, sb, SelectMode::Line, from, to, LEGACY_WORD_DELIMITERS);
    let one = line(point(1, 2), point(1, 2)).expect("line");
    assert_eq!(selected(&parser, one), "first line that wraps");
    let both = line(point(0, 0), point(3, 0)).expect("lines");
    assert_eq!(selected(&parser, both), "first line that wraps\nsecond");
}

#[test]
fn cell_and_block_drags() {
    let parser = parser(10, "abcdefgh\r\n12345678\r\nABCDEFGH");
    let (grid, sb) = (parser.grid(), parser.scrollback());
    let edge = |abs, boundary| HistoryPoint {
        abs,
        col: boundary,
        boundary,
    };
    let cells =
        span(grid, sb, SelectMode::Cell, edge(1, 6), edge(0, 2), "").expect("backwards drag");
    assert_eq!(selected(&parser, cells), "cdefgh\n123456");
    assert_eq!(
        span(grid, sb, SelectMode::Cell, edge(0, 2), edge(0, 2), ""),
        None,
        "a click selects nothing"
    );
    let block = span(grid, sb, SelectMode::Block, edge(2, 5), edge(0, 2), "").expect("block");
    assert_eq!(
        block,
        Span {
            start: (0, 2),
            end: (2, 5),
            block: true
        }
    );
    assert_eq!(selected(&parser, block), "cde\n345\nCDE");
}

#[test]
fn select_mode_follows_clicks_and_alt() {
    assert_eq!(select_mode(1, Mods::NONE), SelectMode::Cell);
    assert_eq!(select_mode(1, ALT), SelectMode::Block);
    assert_eq!(select_mode(2, ALT), SelectMode::Word);
    assert_eq!(select_mode(3, Mods::NONE), SelectMode::Line);
}

#[test]
fn only_plain_web_and_mail_links_open() {
    for ok in [
        "https://example.com/a?b=c&d=e#f",
        "HTTP://example.com",
        "mailto:ops@example.com",
    ] {
        assert!(is_openable(ok), "{ok}");
    }
    for bad in [
        "file:///etc/passwd",
        "ms-msdt:/id PCWDiagnostic",
        "javascript:alert(1)",
        "https://example.com/a b",
        "https://example.com/\"quoted\"",
        "https://ex\u{e4}mple.com",
        "https:",
        "no-scheme",
    ] {
        assert!(!is_openable(bad), "{bad}");
    }
}

#[test]
fn a_user_name_before_the_host_is_refused() {
    let filler = "a".repeat(500);
    for bad in [
        format!("https://login.bank.example-{filler}@evil.example/"),
        "https://user:pass@example.com/".to_owned(),
    ] {
        assert!(!is_openable(&bad), "{bad}");
    }
    // An `@` past the host belongs to the path or query.
    assert!(is_openable("https://example.com/@user?to=a@b.example"));
}

#[test]
fn the_link_target_is_the_host_the_browser_uses() {
    let label = |uri| LinkTarget::parse(uri).map(|target| target.label());
    for (uri, target) in [
        ("https://Example.COM/a?b=c#d", "https://example.com"),
        ("HTTP://example.com:8080", "http://example.com:8080"),
        ("https://example.com:/x", "https://example.com"),
        ("https://[2001:DB8::1]:8443/x", "https://[2001:db8::1]:8443"),
        ("http://[::1]", "http://[::1]"),
        (
            "https:\\\\evil.example\\good.example",
            "https://evil.example",
        ),
        ("https:evil.example", "https://evil.example"),
        ("http://good.example\\@evil.example/", "http://good.example"),
        ("http://192.0.2.1:80", "http://192.0.2.1:80"),
        (
            "mailto:ops@example.com?subject=hi",
            "mailto:ops@example.com",
        ),
    ] {
        assert_eq!(label(uri).as_deref(), Some(target), "{uri}");
    }
    for bad in [
        "https://",
        "https://:443/",
        "https://example.com:65536/",
        "https://example.com:+80/",
        "https://example.com:http/",
        "https://%65vil.example/",
        "https://[::1/",
        "https://[]/",
        "https://[fe80::1%25eth0]/",
    ] {
        assert_eq!(label(bad), None, "{bad}");
    }
    let long = format!("https://{}.example/", "a".repeat(MAX_LINK_HOST_CHARS));
    assert_eq!(label(&long), None);
}
