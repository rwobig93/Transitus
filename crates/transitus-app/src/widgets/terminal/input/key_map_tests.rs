use iced::keyboard::key::{Code, Named, NativeCode, Physical};
use iced::keyboard::{self, Location, Modifiers};
use transitus_core::model::{
    ChordKey, KeyAction as Binding, KeyBinding, KeyChord, KeyMappingProfile, KeyMappingProfileId,
};
use transitus_core::profiles::builtin_key_mapping::{get, id_of};

use super::*;
use crate::reserved_keys::Reserved;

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

fn builtin(slug: &str) -> KeyMap {
    KeyMap::of(get(id_of(slug).expect("registered")).expect("built-in"))
}

fn mapping(bindings: Vec<KeyBinding>) -> KeyMap {
    KeyMap::of(&KeyMappingProfile {
        id: KeyMappingProfileId::random(),
        name: "test".into(),
        bindings,
        schema_version: KeyMappingProfile::SCHEMA_VERSION,
    })
}

fn named(key: NamedKey, mods: Mods) -> KeyInput {
    KeyInput {
        key: Key::Named(key),
        mods,
        text: None,
    }
}

fn mods(ctrl: bool, alt: bool, shift: bool, logo: bool) -> Mods {
    Mods {
        shift,
        alt,
        ctrl,
        logo,
    }
}

/// Every combination of Shift, Alt, Ctrl and Logo.
fn every_mods() -> impl Iterator<Item = Mods> {
    (0..16u8).map(|bits| mods(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0))
}

/// Every named key the terminal encodes, F1 to F24 included.
fn every_named() -> impl Iterator<Item = NamedKey> {
    [
        NamedKey::Enter,
        NamedKey::Tab,
        NamedKey::Backspace,
        NamedKey::Escape,
        NamedKey::Up,
        NamedKey::Down,
        NamedKey::Left,
        NamedKey::Right,
        NamedKey::Home,
        NamedKey::End,
        NamedKey::Insert,
        NamedKey::Delete,
        NamedKey::PageUp,
        NamedKey::PageDown,
    ]
    .into_iter()
    .chain((1..=24).map(NamedKey::F))
}

fn act(input: &KeyInput, modes: KeyModes, keys: &KeyMap) -> KeyAction {
    key_action(
        input,
        modes,
        KeyContext {
            keys,
            ..KeyContext::default()
        },
    )
}

#[test]
fn the_default_mapping_sends_what_the_terminal_sends_without_one() {
    let default = builtin("default");
    assert!(default.is_empty());
    for modes in [NORMAL, APP] {
        for key in every_named() {
            for mods in every_mods() {
                let input = named(key, mods);
                assert_eq!(
                    act(&input, modes, &default),
                    key_action(&input, modes, KeyContext::default()),
                    "{key:?} with {mods:?}"
                );
                assert_eq!(default.encode(&input, modes), encode_key(&input, modes));
            }
        }
    }
    let ctrl = mods(true, false, false, false);
    for (input, bytes) in [
        (named(NamedKey::Backspace, Mods::NONE), &b"\x7f"[..]),
        (named(NamedKey::Home, Mods::NONE), b"\x1b[H"),
        (named(NamedKey::Delete, Mods::NONE), b"\x1b[3~"),
        (named(NamedKey::Left, ctrl), b"\x1b[1;5D"),
        (named(NamedKey::F(5), Mods::NONE), b"\x1b[15~"),
    ] {
        assert_eq!(
            act(&input, NORMAL, &default),
            KeyAction::Send(bytes.to_vec())
        );
    }
}

#[test]
fn network_gear_sends_the_emacs_line_editing_keys() {
    let gear = builtin("network-gear");
    let ctrl = mods(true, false, false, false);
    let bound: [(NamedKey, Mods, &[u8]); 11] = [
        (NamedKey::Backspace, Mods::NONE, b"\x08"),
        (NamedKey::Delete, Mods::NONE, b"\x04"),
        (NamedKey::Home, Mods::NONE, b"\x01"),
        (NamedKey::End, Mods::NONE, b"\x05"),
        (NamedKey::Left, ctrl, b"\x1bb"),
        (NamedKey::Right, ctrl, b"\x1bf"),
        (NamedKey::Up, ctrl, b"\x10"),
        (NamedKey::Down, ctrl, b"\x0e"),
        (NamedKey::Backspace, ctrl, b"\x17"),
        (NamedKey::Delete, ctrl, b"\x1bd"),
        (NamedKey::End, ctrl, b"\x0b"),
    ];
    for modes in [NORMAL, APP] {
        for (key, mods, bytes) in bound {
            assert_eq!(
                act(&named(key, mods), modes, &gear),
                KeyAction::Send(bytes.to_vec()),
                "{key:?} with {mods:?}"
            );
        }
    }
    // A chord the mapping does not bind keeps its encoding, the modifiers included.
    for input in [
        named(NamedKey::Left, Mods::NONE),
        named(NamedKey::Up, Mods::NONE),
        named(NamedKey::Home, mods(false, false, true, false)),
        named(NamedKey::Backspace, mods(false, true, false, false)),
        named(NamedKey::Left, mods(true, false, true, false)),
        named(NamedKey::Enter, Mods::NONE),
    ] {
        assert_eq!(
            act(&input, APP, &gear),
            key_action(&input, APP, KeyContext::default()),
            "{input:?}"
        );
    }
}

#[test]
fn a_binding_that_sends_nothing_swallows_the_key() {
    let map = mapping(vec![KeyBinding {
        chord: KeyChord::plain(ChordKey::End),
        action: Binding::Ignore,
    }]);
    let end = named(NamedKey::End, Mods::NONE);
    assert_eq!(act(&end, NORMAL, &map), KeyAction::Swallow);
    assert_eq!(map.encode(&end, NORMAL), None);
}

#[test]
fn the_first_binding_of_a_chord_wins_and_an_unencodable_one_is_left_out() {
    let home = KeyChord::plain(ChordKey::Home);
    let map = mapping(vec![
        KeyBinding::send(home, "{key:ctrl-a}"),
        KeyBinding::send(home, "{key:ctrl-e}"),
        KeyBinding::send(KeyChord::plain(ChordKey::End), "{key:nope}"),
    ]);
    assert_eq!(
        act(&named(NamedKey::Home, Mods::NONE), NORMAL, &map),
        KeyAction::Send(vec![0x01])
    );
    assert_eq!(
        act(&named(NamedKey::End, Mods::NONE), NORMAL, &map),
        KeyAction::Send(b"\x1b[F".to_vec())
    );
}

/// A map binding every chord a mapping can name, to `X`.
fn binding_everything() -> KeyMap {
    mapping(
        ChordKey::all()
            .flat_map(|key| {
                (0..8u8).map(move |bits| KeyChord {
                    key,
                    ctrl: bits & 1 != 0,
                    alt: bits & 2 != 0,
                    shift: bits & 4 != 0,
                })
            })
            .map(|chord| KeyBinding::send(chord, "X"))
            .collect(),
    )
}

#[test]
fn local_shortcuts_stay_ahead_of_a_mapping() {
    let all = binding_everything();
    let shift = mods(false, false, true, false);
    let ctrl = mods(true, false, false, false);
    assert_eq!(
        act(&named(NamedKey::Insert, ctrl), NORMAL, &all),
        KeyAction::Copy
    );
    assert_eq!(
        act(&named(NamedKey::Insert, shift), NORMAL, &all),
        KeyAction::Paste
    );
    assert_eq!(
        act(&named(NamedKey::PageUp, shift), NORMAL, &all),
        KeyAction::ScrollPage(-1)
    );
    assert_eq!(
        act(&named(NamedKey::PageDown, shift), NORMAL, &all),
        KeyAction::ScrollPage(1)
    );
    // On the alternate screen Shift+PageUp is the host's, so the mapping decides it.
    let alt_screen = KeyContext {
        alt_screen: true,
        keys: &all,
        ..KeyContext::default()
    };
    assert_eq!(
        key_action(&named(NamedKey::PageUp, shift), NORMAL, alt_screen),
        KeyAction::Send(b"X".to_vec())
    );
}

fn press(key: keyboard::Key, modifiers: Modifiers) -> keyboard::Event {
    keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: Physical::Unidentified(NativeCode::Unidentified),
        location: Location::Standard,
        modifiers,
        text: None,
        repeat: false,
    }
}

#[test]
fn app_reserved_chords_never_reach_a_mapping() {
    let all = binding_everything();
    let ctx = KeyContext {
        keys: &all,
        ..KeyContext::default()
    };
    let flags = [
        Modifiers::CTRL,
        Modifiers::SHIFT,
        Modifiers::ALT,
        Modifiers::LOGO,
    ];
    let keys = [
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
        Named::F4,
        Named::F6,
        Named::F10,
        Named::F11,
        Named::F12,
    ];
    let mut reserved = 0;
    for named in keys {
        for bits in 0..16usize {
            let modifiers = flags
                .iter()
                .enumerate()
                .filter(|(bit, _)| bits & (1 << bit) != 0)
                .fold(Modifiers::empty(), |all, (_, flag)| all | *flag);
            let key = keyboard::Key::Named(named);
            let event = press(key.clone(), modifiers);
            let action = event_action(&event, NORMAL, ctx);
            if Reserved::of(&key, modifiers).is_some() {
                reserved += 1;
                assert_eq!(action, Some(KeyAction::Ignore), "{named:?} {modifiers:?}");
            } else if !modifiers.logo() {
                assert!(
                    matches!(action, Some(KeyAction::Send(ref bytes)) if bytes == b"X")
                        || matches!(
                            action,
                            Some(KeyAction::Copy | KeyAction::Paste | KeyAction::ScrollPage(_))
                        ),
                    "{named:?} {modifiers:?} gave {action:?}"
                );
            }
        }
    }
    assert!(reserved > 0, "the app reserves some named chords");
}

fn numpad(code: Code, modified: keyboard::Key) -> KeyInput {
    key_input(
        &modified,
        &modified,
        Physical::Code(code),
        Location::Numpad,
        Modifiers::empty(),
        None,
    )
    .expect("input")
}

#[test]
fn a_chord_is_a_named_key_with_ctrl_alt_and_shift() {
    assert_eq!(
        chord_of(&named(NamedKey::Left, mods(true, false, false, false))),
        Some(KeyChord::ctrl(ChordKey::Left))
    );
    assert_eq!(
        chord_of(&named(NamedKey::F(24), mods(true, true, true, false))),
        Some(KeyChord {
            key: ChordKey::F(24),
            ctrl: true,
            alt: true,
            shift: true,
        })
    );
    for unbindable in [
        named(NamedKey::Left, mods(false, false, false, true)),
        named(NamedKey::Enter, Mods::NONE),
        named(NamedKey::Tab, Mods::NONE),
        named(NamedKey::Escape, Mods::NONE),
        named(NamedKey::F(25), Mods::NONE),
        KeyInput {
            key: Key::Char { latin: Some('a') },
            mods: Mods::NONE,
            text: Some("a".into()),
        },
    ] {
        assert_eq!(chord_of(&unbindable), None, "{unbindable:?}");
    }
    // The keypad with NumLock off is the navigation key it stands for; with NumLock on it is a
    // digit, which no mapping binds.
    assert_eq!(
        chord_of(&numpad(Code::Numpad7, keyboard::Key::Named(Named::Home))),
        Some(KeyChord::plain(ChordKey::Home))
    );
    assert_eq!(
        chord_of(&numpad(Code::Numpad7, keyboard::Key::Character("7".into()))),
        None
    );
}
