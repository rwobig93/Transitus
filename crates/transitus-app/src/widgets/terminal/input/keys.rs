use iced::keyboard::key::{Code, Named, Physical};
use iced::keyboard::{self, Location};
use transitus_term::csi::Modes;

use super::KeyMap;
use crate::reserved_keys::Reserved;

pub(super) const ESC: u8 = 0x1b;

/// Modifier state of a key or pointer event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Mods {
    pub shift: bool,
    pub alt: bool,
    pub ctrl: bool,
    /// Super/Windows key: left to the OS, never encoded.
    pub logo: bool,
}

impl Mods {
    pub const NONE: Self = Self {
        shift: false,
        alt: false,
        ctrl: false,
        logo: false,
    };

    /// xterm's modifier parameter: 1 plus Shift 1, Alt 2, Ctrl 4.
    pub fn param(self) -> u8 {
        1 + u8::from(self.shift) + 2 * u8::from(self.alt) + 4 * u8::from(self.ctrl)
    }

    pub(super) fn from_iced(modifiers: keyboard::Modifiers) -> Self {
        Self {
            shift: modifiers.shift(),
            alt: modifiers.alt(),
            ctrl: modifiers.control(),
            logo: modifiers.logo(),
        }
    }
}

/// A key with a fixed encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NamedKey {
    Enter,
    Tab,
    Backspace,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Insert,
    Delete,
    PageUp,
    PageDown,
    /// F1 to F24.
    F(u8),
}

/// A numeric keypad key with NumLock on (with NumLock off the keypad sends [`NamedKey`]s).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeypadKey {
    Digit(u8),
    Decimal,
    Enter,
    Add,
    Subtract,
    Multiply,
    Divide,
    Equal,
    Comma,
}

/// A key press, independent of iced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    Named(NamedKey),
    Keypad(KeypadKey),
    /// A character key; `latin` is its unmodified Latin letter or digit (from the physical key
    /// on non-Latin layouts), used for Ctrl combinations.
    Char {
        latin: Option<char>,
    },
}

/// One key press: the key, its modifiers and the text the layout produced for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInput {
    pub key: Key,
    pub mods: Mods,
    pub text: Option<String>,
}

/// The DEC modes that change what keys send.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyModes {
    /// DECCKM.
    pub app_cursor: bool,
    /// DECKPAM.
    pub app_keypad: bool,
    /// LNM: Enter sends CR LF.
    pub newline: bool,
}

impl KeyModes {
    pub fn from_modes(modes: &Modes) -> Self {
        Self {
            app_cursor: modes.app_cursor_keys,
            app_keypad: modes.app_keypad,
            newline: modes.linefeed_newline,
        }
    }
}

/// The bytes xterm sends for `input` in `modes`; `None` when the key sends nothing.
pub fn encode_key(input: &KeyInput, modes: KeyModes) -> Option<Vec<u8>> {
    if input.mods.logo {
        return None;
    }
    match input.key {
        Key::Named(named) => encode_named(named, input.mods, modes),
        Key::Keypad(key) => Some(encode_keypad(key, input.mods, modes, input.text.as_deref())),
        Key::Char { latin } => encode_char(latin, input.text.as_deref(), input.mods),
    }
}

fn with_alt(alt: bool, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 1);
    if alt {
        out.push(ESC);
    }
    out.extend_from_slice(bytes);
    out
}

fn tilde(code: u8, param: u8) -> Vec<u8> {
    if param > 1 {
        format!("\x1b[{code};{param}~").into_bytes()
    } else {
        format!("\x1b[{code}~").into_bytes()
    }
}

/// `CSI 1 ; m final` when modified, else `SS3 final` or `CSI final`.
fn cursor_style_key(fin: u8, param: u8, ss3: bool) -> Vec<u8> {
    if param > 1 {
        format!("\x1b[1;{param}{}", char::from(fin)).into_bytes()
    } else if ss3 {
        vec![ESC, b'O', fin]
    } else {
        vec![ESC, b'[', fin]
    }
}

fn encode_named(key: NamedKey, m: Mods, modes: KeyModes) -> Option<Vec<u8>> {
    let param = m.param();
    Some(match key {
        NamedKey::Enter => with_alt(m.alt, if modes.newline { b"\r\n" } else { b"\r" }),
        NamedKey::Tab if m.shift => with_alt(m.alt, b"\x1b[Z"),
        NamedKey::Tab => with_alt(m.alt, b"\t"),
        NamedKey::Backspace => with_alt(m.alt, if m.ctrl { b"\x08" } else { b"\x7f" }),
        NamedKey::Escape => with_alt(m.alt, b"\x1b"),
        NamedKey::Up => cursor_style_key(b'A', param, modes.app_cursor),
        NamedKey::Down => cursor_style_key(b'B', param, modes.app_cursor),
        NamedKey::Right => cursor_style_key(b'C', param, modes.app_cursor),
        NamedKey::Left => cursor_style_key(b'D', param, modes.app_cursor),
        NamedKey::Home => cursor_style_key(b'H', param, modes.app_cursor),
        NamedKey::End => cursor_style_key(b'F', param, modes.app_cursor),
        NamedKey::Insert => tilde(2, param),
        NamedKey::Delete => tilde(3, param),
        NamedKey::PageUp => tilde(5, param),
        NamedKey::PageDown => tilde(6, param),
        NamedKey::F(n) => return function_key(n, m),
    })
}

/// F1-F12 as xterm sends them; F13-F24 are Shift+F1-F12, matching xterm's terminfo `kf13`...
fn function_key(n: u8, m: Mods) -> Option<Vec<u8>> {
    let (n, m) = if (13..=24).contains(&n) {
        (n - 12, Mods { shift: true, ..m })
    } else {
        (n, m)
    };
    let param = m.param();
    match n {
        1..=4 => Some(cursor_style_key(b"PQRS"[usize::from(n - 1)], param, true)),
        5..=12 => Some(tilde(
            [15, 17, 18, 19, 20, 21, 23, 24][usize::from(n - 5)],
            param,
        )),
        _ => None,
    }
}

fn encode_keypad(key: KeypadKey, m: Mods, modes: KeyModes, text: Option<&str>) -> Vec<u8> {
    if modes.app_keypad {
        let fin = match key {
            KeypadKey::Digit(d) => b'p' + d.min(9),
            KeypadKey::Decimal => b'n',
            KeypadKey::Enter => b'M',
            KeypadKey::Add => b'k',
            KeypadKey::Subtract => b'm',
            KeypadKey::Multiply => b'j',
            KeypadKey::Divide => b'o',
            KeypadKey::Equal => b'X',
            KeypadKey::Comma => b'l',
        };
        return vec![ESC, b'O', fin];
    }
    if key == KeypadKey::Enter {
        return with_alt(m.alt, if modes.newline { b"\r\n" } else { b"\r" });
    }
    let fallback = match key {
        KeypadKey::Digit(d) => char::from(b'0' + d.min(9)),
        KeypadKey::Decimal => '.',
        KeypadKey::Add => '+',
        KeypadKey::Subtract => '-',
        KeypadKey::Multiply => '*',
        KeypadKey::Divide => '/',
        KeypadKey::Equal => '=',
        KeypadKey::Comma | KeypadKey::Enter => ',',
    };
    // The layout's text wins (a decimal comma on German layouts).
    let text = printable(text).map_or_else(|| fallback.to_string(), str::to_owned);
    with_alt(m.alt, text.as_bytes())
}

fn printable(text: Option<&str>) -> Option<&str> {
    text.filter(|t| !t.is_empty() && !t.chars().any(char::is_control))
}

/// Ctrl+`c` as a C0 code (xterm's table, including the digit row aliases).
fn ctrl_byte(c: char) -> Option<u8> {
    Some(match c.to_ascii_lowercase() {
        c @ 'a'..='z' => c as u8 - b'a' + 1,
        '@' | ' ' | '2' => 0,
        '[' | '3' => 0x1b,
        '\\' | '4' => 0x1c,
        ']' | '5' => 0x1d,
        '^' | '6' => 0x1e,
        '_' | '-' | '7' | '/' => 0x1f,
        '8' | '?' => 0x7f,
        _ => return None,
    })
}

fn encode_char(latin: Option<char>, text: Option<&str>, m: Mods) -> Option<Vec<u8>> {
    let text = printable(text);
    if m.ctrl {
        // Ctrl+Alt producing a different printable character is AltGr (Windows layouts).
        if m.alt
            && let Some(t) = text
            && latin.is_none_or(|l| !t.eq_ignore_ascii_case(l.encode_utf8(&mut [0; 4])))
        {
            return Some(t.as_bytes().to_vec());
        }
        return match latin.and_then(ctrl_byte) {
            Some(byte) => Some(with_alt(m.alt, &[byte])),
            // Ctrl with a key that has no control code (Ctrl+1, Ctrl+.) sends the text.
            None => text.map(|t| with_alt(m.alt, t.as_bytes())),
        };
    }
    text.map(|t| with_alt(m.alt, t.as_bytes()))
}

/// What a key press does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyAction {
    /// Send these bytes to the host.
    Send(Vec<u8>),
    /// Copy the selection (Ctrl+Shift+C, Ctrl+Insert).
    Copy,
    /// Paste the clipboard (Ctrl+Shift+V, Shift+Insert).
    Paste,
    /// Scroll the view by this many pages (Shift+PageUp/PageDown, primary screen only).
    ScrollPage(isize),
    /// Stop the paste in flight (Escape while pasting).
    CancelPaste,
    /// A key the session's key mapping binds to nothing: captured, and nothing is sent.
    Swallow,
    /// Not the terminal's key: do not capture it.
    Ignore,
}

/// Terminal state the key mapping depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyContext<'a> {
    pub alt_screen: bool,
    pub pasting: bool,
    /// The session's key mapping.
    pub keys: &'a KeyMap,
}

impl Default for KeyContext<'_> {
    fn default() -> Self {
        Self {
            alt_screen: false,
            pasting: false,
            keys: KeyMap::empty(),
        }
    }
}

/// Whether `event` is Ctrl+0 on its own, the key that returns a zoomed terminal to its size.
pub fn is_zoom_reset(event: &keyboard::Event) -> bool {
    matches!(
        event,
        keyboard::Event::KeyPressed {
            key: keyboard::Key::Character(character),
            modifiers,
            ..
        } if character.as_str() == "0" && *modifiers == keyboard::Modifiers::CTRL
    )
}

/// Maps a key press to what the terminal does with it: a local shortcut first, then the binding
/// of the session's key mapping, then the xterm encoding.
pub fn key_action(input: &KeyInput, modes: KeyModes, ctx: KeyContext<'_>) -> KeyAction {
    let m = input.mods;
    let only = |shift: bool, ctrl: bool| m.shift == shift && m.ctrl == ctrl && !m.alt && !m.logo;
    match input.key {
        Key::Char { latin: Some(c) } if only(true, true) && c.eq_ignore_ascii_case(&'c') => {
            KeyAction::Copy
        }
        Key::Char { latin: Some(c) } if only(true, true) && c.eq_ignore_ascii_case(&'v') => {
            KeyAction::Paste
        }
        Key::Named(NamedKey::Insert) if only(false, true) => KeyAction::Copy,
        Key::Named(NamedKey::Insert) if only(true, false) => KeyAction::Paste,
        Key::Named(NamedKey::Escape) if ctx.pasting && m == Mods::NONE => KeyAction::CancelPaste,
        Key::Named(NamedKey::PageUp) if only(true, false) && !ctx.alt_screen => {
            KeyAction::ScrollPage(-1)
        }
        Key::Named(NamedKey::PageDown) if only(true, false) && !ctx.alt_screen => {
            KeyAction::ScrollPage(1)
        }
        _ => match ctx.keys.bound(input) {
            Some(Some(bytes)) => KeyAction::Send(bytes.to_vec()),
            Some(None) => KeyAction::Swallow,
            None => encode_key(input, modes).map_or(KeyAction::Ignore, KeyAction::Send),
        },
    }
}

/// What the terminal does with a key event: nothing for a key the app reserves for itself (the
/// workspace, chrome and panel chords, see `reserved_keys`; its subscriptions act on them, the
/// host never sees them, and repeats are dropped too), else [`key_action`]. `None` when the
/// event is not a key press or the key is not input.
///
/// The check uses the iced key and modifiers, exactly what the shortcut subscriptions match, so
/// a chord is never both acted on and sent (or dropped without being acted on, as a Latin
/// letter on a non-Latin layout would be if the check used the physical key).
pub fn event_action(
    event: &keyboard::Event,
    modes: KeyModes,
    ctx: KeyContext<'_>,
) -> Option<KeyAction> {
    let keyboard::Event::KeyPressed {
        key,
        modified_key,
        physical_key,
        location,
        modifiers,
        text,
        ..
    } = event
    else {
        return None;
    };
    if Reserved::of(key, *modifiers).is_some() {
        return Some(KeyAction::Ignore);
    }
    let input = key_input(
        key,
        modified_key,
        *physical_key,
        *location,
        *modifiers,
        text.as_deref(),
    )?;
    Some(key_action(&input, modes, ctx))
}

/// Converts an iced key press; `None` for keys that are not input (modifiers, media keys).
pub fn key_input(
    key: &keyboard::Key,
    modified_key: &keyboard::Key,
    physical: Physical,
    location: Location,
    modifiers: keyboard::Modifiers,
    text: Option<&str>,
) -> Option<KeyInput> {
    let mods = Mods::from_iced(modifiers);
    let text = text.map(str::to_owned);
    let named = |key: NamedKey| {
        Some(KeyInput {
            key: Key::Named(key),
            mods,
            text: None,
        })
    };
    if location == Location::Numpad
        && let Physical::Code(code) = physical
        && let Some(pad) = keypad_key(code)
    {
        // Digits and the decimal key follow NumLock: without it they arrive as navigation keys.
        let numlock_off = matches!(pad, KeypadKey::Digit(_) | KeypadKey::Decimal)
            && matches!(modified_key, keyboard::Key::Named(_));
        if !numlock_off {
            return Some(KeyInput {
                key: Key::Keypad(pad),
                mods,
                text,
            });
        }
        if let keyboard::Key::Named(nav) = modified_key {
            return named_key(*nav).and_then(named);
        }
    }
    match key {
        keyboard::Key::Named(Named::Space) => Some(KeyInput {
            key: Key::Char { latin: Some(' ') },
            mods,
            text: text.or_else(|| Some(" ".to_owned())),
        }),
        keyboard::Key::Named(other) => named_key(*other).and_then(named),
        keyboard::Key::Character(_) => Some(KeyInput {
            key: Key::Char {
                latin: key.to_latin(physical),
            },
            mods,
            text,
        }),
        keyboard::Key::Unidentified => text.map(|text| KeyInput {
            key: Key::Char { latin: None },
            mods,
            text: Some(text),
        }),
    }
}

fn keypad_key(code: Code) -> Option<KeypadKey> {
    Some(match code {
        Code::Numpad0 => KeypadKey::Digit(0),
        Code::Numpad1 => KeypadKey::Digit(1),
        Code::Numpad2 => KeypadKey::Digit(2),
        Code::Numpad3 => KeypadKey::Digit(3),
        Code::Numpad4 => KeypadKey::Digit(4),
        Code::Numpad5 => KeypadKey::Digit(5),
        Code::Numpad6 => KeypadKey::Digit(6),
        Code::Numpad7 => KeypadKey::Digit(7),
        Code::Numpad8 => KeypadKey::Digit(8),
        Code::Numpad9 => KeypadKey::Digit(9),
        Code::NumpadDecimal => KeypadKey::Decimal,
        Code::NumpadEnter => KeypadKey::Enter,
        Code::NumpadAdd => KeypadKey::Add,
        Code::NumpadSubtract => KeypadKey::Subtract,
        Code::NumpadMultiply | Code::NumpadStar => KeypadKey::Multiply,
        Code::NumpadDivide => KeypadKey::Divide,
        Code::NumpadEqual => KeypadKey::Equal,
        Code::NumpadComma => KeypadKey::Comma,
        _ => return None,
    })
}

fn named_key(named: Named) -> Option<NamedKey> {
    Some(match named {
        Named::Enter => NamedKey::Enter,
        Named::Tab => NamedKey::Tab,
        Named::Backspace => NamedKey::Backspace,
        Named::Escape => NamedKey::Escape,
        Named::ArrowUp => NamedKey::Up,
        Named::ArrowDown => NamedKey::Down,
        Named::ArrowLeft => NamedKey::Left,
        Named::ArrowRight => NamedKey::Right,
        Named::Home => NamedKey::Home,
        Named::End => NamedKey::End,
        Named::Insert => NamedKey::Insert,
        Named::Delete => NamedKey::Delete,
        Named::PageUp => NamedKey::PageUp,
        Named::PageDown => NamedKey::PageDown,
        Named::F1 => NamedKey::F(1),
        Named::F2 => NamedKey::F(2),
        Named::F3 => NamedKey::F(3),
        Named::F4 => NamedKey::F(4),
        Named::F5 => NamedKey::F(5),
        Named::F6 => NamedKey::F(6),
        Named::F7 => NamedKey::F(7),
        Named::F8 => NamedKey::F(8),
        Named::F9 => NamedKey::F(9),
        Named::F10 => NamedKey::F(10),
        Named::F11 => NamedKey::F(11),
        Named::F12 => NamedKey::F(12),
        Named::F13 => NamedKey::F(13),
        Named::F14 => NamedKey::F(14),
        Named::F15 => NamedKey::F(15),
        Named::F16 => NamedKey::F(16),
        Named::F17 => NamedKey::F(17),
        Named::F18 => NamedKey::F(18),
        Named::F19 => NamedKey::F(19),
        Named::F20 => NamedKey::F(20),
        Named::F21 => NamedKey::F(21),
        Named::F22 => NamedKey::F(22),
        Named::F23 => NamedKey::F(23),
        Named::F24 => NamedKey::F(24),
        _ => return None,
    })
}
