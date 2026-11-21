//! Keyboard, mouse and selection input for the terminal.
//!
//! The encoders are pure and table-tested against xterm's reference sequences (ctlseqs,
//! "PC-Style Function Keys", "VT100 Application keypad", "Mouse Tracking"):
//!
//! - [`encode_key`] and [`key_action`]: normal/application cursor keys (DECCKM), normal/
//!   application keypad (DECKPAM/DECKPNM), xterm modifier parameters (`1 + Shift + 2*Alt +
//!   4*Ctrl`), Alt as an ESC prefix, Ctrl as C0 codes, LNM for Enter, and the local shortcuts
//!   (copy, paste, scrollback paging, paste cancel). [`event_action`] first drops the keys the
//!   app reserves for itself (workspace, chrome and panel chords, see `reserved_keys`): they are
//!   neither sent nor captured, so the shortcut subscriptions act on them.
//! - [`encode_mouse`]: X10 (9), normal (1000), button-event (1002) and any-event (1003)
//!   tracking in the default, UTF-8 (1005), SGR (1006) and urxvt (1015) encodings. Shift turns
//!   reporting off for that gesture so the user can still select locally.
//! - Selection gestures ([`span`]): one click and drag selects cells, Alt+drag a block, a double
//!   click words, a triple click logical lines (following soft wraps). Linear selections are
//!   stored as the grid's reflow-aware anchors, so they survive resize and reflow; a block
//!   selection is cleared by a resize because its columns have no meaning at another width.
//! - Ctrl+click on an OSC 8 link asks the gate; a `Confirm` verdict shows the stored URI, and
//!   the scheme and host it leads to ([`LinkTarget`]), before [`SystemOpener`] opens it. Only
//!   [`OPENABLE_SCHEMES`] are ever opened, never with a user name before the host. Middle
//!   click pastes the primary selection; a finished selection becomes the primary selection.
//!
//! [`InputLayer`] is the iced glue: a thin wrapper widget around the terminal's view that turns
//! iced events into terminal messages, requests the IME, and performs clipboard reads (user
//! gestures only) and the clipboard writes the terminal queued. See `clipboard` for the
//! security rules on clipboard access and for the keys that answer a prompt (while one is open
//! no other key reaches the host), and `ime` for the IME.
//!
//! Keys, IME events and the IME request all follow the terminal's focus, which its host sets:
//! an unfocused terminal publishes no input, never captures Tab and never asks for the IME.
//! The workspace unfocuses every terminal while a modal dialog is open, because the
//! dialog's backdrop stops only mouse presses and every other event still reaches this layer;
//! [`Message::carries_user_input`] lets it drop typed input that was already in flight.
//! A terminal that takes focus from one that was composing first resets the platform IME and
//! drops the abandoned composition's events (see `ime`).

use std::io;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::advanced::clipboard::{self as iced_clipboard, Clipboard};
use iced::advanced::input_method::{InputMethod, Purpose};
use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget, operation, tree};
use iced::advanced::{Shell, overlay};
use iced::keyboard::key::{Code, Named, Physical};
use iced::keyboard::{self, Location};
use iced::{Element, Length, Point, Rectangle, Size, Vector, mouse, window};
use transitus_core::model::TerminalGroupSettings;
use transitus_term::csi::{Modes, MouseEncoding, MouseTracking};
use transitus_term::grid::{Grapheme, Grid};
use transitus_term::scrollback::Scrollback;

use super::clipboard::{ClipboardKind, PromptId, PromptKey, PromptKeys, PromptOutcome};
use super::ime::{ImeEvent, ImeKind, ImeTrace, TraceKind};
use super::{Kind, Message, Terminal};
use crate::opener::HideConsole;
use crate::reserved_keys::Reserved;

const ESC: u8 = 0x1b;

/// Behaviour switches for one terminal's input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputConfig {
    /// Also copy a finished selection to the regular clipboard (the primary selection is
    /// always set on Linux).
    pub copy_on_select: bool,
    /// Ask before sending a paste that contains a line break.
    pub confirm_multiline_paste: bool,
    /// On the alternate screen with mouse reporting off, the wheel sends cursor up/down keys
    /// (xterm's `alternateScroll`, mode 1007). This is the default for a host that has not set
    /// or reset the mode; once it has, its choice wins.
    pub alternate_scroll: bool,
    /// The characters besides whitespace that end a word on a double-click.
    pub word_delimiters: Arc<str>,
}

impl InputConfig {
    /// Whether the wheel sends cursor keys on the alternate screen, given the host's mode 1007
    /// choice (`None` while it has made none).
    pub fn wheel_sends_keys(&self, host: Option<bool>) -> bool {
        host.unwrap_or(self.alternate_scroll)
    }
}

/// The built-in values of the terminal input units.
impl Default for InputConfig {
    fn default() -> Self {
        let builtin = TerminalGroupSettings::builtin();
        Self {
            copy_on_select: builtin.copy_on_select,
            confirm_multiline_paste: builtin.confirm_multiline_paste,
            alternate_scroll: builtin.alternate_scroll,
            word_delimiters: builtin.word_delimiters.as_str().into(),
        }
    }
}

/// Where user input bytes go (the transport's write side). Must not block: queue the
/// bytes and write them from the transport task.
pub trait InputSink: Send {
    fn send(&mut self, bytes: &[u8]);

    /// Bytes the sink can take right now without growing past its bound; paste chunks wait
    /// for room. Unbounded sinks keep the default.
    fn room(&self) -> usize {
        usize::MAX
    }
}

/// Discards input (a terminal with no session yet).
#[derive(Clone, Copy, Debug, Default)]
pub struct NullInput;

impl InputSink for NullInput {
    fn send(&mut self, _bytes: &[u8]) {}
}

// ---------------------------------------------------------------------------------------------
// Keyboard
// ---------------------------------------------------------------------------------------------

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

    fn from_iced(modifiers: keyboard::Modifiers) -> Self {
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
    /// Not the terminal's key: do not capture it.
    Ignore,
}

/// Terminal state the key mapping depends on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyContext {
    pub alt_screen: bool,
    pub pasting: bool,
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

/// Maps a key press to what the terminal does with it.
pub fn key_action(input: &KeyInput, modes: KeyModes, ctx: KeyContext) -> KeyAction {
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
        _ => encode_key(input, modes).map_or(KeyAction::Ignore, KeyAction::Send),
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
    ctx: KeyContext,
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

// ---------------------------------------------------------------------------------------------
// Mouse
// ---------------------------------------------------------------------------------------------

/// A mouse button as the reporting protocol knows it (wheel directions are buttons 4-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Middle,
    Right,
    WheelUp,
    WheelDown,
    WheelLeft,
    WheelRight,
}

impl MouseButton {
    fn code(self) -> u32 {
        match self {
            Self::Left => 0,
            Self::Middle => 1,
            Self::Right => 2,
            Self::WheelUp => 64,
            Self::WheelDown => 65,
            Self::WheelLeft => 66,
            Self::WheelRight => 67,
        }
    }

    fn is_wheel(self) -> bool {
        matches!(
            self,
            Self::WheelUp | Self::WheelDown | Self::WheelLeft | Self::WheelRight
        )
    }
}

/// What the pointer did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseAction {
    Press(MouseButton),
    Release(MouseButton),
    /// Moved to another cell, with the button held (if any).
    Motion(Option<MouseButton>),
}

/// One mouse event at a visible cell (0-based).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MouseReport {
    pub action: MouseAction,
    pub row: usize,
    pub col: usize,
    pub mods: Mods,
}

/// Largest coordinate the UTF-8 encoding (1005) can carry.
const UTF8_MAX_COORD: u32 = 2015;

/// The report xterm sends for `report`; `None` when the tracking mode does not report it or
/// the legacy encodings cannot carry the coordinates.
pub fn encode_mouse(
    report: &MouseReport,
    tracking: MouseTracking,
    encoding: MouseEncoding,
) -> Option<Vec<u8>> {
    let reported = match (tracking, report.action) {
        (MouseTracking::Off, _) => false,
        (MouseTracking::X10, MouseAction::Press(b)) => !b.is_wheel(),
        (MouseTracking::X10, _) => false,
        (_, MouseAction::Press(_)) => true,
        (_, MouseAction::Release(b)) => !b.is_wheel(),
        (MouseTracking::Normal, MouseAction::Motion(_)) => false,
        (MouseTracking::ButtonEvent, MouseAction::Motion(held)) => held.is_some(),
        (MouseTracking::AnyEvent, MouseAction::Motion(_)) => true,
    };
    if !reported {
        return None;
    }
    let sgr = encoding == MouseEncoding::Sgr;
    let (mut cb, release) = match report.action {
        MouseAction::Press(b) => (b.code(), false),
        MouseAction::Release(b) => (if sgr { b.code() } else { 3 }, true),
        MouseAction::Motion(held) => (32 + held.map_or(3, MouseButton::code), false),
    };
    if tracking != MouseTracking::X10 {
        let m = report.mods;
        cb += 4 * u32::from(m.shift) + 8 * u32::from(m.alt) + 16 * u32::from(m.ctrl);
    }
    let x = u32::try_from(report.col).ok()?.checked_add(1)?;
    let y = u32::try_from(report.row).ok()?.checked_add(1)?;
    match encoding {
        MouseEncoding::Sgr => {
            Some(format!("\x1b[<{cb};{x};{y}{}", if release { 'm' } else { 'M' }).into_bytes())
        }
        MouseEncoding::Urxvt => Some(format!("\x1b[{};{x};{y}M", cb + 32).into_bytes()),
        MouseEncoding::Utf8 => {
            if x > UTF8_MAX_COORD || y > UTF8_MAX_COORD {
                return None;
            }
            let mut out = b"\x1b[M".to_vec();
            for value in [cb + 32, x + 32, y + 32] {
                let c = char::from_u32(value)?;
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            Some(out)
        }
        MouseEncoding::Default => {
            let bytes = [cb + 32, x + 32, y + 32]
                .map(|v| u8::try_from(v).ok())
                .into_iter()
                .collect::<Option<Vec<u8>>>()?;
            let mut out = b"\x1b[M".to_vec();
            out.extend_from_slice(&bytes);
            Some(out)
        }
    }
}

/// A wheel movement: positive `y` scrolls up (back into history), positive `x` left.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WheelDelta {
    Lines(f32),
    Pixels(f32),
}

/// Rows scrolled per wheel notch.
pub const WHEEL_ROWS_PER_LINE: f32 = 3.0;

impl WheelDelta {
    fn in_rows(self, cell_height: f32) -> f32 {
        match self {
            Self::Lines(y) => y * WHEEL_ROWS_PER_LINE,
            Self::Pixels(y) if cell_height > 0.0 => y / cell_height,
            Self::Pixels(_) => 0.0,
        }
    }
}

/// Turns wheel deltas into whole rows, carrying fractions (touchpads) between events.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WheelAccumulator {
    rows: f32,
}

impl WheelAccumulator {
    /// Whole rows to scroll for `delta`; `cell_height` is logical pixels per row.
    pub fn rows(&mut self, delta: WheelDelta, cell_height: f32) -> i32 {
        self.accumulate(delta.in_rows(cell_height))
    }

    /// Whole zoom notches for `delta`: [`WHEEL_ROWS_PER_LINE`] rows of movement are one notch.
    pub fn notches(&mut self, delta: WheelDelta, cell_height: f32) -> i32 {
        self.accumulate(delta.in_rows(cell_height) / WHEEL_ROWS_PER_LINE)
    }

    fn accumulate(&mut self, rows: f32) -> i32 {
        if !rows.is_finite() {
            return 0;
        }
        if rows.signum() != self.rows.signum() {
            self.rows = 0.0;
        }
        self.rows += rows;
        let whole = self.rows.trunc();
        self.rows -= whole;
        whole.clamp(-1000.0, 1000.0) as i32
    }
}

/// The most rows one autoscroll tick moves.
pub const AUTOSCROLL_MAX_ROWS: i32 = 10;

/// Time between autoscroll ticks while a selection drag is held past an edge.
pub const AUTOSCROLL_TICK: Duration = Duration::from_millis(50);

/// Rows one autoscroll tick moves for a pointer `distance_px` (logical) past the widget's top
/// (negative) or bottom (positive) edge: one row at the edge plus one per cell of distance,
/// up to `AUTOSCROLL_MAX_ROWS`. The sign follows `distance_px`; positive is toward newer lines.
pub fn autoscroll_rows(distance_px: f32, cell_height: f32) -> i32 {
    if !(distance_px.is_finite() && cell_height.is_finite() && cell_height > 0.0)
        || distance_px == 0.0
    {
        return 0;
    }
    let rows = (1.0 + (distance_px.abs() / cell_height).floor()).min(AUTOSCROLL_MAX_ROWS as f32);
    (rows as i32) * if distance_px < 0.0 { -1 } else { 1 }
}

/// Clicks within this interval on the same cell count as a double or triple click.
pub const MULTI_CLICK: Duration = Duration::from_millis(400);

/// Counts consecutive clicks: 1, 2, 3, then 1 again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClickTracker {
    last: Option<(Instant, usize, usize, u8)>,
}

impl ClickTracker {
    pub fn press(&mut self, now: Instant, row: usize, col: usize) -> u8 {
        let count = match self.last {
            Some((at, r, c, n))
                if (r, c) == (row, col) && now.saturating_duration_since(at) <= MULTI_CLICK =>
            {
                n % 3 + 1
            }
            _ => 1,
        };
        self.last = Some((now, row, col, count));
        count
    }
}

/// Where the grid sits in the widget: physical cell size and padding, the scale factor and
/// the grid size. Converts between pointer positions and cells.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellGeometry {
    pub cell_width: f32,
    pub cell_height: f32,
    pub padding: f32,
    pub scale: f32,
    pub rows: usize,
    pub cols: usize,
}

/// The cell under the pointer: `col` is the cell, `boundary` the nearest cell edge (where a
/// character selection starts or ends).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PointerCell {
    pub row: usize,
    pub col: usize,
    pub boundary: usize,
}

impl CellGeometry {
    /// The cell at `point` (logical, relative to the widget). Outside the grid it is `None`,
    /// or the nearest cell with `clamp` (drags that leave the widget).
    pub fn pointer_cell(&self, point: Point, clamp: bool) -> Option<PointerCell> {
        if self.rows == 0 || self.cols == 0 || self.cell_width <= 0.0 || self.cell_height <= 0.0 {
            return None;
        }
        let fx = (point.x * self.scale - self.padding) / self.cell_width;
        let fy = (point.y * self.scale - self.padding) / self.cell_height;
        if !fx.is_finite() || !fy.is_finite() {
            return None;
        }
        let (rows, cols) = (self.rows as f32, self.cols as f32);
        if !clamp && !(fx >= 0.0 && fy >= 0.0 && fx < cols && fy < rows) {
            return None;
        }
        Some(PointerCell {
            row: fy.floor().clamp(0.0, rows - 1.0) as usize,
            col: fx.floor().clamp(0.0, cols - 1.0) as usize,
            boundary: fx.round().clamp(0.0, cols) as usize,
        })
    }

    /// Logical rectangle (relative to the widget) of `cells` cells starting at (`row`, `col`).
    pub fn cell_rect(&self, row: usize, col: usize, cells: usize) -> Rectangle {
        let scale = if self.scale > 0.0 { self.scale } else { 1.0 };
        Rectangle {
            x: (self.padding + col as f32 * self.cell_width) / scale,
            y: (self.padding + row as f32 * self.cell_height) / scale,
            width: cells.max(1) as f32 * self.cell_width / scale,
            height: self.cell_height / scale,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------------------------

/// How a drag selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SelectMode {
    Cell,
    Word,
    Line,
    /// Rectangular (Alt+drag).
    Block,
}

/// The selection mode for a press with `clicks` consecutive clicks.
pub fn select_mode(clicks: u8, mods: Mods) -> SelectMode {
    match clicks {
        2 => SelectMode::Word,
        3 => SelectMode::Line,
        _ if mods.alt => SelectMode::Block,
        _ => SelectMode::Cell,
    }
}

/// A pointer position in history coordinates: absolute row, cell and nearest cell edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HistoryPoint {
    pub abs: u64,
    pub col: usize,
    pub boundary: usize,
}

/// A selected region: `start` inclusive, `end` exclusive, as (absolute row, column). For a
/// block both rows are inclusive and the columns `start.1..end.1` apply to every row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Span {
    pub start: (u64, usize),
    pub end: (u64, usize),
    pub block: bool,
}

/// An active drag: how it selects and where it began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gesture {
    pub mode: SelectMode,
    pub origin: HistoryPoint,
}

/// The word delimiters of serial and local shell terminals, whose sessions have no setting for
/// them. `:` is a word character so `host:port` and URLs select whole.
pub const LEGACY_WORD_DELIMITERS: &str = ",\u{2502}`|\"'()[]{}<>";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CharClass {
    Space,
    Delimiter,
    Word,
}

/// The class of the cell at (`abs`, `col`); whitespace is always a space, whatever `delimiters`
/// holds.
fn class_at(
    grid: &Grid,
    sb: &Scrollback,
    (abs, col): (u64, usize),
    delimiters: &str,
) -> Option<CharClass> {
    let row = grid.history_row(sb, abs)?;
    Some(match row.grapheme(col) {
        // The spacer half of a wide character belongs to it.
        None | Some(Grapheme::Cluster(_)) => CharClass::Word,
        Some(Grapheme::Char(c)) if c.is_whitespace() => CharClass::Space,
        Some(Grapheme::Char(c)) if delimiters.contains(c) => CharClass::Delimiter,
        Some(Grapheme::Char(_)) => CharClass::Word,
    })
}

/// The previous cell of the same logical line (crossing soft wraps).
fn prev_cell(grid: &Grid, sb: &Scrollback, (abs, col): (u64, usize)) -> Option<(u64, usize)> {
    if col > 0 {
        return Some((abs, col - 1));
    }
    let prev = grid.history_row(sb, abs.checked_sub(1)?)?;
    (prev.is_wrapped() && prev.width() > 0).then(|| (abs - 1, prev.width() - 1))
}

/// The next cell of the same logical line (crossing soft wraps).
fn next_cell(grid: &Grid, sb: &Scrollback, (abs, col): (u64, usize)) -> Option<(u64, usize)> {
    let row = grid.history_row(sb, abs)?;
    if col + 1 < row.width() {
        return Some((abs, col + 1));
    }
    (row.is_wrapped() && grid.history_row(sb, abs + 1).is_some()).then_some((abs + 1, 0))
}

/// The run of same-class cells around (`abs`, `col`): a word, a run of blanks, or a single
/// delimiter (one of `delimiters`). Words continue across soft-wrapped rows.
pub fn word_span(
    grid: &Grid,
    sb: &Scrollback,
    abs: u64,
    col: usize,
    delimiters: &str,
) -> Option<((u64, usize), (u64, usize))> {
    let at = (abs, col);
    let class = class_at(grid, sb, at, delimiters)?;
    if class == CharClass::Delimiter {
        return Some((at, (abs, col + 1)));
    }
    let mut start = at;
    while let Some(prev) = prev_cell(grid, sb, start) {
        if class_at(grid, sb, prev, delimiters) != Some(class) {
            break;
        }
        start = prev;
    }
    let mut end = at;
    while let Some(next) = next_cell(grid, sb, end) {
        if class_at(grid, sb, next, delimiters) != Some(class) {
            break;
        }
        end = next;
    }
    Some((start, (end.0, end.1 + 1)))
}

/// The whole logical line (all soft-wrapped rows) containing `abs`.
pub fn line_span(grid: &Grid, sb: &Scrollback, abs: u64) -> Option<((u64, usize), (u64, usize))> {
    let mut first = abs;
    while let Some(prev) = first.checked_sub(1).and_then(|a| grid.history_row(sb, a)) {
        if !prev.is_wrapped() {
            break;
        }
        first -= 1;
    }
    let mut last = abs;
    let mut row = grid.history_row(sb, last)?;
    while row.is_wrapped() {
        match grid.history_row(sb, last + 1) {
            Some(next) => {
                last += 1;
                row = next;
            }
            None => break,
        }
    }
    Some(((first, 0), (last, row.width())))
}

/// The region a drag from `origin` to `current` selects in `mode`; `None` for an empty one (a
/// plain click). Words end at whitespace and at `delimiters`.
pub fn span(
    grid: &Grid,
    sb: &Scrollback,
    mode: SelectMode,
    origin: HistoryPoint,
    current: HistoryPoint,
    delimiters: &str,
) -> Option<Span> {
    let ordered = |a: (u64, usize), b: (u64, usize)| if a <= b { (a, b) } else { (b, a) };
    match mode {
        SelectMode::Cell => {
            let (start, end) = ordered(
                (origin.abs, origin.boundary),
                (current.abs, current.boundary),
            );
            (start != end).then_some(Span {
                start,
                end,
                block: false,
            })
        }
        SelectMode::Block => {
            let rows = (origin.abs.min(current.abs), origin.abs.max(current.abs));
            let cols = (
                origin.boundary.min(current.boundary),
                origin.boundary.max(current.boundary),
            );
            (cols.0 != cols.1).then_some(Span {
                start: (rows.0, cols.0),
                end: (rows.1, cols.1),
                block: true,
            })
        }
        SelectMode::Word | SelectMode::Line => {
            let unit = |p: HistoryPoint| match mode {
                SelectMode::Word => word_span(grid, sb, p.abs, p.col, delimiters),
                _ => line_span(grid, sb, p.abs),
            };
            let (a0, a1) = unit(origin)?;
            let (b0, b1) = unit(current).unwrap_or((a0, a1));
            Some(Span {
                start: a0.min(b0),
                end: a1.max(b1),
                block: false,
            })
        }
    }
}

/// Text of a block selection: each row's columns, trailing blanks trimmed, joined with `\n`.
pub fn block_text(grid: &Grid, sb: &Scrollback, span: &Span) -> String {
    let mut out = String::new();
    for abs in span.start.0..=span.end.0 {
        let mut line = String::new();
        if let Some(row) = grid.history_row(sb, abs) {
            row.push_text(span.start.1, span.end.1, &mut line);
        }
        out.push_str(line.trim_end_matches(' '));
        if abs != span.end.0 {
            out.push('\n');
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------------------------

/// Link schemes Transitus hands to the system; anything else (`file:`, custom protocol
/// handlers) is refused even after the user confirms.
pub const OPENABLE_SCHEMES: &[&str] = &["http", "https", "mailto"];

/// Longest web host accepted, in characters (the DNS name limit). A longer host could push its
/// real end out of sight in the confirmation.
const MAX_LINK_HOST_CHARS: usize = 253;

/// Whether `uri` may be opened: only printable ASCII without quotes, so it passes to the opener
/// as one plain argument, and a [`LinkTarget`] (an allowed scheme, no user name in front of a
/// web host).
pub fn is_openable(uri: &str) -> bool {
    uri.chars().all(|c| c.is_ascii_graphic() && c != '"') && LinkTarget::parse(uri).is_some()
}

/// Where a link leads, read the way a browser reads it: the scheme with, for web links, the
/// host and port, or for `mailto:` the recipients. The confirmation shows it on its own line,
/// so a long or disguised address cannot hide the real destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkTarget<'a> {
    scheme: &'a str,
    /// Web host (an IPv6 address keeps its brackets), or the `mailto:` recipients.
    host: &'a str,
    port: Option<u16>,
}

impl<'a> LinkTarget<'a> {
    /// The target of `uri` when its scheme is one of [`OPENABLE_SCHEMES`]. A web link is
    /// refused when it carries a user name or password before the host (`user@host`, which
    /// lets a long fake host prefix sit in front of the real one), when its host is empty,
    /// longer than [`MAX_LINK_HOST_CHARS`] or has characters a browser would rewrite (such as
    /// percent escapes), or when its port is not a number up to 65535.
    pub fn parse(uri: &'a str) -> Option<Self> {
        let (scheme, rest) = uri.split_once(':')?;
        let scheme = *OPENABLE_SCHEMES
            .iter()
            .find(|s| scheme.eq_ignore_ascii_case(s))?;
        if scheme == "mailto" {
            let recipients = rest.split(['?', '#']).next().unwrap_or_default();
            return (!rest.is_empty()).then_some(Self {
                scheme,
                host: recipients,
                port: None,
            });
        }
        // Browsers skip every slash and backslash after a web scheme and end the host part at
        // the next one, so `https:\\a` and `https:a` both lead to `a`.
        let authority = rest
            .trim_start_matches(['/', '\\'])
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.contains('@') {
            return None;
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (address, port) = bracketed.split_once(']')?;
                let valid = !address.is_empty()
                    && address
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
                (valid.then_some(&authority[..address.len() + 2])?, port)
            }
            None => {
                let (host, port) =
                    authority.split_at(authority.find(':').unwrap_or(authority.len()));
                let valid = !host.is_empty()
                    && host.len() <= MAX_LINK_HOST_CHARS
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
                (valid.then_some(host)?, port)
            }
        };
        let port = match port {
            "" | ":" => None,
            port => {
                let digits = port.strip_prefix(':')?;
                if !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                Some(digits.parse().ok()?)
            }
        };
        Some(Self { scheme, host, port })
    }

    /// `https://host:port` (scheme and host in lower case, as the browser uses them) or
    /// `mailto:recipients`.
    pub fn label(&self) -> String {
        if self.scheme == "mailto" {
            return format!("mailto:{}", self.host);
        }
        let port = self.port.map(|port| format!(":{port}")).unwrap_or_default();
        format!("{}://{}{port}", self.scheme, self.host.to_ascii_lowercase())
    }
}

/// Opens a confirmed link. Tests substitute a recorder.
pub trait LinkOpener: Send {
    fn open(&mut self, uri: &str) -> io::Result<()>;
}

/// Opens links with the desktop's handler, without a shell: `rundll32 url.dll,
/// FileProtocolHandler` on Windows, `open` on macOS, `xdg-open` elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemOpener;

impl LinkOpener for SystemOpener {
    fn open(&mut self, uri: &str) -> io::Result<()> {
        if !is_openable(uri) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "link scheme not allowed",
            ));
        }
        #[cfg(windows)]
        let mut command = {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            let mut command =
                Command::new(std::path::Path::new(&root).join("System32\\rundll32.exe"));
            command.arg("url.dll,FileProtocolHandler");
            command
        };
        #[cfg(target_os = "macos")]
        let mut command = Command::new("open");
        #[cfg(all(unix, not(target_os = "macos")))]
        let mut command = Command::new("xdg-open");
        let mut child = command
            .arg(uri)
            .hide_console()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        // Reap the helper so it does not linger as a zombie.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// iced glue
// ---------------------------------------------------------------------------------------------

/// A pointer event at a visible cell, sent to the terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerInput {
    pub action: MouseAction,
    /// Consecutive clicks of a press.
    pub clicks: u8,
    pub cell: PointerCell,
    pub mods: Mods,
}

/// Per-widget input state kept in iced's widget tree.
#[derive(Debug, Default)]
struct LayerState {
    held: Option<MouseButton>,
    last_cell: Option<PointerCell>,
    clicks: ClickTracker,
    wheel: WheelAccumulator,
    side_wheel: WheelAccumulator,
    zoom_wheel: WheelAccumulator,
    /// When the next autoscroll tick is due while a selection drag is held past an edge.
    next_autoscroll: Option<Instant>,
    modifiers: keyboard::Modifiers,
    /// Mirror of the terminal's focus for iced's focus operations.
    focused: bool,
    /// A focus change requested by an iced operation, published on the next event.
    focus_request: Option<bool>,
    /// The IME is composing (key presses belong to it until it commits).
    composing: bool,
    next_paste_tick: Option<Instant>,
    /// Keyboard answers to the prompt on screen (see `clipboard`).
    prompt_keys: PromptKeys,
}

impl operation::Focusable for LayerState {
    fn is_focused(&self) -> bool {
        self.focused
    }

    fn focus(&mut self) {
        self.focus_request = Some(true);
    }

    fn unfocus(&mut self) {
        self.focus_request = Some(false);
    }
}

/// Paste chunks go out at most this often.
const PASTE_TICK: Duration = Duration::from_millis(8);

impl Message {
    /// Whether this message carries what the user typed for the remote side: encoded keys, an
    /// IME event or a paste. A host that has taken the keyboard away (a modal dialog)
    /// drops these instead of handing them to the terminal. A paste already running keeps
    /// going (its chunks are not typed input).
    pub fn carries_user_input(&self) -> bool {
        matches!(self.kind, Kind::Input(_) | Kind::Ime(_) | Kind::Paste(_))
    }
}

/// Wraps a terminal's view and turns iced input into terminal messages. See the module docs.
pub struct InputLayer<'a> {
    terminal: &'a Terminal,
    content: Element<'a, Message>,
}

impl<'a> InputLayer<'a> {
    pub fn new(terminal: &'a Terminal, content: impl Into<Element<'a, Message>>) -> Self {
        Self {
            terminal,
            content: content.into(),
        }
    }

    fn publish(&self, shell: &mut Shell<'_, Message>, kind: Kind) {
        shell.publish(Message {
            id: self.terminal.id,
            kind,
        });
    }

    /// Records `kind` in the IME trace when it is on.
    fn trace(&self, kind: TraceKind) {
        ImeTrace::trace(self.terminal.id.0, kind);
    }

    fn on_key(
        &self,
        state: &mut LayerState,
        event: &keyboard::Event,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        if let keyboard::Event::ModifiersChanged(modifiers) = event {
            state.modifiers = *modifiers;
            return;
        }
        if let keyboard::Event::KeyPressed { key, modifiers, .. } = event
            && ImeTrace::is_dump_key(key, *modifiers)
            && ImeTrace::global().is_some()
        {
            ImeTrace::dump_global();
            shell.capture_event();
            return;
        }
        let terminal = self.terminal;
        if !terminal.prompts.is_empty() {
            // Escape declines, an armed Ctrl+Shift+Enter accepts on release (see `clipboard`);
            // no other key reaches the prompt or the host while it is open.
            match prompt_key_event(&mut state.prompt_keys, event, Instant::now()) {
                PromptOutcome::Ignored => {}
                PromptOutcome::Captured => shell.capture_event(),
                PromptOutcome::Answer(accept) => {
                    self.publish(shell, Kind::Prompt(accept));
                    shell.capture_event();
                }
            }
            return;
        }
        if !matches!(event, keyboard::Event::KeyPressed { .. }) || state.composing {
            return;
        }
        // Ctrl+0 returns a zoomed terminal to its configured size, unless the setting leaves the
        // key to the host.
        if terminal.zoom_reset_shortcut() && is_zoom_reset(event) {
            self.publish(shell, Kind::ZoomReset);
            shell.capture_event();
            return;
        }
        // The Menu key is not a key the host ever receives (it has no encoding), so it opens
        // the context menu; Shift+F10 is sent to the host as F10 and stays the host's.
        if let keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(Named::ContextMenu),
            modifiers,
            repeat: false,
            ..
        } = event
            && modifiers.is_empty()
        {
            self.publish(shell, Kind::MenuOpenAtCursor);
            shell.capture_event();
            return;
        }
        let ctx = KeyContext {
            alt_screen: terminal.parser.grid().is_alt(),
            pasting: terminal.paste.is_some(),
        };
        let modes = KeyModes::from_modes(terminal.parser.modes());
        let Some(action) = event_action(event, modes, ctx) else {
            return;
        };
        let kind = match action {
            KeyAction::Send(bytes) => Kind::Input(bytes),
            KeyAction::Copy => Kind::Copy,
            // Reading the clipboard here, in the key handler, is the user gesture.
            KeyAction::Paste => match clipboard.read(iced_clipboard::Kind::Standard) {
                Some(text) => Kind::Paste(text),
                None => return shell.capture_event(),
            },
            KeyAction::ScrollPage(pages) => Kind::ScrollPage(pages),
            KeyAction::CancelPaste => Kind::CancelPaste,
            KeyAction::Ignore => return,
        };
        self.publish(shell, kind);
        shell.capture_event();
    }

    #[allow(clippy::too_many_arguments)]
    fn on_mouse(
        &self,
        state: &mut LayerState,
        event: &mouse::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let terminal = self.terminal;
        let Some(geometry) = terminal.geometry() else {
            return;
        };
        let mods = Mods::from_iced(state.modifiers);
        let position = cursor.position();
        let cell_at = |clamp: bool| {
            let point = position?;
            let local = Point::new(point.x - bounds.x, point.y - bounds.y);
            geometry.pointer_cell(local, clamp)
        };
        match event {
            mouse::Event::ButtonPressed(button) => {
                let over = cursor.position_over(bounds).is_some();
                if !over {
                    if terminal.focused {
                        self.publish(shell, Kind::Focus(false));
                    }
                    return;
                }
                if !terminal.focused {
                    self.publish(shell, Kind::Focus(true));
                }
                let Some(button) = pointer_button(*button) else {
                    return;
                };
                if button == MouseButton::Right && !terminal.mouse_reporting(mods) {
                    // Not the host's press: left uncaptured, the context menu around this
                    // layer opens on it.
                    return;
                }
                let Some(cell) = cell_at(true) else { return };
                if button == MouseButton::Middle && !terminal.mouse_reporting(mods) {
                    // Middle click pastes the primary selection (X11/Wayland; iced returns
                    // nothing on Windows and macOS).
                    if let Some(text) = clipboard.read(iced_clipboard::Kind::Primary) {
                        self.publish(shell, Kind::Paste(text));
                    }
                    shell.capture_event();
                    return;
                }
                let clicks = if button == MouseButton::Left {
                    state.clicks.press(Instant::now(), cell.row, cell.col)
                } else {
                    1
                };
                state.held = Some(button);
                state.last_cell = Some(cell);
                self.publish(
                    shell,
                    Kind::Pointer(PointerInput {
                        action: MouseAction::Press(button),
                        clicks,
                        cell,
                        mods,
                    }),
                );
                shell.capture_event();
            }
            mouse::Event::ButtonReleased(button) => {
                let Some(button) = pointer_button(*button) else {
                    return;
                };
                if state.held != Some(button) {
                    return;
                }
                state.held = None;
                let Some(cell) = cell_at(true).or(state.last_cell) else {
                    return;
                };
                self.publish(
                    shell,
                    Kind::Pointer(PointerInput {
                        action: MouseAction::Release(button),
                        clicks: 1,
                        cell,
                        mods,
                    }),
                );
                shell.capture_event();
            }
            mouse::Event::CursorMoved { .. } => {
                let dragging = state.held.is_some();
                if self.selecting(state) && position.is_some_and(|p| !bounds.contains(p)) {
                    // Past an edge the pointer may rest; the redraws drive the autoscroll.
                    shell.request_redraw();
                }
                if !dragging && !terminal.wants_hover_motion(mods) {
                    return;
                }
                let Some(cell) = cell_at(dragging) else {
                    return;
                };
                if state.last_cell == Some(cell) {
                    return;
                }
                state.last_cell = Some(cell);
                self.publish(
                    shell,
                    Kind::Pointer(PointerInput {
                        action: MouseAction::Motion(state.held),
                        clicks: 1,
                        cell,
                        mods,
                    }),
                );
            }
            mouse::Event::WheelScrolled { delta } => {
                let Some(cell) = cursor.position_over(bounds).and_then(|_| cell_at(false)) else {
                    return;
                };
                let (side, vertical) = match *delta {
                    mouse::ScrollDelta::Lines { x, y } => {
                        (WheelDelta::Lines(x), WheelDelta::Lines(y))
                    }
                    mouse::ScrollDelta::Pixels { x, y } => {
                        (WheelDelta::Pixels(x), WheelDelta::Pixels(y))
                    }
                };
                let scale = geometry.scale.max(f32::EPSILON);
                if mods.ctrl && !mods.shift && !mods.alt {
                    let steps = state
                        .zoom_wheel
                        .notches(vertical, geometry.cell_height / scale);
                    if steps != 0 {
                        self.publish(shell, Kind::Zoom { steps });
                    }
                    shell.capture_event();
                    return;
                }
                let rows = state.wheel.rows(vertical, geometry.cell_height / scale);
                if rows != 0 {
                    self.publish(shell, Kind::Wheel { rows, cell, mods });
                }
                let columns = state.side_wheel.rows(side, geometry.cell_width / scale);
                if columns != 0 {
                    self.publish(
                        shell,
                        Kind::SideWheel {
                            columns,
                            cell,
                            mods,
                        },
                    );
                }
                shell.capture_event();
            }
            _ => {}
        }
    }

    /// Keeps the prompt's keyboard rules on the prompt on screen: the arming delay runs from
    /// the first frame drawn while the terminal and its window have focus and restarts while
    /// they do not (see `clipboard`).
    fn track_prompt(
        &self,
        state: &mut LayerState,
        event: &iced::Event,
        shell: &mut Shell<'_, Message>,
    ) {
        let terminal = self.terminal;
        let keys = &mut state.prompt_keys;
        keys.follow(terminal.prompts.serial().map(|serial| PromptId {
            terminal: terminal.id.0,
            serial,
        }));
        if !terminal.has_focus() {
            keys.restart();
        } else if let iced::Event::Window(window::Event::RedrawRequested(now)) = event {
            keys.shown(*now);
        } else if keys.needs_frame() {
            // Start the delay with the next frame rather than the next unrelated redraw.
            shell.request_redraw();
        }
    }

    /// Asks for the IME in the redraw stamped `now`, at the cursor area in window coordinates.
    fn request_ime(&self, now: Instant, bounds: Rectangle, shell: &mut Shell<'_, Message>) {
        let terminal = self.terminal;
        // iced keeps the first request of a frame, so an unfocused terminal (a panel or a modal
        // dialog has the keyboard) must not ask, or it would hold the IME for the session.
        if !(terminal.focused && terminal.window_focused && terminal.prompts.is_empty()) {
            self.trace(TraceKind::Release);
            return;
        }
        if !terminal.ime_redraw(now) {
            // Resetting the platform IME after a focus move (see `ime`): asking for
            // nothing in this redraw makes iced turn the IME off, the next redraw turns it on.
            self.trace(TraceKind::ResetSkip);
            shell.request_redraw();
            return;
        }
        let area = terminal
            .cursor_rect()
            .unwrap_or_else(|| Rectangle::new(Point::ORIGIN, Size::new(1.0, 1.0)))
            + Vector::new(bounds.x, bounds.y);
        self.trace(TraceKind::Request(area));
        shell.request_input_method(&InputMethod::<&str>::Enabled {
            cursor: area,
            purpose: Purpose::Terminal,
            // Drawn by the terminal itself, on the spot (see `ime`).
            preedit: None,
        });
    }

    /// Whether the left button is held on a local selection (not a report to the host).
    fn selecting(&self, state: &LayerState) -> bool {
        state.held == Some(MouseButton::Left) && self.terminal.gesture.is_some()
    }

    /// Rows to scroll and the clamped edge cell while a selection drag is held past the top or
    /// bottom edge (positive rows are toward newer lines).
    fn autoscroll_step(
        &self,
        state: &LayerState,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<(i32, PointerCell)> {
        if !self.selecting(state) {
            return None;
        }
        let geometry = self.terminal.geometry()?;
        let point = cursor.position()?;
        let distance = if point.y < bounds.y {
            point.y - bounds.y
        } else {
            (point.y - (bounds.y + bounds.height)).max(0.0)
        };
        let cell_height = geometry.cell_height / geometry.scale.max(f32::EPSILON);
        let rows = autoscroll_rows(distance, cell_height);
        let local = Point::new(point.x - bounds.x, point.y - bounds.y);
        let cell = geometry.pointer_cell(local, true)?;
        (rows != 0).then_some((rows, cell))
    }

    fn on_redraw(
        &self,
        state: &mut LayerState,
        now: Instant,
        bounds: Rectangle,
        cursor: mouse::Cursor,
        shell: &mut Shell<'_, Message>,
    ) {
        self.request_ime(now, bounds, shell);
        match self.autoscroll_step(state, bounds, cursor) {
            Some((rows, cell)) => {
                let due = *state.next_autoscroll.get_or_insert(now);
                if now >= due {
                    state.next_autoscroll = Some(now + AUTOSCROLL_TICK);
                    self.publish(shell, Kind::Autoscroll { rows, cell });
                    shell.request_redraw_at(window::RedrawRequest::At(now + AUTOSCROLL_TICK));
                } else {
                    shell.request_redraw_at(window::RedrawRequest::At(due));
                }
            }
            None => state.next_autoscroll = None,
        }
        // A paste paused behind a modal neither ticks nor asks for frames; closing the modal
        // is a message, after which iced redraws and the tick starts again.
        if self.terminal.paste.is_some() && !self.terminal.paste_paused() {
            let due = *state.next_paste_tick.get_or_insert(now);
            if now >= due {
                state.next_paste_tick = Some(now + PASTE_TICK);
                self.publish(shell, Kind::PasteTick);
            } else {
                shell.request_redraw_at(window::RedrawRequest::At(due));
            }
        } else {
            state.next_paste_tick = None;
        }
    }
}

/// The prompt key of a logical key: Escape, or Enter (main or keypad) marked as the accept
/// chord when exactly Ctrl and Shift are held (AltGr reports Ctrl+Alt, so it never counts).
fn prompt_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> Option<PromptKey> {
    match key {
        keyboard::Key::Named(Named::Escape) => Some(PromptKey::Escape),
        keyboard::Key::Named(Named::Enter) => Some(PromptKey::Enter {
            chord: modifiers.control()
                && modifiers.shift()
                && !modifiers.alt()
                && !modifiers.logo(),
        }),
        _ => None,
    }
}

/// Feeds a key event that arrived at `now`, while a prompt is open, to its keyboard rules.
fn prompt_key_event(keys: &mut PromptKeys, event: &keyboard::Event, now: Instant) -> PromptOutcome {
    match event {
        keyboard::Event::KeyPressed {
            key,
            modifiers,
            repeat,
            ..
        } => prompt_key(key, *modifiers).map_or(PromptOutcome::Ignored, |key| {
            keys.pressed(key, *repeat, now)
        }),
        keyboard::Event::KeyReleased { key, modifiers, .. } => {
            prompt_key(key, *modifiers).map_or(PromptOutcome::Ignored, |key| keys.released(key))
        }
        _ => PromptOutcome::Ignored,
    }
}

fn pointer_button(button: mouse::Button) -> Option<MouseButton> {
    match button {
        mouse::Button::Left => Some(MouseButton::Left),
        mouse::Button::Middle => Some(MouseButton::Middle),
        mouse::Button::Right => Some(MouseButton::Right),
        _ => None,
    }
}

fn clipboard_kind(kind: ClipboardKind) -> iced_clipboard::Kind {
    match kind {
        ClipboardKind::Standard => iced_clipboard::Kind::Standard,
        ClipboardKind::Primary => iced_clipboard::Kind::Primary,
    }
}

impl Widget<Message, iced::Theme, iced::Renderer> for InputLayer<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<LayerState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(LayerState {
            focused: self.terminal.focused,
            ..LayerState::default()
        })
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let child = self
            .content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits);
        layout::Node::with_children(child.size(), vec![child])
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &iced::Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        if let Some(child) = layout.children().next() {
            self.content.as_widget().draw(
                &tree.children[0],
                renderer,
                theme,
                style,
                child,
                cursor,
                viewport,
            );
        }
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        let state = tree.state.downcast_mut::<LayerState>();
        state.focused = self.terminal.focused;
        // A locked terminal takes no focus, so Tab moves on to what lies over it (the card of
        // the script holding the tab) instead of stopping at a terminal that drops it.
        if !self.terminal.input_locked {
            operation.focusable(None, layout.bounds(), state);
        }
        let Some(child) = layout.children().next() else {
            return;
        };
        operation.traverse(&mut |operation| {
            self.content
                .as_widget_mut()
                .operate(&mut tree.children[0], child, renderer, operation);
        });
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &iced::Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        // Writes the terminal queued (copy, selection, confirmed or allowed OSC 52).
        for write in self.terminal.take_clipboard_writes() {
            clipboard.write(clipboard_kind(write.kind), write.text);
        }
        // Paste chosen in the context menu: the clipboard is read here, as for the paste key.
        if self.terminal.take_paste_request()
            && let Some(text) = clipboard.read(iced_clipboard::Kind::Standard)
        {
            self.publish(shell, Kind::Paste(text));
        }
        if let Some(child) = layout.children().next() {
            self.content.as_widget_mut().update(
                &mut tree.children[0],
                event,
                child,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            );
        }
        let state = tree.state.downcast_mut::<LayerState>();
        state.focused = self.terminal.focused;
        if !self.terminal.focused || self.terminal.ime_resetting() {
            // A composition ends with the terminal's focus; otherwise keys would stay
            // swallowed when it comes back, or in another terminal reusing this tree slot.
            state.composing = false;
        }
        if let Some(focus) = state.focus_request.take()
            && focus != self.terminal.focused
        {
            self.publish(shell, Kind::Focus(focus));
        }
        self.track_prompt(state, event, shell);
        if shell.is_event_captured() {
            return;
        }
        let bounds = layout.bounds();
        match event {
            iced::Event::Keyboard(event) if self.terminal.focused => {
                self.on_key(state, event, clipboard, shell);
            }
            iced::Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
                state.modifiers = *modifiers;
            }
            iced::Event::InputMethod(event)
                if self.terminal.focused && self.terminal.ime_resetting() =>
            {
                // The tail of a composition abandoned in another terminal (a platform may
                // commit it when the IME turns off): discarded, never typed here.
                self.trace(TraceKind::Ime {
                    event: ImeKind::of(event),
                    dropped: true,
                });
                shell.capture_event();
            }
            iced::Event::InputMethod(event) if self.terminal.focused => {
                self.trace(TraceKind::Ime {
                    event: ImeKind::of(event),
                    dropped: false,
                });
                let ime = match event {
                    iced::advanced::input_method::Event::Opened => return,
                    iced::advanced::input_method::Event::Preedit(text, caret) => {
                        state.composing = !text.is_empty();
                        ImeEvent::Preedit(text.clone(), caret.clone())
                    }
                    iced::advanced::input_method::Event::Commit(text) => {
                        state.composing = false;
                        ImeEvent::Commit(text.clone())
                    }
                    iced::advanced::input_method::Event::Closed => {
                        state.composing = false;
                        ImeEvent::Closed
                    }
                };
                self.publish(shell, Kind::Ime(ime));
                shell.capture_event();
            }
            iced::Event::Mouse(event) if self.terminal.prompts.is_empty() => {
                self.on_mouse(state, event, bounds, cursor, clipboard, shell);
            }
            iced::Event::Window(window::Event::Focused) => {
                if self.terminal.focused {
                    self.trace(TraceKind::WindowFocused);
                }
                self.publish(shell, Kind::WindowFocus(true));
            }
            iced::Event::Window(window::Event::Unfocused) => {
                if self.terminal.focused {
                    self.trace(TraceKind::WindowUnfocused);
                }
                state.held = None;
                state.composing = false;
                state.prompt_keys.restart();
                self.publish(shell, Kind::WindowFocus(false));
            }
            iced::Event::Window(window::Event::RedrawRequested(now)) => {
                self.on_redraw(state, *now, bounds, cursor, shell);
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        let Some(child) = layout.children().next() else {
            return mouse::Interaction::None;
        };
        let inner = self.content.as_widget().mouse_interaction(
            &tree.children[0],
            child,
            cursor,
            viewport,
            renderer,
        );
        let state = tree.state.downcast_ref::<LayerState>();
        let reporting = self
            .terminal
            .mouse_reporting(Mods::from_iced(state.modifiers));
        if reporting && inner == mouse::Interaction::Text && cursor.is_over(layout.bounds()) {
            // The application owns the mouse: show the arrow, as xterm does.
            mouse::Interaction::Idle
        } else {
            inner
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, iced::Theme, iced::Renderer>> {
        let child = layout.children().next()?;
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            child,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a> From<InputLayer<'a>> for Element<'a, Message> {
    fn from(layer: InputLayer<'a>) -> Self {
        Element::new(layer)
    }
}

#[cfg(test)]
mod tests;

/// The input layer on a real (software) renderer, under a modal dialog.
#[cfg(test)]
pub(super) mod modal_tests;

/// Two terminals side by side on a real (software) renderer: the IME across a focus move in
/// the middle of a composition.
#[cfg(test)]
mod focus_move_tests;

/// Answering a prompt from the keyboard on a real (software) renderer: the arming
/// delay, fresh presses and the accept chord, end to end through the input layer.
#[cfg(test)]
mod prompt_key_tests;

/// A selection drag and the wheel through the input layer on a real (software) renderer:
/// autoscroll past the top and bottom edges, and the horizontal wheel.
#[cfg(test)]
mod autoscroll_tests;

/// The context menu through the input layer on a real (software) renderer: which presses open
/// it and which go to the host.
#[cfg(test)]
mod menu_tests;

/// The paste tick on a real (software) renderer: a paste held behind a modal stays quiet.
#[cfg(test)]
mod paste_tick_tests;
