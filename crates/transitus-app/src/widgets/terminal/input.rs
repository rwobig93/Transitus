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
mod tests {
    use iced::keyboard::Modifiers;
    use transitus_core::model::DEFAULT_WORD_DELIMITERS;
    use transitus_core::settings::ConnectBarChord;
    use transitus_term::parser::TermParser;
    use transitus_term::reply::NullReply;
    use transitus_term::security_gate::EscapePolicy;

    use super::*;
    use crate::chrome_keys::ConnectBarChordSetting;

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

    // ---- Reserved keys ----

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
}

/// The input layer on a real (software) renderer, under a modal dialog.
#[cfg(test)]
pub(super) mod modal_tests {
    use std::time::Instant;

    use iced::advanced::clipboard;
    use iced::advanced::input_method::{InputMethod, Purpose};
    use iced::advanced::renderer::Headless;
    use iced::keyboard::Modifiers;
    use iced::keyboard::key::Named;
    use iced::widget::text;
    use iced::{Element, Event, Font, Pixels, Size, event, mouse, window};
    use iced_runtime::user_interface::{Cache, State, UserInterface};
    use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

    use super::super::ime::ImeEvent;
    use super::super::{Kind, Message, Terminal, TerminalTheme};
    use crate::dialogs;
    use crate::workspace::test_support::{enter, ime_commit, key_press, typed_x};

    /// What one batch of events did to the window.
    struct Outcome {
        typed: usize,
        statuses: Vec<event::Status>,
        ime: InputMethod,
    }

    pub(in crate::widgets::terminal) fn renderer() -> iced::Renderer {
        // The software backend is ready at once, so one poll is enough.
        let creating = std::pin::pin!(<iced::Renderer as Headless>::new(
            Font::default(),
            Pixels(16.0),
            Some("tiny-skia"),
        ));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(creating, &mut context) {
            std::task::Poll::Ready(renderer) => renderer.expect("the software renderer"),
            std::task::Poll::Pending => panic!("the software renderer waited on something"),
        }
    }

    /// Builds `terminal`'s view (under a dialog with no focused field when `modal`), sends
    /// `events` and reports the typed-input messages, the event statuses and the IME request.
    fn run(terminal: &Terminal, modal: bool, events: &[Event]) -> Outcome {
        let view = terminal.view(TerminalTheme::default());
        let view: Element<'_, Message> = if modal {
            dialogs::modal(view, text("Trust this host key?").into())
        } else {
            view
        };
        let mut renderer = renderer();
        let mut ui = UserInterface::build(
            view,
            Size::new(800.0, 600.0),
            Cache::default(),
            &mut renderer,
        );
        let mut messages = Vec::new();
        let (state, statuses) = ui.update(
            events,
            mouse::Cursor::Unavailable,
            &mut renderer,
            &mut clipboard::Null,
            &mut messages,
        );
        let ime = match state {
            State::Updated { input_method, .. } => input_method,
            State::Outdated => panic!("the interface went out of date"),
        };
        Outcome {
            typed: messages.iter().filter(|m| m.carries_user_input()).count(),
            statuses,
            ime,
        }
    }

    fn tab() -> Event {
        key_press(
            iced::keyboard::Key::Named(Named::Tab),
            Modifiers::empty(),
            None,
        )
    }

    fn redraw() -> Event {
        Event::Window(window::Event::RedrawRequested(Instant::now()))
    }

    fn terminal(focused: bool) -> Terminal {
        let mut terminal = Terminal::interim(SharedEscapePolicy::new(EscapePolicy::default()));
        terminal.set_focused(focused);
        terminal
    }

    fn asks_for_terminal_ime(ime: &InputMethod) -> bool {
        matches!(
            ime,
            InputMethod::Enabled {
                purpose: Purpose::Terminal,
                ..
            }
        )
    }

    #[test]
    fn a_focused_terminal_types_takes_tab_and_asks_for_the_ime() {
        let terminal = terminal(true);
        let outcome = run(
            &terminal,
            false,
            &[typed_x(), enter(), ime_commit("x"), tab(), redraw()],
        );
        assert_eq!(
            outcome.typed, 4,
            "x, Enter, the commit and Tab go to the host"
        );
        assert_eq!(outcome.statuses[3], event::Status::Captured, "Tab");
        assert!(asks_for_terminal_ime(&outcome.ime));
    }

    #[test]
    fn a_modal_withholds_keys_from_a_focused_terminal_but_not_its_ime_request() {
        // Why the host still unfocuses terminals: a modal keeps typed keys, Tab and IME text
        // away from a terminal that kept its focus, but that terminal still asks for the IME.
        let terminal = terminal(true);
        let outcome = run(
            &terminal,
            true,
            &[typed_x(), ime_commit("x"), tab(), redraw()],
        );
        assert_eq!(outcome.typed, 0);
        assert_eq!(outcome.statuses[2], event::Status::Ignored);
        assert!(asks_for_terminal_ime(&outcome.ime));
    }

    #[test]
    fn an_unfocused_terminal_under_a_modal_takes_no_keys_ime_or_tab() {
        let terminal = terminal(false);
        let outcome = run(
            &terminal,
            true,
            &[typed_x(), enter(), ime_commit("x"), tab(), redraw()],
        );
        assert_eq!(outcome.typed, 0);
        assert_eq!(
            outcome.statuses[3],
            event::Status::Ignored,
            "Tab is left for focus traversal in the dialog"
        );
        assert_eq!(outcome.ime, InputMethod::Disabled, "no IME request");
    }

    #[test]
    fn without_the_ime_trace_its_dump_key_goes_to_the_host() {
        if super::super::ime::ImeTrace::global().is_some() {
            // TRANSITUS_DEBUG_IME=1 in this test environment: the key dumps instead.
            return;
        }
        let terminal = terminal(true);
        let dump_key = key_press(
            iced::keyboard::Key::Named(Named::F12),
            Modifiers::CTRL | Modifiers::SHIFT,
            None,
        );
        let outcome = run(&terminal, false, &[dump_key]);
        assert_eq!(outcome.typed, 1, "Ctrl+Shift+F12 is sent to the session");
    }

    #[test]
    fn typed_input_is_keys_ime_and_paste_only() {
        let terminal = terminal(true);
        let message = |kind| Message {
            id: terminal.id,
            kind,
        };
        for kind in [
            Kind::Input(b"x".to_vec()),
            Kind::Ime(ImeEvent::Commit("x".to_owned())),
            Kind::Ime(ImeEvent::Preedit("x".to_owned(), None)),
            Kind::Paste("x".to_owned()),
        ] {
            assert!(message(kind).carries_user_input());
        }
        for kind in [
            Kind::Focus(true),
            Kind::PasteTick,
            Kind::CancelPaste,
            Kind::Copy,
            Kind::ScrollPage(1),
        ] {
            assert!(!message(kind).carries_user_input());
        }
    }
}

/// Two terminals side by side on a real (software) renderer: the IME across a focus move in
/// the middle of a composition.
#[cfg(test)]
mod focus_move_tests {
    use std::time::{Duration, Instant};

    use iced::advanced::clipboard;
    use iced::advanced::input_method::{self as input_method, InputMethod};
    use iced::widget::Row;
    use iced::{Event, Size, mouse, window};
    use iced_runtime::user_interface::{Cache, State, UserInterface};
    use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

    use super::super::{Terminal, TerminalTheme};
    use super::modal_tests::renderer;
    use crate::workspace::test_support::{ime_commit, typed_x};

    /// What one update pass did to the window.
    struct Pass {
        ime: InputMethod,
        redraw: window::RedrawRequest,
        typed: usize,
    }

    /// Terminal A (left half) and B (right half) of one window whose widget state persists
    /// across passes, as in the app.
    struct Window {
        a: Terminal,
        b: Terminal,
        cache: Option<Cache>,
        renderer: iced::Renderer,
        clock: Instant,
    }

    impl Window {
        fn new() -> Self {
            let terminal = || Terminal::interim(SharedEscapePolicy::new(EscapePolicy::default()));
            let mut window = Self {
                a: terminal(),
                b: terminal(),
                cache: None,
                renderer: renderer(),
                clock: Instant::now(),
            };
            window.focus_a(true);
            window
        }

        /// Runs `events` like one iced update; the published messages go to their terminals.
        fn pass(&mut self, events: &[Event]) -> Pass {
            let Self {
                a,
                b,
                cache,
                renderer,
                ..
            } = self;
            let theme = TerminalTheme::default();
            let view = Row::with_children([a.view(theme), b.view(theme)]);
            let mut ui = UserInterface::build(
                view,
                Size::new(800.0, 600.0),
                cache.take().unwrap_or_default(),
                renderer,
            );
            let mut messages = Vec::new();
            let (state, _) = ui.update(
                events,
                mouse::Cursor::Unavailable,
                renderer,
                &mut clipboard::Null,
                &mut messages,
            );
            *cache = Some(ui.into_cache());
            let State::Updated {
                input_method,
                redraw_request,
                ..
            } = state
            else {
                panic!("the interface went out of date");
            };
            let typed = messages.iter().filter(|m| m.carries_user_input()).count();
            for message in messages {
                let terminal = if message.id() == a.id() {
                    &mut *a
                } else {
                    &mut *b
                };
                let _ = terminal.update(message);
            }
            Pass {
                ime: input_method,
                redraw: redraw_request,
                typed,
            }
        }

        /// A redraw stamped with the next frame's instant.
        fn redraw(&mut self) -> Event {
            self.clock += Duration::from_millis(16);
            Event::Window(window::Event::RedrawRequested(self.clock))
        }

        /// What the workspace does when the user moves focus between the panes (`settle`).
        fn focus_a(&mut self, a: bool) {
            self.a.set_focused(a);
            self.b.set_focused(!a);
            Terminal::hand_over_ime([&mut self.a, &mut self.b]);
        }
    }

    fn preedit(text: &str) -> Event {
        Event::InputMethod(input_method::Event::Preedit(text.to_owned(), None))
    }

    fn closed() -> Event {
        Event::InputMethod(input_method::Event::Closed)
    }

    /// Left edge of the requested IME area, in window coordinates (B starts at x = 400).
    fn area_x(ime: &InputMethod) -> f32 {
        match ime {
            InputMethod::Enabled { cursor, .. } => cursor.x,
            InputMethod::Disabled => panic!("no IME request"),
        }
    }

    #[test]
    fn a_composition_never_follows_the_focus_into_another_pane() {
        let mut window = Window::new();
        let redraw = window.redraw();
        let pass = window.pass(&[preedit("\u{65e5}\u{672c}"), redraw]);
        assert!(area_x(&pass.ime) < 400.0, "A has the IME");
        assert!(window.a.ime.is_composing());

        window.focus_a(false);
        // The first redraw after the move asks for nothing, so iced turns the platform IME off
        // (`set_ime_allowed(false)`). iced runs a redraw again, with the same instant, when it
        // published messages, and only the last run counts: every run must skip.
        let redraw = window.redraw();
        for _ in 0..2 {
            let pass = window.pass(std::slice::from_ref(&redraw));
            assert_eq!(pass.ime, InputMethod::Disabled, "the IME is reset");
            assert_eq!(
                pass.redraw,
                window::RedrawRequest::NextFrame,
                "another redraw finishes the reset"
            );
        }
        // Turning the IME off ends the composition; Windows may report its text as a commit
        // (winit, WM_IME_ENDCOMPOSITION). It is dropped, not typed into B's session.
        let pass = window.pass(&[preedit(""), ime_commit("\u{65e5}\u{672c}"), closed()]);
        assert_eq!(pass.typed, 0, "nothing reaches B");
        assert!(!window.a.ime.is_composing() && !window.b.ime.is_composing());

        // The next redraw turns the IME back on, for B, and B composes normally.
        let redraw = window.redraw();
        let pass = window.pass(&[redraw]);
        assert!(area_x(&pass.ime) >= 400.0, "B has the IME");
        let pass = window.pass(&[preedit("\u{3042}"), ime_commit("\u{3042}")]);
        assert_eq!(pass.typed, 2, "B's own composition is B's");

        // Back in A, keys are not swallowed by the composition A abandoned.
        window.focus_a(true);
        let pass = window.pass(&[typed_x()]);
        assert_eq!(pass.typed, 1);
    }

    #[test]
    fn a_window_focus_out_and_in_keeps_the_ime_without_a_reset() {
        let mut window = Window::new();
        let redraw = window.redraw();
        window.pass(&[preedit("\u{65e5}"), redraw]);
        window.pass(&[Event::Window(window::Event::Unfocused)]);
        assert!(!window.a.ime.is_composing());
        let redraw = window.redraw();
        let pass = window.pass(&[redraw]);
        assert_eq!(
            pass.ime,
            InputMethod::Disabled,
            "an unfocused window asks for nothing"
        );

        window.pass(&[Event::Window(window::Event::Focused)]);
        let redraw = window.redraw();
        let pass = window.pass(&[redraw]);
        assert!(area_x(&pass.ime) < 400.0, "A asks again at once");
        let pass = window.pass(&[typed_x()]);
        assert_eq!(pass.typed, 1, "and types");
    }
}

/// Answering a prompt from the keyboard on a real (software) renderer: the arming
/// delay, fresh presses and the accept chord, end to end through the input layer.
#[cfg(test)]
mod prompt_key_tests {
    use std::time::{Duration, Instant};

    use iced::advanced::clipboard;
    use iced::keyboard::Modifiers;
    use iced::keyboard::key::Named;
    use iced::{Event, Size, mouse, window};
    use iced_runtime::user_interface::{Cache, UserInterface};
    use transitus_core::settings::Osc52Policy;
    use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

    use super::super::clipboard::{PROMPT_ARM_DELAY, Prompt};
    use super::super::ime::ImeEvent;
    use super::super::{Kind, Message, Terminal, TerminalTheme};
    use super::modal_tests::renderer;
    use crate::widgets::key_button::test_support::key_event_with;
    use crate::workspace::test_support::{enter, ime_commit, typed_x};

    /// One focused terminal whose widget state persists across passes, as in the app.
    struct Window {
        terminal: Terminal,
        cache: Option<Cache>,
        renderer: iced::Renderer,
    }

    impl Window {
        /// A focused terminal that asks before OSC 52 writes, with one write waiting.
        fn with_clipboard_prompt() -> Self {
            let mut terminal = Terminal::interim(SharedEscapePolicy::new(EscapePolicy::new(
                Osc52Policy::Prompt,
            )));
            terminal.set_focused(true);
            let mut window = Self {
                terminal,
                cache: None,
                renderer: renderer(),
            };
            window.remote_write();
            window
        }

        /// The host asks to write "hello" to the clipboard.
        fn remote_write(&mut self) {
            self.terminal.feed(b"\x1b]52;c;aGVsbG8=\x07");
            assert!(self.terminal.prompt().is_some());
        }

        /// Runs `events` like one iced update, applies the messages and returns the prompt
        /// answers among them.
        fn pass(&mut self, events: &[Event]) -> Vec<bool> {
            let Self {
                terminal,
                cache,
                renderer,
            } = self;
            let mut ui = UserInterface::build(
                terminal.view(TerminalTheme::default()),
                Size::new(800.0, 600.0),
                cache.take().unwrap_or_default(),
                renderer,
            );
            let mut messages = Vec::new();
            let _ = ui.update(
                events,
                mouse::Cursor::Unavailable,
                renderer,
                &mut clipboard::Null,
                &mut messages,
            );
            *cache = Some(ui.into_cache());
            let mut answers = Vec::new();
            for message in messages {
                if let Kind::Prompt(accept) = message.kind {
                    answers.push(accept);
                }
                let _ = terminal.update(message);
            }
            answers
        }

        /// Draws the prompt in a frame stamped `ago` before now.
        fn shown(&mut self, ago: Duration) {
            let stamp = Instant::now()
                .checked_sub(ago)
                .expect("the clock is past the delay");
            let answers = self.pass(&[Event::Window(window::Event::RedrawRequested(stamp))]);
            assert!(answers.is_empty());
        }

        fn clipboard_written(&self) -> bool {
            !self.terminal.take_clipboard_writes().is_empty()
        }
    }

    fn chord() -> Modifiers {
        Modifiers::CTRL | Modifiers::SHIFT
    }

    fn press(modifiers: Modifiers, repeat: bool) -> Event {
        key_event_with(true, Named::Enter, repeat, modifiers)
    }

    fn release(modifiers: Modifiers) -> Event {
        key_event_with(false, Named::Enter, false, modifiers)
    }

    fn escape() -> Event {
        key_event_with(true, Named::Escape, false, Modifiers::empty())
    }

    /// Long enough ago that the delay is over.
    fn long_ago() -> Duration {
        PROMPT_ARM_DELAY * 3
    }

    #[test]
    fn a_fresh_chord_after_the_delay_accepts_on_release() {
        let mut window = Window::with_clipboard_prompt();
        window.shown(long_ago());
        assert!(window.pass(&[press(chord(), false)]).is_empty(), "armed");
        assert_eq!(window.pass(&[release(chord())]), [true]);
        assert!(window.terminal.prompt().is_none());
        assert!(window.clipboard_written(), "the write went through");
    }

    #[test]
    fn a_second_prompt_is_accepted_by_the_chord_only() {
        let mut window = Window::with_clipboard_prompt();
        window.shown(long_ago());
        assert_eq!(
            window.pass(&[escape()]),
            [false],
            "the first OSC 52 write is declined"
        );
        window.remote_write();
        window.shown(long_ago());
        for modifiers in [
            Modifiers::empty(),
            Modifiers::SHIFT,
            Modifiers::CTRL,
            Modifiers::CTRL | Modifiers::ALT | Modifiers::SHIFT,
        ] {
            assert!(
                window
                    .pass(&[press(modifiers, false), release(modifiers)])
                    .is_empty(),
                "{modifiers:?}+Enter does nothing"
            );
        }
        assert!(window.pass(&[enter()]).is_empty());
        window.pass(&[release(Modifiers::empty())]);
        window.pass(&[press(chord(), false)]);
        assert_eq!(window.pass(&[release(chord())]), [true]);
        assert!(window.terminal.prompt().is_none());
    }

    #[test]
    fn keys_within_the_delay_held_keys_and_repeats_never_accept() {
        let mut window = Window::with_clipboard_prompt();
        // A key held from before the prompt: only repeats and its release arrive.
        window.shown(long_ago());
        let repeats = vec![press(chord(), true); 20];
        assert!(window.pass(&repeats).is_empty());
        assert!(window.pass(&[release(chord())]).is_empty());
        // Typed before the first frame, then during the delay.
        let mut window = Window::with_clipboard_prompt();
        assert!(window.pass(&[press(chord(), false)]).is_empty());
        window.shown(Duration::ZERO);
        assert!(
            window
                .pass(&[release(chord()), press(chord(), false), release(chord())])
                .is_empty()
        );
        assert!(window.terminal.prompt().is_some() && !window.clipboard_written());
    }

    #[test]
    fn one_chord_answers_one_prompt_and_the_next_needs_its_own_delay() {
        let mut window = Window::with_clipboard_prompt();
        window.remote_write();
        window.shown(long_ago());
        // Two accepts in one batch: the second must not reach the prompt behind the first.
        let twice = [
            press(chord(), false),
            release(chord()),
            press(chord(), false),
            release(chord()),
        ];
        assert_eq!(window.pass(&twice), [true]);
        assert!(window.terminal.prompt().is_some(), "the second write waits");
        // Its first frame starts a new delay.
        window.shown(Duration::ZERO);
        assert!(
            window
                .pass(&[press(chord(), false), release(chord())])
                .is_empty()
        );
    }

    #[test]
    fn losing_window_focus_restarts_the_delay() {
        let mut window = Window::with_clipboard_prompt();
        window.shown(long_ago());
        window.pass(&[press(chord(), false)]);
        window.pass(&[Event::Window(window::Event::Unfocused)]);
        window.pass(&[Event::Window(window::Event::Focused)]);
        assert!(window.pass(&[release(chord())]).is_empty(), "disarmed");
        window.shown(Duration::ZERO);
        assert!(
            window
                .pass(&[press(chord(), false), release(chord())])
                .is_empty(),
            "a new delay"
        );
        assert!(window.terminal.prompt().is_some());
    }

    #[test]
    fn host_output_and_local_senders_cannot_answer_a_prompt() {
        let mut window = Window::with_clipboard_prompt();
        window.shown(long_ago());
        // Whatever the host writes is parsed, never turned into a key event: CR, Enter
        // encoded with Ctrl+Shift by CSI u and by modifyOtherKeys, and bracketed paste.
        window
            .terminal
            .feed(b"\r\n\x1b[13;6u\x1b[27;6;13~\x1b[200~\r\x1b[201~");
        // Local senders (broadcast, automation, the local API) only send bytes to the host.
        window.terminal.send_input(b"\r\x1b[13;6u");
        window.terminal.paste("\r");
        // Typed text, Enter and an IME commit while the prompt is open.
        assert!(
            window
                .pass(&[typed_x(), enter(), ime_commit("\n")])
                .is_empty()
        );
        let frame = Event::Window(window::Event::RedrawRequested(Instant::now()));
        assert!(window.pass(&[frame]).is_empty());
        let ime = Message {
            id: window.terminal.id,
            kind: Kind::Ime(ImeEvent::Commit("\r".to_owned())),
        };
        let _ = window.terminal.update(ime);
        assert_eq!(
            window.terminal.prompt().map(Prompt::is_question),
            Some(true),
            "the OSC 52 prompt still waits"
        );
        assert!(!window.clipboard_written());
    }
}

/// A selection drag and the wheel through the input layer on a real (software) renderer:
/// autoscroll past the top and bottom edges, and the horizontal wheel.
#[cfg(test)]
mod autoscroll_tests {
    use std::time::{Duration, Instant};

    use iced::advanced::clipboard;
    use iced::{Event, Point, Size, mouse, window};
    use iced_runtime::user_interface::{Cache, State, UserInterface};
    use transitus_term::reply::NullReply;
    use transitus_term::security_gate::EscapePolicy;

    use super::super::{Kind, Terminal, TerminalConfig, TerminalTheme};
    use super::modal_tests::renderer;
    use super::{AUTOSCROLL_TICK, autoscroll_rows};

    /// One terminal filling an 800 x 600 window, its widget state kept across passes.
    struct Window {
        terminal: Terminal,
        cache: Option<Cache>,
        renderer: iced::Renderer,
        clock: Instant,
    }

    /// What one pass published and when the window wants its next redraw.
    struct Pass {
        published: Vec<String>,
        redraw: window::RedrawRequest,
    }

    impl Window {
        /// A 6 x 20 grid with 40 numbered lines of history, scrolled 10 rows back.
        fn new() -> Self {
            let mut terminal = Terminal::new(
                TerminalConfig {
                    rows: 6,
                    cols: 20,
                    ..TerminalConfig::default()
                },
                Box::new(EscapePolicy::default()),
                Box::new(NullReply),
            );
            for line in 0..40 {
                terminal.feed(format!("line {line}\r\n").as_bytes());
            }
            terminal.set_focused(true);
            terminal.scroll_display(-10);
            terminal.ensure_frame();
            Self {
                terminal,
                cache: None,
                renderer: renderer(),
                clock: Instant::now(),
            }
        }

        /// Runs `events` with the pointer at `at` like one iced update and feeds what the
        /// widgets published to the terminal (grid resizes excepted, the window is not the
        /// grid's size).
        fn pass(&mut self, events: &[Event], at: Point) -> Pass {
            let view = self.terminal.view(TerminalTheme::default());
            let mut ui = UserInterface::build(
                view,
                Size::new(800.0, 600.0),
                self.cache.take().unwrap_or_default(),
                &mut self.renderer,
            );
            let mut messages = Vec::new();
            let (state, _) = ui.update(
                events,
                mouse::Cursor::Available(at),
                &mut self.renderer,
                &mut clipboard::Null,
                &mut messages,
            );
            self.cache = Some(ui.into_cache());
            let State::Updated { redraw_request, .. } = state else {
                panic!("the interface went out of date");
            };
            let mut published = Vec::new();
            for message in messages {
                if matches!(message.kind, Kind::Sync(_)) {
                    continue;
                }
                published.push(format!("{:?}", message.kind));
                let _ = self.terminal.update(message);
            }
            Pass {
                published,
                redraw: redraw_request,
            }
        }

        /// A redraw `after` the previous one.
        fn redraw(&mut self, after: Duration) -> Event {
            self.clock += after;
            Event::Window(window::Event::RedrawRequested(self.clock))
        }

        fn cell_height(&self) -> f32 {
            let geometry = self.terminal.geometry().expect("built");
            geometry.cell_height / geometry.scale
        }

        fn top(&self) -> u64 {
            self.terminal.top_abs()
        }

        /// Presses in the second row and drags to `to`.
        fn start_drag(&mut self, to: Point) {
            let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
            self.pass(&[press], Point::new(30.0, 30.0));
            let moved = Event::Mouse(mouse::Event::CursorMoved { position: to });
            self.pass(&[moved], to);
        }
    }

    fn ticks(pass: &Pass) -> usize {
        pass.published
            .iter()
            .filter(|kind| kind.starts_with("Autoscroll"))
            .count()
    }

    #[test]
    fn dragging_below_the_widget_scrolls_toward_newer_lines() {
        let mut window = Window::new();
        let below = Point::new(30.0, 650.0);
        window.start_drag(below);
        let before = window.top();

        let redraw = window.redraw(Duration::from_millis(16));
        let pass = window.pass(&[redraw], below);
        let rows = autoscroll_rows(50.0, window.cell_height());
        assert!(rows > 1, "50 px past the edge is more than one row");
        assert_eq!(ticks(&pass), 1);
        assert_eq!(window.top(), before + rows as u64, "newer lines");
        assert_eq!(
            pass.redraw,
            window::RedrawRequest::At(window.clock + AUTOSCROLL_TICK),
            "the next tick is scheduled without a subscription"
        );
        // The selection follows the pointer to the newly visible bottom edge.
        let text = window.terminal.selection_text().expect("a selection");
        assert!(
            text.contains(&format!("line {}", window.top() + 4)),
            "{text}"
        );
    }

    #[test]
    fn dragging_above_the_widget_scrolls_toward_older_lines() {
        let mut window = Window::new();
        let above = Point::new(30.0, -50.0);
        window.start_drag(above);
        let before = window.top();

        let redraw = window.redraw(Duration::from_millis(16));
        let pass = window.pass(&[redraw], above);
        let rows = autoscroll_rows(-50.0, window.cell_height());
        assert!(rows < -1);
        assert_eq!(ticks(&pass), 1);
        assert_eq!(
            window.top(),
            before - u64::from(rows.unsigned_abs()),
            "older lines"
        );
        let text = window.terminal.selection_text().expect("a selection");
        assert!(
            text.contains(&format!("line {}", window.top() + 1)),
            "{text}"
        );
    }

    #[test]
    fn autoscroll_ticks_every_interval_and_stops_inside_or_on_release() {
        let mut window = Window::new();
        let below = Point::new(30.0, 650.0);
        window.start_drag(below);

        let first = window.redraw(Duration::from_millis(16));
        assert_eq!(ticks(&window.pass(&[first], below)), 1);
        let early = window.redraw(Duration::from_millis(10));
        let pass = window.pass(&[early], below);
        assert_eq!(ticks(&pass), 0, "not due yet");
        assert_eq!(
            pass.redraw,
            window::RedrawRequest::At(window.clock + Duration::from_millis(40)),
            "asks for the due time"
        );
        let due = window.redraw(Duration::from_millis(40));
        assert_eq!(ticks(&window.pass(&[due], below)), 1, "due");

        // Back inside the widget: no more scrolling.
        let inside = Point::new(30.0, 300.0);
        let top = window.top();
        let moved = Event::Mouse(mouse::Event::CursorMoved { position: inside });
        window.pass(&[moved], inside);
        let redraw = window.redraw(AUTOSCROLL_TICK * 2);
        assert_eq!(ticks(&window.pass(&[redraw], inside)), 0);
        assert_eq!(window.top(), top);

        // Out again, then released: no more scrolling.
        let moved = Event::Mouse(mouse::Event::CursorMoved { position: below });
        window.pass(&[moved], below);
        let release = Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));
        window.pass(&[release], below);
        let redraw = window.redraw(AUTOSCROLL_TICK * 2);
        assert_eq!(ticks(&window.pass(&[redraw], below)), 0);
        assert_eq!(window.top(), top);
    }

    #[test]
    fn no_autoscroll_without_a_selection_drag() {
        let mut window = Window::new();
        let below = Point::new(30.0, 650.0);
        let moved = Event::Mouse(mouse::Event::CursorMoved { position: below });
        window.pass(&[moved], below);
        let redraw = window.redraw(AUTOSCROLL_TICK * 2);
        let pass = window.pass(&[redraw], below);
        assert_eq!(ticks(&pass), 0);
    }

    #[test]
    fn a_horizontal_wheel_delta_is_published_with_its_direction() {
        let mut window = Window::new();
        let inside = Point::new(30.0, 30.0);
        let wheel = |x, y| {
            Event::Mouse(mouse::Event::WheelScrolled {
                delta: mouse::ScrollDelta::Lines { x, y },
            })
        };
        let pass = window.pass(&[wheel(1.0, 0.0)], inside);
        assert_eq!(pass.published, ["SideWheel { columns: 3 }"], "left");
        let pass = window.pass(&[wheel(-1.0, 0.0)], inside);
        assert_eq!(pass.published, ["SideWheel { columns: -3 }"], "right");
        let pass = window.pass(&[wheel(0.0, 1.0)], inside);
        assert_eq!(pass.published, ["Wheel { rows: 3 }"], "vertical only");
    }
}

/// The context menu through the input layer on a real (software) renderer: which presses open
/// it and which go to the host.
#[cfg(test)]
mod menu_tests {
    use std::sync::{Arc, Mutex};

    use iced::advanced::clipboard::{self, Clipboard};
    use iced::keyboard::Modifiers;
    use iced::keyboard::key::Named;
    use iced::{Event, Point, Size, mouse, window};
    use iced_runtime::user_interface::{Cache, UserInterface};
    use transitus_term::reply::NullReply;
    use transitus_term::security_gate::EscapePolicy;

    use super::super::{Kind, Message, Terminal, TerminalConfig, TerminalTheme};
    use super::modal_tests::renderer;
    use super::{InputSink, keyboard};
    use crate::workspace::test_support::key_press;

    #[derive(Clone, Default)]
    struct Sent(Arc<Mutex<Vec<u8>>>);

    impl Sent {
        fn take(&self) -> Vec<u8> {
            std::mem::take(&mut *self.0.lock().expect("lock"))
        }
    }

    impl InputSink for Sent {
        fn send(&mut self, bytes: &[u8]) {
            self.0.lock().expect("lock").extend_from_slice(bytes);
        }
    }

    /// A clipboard holding text for every kind.
    struct Holding(Option<String>);

    impl Clipboard for Holding {
        fn read(&self, _: clipboard::Kind) -> Option<String> {
            self.0.clone()
        }

        fn write(&mut self, _: clipboard::Kind, _: String) {}
    }

    /// One terminal filling an 800 x 600 window, its widget state kept across passes.
    struct Window {
        terminal: Terminal,
        sent: Sent,
        cache: Option<Cache>,
        renderer: iced::Renderer,
        clipboard: Holding,
    }

    impl Window {
        fn new() -> Self {
            let mut terminal = Terminal::new(
                TerminalConfig {
                    rows: 6,
                    cols: 20,
                    ..TerminalConfig::default()
                },
                Box::new(EscapePolicy::default()),
                Box::new(NullReply),
            );
            let sent = Sent::default();
            terminal.set_input_sink(Box::new(sent.clone()));
            terminal.feed(b"hello world\r\n");
            terminal.set_focused(true);
            terminal.ensure_frame();
            Self {
                terminal,
                sent,
                cache: None,
                renderer: renderer(),
                clipboard: Holding(None),
            }
        }

        /// The middle of a cell.
        fn at(&self, row: usize, col: usize) -> Point {
            let geometry = self.terminal.geometry().expect("built");
            geometry.cell_rect(row, col, 1).center()
        }

        /// Runs `events` with the pointer at `at` like one iced update and feeds what the
        /// widgets published to the terminal. Returns the published kinds (grid resizes
        /// excepted, the window is not the grid's size).
        fn pass(&mut self, events: &[Event], at: Point) -> Vec<String> {
            let view = self.terminal.view(TerminalTheme::default());
            let mut ui = UserInterface::build(
                view,
                Size::new(800.0, 600.0),
                self.cache.take().unwrap_or_default(),
                &mut self.renderer,
            );
            let mut messages = Vec::new();
            ui.update(
                events,
                mouse::Cursor::Available(at),
                &mut self.renderer,
                &mut self.clipboard,
                &mut messages,
            );
            self.cache = Some(ui.into_cache());
            let mut published = Vec::new();
            for message in messages {
                if matches!(message.kind, Kind::Sync(_)) {
                    continue;
                }
                published.push(format!("{:?}", message.kind));
                let _ = self.terminal.update(message);
            }
            published
        }

        fn close_menu(&mut self) {
            let id = self.terminal.id;
            let _ = self.terminal.update(Message {
                id,
                kind: Kind::MenuClose,
            });
        }
    }

    fn right_press() -> Event {
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right))
    }

    fn modifiers(modifiers: Modifiers) -> Event {
        Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers))
    }

    fn key(named: Named, modifiers: Modifiers) -> Event {
        key_press(keyboard::Key::Named(named), modifiers, None)
    }

    #[test]
    fn a_right_press_opens_the_menu_and_the_host_hears_nothing() {
        let mut window = Window::new();
        let at = window.at(1, 3);

        let published = window.pass(&[right_press()], at);

        assert!(window.terminal.menu.is_open());
        assert!(
            published.iter().any(|kind| kind.starts_with("MenuOpen")),
            "{published:?}"
        );
        assert!(
            !published.iter().any(|kind| kind.starts_with("Pointer")),
            "the press is not a pointer event for the host: {published:?}"
        );
        assert!(window.sent.take().is_empty());
    }

    #[test]
    fn with_mouse_tracking_the_host_gets_the_right_press_and_shift_opens_the_menu() {
        let mut window = Window::new();
        window.terminal.feed(b"\x1b[?1000h\x1b[?1006h");
        let at = window.at(1, 3);

        let published = window.pass(&[right_press()], at);

        assert!(!window.terminal.menu.is_open());
        assert!(
            !published.iter().any(|kind| kind.starts_with("MenuOpen")),
            "{published:?}"
        );
        assert_eq!(
            window.sent.take(),
            b"\x1b[<2;4;2M",
            "the host gets the press"
        );

        let published = window.pass(&[modifiers(Modifiers::SHIFT), right_press()], at);

        assert!(window.terminal.menu.is_open(), "{published:?}");
        assert!(window.sent.take().is_empty(), "Shift keeps the press local");
    }

    #[test]
    fn the_menu_key_opens_the_menu_and_shift_f10_stays_the_hosts() {
        let mut window = Window::new();
        let at = window.at(1, 3);

        let published = window.pass(&[key(Named::ContextMenu, Modifiers::empty())], at);
        assert_eq!(published, ["MenuOpenAtCursor"]);
        assert!(window.terminal.menu.is_open());
        assert!(window.sent.take().is_empty());
        window.close_menu();

        let published = window.pass(&[key(Named::F10, Modifiers::SHIFT)], at);
        assert!(!window.terminal.menu.is_open(), "{published:?}");
        assert_eq!(window.sent.take(), b"\x1b[21;2~", "sent to the host as F10");
    }

    #[test]
    fn paste_in_the_menu_reads_the_clipboard_and_holds_a_multi_line_paste_for_review() {
        let mut window = Window::new();
        let at = window.at(1, 3);
        window.pass(&[right_press()], at);

        // Copy has nothing to copy, so Down lands on Paste.
        let chosen = window.pass(
            &[
                key(Named::ArrowDown, Modifiers::empty()),
                key(Named::Enter, Modifiers::empty()),
            ],
            at,
        );
        assert_eq!(chosen, ["MenuPaste", "MenuClose"]);
        assert!(!window.terminal.menu.is_open());
        assert!(
            window.sent.take().is_empty(),
            "the menu's keys never reach the host"
        );

        window.clipboard = Holding(Some("one\ntwo".to_owned()));
        let redraw = Event::Window(window::Event::RedrawRequested(std::time::Instant::now()));
        let published = window.pass(&[redraw], at);

        assert!(
            published.iter().any(|kind| kind.starts_with("Paste(")),
            "{published:?}"
        );
        assert!(
            window.terminal.pending_paste().is_some(),
            "a multi-line paste is reviewed first"
        );
        assert!(
            window.sent.take().is_empty(),
            "nothing is sent before the answer"
        );
    }
}

/// The paste tick on a real (software) renderer: a paste held behind a modal stays quiet.
#[cfg(test)]
mod paste_tick_tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use iced::advanced::clipboard;
    use iced::{Event, Size, mouse, window};
    use iced_runtime::user_interface::{Cache, State, UserInterface};
    use transitus_term::security_gate::{EscapePolicy, SharedEscapePolicy};

    use super::super::clipboard::PASTE_CHUNK_BYTES;
    use super::super::{Kind, Message, Terminal, TerminalTheme};
    use super::InputSink;
    use super::modal_tests::renderer;

    /// A session that takes one paste chunk per tick.
    #[derive(Clone, Default)]
    struct OneChunk(Arc<Mutex<Vec<u8>>>);

    impl OneChunk {
        fn take(&self) -> Vec<u8> {
            std::mem::take(&mut *self.0.lock().expect("lock"))
        }
    }

    impl InputSink for OneChunk {
        fn send(&mut self, bytes: &[u8]) {
            self.0.lock().expect("lock").extend_from_slice(bytes);
        }

        fn room(&self) -> usize {
            PASTE_CHUNK_BYTES
        }
    }

    /// One terminal in a window whose widget state persists across frames, as in the app.
    struct Frames {
        terminal: Terminal,
        cache: Option<Cache>,
        renderer: iced::Renderer,
        clock: Instant,
    }

    /// A frame comes this long after the last; less than [`super::PASTE_TICK`] lands between
    /// two paste ticks.
    const FRAME: Duration = Duration::from_millis(16);
    const EARLY: Duration = Duration::from_millis(2);

    impl Frames {
        /// Draws a frame `after` the last one and hands the published messages to the
        /// terminal; returns how many were paste ticks and the next frame the window asked for.
        fn frame(&mut self, after: Duration) -> (usize, window::RedrawRequest) {
            self.clock += after;
            let mut ui = UserInterface::build(
                self.terminal.view(TerminalTheme::default()),
                Size::new(800.0, 600.0),
                self.cache.take().unwrap_or_default(),
                &mut self.renderer,
            );
            let mut messages: Vec<Message> = Vec::new();
            let (state, _) = ui.update(
                &[Event::Window(window::Event::RedrawRequested(self.clock))],
                mouse::Cursor::Unavailable,
                &mut self.renderer,
                &mut clipboard::Null,
                &mut messages,
            );
            self.cache = Some(ui.into_cache());
            let State::Updated { redraw_request, .. } = state else {
                panic!("the interface went out of date");
            };
            let ticks = messages
                .iter()
                .filter(|message| matches!(message.kind, Kind::PasteTick))
                .count();
            for message in messages {
                let _ = self.terminal.update(message);
            }
            (ticks, redraw_request)
        }
    }

    #[test]
    fn a_paste_behind_a_modal_publishes_no_ticks_and_asks_for_no_frames() {
        let sink = OneChunk::default();
        let mut terminal = Terminal::interim(SharedEscapePolicy::new(EscapePolicy::default()));
        terminal.set_input_sink(Box::new(sink.clone()));
        let mut frames = Frames {
            terminal,
            cache: None,
            renderer: renderer(),
            clock: Instant::now(),
        };
        // The first frames probe the display scale, which a headless window never reports.
        let idle = (0..8).map(|_| frames.frame(FRAME).1).last();
        assert_eq!(
            idle,
            Some(window::RedrawRequest::Wait),
            "an idle terminal asks for nothing"
        );

        let text = "x".repeat(6 * PASTE_CHUNK_BYTES);
        let id = frames.terminal.id;
        let _ = frames.terminal.update(Message {
            id,
            kind: Kind::Paste(text.clone()),
        });
        let mut all = sink.take();
        assert_eq!(all.len(), PASTE_CHUNK_BYTES, "one chunk right away");
        assert_eq!(frames.frame(FRAME).0, 1, "a paste in flight ticks");
        let (ticks, redraw) = frames.frame(EARLY);
        assert_eq!(ticks, 0, "not before the tick is due");
        assert!(
            matches!(redraw, window::RedrawRequest::At(_)),
            "a frame for the next tick: {redraw:?}"
        );
        all.extend(sink.take());

        frames.terminal.set_modal(true);
        for after in [FRAME, EARLY, FRAME] {
            let (ticks, redraw) = frames.frame(after);
            assert_eq!(ticks, 0, "no tick behind the modal");
            assert_eq!(redraw, window::RedrawRequest::Wait, "no frame asked for");
        }
        assert!(sink.take().is_empty(), "nothing is typed behind the modal");

        frames.terminal.set_modal(false);
        all.extend(sink.take());
        for _ in 0..16 {
            if frames.terminal.paste_progress().is_none() {
                break;
            }
            assert_eq!(frames.frame(FRAME).0, 1, "ticking again after the modal");
            all.extend(sink.take());
        }
        assert_eq!(
            frames.terminal.paste_progress(),
            None,
            "the paste completed"
        );
        assert_eq!(all, text.as_bytes(), "every byte once, in order");
    }
}
