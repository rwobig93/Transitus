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
//! - [`KeyMap`]: the session's key mapping replaces what a bound chord of a named key sends
//!   (`Ctrl+Left`, `Backspace`, `F5`). [`key_action`] reads it after the local shortcuts and
//!   before [`encode_key`]; a chord without a binding keeps its xterm encoding.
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

use std::sync::Arc;

use transitus_core::model::TerminalGroupSettings;

mod key_map;
mod keys;
mod mouse;
mod widget;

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
    /// What the keys of the session's key mapping send instead of their xterm encoding; read
    /// from the profile store by the session, empty until then.
    pub key_map: Arc<KeyMap>,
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
            key_map: Arc::default(),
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

pub use key_map::*;
pub use keys::*;
pub use mouse::*;
pub use widget::*;

#[cfg(test)]
mod tests;

/// The key maps of the built-in and of made-up mappings through `key_action`: what a bound
/// chord sends, and the keys and shortcuts a mapping leaves alone.
#[cfg(test)]
mod key_map_tests;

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
