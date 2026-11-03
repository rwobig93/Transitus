//! Where the send panel and the button bars write: the tabs that take sent text and what each
//! kind is given.
//!
//! - A terminal session tab gets bytes through `Sessions::send`, the same bounded path as typing.
//! - A VNC tab gets key events: text is typed character by character through the keyboard's own
//!   keysyms and key tokens are key presses (`vnc::input::KeyStrokes`). Only a connected,
//!   interactive tab takes them, so a tab that is still connecting, asking a question or
//!   view-only is never typed into.
//!
//! [`SendSink`] is the seam the panels write through; [`SendTabs`] is the app's sink and the one
//! place that knows which open tabs are send targets. [`UserSendTabs`] is what the user's own
//! send paths write through: it leaves a tab a script run holds alone.

use transitus_core::button_bar::{KeyToken, Piece};
use transitus_core::model::SessionId;
use transitus_script::api;

use super::button_bar_panel::ActiveSession;
use crate::automation::holds::TabHolds;
use crate::session::Sessions;
use crate::session::spec::SessionKey;
use crate::vnc::VncKey;
use crate::vnc::input::{KeyStrokes, Refusal};
use crate::vnc::tab::VncTab;
use crate::window_modes::WindowModes;
use crate::workspace::{Tab, TabId};

/// What a send target is, and so what it is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabKind {
    /// SSH, Telnet and serial tabs: bytes.
    Terminal,
    /// A VNC desktop: key events.
    Vnc,
}

/// Where sent text is written: the open tabs in the app, a recorder in tests.
pub trait SendSink {
    /// What `tab` is, `None` when it is not a tab that takes sent text.
    fn kind(&self, tab: TabId) -> Option<TabKind>;

    /// Writes bytes to a terminal tab. False when the tab is gone, not connected, or its input
    /// queue is full.
    fn send(&self, tab: TabId, bytes: &[u8]) -> bool;

    /// Types `pieces` into a VNC tab; the number of characters that have no key and were left
    /// out, or why nothing was typed.
    fn type_pieces(&self, tab: TabId, pieces: &[Piece<'_>]) -> Result<usize, Refusal>;

    /// The tab as a target of the button bar, whatever it shows: a tab that takes no text says
    /// so in its kind. `None` when the tab is not open.
    fn session(&self, tab: TabId) -> Option<ActiveSession>;

    /// The script whose run holds `tab`. Only the user's send paths report it; the automation
    /// API checks holds itself.
    fn held_by(&self, _tab: TabId) -> Option<String> {
        None
    }
}

impl SendSink for Sessions {
    fn kind(&self, tab: TabId) -> Option<TabKind> {
        self.spec(tab).map(|_| TabKind::Terminal)
    }

    fn send(&self, tab: TabId, bytes: &[u8]) -> bool {
        Sessions::send(self, tab, bytes)
    }

    fn type_pieces(&self, _tab: TabId, _pieces: &[Piece<'_>]) -> Result<usize, Refusal> {
        Err(Refusal::NotConnected)
    }

    fn session(&self, tab: TabId) -> Option<ActiveSession> {
        ActiveSession::from_sessions(tab, self)
    }
}

/// Terminal bytes read back as what a person would type on a keyboard, for a send that was made
/// in bytes (the automation API) and goes to a VNC tab. The inverse of [`KeyToken::bytes`]: a
/// line end, Tab, Escape, Backspace, a control character and the escape sequences of the cursor
/// and function keys are key presses; everything else is typed text. Bytes that are not UTF-8
/// cannot be typed and are an error.
pub struct ByteKeys<'a>(&'a [u8]);

impl<'a> ByteKeys<'a> {
    /// Keys that are an escape sequence, the only ones longer than one byte.
    const SEQUENCES: [KeyToken; 22] = [
        KeyToken::Up,
        KeyToken::Down,
        KeyToken::Right,
        KeyToken::Left,
        KeyToken::Home,
        KeyToken::End,
        KeyToken::Insert,
        KeyToken::Delete,
        KeyToken::PageUp,
        KeyToken::PageDown,
        KeyToken::Function(1),
        KeyToken::Function(2),
        KeyToken::Function(3),
        KeyToken::Function(4),
        KeyToken::Function(5),
        KeyToken::Function(6),
        KeyToken::Function(7),
        KeyToken::Function(8),
        KeyToken::Function(9),
        KeyToken::Function(10),
        KeyToken::Function(11),
        KeyToken::Function(12),
    ];

    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub fn pieces(&self) -> Result<Vec<Piece<'a>>, std::str::Utf8Error> {
        let text = std::str::from_utf8(self.0)?;
        let (mut pieces, mut run, mut at) = (Vec::new(), 0, 0);
        while at < text.len() {
            // Every key starts with an ASCII byte, so `at` and `run` stay on character boundaries.
            let Some((key, len)) = Self::key_at(&self.0[at..]) else {
                at += 1;
                continue;
            };
            if run < at {
                pieces.push(Piece::Text(text[run..at].into()));
            }
            pieces.push(Piece::Key(key));
            at += len;
            run = at;
        }
        if run < text.len() {
            pieces.push(Piece::Text(text[run..].into()));
        }
        Ok(pieces)
    }

    /// The key `rest` starts with and how many bytes it takes.
    fn key_at(rest: &[u8]) -> Option<(KeyToken, usize)> {
        match rest[0] {
            b'\r' if rest.get(1) == Some(&b'\n') => Some((KeyToken::Enter, 2)),
            b'\r' | b'\n' => Some((KeyToken::Enter, 1)),
            b'\t' => Some((KeyToken::Tab, 1)),
            0x7f => Some((KeyToken::Backspace, 1)),
            0 => Some((KeyToken::Nul, 1)),
            0x1b => Some(
                Self::SEQUENCES
                    .into_iter()
                    .map(|key| (key, key.bytes()))
                    .find(|(_, bytes)| rest.starts_with(bytes))
                    .map_or((KeyToken::Esc, 1), |(key, bytes)| (key, bytes.len())),
            ),
            letter @ 1..=26 => Some((KeyToken::Ctrl(char::from(letter + b'`')), 1)),
            _ => None,
        }
    }
}

/// The open tabs as send targets: terminal sessions and VNC tabs.
#[derive(Clone, Copy)]
pub struct SendTabs<'a> {
    windows: &'a WindowModes,
    sessions: &'a Sessions,
}

impl<'a> SendTabs<'a> {
    pub fn new(windows: &'a WindowModes, sessions: &'a Sessions) -> Self {
        Self { windows, sessions }
    }

    /// What `tab` is as a send target.
    pub fn classify(&self, tab: &Tab) -> Option<TabKind> {
        if tab.chrome_as::<VncTab>().is_some() {
            Some(TabKind::Vnc)
        } else {
            self.sessions.spec(tab.id()).map(|_| TabKind::Terminal)
        }
    }

    /// Why `tab` cannot be sent to now: only VNC tabs have a reason, since a terminal tab that is
    /// not connected is reported when the send reaches it.
    pub fn refusal(&self, tab: &Tab) -> Option<Refusal> {
        tab.chrome_as::<VncTab>().and_then(VncTab::refusal)
    }

    /// The saved session `tab` was connected from, `None` for a quick connect.
    pub fn saved_session(&self, tab: &Tab) -> Option<SessionId> {
        match tab.chrome_as::<VncTab>() {
            Some(_) => match tab.session()?.parse::<VncKey>().ok()? {
                VncKey::Saved(id) => Some(id),
                VncKey::Quick { .. } => None,
            },
            None => match self.sessions.spec(tab.id()) {
                Some(spec) => match spec.key {
                    SessionKey::Saved(id) => Some(id),
                    SessionKey::Quick(_) => None,
                },
                None => match tab.session()?.parse::<SessionKey>().ok()? {
                    SessionKey::Saved(id) => Some(id),
                    SessionKey::Quick(_) => None,
                },
            },
        }
    }

    fn tab(&self, id: TabId) -> Option<&'a Tab> {
        self.windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .find(|tab| tab.id() == id)
    }
}

impl SendSink for SendTabs<'_> {
    fn kind(&self, tab: TabId) -> Option<TabKind> {
        self.classify(self.tab(tab)?)
    }

    fn send(&self, tab: TabId, bytes: &[u8]) -> bool {
        self.sessions.send(tab, bytes)
    }

    fn type_pieces(&self, tab: TabId, pieces: &[Piece<'_>]) -> Result<usize, Refusal> {
        let vnc = self
            .tab(tab)
            .and_then(Tab::chrome_as::<VncTab>)
            .ok_or(Refusal::NotConnected)?;
        let strokes = KeyStrokes::from_pieces(pieces);
        vnc.type_keys(&strokes)?;
        Ok(strokes.skipped())
    }

    fn session(&self, tab: TabId) -> Option<ActiveSession> {
        let found = self.tab(tab)?;
        match found.chrome_as::<VncTab>() {
            Some(vnc) => Some(ActiveSession::from_vnc(
                found,
                vnc,
                self.saved_session(found),
            )),
            None => ActiveSession::from_sessions(tab, self.sessions)
                .or_else(|| Some(ActiveSession::of_tab(found, self.saved_session(found)))),
        }
    }
}

/// [`SendTabs`] for the user's own send paths (the send panel, button bars, pastes): a tab a
/// script run holds takes nothing from them. The automation API writes through [`SendTabs`].
#[derive(Clone, Copy)]
pub struct UserSendTabs<'a> {
    tabs: SendTabs<'a>,
    holds: &'a TabHolds,
}

impl<'a> UserSendTabs<'a> {
    pub fn new(windows: &'a WindowModes, sessions: &'a Sessions, holds: &'a TabHolds) -> Self {
        Self {
            tabs: SendTabs::new(windows, sessions),
            holds,
        }
    }

    pub fn held(&self, tab: TabId) -> bool {
        self.holds.is_held(api::TabId(tab.get()))
    }
}

impl SendSink for UserSendTabs<'_> {
    fn kind(&self, tab: TabId) -> Option<TabKind> {
        self.tabs.kind(tab)
    }

    fn send(&self, tab: TabId, bytes: &[u8]) -> bool {
        !self.held(tab) && self.tabs.send(tab, bytes)
    }

    fn type_pieces(&self, tab: TabId, pieces: &[Piece<'_>]) -> Result<usize, Refusal> {
        if self.held(tab) {
            return Err(Refusal::Held);
        }
        self.tabs.type_pieces(tab, pieces)
    }

    fn session(&self, tab: TabId) -> Option<ActiveSession> {
        self.tabs.session(tab)
    }

    fn held_by(&self, tab: TabId) -> Option<String> {
        self.holds
            .holder(api::TabId(tab.get()))
            .map(|hold| hold.script)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Piece<'_> {
        Piece::Text(text.into())
    }

    fn keys(bytes: &[u8]) -> Vec<Piece<'_>> {
        ByteKeys::new(bytes).pieces().expect("UTF-8")
    }

    #[test]
    fn text_is_typed_and_a_line_end_is_one_enter() {
        assert_eq!(
            keys(b"ls -l\r"),
            [text("ls -l"), Piece::Key(KeyToken::Enter)]
        );
        assert_eq!(
            keys(b"a\r\nb\nc"),
            [
                text("a"),
                Piece::Key(KeyToken::Enter),
                text("b"),
                Piece::Key(KeyToken::Enter),
                text("c"),
            ]
        );
        assert_eq!(
            keys("h\u{e9}llo \u{20ac}".as_bytes()),
            [text("h\u{e9}llo \u{20ac}")]
        );
        assert_eq!(keys(b""), []);
    }

    #[test]
    fn every_key_reads_back_from_the_bytes_it_sends() {
        let mut all = vec![
            KeyToken::Enter,
            KeyToken::Tab,
            KeyToken::Esc,
            KeyToken::Backspace,
            KeyToken::Nul,
        ];
        all.extend(ByteKeys::SEQUENCES);
        // Ctrl-I, Ctrl-J and Ctrl-M are Tab and the line end as bytes.
        all.extend(
            ('a'..='z')
                .filter(|c| !"ijm".contains(*c))
                .map(KeyToken::Ctrl),
        );
        for key in all {
            assert_eq!(keys(&key.bytes()), [Piece::Key(key)], "{key}");
        }
        assert_eq!(keys(b"\x1b"), [Piece::Key(KeyToken::Esc)]);
        assert_eq!(
            keys(b"a\x1b[Ab\x1b[24~"),
            [
                text("a"),
                Piece::Key(KeyToken::Up),
                text("b"),
                Piece::Key(KeyToken::Function(12)),
            ]
        );
        assert_eq!(
            keys(b"\x1b[9"),
            [Piece::Key(KeyToken::Esc), text("[9")],
            "an unknown sequence is Escape and the rest typed"
        );
    }

    #[test]
    fn bytes_that_are_not_text_cannot_be_typed() {
        assert!(ByteKeys::new(b"ok\xff").pieces().is_err());
        assert!(ByteKeys::new(&[0xc3]).pieces().is_err());
    }
}
