//! Where the send panel and the button bars write: the tabs that take sent text and what each
//! kind is given.
//!
//! - A terminal session tab gets bytes through `Sessions::send`, the same bounded path as typing.
//! - A VNC tab gets key events: text is typed character by character through the keyboard's own
//!   keysyms and key tokens are key presses (`vnc::input::KeyStrokes`). Only a connected,
//!   interactive tab takes them, so a tab that is still connecting, asking a question or
//!   view-only is never typed into.
//! - An RDP tab gets input events: text as Unicode key events and key tokens as scancodes
//!   (`rdp_session::keys::RdpKeyStrokes`), under the same rule.
//!
//! [`SendSink`] is the seam the panels write through; [`SendTabs`] is the app's sink and the one
//! place that knows which open tabs are send targets. [`UserSendTabs`] is what the user's own
//! send paths write through: it leaves a tab a script run holds alone.

use transitus_core::button_bar::{KeyToken, Piece};
use transitus_core::model::SessionId;
use transitus_script::api;

use super::button_bar_panel::ActiveSession;
use crate::automation::holds::TabHolds;
use crate::rdp_session::RdpKey;
use crate::rdp_session::keys::RdpKeyStrokes;
use crate::rdp_session::tab::RdpTab;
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
    /// An RDP desktop: input events.
    Rdp,
}

/// Where sent text is written: the open tabs in the app, a recorder in tests.
pub trait SendSink {
    /// What `tab` is, `None` when it is not a tab that takes sent text.
    fn kind(&self, tab: TabId) -> Option<TabKind>;

    /// Writes bytes to a terminal tab. False when the tab is gone, not connected, or its input
    /// queue is full.
    fn send(&self, tab: TabId, bytes: &[u8]) -> bool;

    /// Types `pieces` into a VNC or RDP tab; the number of characters that have no key and were left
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

/// The open tabs as send targets: terminal sessions, VNC tabs and RDP tabs.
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
        } else if tab.chrome_as::<RdpTab>().is_some() {
            Some(TabKind::Rdp)
        } else {
            self.sessions.spec(tab.id()).map(|_| TabKind::Terminal)
        }
    }

    /// Why `tab` cannot be sent to now: only desktop tabs have a reason, since a terminal tab
    /// that is not connected is reported when the send reaches it.
    pub fn refusal(&self, tab: &Tab) -> Option<Refusal> {
        tab.chrome_as::<VncTab>()
            .and_then(VncTab::refusal)
            .or_else(|| tab.chrome_as::<RdpTab>().and_then(RdpTab::refusal))
    }

    /// The saved session `tab` was connected from, `None` for a quick connect.
    pub fn saved_session(&self, tab: &Tab) -> Option<SessionId> {
        match tab.chrome_as::<VncTab>() {
            Some(_) => match tab.session()?.parse::<VncKey>().ok()? {
                VncKey::Saved(id) => Some(id),
                VncKey::Quick { .. } => None,
            },
            None if tab.chrome_as::<RdpTab>().is_some() => {
                match tab.session()?.parse::<RdpKey>().ok()? {
                    RdpKey::Saved(id) => Some(id),
                    RdpKey::Quick { .. } => None,
                }
            }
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
        let tab = self.tab(tab).ok_or(Refusal::NotConnected)?;
        if let Some(rdp) = tab.chrome_as::<RdpTab>() {
            let strokes = RdpKeyStrokes::from_pieces(pieces);
            rdp.type_keys(&strokes)?;
            return Ok(strokes.skipped());
        }
        let vnc = tab.chrome_as::<VncTab>().ok_or(Refusal::NotConnected)?;
        let strokes = KeyStrokes::from_pieces(pieces);
        vnc.type_keys(&strokes)?;
        Ok(strokes.skipped())
    }

    fn session(&self, tab: TabId) -> Option<ActiveSession> {
        let found = self.tab(tab)?;
        match (found.chrome_as::<VncTab>(), found.chrome_as::<RdpTab>()) {
            (Some(vnc), _) => Some(ActiveSession::from_vnc(
                found,
                vnc,
                self.saved_session(found),
            )),
            (None, Some(rdp)) => Some(ActiveSession::from_rdp(
                found,
                rdp,
                self.saved_session(found),
            )),
            (None, None) => ActiveSession::from_sessions(tab, self.sessions)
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

    /// Open tabs of one terminal-less workspace: an RDP tab connected from saved session `id`,
    /// with the handle the test reads what was typed from.
    struct RdpHarness {
        windows: WindowModes,
        sessions: Sessions,
        tab: TabId,
        saved: SessionId,
        snapshot: crate::rdp_session::tab::SharedSnapshot,
        probe: transitus_rdp::InputProbe,
        input: transitus_rdp::RdpInput,
    }

    impl RdpHarness {
        fn new() -> Self {
            use transitus_core::settings::WindowMode;

            use crate::session::test_support::policy;
            use crate::widgets::remote_display::RemoteDisplay;
            use crate::workspace::Content;

            let (mut windows, _) = WindowModes::new(WindowMode::Central, policy());
            let main = windows.main_window();
            let workspace = windows.workspace_mut(main).expect("main workspace");
            workspace.close_all();
            let saved = SessionId::random();
            let display = RemoteDisplay::blank();
            let display_id = display.id();
            let tab = workspace.open_content(
                "desk",
                Some(RdpKey::Saved(saved).to_string()),
                Content::RemoteDisplay(Box::new(display)),
            );
            let (actions, _) = tokio::sync::mpsc::unbounded_channel();
            let chrome = RdpTab::new(tab, display_id, actions);
            let snapshot = chrome.shared();
            assert!(windows.attach_chrome(tab, Box::new(chrome)));
            let (input, probe) = transitus_rdp::RdpInput::detached();
            Self {
                windows,
                sessions: Sessions::new(policy()),
                tab,
                saved,
                snapshot,
                probe,
                input,
            }
        }

        fn connect(&self) {
            use crate::rdp_session::tab::Snapshot;
            use crate::session::connect::ConnectionState;

            *self.snapshot.lock().expect("snapshot") = Snapshot {
                state: ConnectionState::Connected,
                first_frame: true,
                awaiting_start: false,
                input: Some(self.input.clone()),
                ..Snapshot::default()
            };
        }
    }

    #[test]
    fn an_rdp_tab_is_a_send_target_that_takes_typed_keys_once_connected() {
        use crate::automation::tab_needs::TabNeeds;
        use crate::panels::button_gate::{ButtonGate, FocusKind};
        use transitus_core::button_bar::{ButtonAction, EscapedString};

        let mut h = RdpHarness::new();
        let tabs = SendTabs::new(&h.windows, &h.sessions);
        let pieces = [Piece::Text("aB1!".into()), Piece::Key(KeyToken::Ctrl('c'))];
        assert_eq!(tabs.kind(h.tab), Some(TabKind::Rdp));
        assert_eq!(
            tabs.type_pieces(h.tab, &pieces),
            Err(Refusal::NotConnected),
            "a tab that is still connecting is never typed into"
        );
        let waiting = tabs.session(h.tab).expect("the tab");
        assert_eq!(waiting.focus, FocusKind::Rdp);
        assert_eq!(waiting.session, Some(h.saved));
        let needs = TabNeeds::default();
        let button = ButtonAction::SendString(EscapedString::parse("ls").expect("parses"));
        assert_eq!(
            ButtonGate::new(Some(&waiting), &needs).check(&button),
            Err(crate::panels::button_gate::Reason::NotConnected)
        );
        assert!(h.probe.sent().is_empty());

        h.connect();
        let tabs = SendTabs::new(&h.windows, &h.sessions);
        let ready = tabs.session(h.tab).expect("the tab");
        assert_eq!(
            ButtonGate::new(Some(&ready), &needs).check(&button),
            Ok(()),
            "a connected RDP tab takes string buttons"
        );
        assert_eq!(tabs.type_pieces(h.tab, &pieces), Ok(0));
        let sent = h.probe.sent();
        assert_eq!(sent.len(), 1, "one queued send, not one per key");
        assert_eq!(
            sent[0],
            RdpKeyStrokes::from_pieces(&pieces).events().to_vec()
        );

        // A user send leaves a tab a script run holds alone.
        let holds = TabHolds::default();
        holds.hold(
            api::TabId(h.tab.get()),
            crate::automation::holds::Hold {
                run: crate::automation::panel::RunId(1),
                key: api::RunKey::generate(),
                script: "wait.lua".into(),
            },
        );
        let user = UserSendTabs::new(&h.windows, &h.sessions, &holds);
        assert_eq!(user.type_pieces(h.tab, &pieces), Err(Refusal::Held));
        assert!(h.probe.sent().is_empty(), "nothing reached the held tab");
    }

    #[test]
    fn the_send_panel_lists_an_rdp_tab_as_a_target_only_when_it_takes_keys() {
        use crate::panels::command_panel::OpenTabs;

        let h = RdpHarness::new();
        let waiting = OpenTabs::collect(&h.windows, &h.sessions);
        assert_eq!(waiting.rows.len(), 1);
        assert_eq!(waiting.rows[0].kind, TabKind::Rdp);
        assert_eq!(waiting.rows[0].blocked, Some(Refusal::NotConnected));
        assert!(waiting.context.window_tabs.is_empty());

        h.connect();
        let ready = OpenTabs::collect(&h.windows, &h.sessions);
        assert_eq!(ready.rows[0].blocked, None);
        assert_eq!(ready.context.window_tabs, [h.tab]);
        assert_eq!(ready.context.saved_sessions, [(h.tab, h.saved)]);
    }

    #[test]
    fn a_connected_rdp_tab_is_no_longer_left_out_of_a_group_send() {
        use crate::panels::button_gate::NoTextTab;

        let h = RdpHarness::new();
        h.connect();
        assert_eq!(
            NoTextTab::collect(&h.windows, &h.sessions),
            [],
            "an RDP tab takes text, so a group click does not skip it"
        );
    }
}
