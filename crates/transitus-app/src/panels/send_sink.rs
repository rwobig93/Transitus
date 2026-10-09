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
//! place that knows which open tabs are send targets.

use transitus_core::button_bar::Piece;
use transitus_core::model::SessionId;

use super::button_bar_panel::ActiveSession;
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

    /// The session behind `tab`, `None` when it is not a tab that takes sent text.
    fn session(&self, tab: TabId) -> Option<ActiveSession>;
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
            None => match self.sessions.spec(tab.id())?.key {
                SessionKey::Saved(id) => Some(id),
                SessionKey::Quick(_) => None,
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
            None => ActiveSession::from_sessions(tab, self.sessions),
        }
    }
}
