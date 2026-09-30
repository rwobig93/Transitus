//! What a tab hosts ([`Content`]), the tab itself ([`Tab`]) and the counter that proves every
//! close path drops the content ([`LiveTracker`]).
//!
//! [`Content`] is a closed enum with one placeholder variant, so a later protocol (7-1's remote
//! display widget) adds one variant, one arm in [`Content::view`] and one in
//! [`Content::kind`] without touching the tab bar, the tiling or the persistence.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use iced::widget::{container, text};
use iced::{Element, Length};

use super::Message;
use crate::strings;
use crate::widgets::remote_display::RemoteDisplay;
use crate::widgets::terminal::{Terminal, TerminalTheme};

/// The persisted name of [`Content::Terminal`].
pub const KIND_TERMINAL: &str = "terminal";
/// The persisted name of [`Content::Vnc`] (7-9); a restored one is a placeholder.
pub const KIND_VNC: &str = "vnc";
/// The persisted name of [`Content::RemoteDisplay`] (7-2).
pub const KIND_REMOTE_DISPLAY: &str = "remote-display";

static NEXT_TAB_ID: AtomicU64 = AtomicU64::new(1);

/// Identifies one tab for its whole life, including a move to another tile or window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TabId(u64);

impl TabId {
    fn next() -> Self {
        Self(NEXT_TAB_ID.fetch_add(1, Ordering::Relaxed))
    }

    /// An id for tests that need one without a tab.
    #[cfg(test)]
    pub fn test(n: u64) -> Self {
        Self(n)
    }
}

/// The content of one tab.
pub enum Content {
    /// A terminal. The session behind it (a transport, 5-11) is owned by whoever opened the tab
    /// and torn down when the workspace reports [`super::Event::TabClosed`].
    Terminal(Box<Terminal>),
    /// A tab whose content this build cannot create, for example one saved by a newer version.
    /// It keeps its kind so saving the layout again does not lose it.
    Placeholder { kind: String },
    /// A VNC session (7-9): remote display and connection, dropped with the tab.
    Vnc(Box<crate::vnc::tab::VncTab>),
    /// A remote desktop (RDP, 7-2). The session behind it is owned by whoever opened the tab,
    /// like a terminal's.
    RemoteDisplay(Box<RemoteDisplay>),
}

impl Content {
    /// The name stored in the saved layout.
    pub fn kind(&self) -> &str {
        match self {
            Self::Terminal(_) => KIND_TERMINAL,
            Self::Placeholder { kind } => kind,
            Self::Vnc(_) => KIND_VNC,
            Self::RemoteDisplay(_) => KIND_REMOTE_DISPLAY,
        }
    }

    pub fn terminal(&self) -> Option<&Terminal> {
        match self {
            Self::Terminal(terminal) => Some(terminal),
            Self::Placeholder { .. } | Self::Vnc(_) | Self::RemoteDisplay(_) => None,
        }
    }

    pub fn terminal_mut(&mut self) -> Option<&mut Terminal> {
        match self {
            Self::Terminal(terminal) => Some(terminal),
            Self::Placeholder { .. } | Self::Vnc(_) | Self::RemoteDisplay(_) => None,
        }
    }

    pub fn display(&self) -> Option<&RemoteDisplay> {
        match self {
            Self::RemoteDisplay(display) => Some(display),
            Self::Terminal(_) | Self::Placeholder { .. } | Self::Vnc(_) => None,
        }
    }

    pub fn display_mut(&mut self) -> Option<&mut RemoteDisplay> {
        match self {
            Self::RemoteDisplay(display) => Some(display),
            Self::Terminal(_) | Self::Placeholder { .. } | Self::Vnc(_) => None,
        }
    }

    /// The content drawn in the tile body.
    pub fn view(&self, theme: TerminalTheme) -> Element<'_, Message> {
        match self {
            Self::Terminal(terminal) => terminal.view(theme).map(Message::Terminal),
            Self::RemoteDisplay(display) => display.view().map(Message::RemoteDisplay),
            Self::Placeholder { kind } => container(text(strings::workspace_placeholder(kind)))
                .center(Length::Fill)
                .into(),
            Self::Vnc(vnc) => vnc.view().map(Message::Vnc),
        }
    }
}

/// Counts live [`Tab`]s. Every tab holds a guard, so a count of zero after closing everything
/// proves nothing kept a tab (and so its content, GPU state and scrollback) alive. Session
/// integrations can take guards too ([`guard`](Self::guard)) to count their own resources.
#[derive(Clone, Debug, Default)]
pub struct LiveTracker(Arc<AtomicUsize>);

impl LiveTracker {
    /// How many guards are alive.
    pub fn live(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }

    /// A guard that counts as one live instance until dropped.
    pub fn guard(&self) -> LiveGuard {
        self.0.fetch_add(1, Ordering::AcqRel);
        LiveGuard(Arc::clone(&self.0))
    }
}

/// One counted instance; see [`LiveTracker`].
#[derive(Debug)]
pub struct LiveGuard(Arc<AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One tab: a title, the session key it is bound to, and its content.
pub struct Tab {
    id: TabId,
    title: String,
    session: Option<String>,
    content: Content,
    _live: LiveGuard,
}

impl Tab {
    /// A tab counted by `tracker`. `title` defaults to the session name, so callers pass it.
    pub fn new(
        tracker: &LiveTracker,
        title: impl Into<String>,
        session: Option<String>,
        content: Content,
    ) -> Self {
        Self {
            id: TabId::next(),
            title: sanitize_text(&title.into(), MAX_TITLE_CHARS),
            session,
            content,
            _live: tracker.guard(),
        }
    }

    pub fn id(&self) -> TabId {
        self.id
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    /// The session key this tab is bound to (opaque to the workspace), if any.
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    pub fn content(&self) -> &Content {
        &self.content
    }

    pub fn content_mut(&mut self) -> &mut Content {
        &mut self.content
    }
}

impl std::fmt::Debug for Tab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tab")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("kind", &self.content.kind())
            .finish_non_exhaustive()
    }
}

/// Longest tab title or tile label, in characters.
pub const MAX_TITLE_CHARS: usize = 100;

/// Removes control characters (a title or label may come from a file or a remote peer) and
/// cuts the text to `max` characters.
pub fn sanitize_text(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placeholder(kind: &str) -> Content {
        Content::Placeholder {
            kind: kind.to_owned(),
        }
    }

    #[test]
    fn a_tab_counts_as_live_until_it_is_dropped() {
        let tracker = LiveTracker::default();
        assert_eq!(tracker.live(), 0);

        let first = Tab::new(&tracker, "a", None, placeholder("x"));
        let second = Tab::new(&tracker, "b", None, placeholder("x"));
        assert_eq!(tracker.live(), 2);

        drop(first);
        assert_eq!(tracker.live(), 1);
        drop(second);
        assert_eq!(tracker.live(), 0);
    }

    #[test]
    fn tab_ids_are_unique() {
        let tracker = LiveTracker::default();
        let a = Tab::new(&tracker, "a", None, placeholder("x"));
        let b = Tab::new(&tracker, "b", None, placeholder("x"));
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn titles_lose_control_characters_and_are_capped() {
        let tracker = LiveTracker::default();
        let long = "x".repeat(MAX_TITLE_CHARS + 50);

        let tab = Tab::new(
            &tracker,
            format!("\x1b[31mred\r\n{long}"),
            None,
            placeholder("x"),
        );

        assert!(!tab.title().contains('\x1b') && !tab.title().contains('\n'));
        assert_eq!(tab.title().chars().count(), MAX_TITLE_CHARS);
    }

    #[test]
    fn a_placeholder_keeps_its_kind() {
        assert_eq!(placeholder("rdp").kind(), "rdp");
    }
}
