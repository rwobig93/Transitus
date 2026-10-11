//! What a tab hosts ([`Content`]), the tab itself ([`Tab`]) and the counter that proves every
//! close path drops the content ([`LiveTracker`]).
//!
//! [`Content`] is a closed enum with one placeholder variant, so a later protocol (7-1's remote
//! display widget) adds one variant, one arm in [`Content::view`] and one in
//! [`Content::kind`] without touching the tab bar, the tiling or the persistence.
//!
//! Every remote display tab (RDP, VNC) is a [`Content::RemoteDisplay`]. A protocol that frames
//! its display with its own controls or questions (VNC's bar and in-tab prompts) also puts a
//! [`Chrome`] on the [`Tab`] (7-14); the display itself is still routed by the workspace.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use iced::widget::{container, text};
use iced::{Element, Length, Task};

use super::Message;
use crate::strings;
use crate::theme::TabStatus;
use crate::widgets::remote_display::RemoteDisplay;
use crate::widgets::terminal::{Terminal, TerminalTheme};

/// The persisted name of [`Content::Terminal`].
pub const KIND_TERMINAL: &str = "terminal";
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

    /// The number the automation API knows the tab by (8-1's `TabId`).
    pub fn get(self) -> u64 {
        self.0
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
    /// A remote desktop (RDP 7-2, VNC 7-9). The session behind it is owned by whoever opened
    /// the tab, like a terminal's; a protocol's own controls are the tab's [`Chrome`].
    RemoteDisplay(Box<RemoteDisplay>),
}

impl Content {
    /// The name stored in the saved layout.
    pub fn kind(&self) -> &str {
        match self {
            Self::Terminal(_) => KIND_TERMINAL,
            Self::Placeholder { kind } => kind,
            Self::RemoteDisplay(_) => KIND_REMOTE_DISPLAY,
        }
    }

    pub fn terminal(&self) -> Option<&Terminal> {
        match self {
            Self::Terminal(terminal) => Some(terminal),
            Self::Placeholder { .. } | Self::RemoteDisplay(_) => None,
        }
    }

    pub fn terminal_mut(&mut self) -> Option<&mut Terminal> {
        match self {
            Self::Terminal(terminal) => Some(terminal),
            Self::Placeholder { .. } | Self::RemoteDisplay(_) => None,
        }
    }

    pub fn display(&self) -> Option<&RemoteDisplay> {
        match self {
            Self::RemoteDisplay(display) => Some(display),
            Self::Terminal(_) | Self::Placeholder { .. } => None,
        }
    }

    pub fn display_mut(&mut self) -> Option<&mut RemoteDisplay> {
        match self {
            Self::RemoteDisplay(display) => Some(display),
            Self::Terminal(_) | Self::Placeholder { .. } => None,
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
        }
    }
}

/// What a protocol puts around its remote display tab: the controls, standing warnings and
/// questions of the session (7-14). The display stays the tab's [`Content::RemoteDisplay`], so
/// the workspace gives it the same focus handling and reports its input the same way
/// ([`super::Event::RemoteDisplay`]); the chrome only decides what the tab body shows and
/// answers its own [`ChromeMessage`]s. The host reaches its concrete type with
/// [`Workspace::display_tab_mut`](super::Workspace::display_tab_mut).
pub trait Chrome: Any {
    /// The name stored in the saved layout instead of the content's, so a restored tab can be
    /// told from other displays (a build without the protocol shows a placeholder).
    fn kind(&self) -> &str;

    /// The tab body. Draw `display` with `display.view().map(Message::RemoteDisplay)` and wrap
    /// the chrome's own messages with [`ChromeMessage::new`].
    fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, Message>;

    /// Applies one of the chrome's own messages.
    fn update(&mut self, message: &ChromeMessage) -> Task<Message>;

    /// The display just took the keyboard (a click into it, or its window came back).
    fn keyboard_gained(&mut self) -> Task<Message> {
        Task::none()
    }

    /// The tab's session state for its status mark, when the chrome tracks it itself; `None`
    /// keeps what the app pushed with [`Tab::set_signal`].
    fn signal(&self) -> Option<TabSignal> {
        None
    }
}

/// How far a tab's session got, as its status mark sees it; the workspace knows no session
/// types.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnState {
    /// Not a session, or one that has not started.
    #[default]
    Unknown,
    /// Connecting or reconnecting.
    Connecting,
    Live,
    /// Disconnected, closed or failed.
    Down,
}

/// What a tab's session reports for the tab's status mark.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TabSignal {
    pub connection: ConnState,
    /// A prompt or question waits for an answer for this tab.
    pub prompting: bool,
}

impl TabSignal {
    /// The mark of a tab with this signal that has (`changed`) or has not shown new output
    /// since it was last in view: waiting beats closed, which beats changed, then connected.
    pub fn status(self, changed: bool) -> TabStatus {
        match (self.prompting, self.connection, changed) {
            (true, _, _) => TabStatus::Waiting,
            (false, ConnState::Down, _) => TabStatus::Closed,
            (false, _, true) => TabStatus::Changed,
            (false, ConnState::Live, false) => TabStatus::Active,
            (false, ConnState::Unknown | ConnState::Connecting, false) => TabStatus::Neutral,
        }
    }
}

/// A message from a tab's [`Chrome`]: the id of its display and a payload only the chrome
/// understands.
#[derive(Clone)]
pub struct ChromeMessage {
    display: u64,
    payload: Arc<dyn Any + Send + Sync>,
}

impl ChromeMessage {
    pub fn new(display: u64, payload: impl Any + Send + Sync) -> Self {
        Self {
            display,
            payload: Arc::new(payload),
        }
    }

    /// The id of the display of the tab this is for.
    pub fn display(&self) -> u64 {
        self.display
    }

    /// The payload, when it is a `T`.
    pub fn payload<T: Any>(&self) -> Option<&T> {
        self.payload.downcast_ref()
    }
}

impl std::fmt::Debug for ChromeMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChromeMessage")
            .field("display", &self.display)
            .finish_non_exhaustive()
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
    /// A remote display's protocol chrome (7-14); dropped with the tab.
    chrome: Option<Box<dyn Chrome>>,
    /// The window title the host set; shown beside the title, never saved.
    host_title: Option<String>,
    /// The host rang the bell while the tab was in the background.
    bell: bool,
    /// The send panel's current targets include the tab.
    broadcast_member: bool,
    /// The tab showed new output while in the background.
    changed: bool,
    /// What the app last reported about the tab's session.
    signal: TabSignal,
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
            chrome: None,
            host_title: None,
            bell: false,
            broadcast_member: false,
            changed: false,
            signal: TabSignal::default(),
            _live: tracker.guard(),
        }
    }

    pub fn id(&self) -> TabId {
        self.id
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    /// The title the host set, when it differs from the tab's own title.
    pub fn host_title(&self) -> Option<&str> {
        self.host_title
            .as_deref()
            .filter(|host| *host != self.title)
    }

    /// Sets the title the host reported; control characters are removed and the text is cut to
    /// [`MAX_HOST_TITLE_CHARS`]. Empty text clears it.
    pub fn set_host_title(&mut self, title: Option<&str>) {
        self.host_title = title
            .map(|title| sanitize_text(title, MAX_HOST_TITLE_CHARS))
            .filter(|title| !title.is_empty());
    }

    /// Whether the tab rang the bell in the background and has not been shown since.
    pub fn bell(&self) -> bool {
        self.bell
    }

    pub fn set_bell(&mut self, bell: bool) {
        self.bell = bell;
    }

    /// Whether the send panel's current targets include the tab.
    pub fn broadcast_member(&self) -> bool {
        self.broadcast_member
    }

    pub fn set_broadcast_member(&mut self, member: bool) {
        self.broadcast_member = member;
    }

    /// Whether the tab showed new output in the background and has not been shown since.
    pub fn changed(&self) -> bool {
        self.changed
    }

    pub fn set_changed(&mut self, changed: bool) {
        self.changed = changed;
    }

    /// Records what the app reports about the tab's session (a chrome's own signal wins).
    pub fn set_signal(&mut self, signal: TabSignal) {
        self.signal = signal;
    }

    /// The tab's status mark, from its chrome's signal or the app's and its `changed` flag.
    pub fn status(&self) -> TabStatus {
        self.chrome
            .as_ref()
            .and_then(|chrome| chrome.signal())
            .unwrap_or(self.signal)
            .status(self.changed)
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

    /// Swaps a placeholder's content for `content`; false (and `content` is dropped) when the
    /// tab shows anything else, so a live terminal or display is never replaced.
    pub fn replace_placeholder(&mut self, content: Content) -> bool {
        let placeholder = matches!(self.content, Content::Placeholder { .. });
        if placeholder {
            self.content = content;
        }
        placeholder
    }

    /// The name stored in the saved layout: the chrome's, else the content's.
    pub fn kind(&self) -> &str {
        self.chrome
            .as_ref()
            .map_or_else(|| self.content.kind(), |chrome| chrome.kind())
    }

    /// Puts `chrome` on the tab; false (and dropped) unless the tab shows a remote display.
    pub fn set_chrome(&mut self, chrome: Box<dyn Chrome>) -> bool {
        let display = matches!(self.content, Content::RemoteDisplay(_));
        if display {
            self.chrome = Some(chrome);
        }
        display
    }

    pub fn chrome_mut(&mut self) -> Option<&mut dyn Chrome> {
        Some(self.chrome.as_mut()?.as_mut())
    }

    /// The tab body: the chrome's when there is one, else the content's.
    pub fn view(&self, theme: TerminalTheme) -> Element<'_, Message> {
        match (&self.content, &self.chrome) {
            (Content::RemoteDisplay(display), Some(chrome)) => chrome.view(display),
            _ => self.content.view(theme),
        }
    }

    /// The display and the chrome of a remote display tab whose chrome is a `T`.
    pub fn display_tab_mut<T: Chrome>(&mut self) -> Option<(&mut RemoteDisplay, &mut T)> {
        let (Content::RemoteDisplay(display), Some(chrome)) = (&mut self.content, &mut self.chrome)
        else {
            return None;
        };
        let chrome = (chrome.as_mut() as &mut dyn Any).downcast_mut::<T>()?;
        Some((display, chrome))
    }

    /// The chrome of a remote display tab when it is a `T`.
    pub fn chrome_as<T: Chrome>(&self) -> Option<&T> {
        (self.chrome.as_deref()? as &dyn Any).downcast_ref::<T>()
    }
}

impl std::fmt::Debug for Tab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tab")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

/// Longest tab title or tile label, in characters.
pub const MAX_TITLE_CHARS: usize = 100;

/// Longest window title a host can show on a tab, in characters.
pub const MAX_HOST_TITLE_CHARS: usize = 64;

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

    fn tab_titled(title: &str) -> Tab {
        Tab::new(&LiveTracker::default(), title, None, placeholder("x"))
    }

    #[test]
    fn a_host_title_is_cleaned_capped_and_cleared() {
        let mut tab = tab_titled("router");
        assert_eq!(tab.host_title(), None);

        tab.set_host_title(Some("\x1b[31m user@host:\r\n~ \x07"));
        assert_eq!(tab.host_title(), Some("[31m user@host:~"));

        tab.set_host_title(Some(&"y".repeat(200)));
        assert_eq!(
            tab.host_title().map(|title| title.chars().count()),
            Some(MAX_HOST_TITLE_CHARS)
        );

        tab.set_host_title(Some("\x07 "));
        assert_eq!(tab.host_title(), None, "nothing printable is no title");

        tab.set_host_title(Some("shell"));
        tab.set_host_title(None);
        assert_eq!(tab.host_title(), None);
    }

    #[test]
    fn a_host_title_equal_to_the_tab_title_is_not_repeated() {
        let mut tab = tab_titled("router");
        tab.set_host_title(Some("router"));
        assert_eq!(tab.host_title(), None);
    }

    #[test]
    fn a_placeholder_keeps_its_kind() {
        assert_eq!(placeholder("rdp").kind(), "rdp");
    }

    #[test]
    fn only_a_placeholder_can_be_replaced_and_it_keeps_its_id_title_and_session() {
        let tracker = LiveTracker::default();
        let mut tab = Tab::new(&tracker, "desk", Some("key".into()), placeholder("vnc"));
        let id = tab.id();

        assert!(tab.replace_placeholder(Content::RemoteDisplay(Box::new(RemoteDisplay::blank()))));
        assert!(tab.content().display().is_some());
        assert_eq!(
            (tab.id(), tab.title(), tab.session()),
            (id, "desk", Some("key"))
        );

        assert!(!tab.replace_placeholder(placeholder("other")));
        assert!(tab.content().display().is_some(), "a live display stays");
        assert_eq!(tracker.live(), 1);
    }

    #[test]
    fn the_status_mark_puts_waiting_before_closed_before_changed_before_connected() {
        use ConnState::{Connecting, Down, Live, Unknown};
        use TabStatus::{Active, Changed, Closed, Neutral, Waiting};

        // (connection, prompting, changed) -> mark, for every combination.
        let table = [
            ((Unknown, false, false), Neutral),
            ((Unknown, false, true), Changed),
            ((Unknown, true, false), Waiting),
            ((Unknown, true, true), Waiting),
            ((Connecting, false, false), Neutral),
            ((Connecting, false, true), Changed),
            ((Connecting, true, false), Waiting),
            ((Connecting, true, true), Waiting),
            ((Live, false, false), Active),
            ((Live, false, true), Changed),
            ((Live, true, false), Waiting),
            ((Live, true, true), Waiting),
            ((Down, false, false), Closed),
            ((Down, false, true), Closed),
            ((Down, true, false), Waiting),
            ((Down, true, true), Waiting),
        ];
        for ((connection, prompting, changed), expected) in table {
            let signal = TabSignal {
                connection,
                prompting,
            };
            assert_eq!(
                signal.status(changed),
                expected,
                "{connection:?} prompting {prompting} changed {changed}"
            );
        }
    }

    /// A chrome that tracks its own session state.
    struct Signalling(TabSignal);

    impl Chrome for Signalling {
        fn kind(&self) -> &str {
            "signalling"
        }

        fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, Message> {
            display.view().map(Message::RemoteDisplay)
        }

        fn update(&mut self, _message: &ChromeMessage) -> Task<Message> {
            Task::none()
        }

        fn signal(&self) -> Option<TabSignal> {
            Some(self.0)
        }
    }

    #[test]
    fn a_tab_marks_what_the_app_reports_unless_its_chrome_tracks_the_session_itself() {
        let tracker = LiveTracker::default();
        let display = || Content::RemoteDisplay(Box::new(RemoteDisplay::blank()));
        let mut tab = Tab::new(&tracker, "desk", None, display());
        assert_eq!(tab.status(), TabStatus::Neutral, "nothing reported yet");

        tab.set_signal(TabSignal {
            connection: ConnState::Live,
            prompting: false,
        });
        assert_eq!(tab.status(), TabStatus::Active);
        tab.set_changed(true);
        assert_eq!(tab.status(), TabStatus::Changed);
        tab.set_changed(false);

        assert!(tab.set_chrome(Box::new(Signalling(TabSignal {
            connection: ConnState::Connecting,
            prompting: true,
        }))));
        assert_eq!(tab.status(), TabStatus::Waiting, "the chrome's signal wins");
    }
}
