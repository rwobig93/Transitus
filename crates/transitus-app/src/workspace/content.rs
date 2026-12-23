//! What a tab hosts ([`Content`]), the tab itself ([`Tab`]) and the counter that proves every
//! close path drops the content ([`LiveTracker`]).
//!
//! [`Content`] is a closed enum with one placeholder variant, so a later protocol (the remote
//! display widget) adds one variant, one arm in [`Content::view`] and one in
//! [`Content::kind`] without touching the tab bar, the tiling or the persistence.
//!
//! Every remote display tab (RDP, VNC) is a [`Content::RemoteDisplay`]. A protocol that frames
//! its display with its own controls or questions (VNC's bar and in-tab prompts) also puts a
//! [`Chrome`] on the [`Tab`]; the display itself is still routed by the workspace.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use iced::widget::{container, space, stack, text};
use iced::{Element, Length, Task};
use transitus_core::model::SessionAccent;
use transitus_core::tab_title::{Placeholder, TabLabel, TabTitle, TitleContext};

use super::Message;
use super::tab_index::{IndexSlot, TabIndex, TabNumber};
use super::tab_menu::TabAction;
use crate::files::FilesTab;
use crate::strings;
use crate::style;
use crate::theme::TabStatus;
use crate::widgets::connecting::{ConnectClock, ConnectingView, cancel_button};
use crate::widgets::failure_panel::{self, FailurePanel, FailureReport};
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::widgets::script_hold::ScriptHold;
use crate::widgets::terminal::{Terminal, TerminalTheme, is_invisible};

/// The persisted name of [`Content::Terminal`].
pub const KIND_TERMINAL: &str = "terminal";
/// The persisted name of [`Content::RemoteDisplay`].
pub const KIND_REMOTE_DISPLAY: &str = "remote-display";
/// The persisted name of [`Content::Files`]; a restored one is a placeholder until its session
/// connects into it.
pub const KIND_FILES: &str = "files";

static NEXT_TAB_ID: AtomicU64 = AtomicU64::new(1);

/// Identifies one tab for its whole life, including a move to another tile or window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TabId(u64);

impl TabId {
    fn next() -> Self {
        Self(NEXT_TAB_ID.fetch_add(1, Ordering::Relaxed))
    }

    /// The number the automation API knows the tab by (the `TabId`).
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
    /// A terminal. The session behind it (a transport) is owned by whoever opened the tab
    /// and torn down when the workspace reports [`super::Event::TabClosed`].
    Terminal(Box<Terminal>),
    /// A tab whose content this build cannot create, for example one saved by a newer version.
    /// It keeps its kind so saving the layout again does not lose it.
    Placeholder { kind: String },
    /// A remote desktop (RDP, VNC). The session behind it is owned by whoever opened
    /// the tab, like a terminal's; a protocol's own controls are the tab's [`Chrome`].
    RemoteDisplay(Box<RemoteDisplay>),
    /// A file-manager tab (SFTP, SCP): the dual-pane browser of a file session, owned by
    /// `files` like a terminal's session is by `session`. Its messages carry the tab's own id
    /// and are routed to it by the workspace.
    Files(Box<FilesTab>),
}

impl Content {
    /// The name stored in the saved layout.
    pub fn kind(&self) -> &str {
        match self {
            Self::Terminal(_) => KIND_TERMINAL,
            Self::Placeholder { kind } => kind,
            Self::RemoteDisplay(_) => KIND_REMOTE_DISPLAY,
            Self::Files(_) => KIND_FILES,
        }
    }

    pub fn terminal(&self) -> Option<&Terminal> {
        match self {
            Self::Terminal(terminal) => Some(terminal),
            Self::Placeholder { .. } | Self::RemoteDisplay(_) | Self::Files(_) => None,
        }
    }

    pub fn terminal_mut(&mut self) -> Option<&mut Terminal> {
        match self {
            Self::Terminal(terminal) => Some(terminal),
            Self::Placeholder { .. } | Self::RemoteDisplay(_) | Self::Files(_) => None,
        }
    }

    pub fn display(&self) -> Option<&RemoteDisplay> {
        match self {
            Self::RemoteDisplay(display) => Some(display),
            Self::Terminal(_) | Self::Placeholder { .. } | Self::Files(_) => None,
        }
    }

    pub fn display_mut(&mut self) -> Option<&mut RemoteDisplay> {
        match self {
            Self::RemoteDisplay(display) => Some(display),
            Self::Terminal(_) | Self::Placeholder { .. } | Self::Files(_) => None,
        }
    }

    pub fn files(&self) -> Option<&FilesTab> {
        match self {
            Self::Files(files) => Some(files),
            Self::Terminal(_) | Self::Placeholder { .. } | Self::RemoteDisplay(_) => None,
        }
    }

    pub fn files_mut(&mut self) -> Option<&mut FilesTab> {
        match self {
            Self::Files(files) => Some(files),
            Self::Terminal(_) | Self::Placeholder { .. } | Self::RemoteDisplay(_) => None,
        }
    }

    /// The content drawn in the tile body.
    pub fn view(&self, theme: TerminalTheme) -> Element<'_, Message> {
        match self {
            Self::Terminal(terminal) => terminal.view(theme).map(Message::Terminal),
            Self::RemoteDisplay(display) => display.view().map(Message::RemoteDisplay),
            Self::Files(files) => files.view().map(Message::Files),
            Self::Placeholder { kind } => container(text(strings::workspace_placeholder(kind)))
                .center(Length::Fill)
                .into(),
        }
    }
}

/// What a protocol puts around its remote display tab: the controls and questions of the
/// session. The display stays the tab's [`Content::RemoteDisplay`], so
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

    /// Whether the tab takes key chords now (the action bars' chord buttons): a view-only or
    /// not yet connected session does not.
    fn sends_keys(&self) -> bool {
        true
    }

    /// A script's run holds the tab (`true`) or let it go: while held the chrome sends no key
    /// chords of the user's.
    fn set_held(&mut self, _held: bool) {}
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

/// What a terminal tab shows over its content while its session is not connected; the app
/// pushes it with [`Tab::set_overlay`] like the [`TabSignal`].
#[derive(Clone, Debug, PartialEq)]
pub enum SessionOverlay {
    /// Connecting or reconnecting, with the connect clock when there is one.
    Connecting {
        clock: Option<ConnectClock>,
        reconnecting: bool,
    },
    /// The session failed: why, with Retry and `Details`.
    Failed(FailureReport),
}

impl SessionOverlay {
    /// The overlay of tab `tab` at `now`.
    pub fn view(&self, tab: TabId, now: Instant) -> Element<'_, Message> {
        match self {
            Self::Connecting {
                clock,
                reconnecting,
            } => {
                let heading = if *reconnecting {
                    strings::CONNECT_RECONNECTING
                } else {
                    strings::CONNECT_CONNECTING
                };
                ConnectingView::new(heading, clock.as_ref(), now)
                    .controls(cancel_button(Message::TabAction(
                        tab,
                        TabAction::Disconnect,
                    )))
                    .view()
            }
            Self::Failed(report) => {
                let panel =
                    FailurePanel::new(report.clone(), Message::FailureDetail(tab, report.clone()))
                        .open_settings(report.settings_row(), Message::OpenSettings)
                        .action(
                            strings::FAILURE_RETRY,
                            failure_panel::RETRY_ID,
                            Message::TabAction(tab, TabAction::Reconnect),
                        )
                        .view();
                let scrim = container(space())
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(style::failure_scrim);
                stack![scrim, panel].into()
            }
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
pub struct LiveTracker {
    live: Arc<AtomicUsize>,
    index: TabIndex,
}

impl LiveTracker {
    /// How many guards are alive.
    #[cfg(test)]
    pub fn live(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    /// A guard that counts as one live instance until dropped.
    pub fn guard(&self) -> LiveGuard {
        self.live.fetch_add(1, Ordering::AcqRel);
        LiveGuard(Arc::clone(&self.live))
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

/// What a tab shows as its text, chosen when its session connects: the resolved tab title choice
/// and the properties of the session it is filled from. The tab adds the host title as the host
/// sets it.
#[derive(Clone, Debug)]
pub struct TitleRule {
    choice: TabTitle,
    context: TitleContext,
    follows_host: bool,
}

impl TitleRule {
    /// The rule of a session whose own choice is `choice`; an `Inherit` choice takes `app`.
    pub fn new(choice: &TabTitle, app: &TabTitle, context: TitleContext) -> Self {
        let choice = choice.resolve(app);
        let follows_host = choice.uses(Placeholder::Title);
        Self {
            choice,
            context,
            follows_host,
        }
    }

    /// The properties of the session the tab is filled from.
    pub fn context(&self) -> &TitleContext {
        &self.context
    }

    /// Whether the text changes when the host sets another title.
    pub fn follows_host_title(&self) -> bool {
        self.follows_host
    }

    fn label(&mut self, host_title: Option<&str>) -> TabLabel {
        self.context.title = host_title.map(str::to_owned);
        self.choice.label(&self.choice, &self.context)
    }
}

/// The text of a tab: `main`, and for the session name with the host title the title the host
/// set, drawn after it in a secondary style.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LabelParts<'a> {
    pub main: &'a str,
    pub host_suffix: Option<&'a str>,
}

/// What the tab's tooltip says about its saved session; never saved with the layout.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TabSessionTip {
    pub name: String,
    /// The address the session connects to; empty when it has none.
    pub host: String,
    /// The session's description, trimmed; empty when it has none.
    pub description: String,
}

/// One tab: a title, the session key it is bound to, and its content.
pub struct Tab {
    id: TabId,
    title: String,
    session: Option<String>,
    /// The local monitors (x, y, width, height each) a remote desktop tab is split over; saved
    /// with the layout, empty when not split.
    split_monitors: Vec<[i32; 4]>,
    content: Content,
    /// A remote display's protocol chrome; dropped with the tab.
    chrome: Option<Box<dyn Chrome>>,
    /// The window title the host set; shown by the title rule, never saved.
    host_title: Option<String>,
    /// What the tab shows instead of its default look; set when the session connects.
    rule: Option<TitleRule>,
    /// The text of `rule` for the current host title.
    label: TabLabel,
    /// The host rang the bell while the tab was in the background.
    bell: bool,
    /// The send panel's current targets include the tab.
    broadcast_member: bool,
    /// The color of the saved session the tab shows; never saved with the layout.
    accent: Option<SessionAccent>,
    /// What the tooltip says about the saved session the tab shows.
    session_tip: Option<TabSessionTip>,
    /// The tab showed new output while in the background.
    changed: bool,
    /// What the app last reported about the tab's session.
    signal: TabSignal,
    /// What the app last asked to draw over the content.
    overlay: Option<SessionOverlay>,
    /// The script run that holds the tab, as the app last reported it.
    hold: Option<ScriptHold>,
    /// The workspace suspended the remote display because the tab is held.
    hold_suspended: bool,
    /// The tab's number among the open tabs of its session.
    slot: Option<IndexSlot>,
    /// A one-time connect's tab: never saved with the layout, so a restore drops it.
    transient: bool,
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
        let slot = tracker
            .index
            .claim(session.as_deref(), content.kind() == KIND_FILES);
        Self {
            id: TabId::next(),
            title: sanitize_text(&title.into(), MAX_TITLE_CHARS),
            session,
            split_monitors: Vec::new(),
            content,
            chrome: None,
            host_title: None,
            rule: None,
            label: TabLabel::default(),
            bell: false,
            broadcast_member: false,
            accent: None,
            session_tip: None,
            changed: false,
            signal: TabSignal::default(),
            overlay: None,
            hold: None,
            hold_suspended: false,
            slot,
            transient: false,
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
        if self
            .rule
            .as_ref()
            .is_some_and(TitleRule::follows_host_title)
        {
            self.relabel();
        }
    }

    /// The properties of the session the tab shows, once it has connected.
    pub fn session_context(&self) -> Option<&TitleContext> {
        self.rule.as_ref().map(TitleRule::context)
    }

    /// Applies the rule of a session that just connected. The host title of an earlier
    /// connection is forgotten: the new one has not set any.
    pub fn set_title_rule(&mut self, rule: TitleRule) {
        self.host_title = None;
        self.rule = Some(rule);
        self.relabel();
    }

    fn relabel(&mut self) {
        if let Some(rule) = &mut self.rule {
            self.label = rule.label(self.host_title.as_deref());
        }
    }

    /// What the tab strip draws. A tab without a rule (restored, or not connected yet) shows its
    /// title and the host title. [`title`](Self::title) is the session name either way.
    pub fn label_parts(&self) -> LabelParts<'_> {
        if self.rule.is_none() {
            return LabelParts {
                main: &self.title,
                host_suffix: self.host_title(),
            };
        }
        let main = Some(self.label.text.as_str())
            .filter(|text| !text.is_empty())
            .unwrap_or(&self.title);
        LabelParts {
            main,
            host_suffix: self
                .label
                .host_title
                .as_deref()
                .filter(|host| *host != main),
        }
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

    /// The color the tab's session is marked with, drawn as a bar on the tab.
    pub fn accent(&self) -> Option<SessionAccent> {
        self.accent
    }

    pub fn set_accent(&mut self, accent: Option<SessionAccent>) {
        self.accent = accent;
    }

    pub fn session_tip(&self) -> Option<&TabSessionTip> {
        self.session_tip.as_ref()
    }

    pub fn set_session_tip(&mut self, tip: Option<TabSessionTip>) {
        self.session_tip = tip;
    }

    /// Binds the tab to another session key and title without touching its content, and
    /// takes its number among the tabs of that key from `tracker`; the tab is saved with the
    /// layout from now on.
    pub fn rebind(&mut self, tracker: &LiveTracker, session: String, title: &str) {
        self.slot = tracker
            .index
            .claim(Some(&session), self.content.kind() == KIND_FILES);
        self.session = Some(session);
        self.transient = false;
        self.title = sanitize_text(title, MAX_TITLE_CHARS);
        self.relabel();
    }

    /// Whether the tab showed new output in the background and has not been shown since.
    #[cfg(test)]
    pub fn changed(&self) -> bool {
        self.changed
    }

    pub fn set_changed(&mut self, changed: bool) {
        self.changed = changed;
    }

    /// Records what the app reports about the tab's session (a chrome's own signal wins). A
    /// terminal draws a disconnected session's cursor hollow and steady.
    pub fn set_signal(&mut self, signal: TabSignal) {
        self.signal = signal;
        if let Some(terminal) = self.content.terminal_mut() {
            terminal.set_session_ended(signal.connection == ConnState::Down);
        }
    }

    /// Draws `overlay` over the content (the app's connecting view or failure panel).
    pub fn set_overlay(&mut self, overlay: Option<SessionOverlay>) {
        self.overlay = overlay;
    }

    pub fn overlay(&self) -> Option<&SessionOverlay> {
        self.overlay.as_ref()
    }

    /// Records the script run that holds the tab (`None`: none does). The workspace applies
    /// the lock it means when it settles ([`Tab::sync_hold_lock`]).
    pub fn set_hold(&mut self, hold: Option<ScriptHold>) {
        self.hold = hold;
    }

    /// The script run that holds the tab.
    pub fn hold(&self) -> Option<&ScriptHold> {
        self.hold.as_ref()
    }

    /// Locks the content's user input while the tab is held and lets it go after: a terminal's
    /// input lock, or a remote display's suspension and its chrome's key chords (a display
    /// suspended by something else is left so). Returns what a display let go of when it was
    /// suspended, for its session.
    pub(super) fn sync_hold_lock(&mut self) -> Option<remote_display::Event> {
        let held = self.hold.is_some();
        if let Some(chrome) = self.chrome.as_mut() {
            chrome.set_held(held);
        }
        match &mut self.content {
            Content::Terminal(terminal) => {
                terminal.set_input_locked(held);
                None
            }
            Content::RemoteDisplay(display) if held => {
                if self.hold_suspended || display.keyboard_state().suspended {
                    return None;
                }
                self.hold_suspended = true;
                display.set_suspended(true)
            }
            Content::RemoteDisplay(display) => {
                if std::mem::take(&mut self.hold_suspended) {
                    display.set_suspended(false);
                }
                None
            }
            Content::Placeholder { .. } | Content::Files(_) => {
                self.hold_suspended = false;
                None
            }
        }
    }

    /// The tab's session signal: its chrome's own, else what the app reported.
    fn current_signal(&self) -> TabSignal {
        self.chrome
            .as_ref()
            .and_then(|chrome| chrome.signal())
            .unwrap_or(self.signal)
    }

    /// The tab's status mark, from its chrome's signal or the app's and its `changed` flag.
    pub fn status(&self) -> TabStatus {
        self.current_signal().status(self.changed)
    }

    /// How far the tab's session got, as last reported.
    pub fn connection(&self) -> ConnState {
        self.current_signal().connection
    }

    /// The session key this tab is bound to (opaque to the workspace), if any.
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// Whether the tab is left out of the saved layout (a one-time connect's tab).
    pub fn is_transient(&self) -> bool {
        self.transient
    }

    pub(super) fn set_transient(&mut self) {
        self.transient = true;
    }

    /// Which of several open tabs of its session this is; `None` while it is the only one.
    pub fn number(&self) -> Option<TabNumber> {
        self.slot.as_ref()?.badge()
    }

    /// The monitors the tab was split over, as saved with the layout; empty when not split.
    pub fn split_monitors(&self) -> &[[i32; 4]] {
        &self.split_monitors
    }

    pub fn set_split_monitors(&mut self, monitors: Vec<[i32; 4]>) {
        self.split_monitors = monitors;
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

    /// Whether the tab takes key chords now (see [`Chrome::sends_keys`]); a tab without a chrome
    /// does not.
    pub fn sends_keys(&self) -> bool {
        self.chrome.as_deref().is_some_and(Chrome::sends_keys)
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

/// Longest tab title, in characters.
pub const MAX_TITLE_CHARS: usize = 100;

/// Longest window title a host can show on a tab, in characters.
pub const MAX_HOST_TITLE_CHARS: usize = 64;

/// Zero width joiner: the one invisible character kept, so emoji sequences survive.
const ZERO_WIDTH_JOINER: char = '\u{200d}';

/// Removes control characters and invisible or direction-control characters (a title
/// may come from a file or a remote peer), keeping the zero width joiner, and cuts the text to
/// `max` characters.
pub fn sanitize_text(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() && (*c == ZERO_WIDTH_JOINER || !is_invisible(*c)))
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use transitus_core::tab_title::TabTitleMode;

    use super::*;

    fn placeholder(kind: &str) -> Content {
        Content::Placeholder {
            kind: kind.to_owned(),
        }
    }

    #[test]
    fn the_connecting_overlay_offers_cancel_both_first_and_again() {
        use crate::panels::focus_probe::Probe;

        for reconnecting in [false, true] {
            let overlay = SessionOverlay::Connecting {
                clock: None,
                reconnecting,
            };
            let mut probe = Probe::new(overlay.view(TabId::test(1), Instant::now()));
            assert_eq!(probe.focusable_count(), 1);
            assert!(probe.texts().contains(&strings::CONNECT_CANCEL.to_owned()));
        }
    }

    #[test]
    fn a_press_beside_the_failure_panel_reaches_the_session_under_it() {
        use iced::widget::mouse_area;
        use iced::{Point, Size, mouse};

        use crate::panels::focus_probe::Probe;
        use crate::widgets::failure_panel::{FailureReason, FailureReport};

        let overlay =
            SessionOverlay::Failed(FailureReport::new(FailureReason::ConnectionLost, "down"));
        let session = mouse_area(container(space()).width(Length::Fill).height(Length::Fill))
            .on_press(Message::PersistTick);
        let view = stack![session, overlay.view(TabId::test(1), Instant::now())].into();
        let mut probe = Probe::sized(view, Size::new(900.0, 600.0));

        let corner = Point::new(5.0, 5.0);
        let press = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        assert_eq!(probe.send_at(&[press], corner).len(), 1);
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

    const SPOOFING: &str =
        "\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}\u{200e}\u{200f}\u{061c}\u{200b}\u{feff}";

    #[test]
    fn titles_lose_direction_overrides_and_invisible_characters() {
        let tracker = LiveTracker::default();
        let mut tab = Tab::new(
            &tracker,
            format!("{SPOOFING}ro{SPOOFING}ot"),
            None,
            placeholder("x"),
        );
        assert_eq!(tab.title(), "root");

        tab.set_host_title(Some(&format!("{SPOOFING}gnp.exe{SPOOFING}")));
        assert_eq!(tab.host_title(), Some("gnp.exe"));

        tab.set_host_title(Some(SPOOFING));
        assert_eq!(tab.host_title(), None, "only invisible characters is empty");
    }

    #[test]
    fn sanitizing_keeps_zero_width_joiners_plain_text_and_the_cap() {
        let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
        assert_eq!(sanitize_text(&format!(" {family} "), 100), family);
        assert_eq!(sanitize_text("  plain title  ", 100), "plain title");
        assert_eq!(sanitize_text(&format!("a{SPOOFING}bcd"), 3), "abc");
        assert_eq!(sanitize_text(SPOOFING, 100), "");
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

    fn choice(mode: TabTitleMode, template: &str) -> TabTitle {
        TabTitle {
            mode,
            template: template.to_owned(),
        }
    }

    fn context() -> TitleContext {
        TitleContext {
            session: "router".to_owned(),
            host: Some("10.0.0.1".to_owned()),
            port: Some(22),
            user: Some("admin".to_owned()),
            protocol: "ssh",
            folder: Some("lab".to_owned()),
            title: None,
        }
    }

    /// A tab for the session "router" titled by `choice`; the app-wide choice is the name only.
    fn ruled(choice: TabTitle) -> Tab {
        let mut tab = tab_titled("router");
        tab.set_title_rule(TitleRule::new(&choice, &TabTitle::default(), context()));
        tab
    }

    fn shown(tab: &Tab) -> (String, Option<String>) {
        let parts = tab.label_parts();
        (parts.main.to_owned(), parts.host_suffix.map(str::to_owned))
    }

    #[test]
    fn a_tab_without_a_rule_shows_its_name_and_the_host_title() {
        let mut tab = tab_titled("router");
        tab.set_host_title(Some("admin@router:~"));
        assert_eq!(
            shown(&tab),
            ("router".to_owned(), Some("admin@router:~".to_owned()))
        );
    }

    #[test]
    fn the_name_choice_never_shows_the_host_title() {
        let mut tab = ruled(choice(TabTitleMode::Name, ""));
        tab.set_host_title(Some("admin@router:~"));
        assert_eq!(shown(&tab), ("router".to_owned(), None));
        assert_eq!(tab.title(), "router");
    }

    #[test]
    fn the_name_and_host_choice_looks_as_it_always_did() {
        let mut tab = ruled(choice(TabTitleMode::NameAndHost, ""));
        assert_eq!(shown(&tab), ("router".to_owned(), None), "no title yet");
        tab.set_host_title(Some("admin@router:~"));
        assert_eq!(
            shown(&tab),
            ("router".to_owned(), Some("admin@router:~".to_owned()))
        );
        tab.set_host_title(Some("router"));
        assert_eq!(
            shown(&tab),
            ("router".to_owned(), None),
            "a title equal to the name is not repeated"
        );
        tab.set_host_title(None);
        assert_eq!(shown(&tab), ("router".to_owned(), None));
    }

    #[test]
    fn the_host_choice_shows_the_host_title_and_falls_back_to_the_name() {
        let mut tab = ruled(choice(TabTitleMode::Host, ""));
        assert_eq!(shown(&tab), ("router".to_owned(), None), "before a title");

        tab.set_host_title(Some("admin@router:~"));
        assert_eq!(shown(&tab), ("admin@router:~".to_owned(), None));
        assert_eq!(tab.title(), "router");

        tab.set_host_title(None);
        assert_eq!(shown(&tab), ("router".to_owned(), None), "after a reset");
    }

    #[test]
    fn a_template_shows_the_session_properties() {
        let tab = ruled(choice(
            TabTitleMode::Template,
            "{user}@{host}:{port} {protocol} in {folder} ({session}) {{x}}",
        ));
        assert_eq!(
            shown(&tab),
            ("admin@10.0.0.1:22 ssh in lab (router) {x}".to_owned(), None)
        );
    }

    #[test]
    fn a_template_with_the_title_follows_the_host() {
        let mut tab = ruled(choice(TabTitleMode::Template, "{session} ({title})"));
        assert_eq!(
            shown(&tab),
            ("router ()".to_owned(), None),
            "an unset title is empty"
        );
        tab.set_host_title(Some("vim"));
        assert_eq!(shown(&tab), ("router (vim)".to_owned(), None));
        tab.set_host_title(Some("top"));
        assert_eq!(shown(&tab), ("router (top)".to_owned(), None));
        tab.set_host_title(None);
        assert_eq!(shown(&tab), ("router ()".to_owned(), None));
    }

    #[test]
    fn a_template_without_the_title_ignores_the_host_title() {
        let mut tab = ruled(choice(TabTitleMode::Template, "{host}"));
        tab.set_host_title(Some("vim"));
        assert_eq!(shown(&tab), ("10.0.0.1".to_owned(), None));
        assert!(!tab.rule.as_ref().is_some_and(TitleRule::follows_host_title));
    }

    #[test]
    fn a_host_title_cannot_smuggle_control_or_direction_characters_into_the_label() {
        let mut tab = ruled(choice(TabTitleMode::Host, ""));
        tab.set_host_title(Some("\x1b[31ma\u{202E}b\u{2066}c\r\nd\x07"));
        let (main, _) = shown(&tab);
        assert_eq!(main, "[31mabcd");

        let mut tab = ruled(choice(TabTitleMode::Template, "{title}|{title}"));
        tab.set_host_title(Some(&"w".repeat(5000)));
        let (main, _) = shown(&tab);
        assert_eq!(
            main.chars().count(),
            MAX_TITLE_CHARS,
            "cut to the label limit"
        );
    }

    #[test]
    fn a_new_rule_forgets_the_host_title_of_the_earlier_connection() {
        let mut tab = ruled(choice(TabTitleMode::Host, ""));
        tab.set_host_title(Some("old"));
        assert_eq!(shown(&tab).0, "old");

        tab.set_title_rule(TitleRule::new(
            &choice(TabTitleMode::Host, ""),
            &TabTitle::default(),
            context(),
        ));
        assert_eq!(shown(&tab).0, "router");
        assert_eq!(tab.host_title(), None);
    }

    #[test]
    fn a_session_that_inherits_takes_the_app_choice() {
        let app = choice(TabTitleMode::Template, "{host}");
        let mut tab = tab_titled("router");
        tab.set_title_rule(TitleRule::new(&TabTitle::default(), &app, context()));
        assert_eq!(shown(&tab).0, "10.0.0.1");

        let mut tab = tab_titled("router");
        tab.set_title_rule(TitleRule::new(
            &choice(TabTitleMode::Name, ""),
            &app,
            context(),
        ));
        assert_eq!(shown(&tab).0, "router", "the session's own choice wins");
    }

    #[test]
    fn a_template_that_does_not_parse_shows_the_name() {
        for template in ["{vault:1}", "{nope}", "{host", "", "}"] {
            let mut tab = ruled(choice(TabTitleMode::Template, template));
            tab.set_host_title(Some("vim"));
            assert_eq!(shown(&tab), ("router".to_owned(), None), "{template:?}");
        }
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
