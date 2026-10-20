//! One VNC tab ([`VncTab`], the [`Chrome`] of a workspace remote display tab, 7-14): the
//! connection behind the display, its bar (state, view-only, disconnect/reconnect, the standing
//! security warnings) and the in-tab questions (unknown server identity, password).
//!
//! The display is the tab's `Content::RemoteDisplay`, routed by the workspace like an RDP one:
//! its input and resize requests reach the app as `workspace::Event::RemoteDisplay`
//! and are handled by `VncSessions::on_workspace_event`; full screen is the window's
//! (`WindowModes`, which tells the action bar). Bar and prompt messages reach the tab through
//! the workspace ([`TabMessage`], or the action bar's own, inside a `ChromeMessage`, routed by
//! display id); connection events come through the app's VNC hub (`super::Message`, routed by
//! tab id).
//! Closing the tab drops the tab and with it this chrome, which aborts its connection task.
//!
//! # Keyboard
//!
//! The identity question can be answered without a mouse (the contract is in `dialogs`):
//! Reject (Close for a changed identity) has focus when the question appears, Escape answers it
//! from any focus, Enter presses only the focused button (nothing focused, nothing happens) and
//! Tab moves between the buttons, so accepting means focusing an accept button and pressing it.
//! The question is a tab body, not a modal, so the app gives Tab to the remote display;
//! [`ModalKeys::with_tab_traversal`] moves focus inside the question instead.

use std::sync::Arc;
use std::time::Instant;

use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length, Task};
use tokio::sync::oneshot;
use transitus_core::model::VncScaleMode;
use transitus_display::{
    ClipboardBridge, ClipboardContent, ClipboardError, CursorImage, Framebuffer, ScaleMode,
    SharedFramebuffer,
};
use transitus_rfb::RfbError;
use transitus_rfb::multimonitor::{
    LayoutError, LayoutReason, LayoutStatus, ScreenLayout, SetDesktopSize,
};
use transitus_rfb::pseudo::ServerFeatures;
use transitus_rfb::security::{
    BoxFuture, Fingerprint, IdentityKind, IdentityPrompter, PresentedIdentity, TrustDecision,
};
use transitus_rfb::session::{ConnectionTask, LinkState, SessionEvent, SessionHandle, SessionInfo};
use transitus_ssh::jump::ChainConnector;
use zeroize::Zeroizing;

use super::connect::{Recipe, failure_report};
use super::input::{KeyStrokes, MAX_EVENTS, Outbound, Refusal, VncInput};
use super::multimonitor::{MonitorSplit, MonitorTarget, Request, SplitSource};
use super::retry::Retargets;
use super::{Hub, Message, Reply};
use crate::dialogs::ModalKeys;
use crate::session::status_bar::{ClippedLine, clean_remote_text};
use crate::strings;
use crate::style;
use crate::widgets::action_bar::{ActionBarSetting, KeyCombo, TabBar};
use crate::widgets::connecting::{ConnectClock, ConnectingView};
use crate::widgets::failure_panel::{self, FailurePanel, FailureReason, FailureReport};
use crate::widgets::key_button::key_button;
use crate::widgets::remote_display::{self, RemoteDisplay, cue};
use crate::workspace::{self, Chrome, ChromeMessage, ConnState, TabId, TabSignal};

/// The name of a VNC tab in the saved layout; a restored one is a placeholder until
/// `VncSessions::restore` reconnects it in place.
pub const KIND: &str = "vnc";

/// Longest desktop name shown.
const MAX_NAME: usize = 80;

/// The Reject (or Close) button of the identity question: focused when the question appears.
const REJECT_ID: &str = "vnc-identity-reject";

/// The password field of the password question: focused when the server turns out to need one.
const PASSWORD_ID: &str = "vnc-password";

/// A message for the VNC tab whose display has [`id`](TabMessage::id).
#[derive(Clone, Debug)]
pub struct TabMessage {
    id: u64,
    action: Action,
}

#[derive(Clone, Debug)]
enum Action {
    Reconnect,
    Disconnect,
    ViewOnly(bool),
    /// Drop the saved certificate and RA2 key pins of the tab's server.
    ForgetIdentity,
    Trust(TrustDecision),
    PasswordInput(String),
    LocalClipboard(Option<String>),
    ClipboardSent(Result<(), ClipboardError>),
    /// Split, span or fit the monitor windows (7-6); handled by the app through the hub.
    Monitors(Request),
}

/// Where the connection stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TabState {
    /// Not started (no tab id yet, or no runtime).
    Idle,
    Connecting,
    Connected,
    Reconnecting {
        attempt: u32,
        max_attempts: u32,
        reason: String,
    },
    Closed {
        error: Option<String>,
    },
}

/// A server identity waiting for the user: unknown, or changed when `previous` (the pinned
/// fingerprint) is set.
struct IdentityPrompt {
    identity: PresentedIdentity,
    previous: Option<Fingerprint>,
    /// What the server showed for the previous identity, when the pin kept it.
    previous_display: Option<String>,
    reply: Reply<TrustDecision>,
}

/// The buttons of the changed-identity prompt, in display order and with what each answers.
/// Close comes first, is the primary button and has focus (Enter presses it, Escape answers it);
/// accepting is never the default and there is no trust-once for a changed identity.
const CHANGED_CHOICES: [(&str, TrustDecision); 2] = [
    (strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject),
    (
        strings::IDENTITY_CHANGED_UPDATE,
        TrustDecision::AcceptAndStore,
    ),
];

/// The only button left when the admin policy forbids accepting a changed identity (7-16).
const CHANGED_CHOICES_FORBIDDEN: [(&str, TrustDecision); 1] =
    [(strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject)];

/// The buttons of the changed-identity prompt: Close only when the policy forbids accepting.
fn changed_choices(forbidden: bool) -> &'static [(&'static str, TrustDecision)] {
    if forbidden {
        &CHANGED_CHOICES_FORBIDDEN
    } else {
        &CHANGED_CHOICES
    }
}

/// What the changed-identity prompt shows.
#[derive(Debug, PartialEq, Eq)]
struct ChangedIdentityText {
    title: String,
    previous: String,
    previous_display: Option<String>,
    current: String,
    display: String,
}

impl IdentityPrompt {
    /// The text of the changed-identity prompt; `None` for an unknown identity.
    fn changed_text(&self) -> Option<ChangedIdentityText> {
        let previous = self.previous?;
        let identity = &self.identity;
        let endpoint = crate::session::spec::endpoint(&identity.host, identity.port);
        Some(ChangedIdentityText {
            title: strings::vnc_changed_title(identity.kind, &endpoint),
            previous: previous.to_string(),
            previous_display: self
                .previous_display
                .as_deref()
                .map(strings::vnc_changed_previous_display),
            current: identity.fingerprint.to_string(),
            display: strings::vnc_changed_display_fingerprint(&identity.display_fingerprint),
        })
    }
}

struct Live {
    handle: SessionHandle,
    _task: ConnectionTask,
}

/// One VNC tab. See the module docs.
pub struct VncTab {
    tab: Option<TabId>,
    /// The id of the tab's display, which its messages are routed by.
    display: u64,
    /// The display's framebuffer, which the connection decodes into.
    framebuffer: SharedFramebuffer,
    recipe: Arc<Recipe>,
    hub: Hub,
    generation: u64,
    live: Option<Live>,
    state: TabState,
    info: Option<SessionInfo>,
    features: ServerFeatures,
    view_only: bool,
    input: VncInput,
    clipboard: ClipboardBridge,
    /// The local text last offered to the server, so a refocus does not resend it.
    offered: Option<String>,
    prompt: Option<IdentityPrompt>,
    /// Password typed into the tab (used instead of the stored one), and its draft.
    typed: Option<Zeroizing<Vec<u8>>>,
    draft: Zeroizing<String>,
    /// The connection ended because the server needs a password nobody gave.
    needs_password: bool,
    /// The connect clock while connecting or reconnecting, paused while a question is open.
    clock: Option<ConnectClock>,
    /// What went wrong when the connection ended with an error.
    failure: Option<FailureReport>,
    /// The display takes the keyboard when the connection comes up (a first connect, or one the
    /// password field started), unless the tab is view-only.
    claim_on_connect: bool,
    /// A restored tab behind another waits for its first showing before it connects.
    start_pending: bool,
    /// 7-6: the monitor framebuffers the session also draws into, the server's last screen
    /// layout, how the desktop is split (source, windows) and the last layout problem.
    split: MonitorSplit,
    layout: Option<ScreenLayout>,
    split_shown: Option<(SplitSource, usize)>,
    layout_note: Option<String>,
    /// What forgetting the saved server identity did, until the next connect.
    identity_note: Option<String>,
    /// The last pointer shape the server sent, for monitor windows opened later.
    last_cursor: Option<CursorImage>,
    bar: TabBar,
}

impl std::fmt::Debug for VncTab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VncTab")
            .field("tab", &self.tab)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl VncTab {
    /// The tab and the display it frames; the display goes into the workspace tab.
    pub fn new(recipe: Arc<Recipe>, hub: Hub) -> (Self, RemoteDisplay) {
        // Replaced by the server's size at connect.
        let framebuffer = Framebuffer::new(1, 1).unwrap_or_else(|_| unreachable!("1x1 is valid"));
        let framebuffer = SharedFramebuffer::new(framebuffer);
        let mut display = RemoteDisplay::new(framebuffer.clone());
        let settings = &recipe.target.settings;
        display.set_scale_mode(scale_mode(settings.scale));
        // VNC has no desktop scale factor: the server's pixels are drawn as they are.
        display.set_negotiated_scale(1.0);
        let tab = Self {
            tab: None,
            view_only: settings.view_only,
            display: display.id(),
            framebuffer,
            recipe,
            hub,
            generation: 0,
            live: None,
            state: TabState::Idle,
            info: None,
            features: ServerFeatures::default(),
            input: VncInput::default(),
            clipboard: ClipboardBridge::default(),
            offered: None,
            prompt: None,
            typed: None,
            draft: Zeroizing::new(String::new()),
            needs_password: false,
            clock: None,
            failure: None,
            claim_on_connect: false,
            start_pending: false,
            split: MonitorSplit::default(),
            layout: None,
            split_shown: None,
            layout_note: None,
            identity_note: None,
            last_cursor: None,
            bar: TabBar::collapsed(&KeyCombo::ALL),
        };
        (tab, display)
    }

    // ---- 7-6 multi-monitor (driven by `VncSessions`) ----

    /// The tab's framebuffer (the whole desktop).
    #[cfg(test)]
    pub fn framebuffer(&self) -> &SharedFramebuffer {
        &self.framebuffer
    }

    /// The framebuffer's size.
    pub fn desktop_size(&self) -> (u16, u16) {
        let framebuffer = self.framebuffer.lock();
        let side = |v: u32| u16::try_from(v).unwrap_or(u16::MAX);
        (side(framebuffer.width()), side(framebuffer.height()))
    }

    /// The server's last accepted screen layout.
    pub fn layout(&self) -> Option<&ScreenLayout> {
        self.layout.as_ref()
    }

    pub fn scale_mode(&self) -> ScaleMode {
        scale_mode(self.recipe.target.settings.scale)
    }

    /// Draws into `targets` from now on (empty: spanning again), shown as a split from `source`.
    pub fn set_split(&mut self, source: SplitSource, targets: Vec<MonitorTarget>) {
        self.split_shown = (!targets.is_empty()).then_some((source, targets.len()));
        if targets.is_empty() {
            self.split.clear();
        } else {
            self.split.set(&self.framebuffer, targets);
        }
    }

    pub fn split_source(&self) -> Option<SplitSource> {
        self.split_shown.map(|(source, _)| source)
    }

    /// Shows `note` (a layout problem) in the bar until the next accepted layout.
    pub fn set_layout_note(&mut self, note: Option<String>) {
        self.layout_note = note;
    }

    /// Sends a SetDesktopSize built from `request`, or explains why not.
    pub fn request_layout(&mut self, request: Result<SetDesktopSize, LayoutError>) {
        let note = match request {
            Err(error) => Some(strings::vnc_layout_not_sent(&error)),
            Ok(_) if !self.features.extended_desktop_size() || self.view_only => {
                Some(strings::VNC_LAYOUT_UNSUPPORTED.to_owned())
            }
            Ok(request) => match self.handle() {
                Some(handle) if handle.set_desktop_size(request) => None,
                _ => Some(strings::VNC_LAYOUT_UNSUPPORTED.to_owned()),
            },
        };
        self.layout_note = note;
    }

    /// The display id [`TabMessage`]s are routed by.
    pub fn id(&self) -> u64 {
        self.display
    }

    /// Whether `generation` is the running connection's (older events are dropped).
    pub fn is_current(&self, generation: u64) -> bool {
        generation == self.generation
    }

    /// The pointer shape the server last sent.
    pub fn last_cursor(&self) -> Option<&CursorImage> {
        self.last_cursor.as_ref()
    }

    #[allow(dead_code, reason = "query API for 7-6 and 8-1; the tests read it")]
    pub fn state(&self) -> &TabState {
        &self.state
    }

    #[allow(dead_code, reason = "query API for 7-6 and 8-1; the tests read it")]
    pub fn info(&self) -> Option<&SessionInfo> {
        self.info.as_ref()
    }

    /// The standing security warnings of the session: shown for its whole life, with no way to
    /// dismiss them (`security.md` section 4).
    pub fn warnings(&self) -> Vec<&'static str> {
        let Some(info) = &self.info else {
            return Vec::new();
        };
        let classification = info.classification();
        let mut warnings = Vec::new();
        if classification.is_unencrypted() {
            warnings.push(strings::VNC_WARNING_UNENCRYPTED);
            // A recommendation, not a requirement (7-5): only when not tunnelled already.
            if self.recipe.target.chain.is_none() {
                warnings.push(strings::VNC_WARNING_TUNNEL_HINT);
            }
        }
        if classification.legacy_crypto {
            warnings.push(strings::VNC_WARNING_LEGACY_CRYPTO);
        }
        warnings
    }

    /// Gives the tab its id without connecting: it connects at `start` or at the user's
    /// Reconnect.
    pub fn defer_start(&mut self, tab: TabId) {
        self.tab = Some(tab);
        self.start_pending = true;
    }

    /// Whether the tab waits for its first showing to connect (`defer_start`).
    pub fn start_pending(&self) -> bool {
        self.start_pending
    }

    /// Starts the first connection once the tab has its id.
    pub fn start(&mut self, tab: TabId) {
        self.tab = Some(tab);
        self.claim_on_connect = true;
        self.connect();
    }

    /// Whether the display should take the keyboard now that the connection is up; asked once
    /// per request.
    pub fn take_keyboard_claim(&mut self) -> bool {
        std::mem::take(&mut self.claim_on_connect) && !self.view_only
    }

    fn connect(&mut self) {
        let Some(tab) = self.tab else {
            return;
        };
        self.start_pending = false;
        self.live = None;
        self.prompt = None;
        self.needs_password = false;
        self.generation += 1;
        if tokio::runtime::Handle::try_current().is_err() {
            self.close(Some(strings::VNC_NO_RUNTIME.to_owned()));
            return;
        }
        let generation = self.generation;
        let prompter = Arc::new(TabPrompter {
            hub: self.hub.clone(),
            tab,
            generation,
        });
        let hub = self.hub.clone();
        let deliver = move |event| {
            hub.send(Message::Session {
                tab,
                generation,
                event,
            })
        };
        let hub = self.hub.clone();
        let retargets: Retargets = Box::new(move |recipe, rule| {
            hub.send(Message::Retargeted {
                tab,
                generation,
                recipe,
                rule: Box::new(rule),
            })
        });
        let typed = self.typed.as_ref().map(|password| password.as_slice());
        match self.recipe.spawn(
            self.framebuffer.clone(),
            self.split.clone(),
            typed,
            prompter,
            deliver,
            retargets,
        ) {
            Ok((handle, task)) => {
                if self.view_only {
                    handle.set_view_only(true);
                }
                self.live = Some(Live {
                    handle,
                    _task: task,
                });
                self.state = TabState::Connecting;
                self.failure = None;
                let timeout = transitus_rfb::session::DEFAULT_CONNECT_TIMEOUT;
                self.clock = Some(ConnectClock::start(Instant::now(), Some(timeout)));
            }
            Err(error) => self.close(Some(error)),
        }
    }

    /// The connection ended, for good (`error` is why, `None` when the user closed it).
    fn close(&mut self, error: Option<String>) {
        let was_connected = matches!(
            self.state,
            TabState::Connected | TabState::Reconnecting { .. }
        );
        self.failure = error
            .as_deref()
            .map(|error| failure_report(error, was_connected));
        self.clock = None;
        self.state = TabState::Closed { error };
    }

    /// Pauses the connect clock while the identity question is open.
    fn sync_clock(&mut self) {
        let paused = self.prompt.is_some();
        if let Some(clock) = &mut self.clock {
            clock.set_paused(paused, Instant::now());
        }
    }

    /// Ends the connection and keeps the tab, as the bar's Disconnect does (8-2's automation).
    pub fn disconnect(&self) {
        if let Some(handle) = self.handle() {
            handle.close();
        }
    }

    /// Removes the saved certificate and RA2 key of this tab's server, so the next connection
    /// asks about its identity again; the open connection stays. Says what it did in the bar.
    fn forget_identity(&mut self) {
        let (host, port) = self.host_port();
        let endpoint = crate::session::spec::endpoint(host, port);
        let pins = &self.recipe.pins;
        let mut removed = 0;
        let mut failure = None;
        for kind in [IdentityKind::TlsCertificate, IdentityKind::Ra2PublicKey] {
            match pins.forget(host, port, kind) {
                Ok(found) => removed += usize::from(found),
                Err(error) => failure = Some(error),
            }
        }
        self.identity_note = Some(match failure {
            Some(error) => strings::vnc_identity_forget_failed(&endpoint, &error),
            None => strings::vnc_identity_forgotten(&endpoint, removed),
        });
    }

    /// Starts a new connection, as the bar's Reconnect does. A password typed into the tab's
    /// field is used for it.
    pub fn reconnect(&mut self) {
        self.identity_note = None;
        if !self.draft.is_empty() {
            self.typed = Some(Zeroizing::new(self.draft.as_bytes().to_vec()));
            self.draft = Zeroizing::new(String::new());
            self.claim_on_connect = true;
        }
        self.connect();
    }

    /// Types `password` into the password field (tests; the field does it in the app).
    #[cfg(test)]
    pub fn type_password(&mut self, password: &str) {
        self.draft = Zeroizing::new(password.to_owned());
    }

    /// Whether the connection has ended or never started, so a new one can be made.
    pub fn can_reconnect(&self) -> bool {
        matches!(self.state, TabState::Idle | TabState::Closed { .. })
    }

    /// Whether there is a connection, or an attempt, to end.
    pub fn can_disconnect(&self) -> bool {
        matches!(
            self.state,
            TabState::Connecting | TabState::Connected | TabState::Reconnecting { .. }
        )
    }

    /// Whether the tab takes key chords now (the action bar and the tab menu's Send action):
    /// connected and not view-only.
    pub fn can_send_keys(&self) -> bool {
        self.live.is_some() && self.state == TabState::Connected && !self.view_only
    }

    /// Sends `combo` to the server, when the tab takes key chords.
    pub fn send_combo(&mut self, combo: KeyCombo) {
        if self.can_send_keys() {
            self.send_input(combo.events());
        }
    }

    /// A message of the action bar over the display, as the workspace delivers it (tests).
    #[cfg(test)]
    pub fn bar_message(
        &self,
        message: crate::widgets::action_bar::Message<crate::widgets::action_bar::ExitFullscreen>,
    ) -> ChromeMessage {
        ChromeMessage::new(self.id(), message)
    }

    /// Connects the way `recipe` says from the next connect on (a saved session read again, by
    /// a manual or an automatic reconnect). The tab's display follows a changed scaling, and
    /// view-only follows the saved setting only when that changed, so the bar's toggle is not
    /// undone by an unrelated edit.
    pub fn use_recipe(&mut self, recipe: Arc<Recipe>, display: &mut RemoteDisplay) {
        let (before, after) = (&self.recipe.target.settings, &recipe.target.settings);
        if before.view_only != after.view_only {
            self.view_only = after.view_only;
            if let Some(handle) = self.handle() {
                handle.set_view_only(self.view_only);
            }
        }
        if before.scale != after.scale {
            display.set_scale_mode(scale_mode(after.scale));
        }
        self.recipe = recipe;
    }

    /// Opens the recipe's jump chain through `chains` once the tab has its id and before it
    /// first connects, so the jump host's prompts are asked for this tab.
    pub fn bind_chains(&mut self, chains: impl FnOnce(&Recipe) -> Option<ChainConnector>) {
        let bound = chains(&self.recipe);
        Arc::make_mut(&mut self.recipe).chains = bound;
    }

    fn handle(&self) -> Option<&SessionHandle> {
        self.live.as_ref().map(|live| &live.handle)
    }

    /// The server this tab connects to.
    pub fn host_port(&self) -> (&str, u16) {
        (&self.recipe.target.host, self.recipe.target.port)
    }

    /// Why typed text and keys cannot go to the desktop now: only a connected, interactive tab
    /// takes them.
    pub fn refusal(&self) -> Option<Refusal> {
        if self.state != TabState::Connected || self.prompt.is_some() {
            Some(Refusal::NotConnected)
        } else if self.view_only {
            Some(Refusal::ViewOnly)
        } else {
            None
        }
    }

    /// Types `strokes` into the desktop as if on its keyboard. Nothing is sent unless all of it
    /// can be.
    pub fn type_keys(&self, strokes: &KeyStrokes) -> Result<(), Refusal> {
        if let Some(refusal) = self.refusal() {
            return Err(refusal);
        }
        let handle = self.handle().ok_or(Refusal::NotConnected)?;
        if strokes.events().len() > MAX_EVENTS {
            return Err(Refusal::QueueFull);
        }
        for event in strokes.events() {
            if let Outbound::Key {
                down,
                keysym,
                keycode,
            } = *event
                && !handle.key(down, keysym, keycode)
            {
                return Err(Refusal::QueueFull);
            }
        }
        Ok(())
    }

    // ---- connection events (from the hub) ----

    /// Applies an event of connection `generation`, which may set the pointer shape of the tab's
    /// `display`; events of older connections are dropped.
    pub fn on_session_event(
        &mut self,
        display: &mut RemoteDisplay,
        generation: u64,
        event: SessionEvent,
    ) -> Task<Message> {
        if generation != self.generation {
            return Task::none();
        }
        match event {
            SessionEvent::Link(LinkState::Connecting) => self.state = TabState::Connecting,
            SessionEvent::Link(LinkState::Reconnecting {
                attempt,
                max_attempts,
                reason,
                ..
            }) => {
                self.state = TabState::Reconnecting {
                    attempt,
                    max_attempts,
                    reason,
                };
                // Each attempt has a timeout of its own, after a back-off wait.
                self.clock = Some(ConnectClock::start(Instant::now(), None));
            }
            SessionEvent::Link(LinkState::Closed { error }) => {
                self.needs_password = error.as_deref() == Some(RfbError::CREDENTIALS_REQUIRED_TEXT);
                self.close(error);
                self.prompt = None;
                self.live = None;
                self.claim_on_connect = false;
                if self.needs_password {
                    return iced::widget::operation::focus(PASSWORD_ID);
                }
            }
            SessionEvent::Connected(info) => {
                self.info = Some(info);
                self.state = TabState::Connected;
                self.clock = None;
                // A connection starts with no confirmed extensions.
                self.features = ServerFeatures::default();
                self.input = VncInput::default();
                self.layout = None;
            }
            SessionEvent::Redraw => {
                if let Some(handle) = self.handle() {
                    handle.redraw_taken();
                }
            }
            SessionEvent::Cursor(cursor) => {
                if let Some(image) = cursor_image(cursor) {
                    self.last_cursor = Some(image.clone());
                    display.set_cursor(image);
                }
            }
            SessionEvent::DesktopLayout(layout) => {
                if layout.is_refusal() {
                    self.layout_note = Some(strings::vnc_layout_refused(&layout.status));
                } else if layout.status == LayoutStatus::Forwarded {
                    // Passed on (a hypervisor to its guest): a later layout tells the outcome.
                } else {
                    if layout.reason == LayoutReason::ThisClient {
                        self.layout_note = None;
                    }
                    self.layout = Some(layout.layout);
                }
            }
            SessionEvent::Features(features) => self.features = features,
            SessionEvent::Bell => {}
            SessionEvent::ClipboardText(text) => {
                return self.receive_clipboard(async move { Ok::<_, String>(text) });
            }
            SessionEvent::ClipboardOffered => {
                if let Some(handle) = self.handle() {
                    let request = handle.request_clipboard();
                    return self.receive_clipboard(request);
                }
            }
        }
        Task::none()
    }

    /// Brings remote clipboard text home through the bridge (timeout, size cap), when the
    /// session allows that direction.
    fn receive_clipboard(
        &mut self,
        transfer: impl Future<Output = Result<String, String>> + Send + 'static,
    ) -> Task<Message> {
        let (Some(tab), true) = (
            self.tab,
            self.recipe.target.settings.clipboard.from_remote(),
        ) else {
            return Task::none();
        };
        let generation = self.generation;
        let received = self
            .clipboard
            .receive(async move { transfer.await.map(ClipboardContent::Text) });
        Task::perform(received, move |result| Message::ClipboardReceived {
            tab,
            generation,
            result: result.map(|ClipboardContent::Text(text)| text),
        })
    }

    /// The server's clipboard text arrived (or failed): put it on the local clipboard.
    pub fn on_clipboard_received(
        &mut self,
        generation: u64,
        result: Result<String, ClipboardError>,
    ) -> Task<Message> {
        match result {
            Ok(text) if generation == self.generation => {
                // Remember it so focusing the tab does not send it straight back.
                self.offered = Some(text.clone());
                iced::clipboard::write(text)
            }
            Ok(_) => Task::none(),
            Err(err) => {
                tracing::debug!(error = %strings::vnc_clipboard_failed(&err), "VNC clipboard");
                Task::none()
            }
        }
    }

    /// The server's identity needs the user (TLS certificate or RA2 key not trusted yet, or
    /// changed from the pinned `previous` fingerprint).
    ///
    /// The task focuses the question's Reject button (a no-op when the tab is not on screen).
    pub fn on_identity(
        &mut self,
        generation: u64,
        identity: PresentedIdentity,
        previous: Option<Fingerprint>,
        reply: Reply<TrustDecision>,
    ) -> Task<Message> {
        if generation != self.generation {
            return Task::none();
        }
        // The pin is still the old one while the question is open, so this is what the user saw.
        let previous_display = previous.and_then(|_| {
            let pins = &self.recipe.pins;
            pins.pinned_display(&identity.host, identity.port, identity.kind)
        });
        self.prompt = Some(IdentityPrompt {
            identity,
            previous,
            previous_display,
            reply,
        });
        self.sync_clock();
        iced::widget::operation::focus(REJECT_ID)
    }

    // ---- UI (through the workspace) ----

    fn message(&self, action: Action) -> TabMessage {
        TabMessage {
            id: self.id(),
            action,
        }
    }

    pub fn update(&mut self, message: TabMessage) -> Task<TabMessage> {
        if message.id != self.id() {
            return Task::none();
        }
        match message.action {
            Action::Reconnect => self.reconnect(),
            Action::Disconnect => {
                if let Some(handle) = self.handle() {
                    handle.close();
                }
            }
            Action::ViewOnly(view_only) => {
                self.view_only = view_only;
                if let Some(handle) = self.handle() {
                    handle.set_view_only(view_only);
                }
            }
            Action::ForgetIdentity => self.forget_identity(),
            Action::Trust(decision) => {
                if let Some(prompt) = self.prompt.take() {
                    // 7-16: the prompt offers no accept for a changed identity under the policy;
                    // a stray one is answered as a rejection (the trust layer refuses it too).
                    let decision = match decision {
                        TrustDecision::AcceptAndStore
                            if prompt.previous.is_some()
                                && self.recipe.forbid_changed_identity_update =>
                        {
                            TrustDecision::Reject
                        }
                        decision => decision,
                    };
                    prompt.reply.send(decision);
                }
                self.sync_clock();
            }
            Action::PasswordInput(value) => self.draft = Zeroizing::new(value),
            Action::LocalClipboard(Some(text)) => return self.offer_clipboard(text),
            Action::LocalClipboard(None) => {}
            Action::ClipboardSent(result) => {
                if let Err(err) = result {
                    tracing::debug!(error = %strings::vnc_clipboard_failed(&err), "VNC clipboard");
                }
            }
            Action::Monitors(request) => {
                if let Some(tab) = self.tab {
                    self.hub.send(Message::Monitors { tab, request });
                }
            }
        }
        Task::none()
    }

    /// What the display asked for (the workspace routed it as `Event::RemoteDisplay`): input
    /// goes to the server, unless view-only.
    pub fn on_display_event(&mut self, event: remote_display::Event) {
        match event {
            remote_display::Event::Input(events) => self.send_input(events),
            // The window size is not requested from the server (SetDesktopSize is sent only
            // for "Fit remote to monitors", 7-6); the scale mode fits the image and the
            // negotiated scale stays 1.0. Full screen belongs to the window, which `WindowModes`
            // toggles. Only a tab waiting for its first showing reacts: a display that is not
            // drawn reports no size, so the first one means the tab is shown.
            remote_display::Event::Resize(_) => {
                if let (true, Some(tab)) = (self.start_pending, self.tab) {
                    self.start(tab);
                }
            }
            remote_display::Event::ToggleFullscreen => {}
        }
    }

    /// Focus came back: offer what was copied elsewhere meanwhile, if allowed.
    fn on_keyboard_gained(&self) -> Task<TabMessage> {
        if self.recipe.target.settings.clipboard.to_remote()
            && !self.view_only
            && self.state == TabState::Connected
        {
            let id = self.id();
            iced::clipboard::read().map(move |text| TabMessage {
                id,
                action: Action::LocalClipboard(text),
            })
        } else {
            Task::none()
        }
    }

    fn send_input(&mut self, events: Vec<transitus_display::RemoteInputEvent>) {
        let Some(handle) = self.live.as_ref().map(|live| live.handle.clone()) else {
            return;
        };
        if self.view_only {
            return;
        }
        for event in events {
            for outbound in self.input.translate(event) {
                let queued = match outbound {
                    Outbound::Key {
                        down,
                        keysym,
                        keycode,
                    } => handle.key(down, keysym, keycode),
                    Outbound::Pointer { buttons, x, y } => handle.pointer(buttons, x, y),
                };
                if !queued {
                    tracing::debug!("VNC input dropped: the connection is not keeping up");
                }
            }
        }
    }

    fn offer_clipboard(&mut self, text: String) -> Task<TabMessage> {
        if self.offered.as_deref() == Some(text.as_str()) || text.is_empty() {
            return Task::none();
        }
        let Some(handle) = self.handle().cloned() else {
            return Task::none();
        };
        self.offered = Some(text.clone());
        let sent = self
            .clipboard
            .send(ClipboardContent::Text(text), move |content| {
                let ClipboardContent::Text(text) = content;
                handle.send_clipboard(text)
            });
        let id = self.id();
        Task::perform(sent, move |result| TabMessage {
            id,
            action: Action::ClipboardSent(result),
        })
    }

    // ---- view ----

    /// The tab body around `display`: the bar, then the identity question, the display, the
    /// password field or the state, whichever the connection calls for.
    pub fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
        let id = self.id();
        let wrap =
            move |message: TabMessage| workspace::Message::Chrome(ChromeMessage::new(id, message));
        let body: Element<'_, workspace::Message> = if let Some(prompt) = &self.prompt {
            self.identity_view(prompt).map(wrap)
        } else if let Some((source, windows)) = self.split_shown {
            // The screens are in their own windows (7-6); drawing the desktop here as well
            // would only upload it twice.
            let server = source == SplitSource::ServerReported;
            container(
                text(strings::vnc_split_summary(windows, server))
                    .style(crate::theme::secondary_text),
            )
            .center(Length::Fill)
            .into()
        } else if self.shows_display() {
            let chords = ActionBarSetting::shown() && self.can_send_keys();
            let display = display.view().map(workspace::Message::RemoteDisplay);
            self.bar.over_tab(display, id, chords)
        } else if let Some((report, tab)) = self.failure_shown().zip(self.tab) {
            FailurePanel::new(
                report.clone(),
                workspace::Message::FailureDetail(tab, report.clone()),
            )
            .action(
                strings::FAILURE_RETRY,
                failure_panel::RETRY_ID,
                wrap(self.message(Action::Reconnect)),
            )
            .view()
        } else if self.asks_for_password() {
            self.password_view().map(wrap)
        } else if let Some(clock) = &self.clock {
            let heading = match self.state {
                TabState::Reconnecting { .. } => strings::CONNECT_RECONNECTING,
                _ => strings::CONNECT_CONNECTING,
            };
            ConnectingView::new(heading, Some(clock), Instant::now())
                .line(self.recipe.target.route())
                .view()
        } else {
            container(text(self.summary()).style(crate::theme::secondary_text))
                .center(Length::Fill)
                .into()
        };
        // Exit full screen stays reachable whatever the body is.
        let body = if self.bar.is_fullscreen() && !self.shows_display() {
            self.bar.over_tab(body, id, false)
        } else {
            body
        };
        column![self.bar(self.keyboard_cue(display)).map(wrap), body]
            .height(Length::Fill)
            .into()
    }

    /// Whether the body is the remote display: connected (or reconnecting) with no question
    /// open and the screens not in their own windows.
    fn shows_display(&self) -> bool {
        self.prompt.is_none()
            && self.split_shown.is_none()
            && self.info.is_some()
            && matches!(
                self.state,
                TabState::Connected | TabState::Reconnecting { .. }
            )
    }

    /// The keyboard cue of the bar (12-49): whether `display` holds the keyboard, shown while
    /// the display is. `None` when the body is something else, where "click the display" would
    /// mislead.
    fn keyboard_cue(&self, display: &RemoteDisplay) -> Option<bool> {
        self.shows_display().then(|| display.has_keyboard())
    }

    /// The multi-monitor buttons of the bar (7-6): split when connected, span and fit (when
    /// the server takes layout requests and the session is interactive) when split.
    fn monitor_buttons(&self) -> Vec<(&'static str, Request)> {
        if self.split_shown.is_some() {
            let mut buttons = vec![(strings::VNC_SPAN, Request::Span)];
            if self.features.extended_desktop_size() && !self.view_only {
                buttons.push((strings::VNC_FIT_MONITORS, Request::FitToMonitors));
            }
            buttons
        } else if self.state == TabState::Connected && self.info.is_some() {
            vec![(strings::VNC_SPLIT, Request::Split)]
        } else {
            Vec::new()
        }
    }

    /// Whether the body is the password question: the connection ended and there is no stored
    /// password to retry with.
    pub fn asks_for_password(&self) -> bool {
        matches!(self.state, TabState::Closed { .. }) && !self.recipe.has_stored_password()
    }

    /// Whether the tab asks the user something: the server identity or the password.
    pub fn waiting_for_answer(&self) -> bool {
        self.prompt.is_some() || (self.asks_for_password() && self.failure_shown().is_none())
    }

    /// What the failure panel reports: the connection ended with an error that is not a
    /// question for the password (the server needs one, or refused the one typed in while no
    /// password is stored).
    fn failure_shown(&self) -> Option<&FailureReport> {
        let report = self.failure.as_ref()?;
        let password_question = self.asks_for_password()
            && (self.needs_password || report.reason == FailureReason::SignInFailed);
        (!password_question).then_some(report)
    }

    fn summary(&self) -> String {
        let state = match &self.state {
            TabState::Idle | TabState::Connecting => strings::VNC_STATE_CONNECTING.to_owned(),
            TabState::Connected => strings::VNC_STATE_CONNECTED.to_owned(),
            TabState::Reconnecting {
                attempt,
                max_attempts,
                reason,
            } => strings::vnc_state_reconnecting(*attempt, *max_attempts, reason),
            TabState::Closed { .. } if self.needs_password => {
                strings::VNC_NEEDS_PASSWORD.to_owned()
            }
            TabState::Closed { error: None } => strings::VNC_STATE_DISCONNECTED.to_owned(),
            TabState::Closed { error: Some(error) } => strings::vnc_state_failed(error),
        };
        let route = match &self.info {
            Some(info) => format!(
                "{} ({})",
                clean_remote_text(&info.name, MAX_NAME),
                self.recipe.target.route()
            ),
            None => self.recipe.target.route(),
        };
        let mut detail = self
            .info
            .as_ref()
            .map(|info| strings::vnc_negotiated(info.security));
        if self.features.qemu_key_event()
            && let Some(detail) = &mut detail
        {
            detail.push_str(", ");
            detail.push_str(strings::VNC_QEMU_KEYS);
        }
        strings::vnc_summary(&state, &route, detail.as_deref())
    }

    fn bar(&self, keyboard: Option<bool>) -> Element<'_, TabMessage> {
        let closed = matches!(self.state, TabState::Closed { .. } | TabState::Idle);
        let action = if closed {
            key_button(text(strings::SESSION_RECONNECT).size(12))
                .padding([1, 8])
                .on_press(self.message(Action::Reconnect))
        } else {
            key_button(text(strings::SESSION_DISCONNECT).size(12))
                .padding([1, 8])
                .style(style::button_secondary)
                .on_press(self.message(Action::Disconnect))
        };
        let mode = if self.view_only {
            strings::VNC_INTERACTIVE
        } else {
            strings::VNC_VIEW_ONLY
        };
        let toggle = key_button(text(mode).size(12))
            .padding([1, 8])
            .style(style::button_secondary)
            .on_press(self.message(Action::ViewOnly(!self.view_only)));
        let forget = key_button(text(strings::VNC_FORGET_IDENTITY).size(12))
            .padding([1, 8])
            .style(style::button_secondary)
            .on_press(self.message(Action::ForgetIdentity));
        let mut summary = row![].spacing(8).align_y(Alignment::Center);
        if let Some(captured) = keyboard {
            summary = summary.push(cue::view(captured));
        }
        summary = summary.push(ClippedLine::new(self.summary(), 13).view());
        for (label, request) in self.monitor_buttons() {
            summary = summary.push(
                key_button(text(label).size(12))
                    .padding([1, 8])
                    .style(style::button_secondary)
                    .on_press(self.message(Action::Monitors(request))),
            );
        }
        let summary = summary.push(forget).push(toggle).push(action);
        let mut lines = column![summary].spacing(2);
        if let Some(note) = &self.identity_note {
            lines = lines.push(ClippedLine::new(note.as_str(), 13).view());
        }
        for warning in self.warnings() {
            lines = lines.push(ClippedLine::new(warning, 13).style(text::warning).view());
        }
        if let Some(note) = &self.layout_note {
            lines = lines.push(
                ClippedLine::new(note.as_str(), 13)
                    .style(text::danger)
                    .view(),
            );
        }
        container(lines)
            .padding([2, 8])
            .width(Length::Fill)
            .style(style::card)
            .into()
    }

    /// The changed-identity prompt: the warning, both fingerprints side by side, then Close and
    /// Update.
    fn changed_view(&self, shown: ChangedIdentityText) -> Element<'_, TabMessage> {
        let fingerprint = |label: &'static str, value: String, note: Option<String>| {
            let mut lines = column![
                text(label).size(13),
                text(value).font(iced::Font::MONOSPACE).size(13),
            ]
            .spacing(4)
            .width(Length::FillPortion(1));
            if let Some(note) = note {
                lines = lines.push(text(note).font(iced::Font::MONOSPACE).size(13));
            }
            lines
        };
        let fingerprints = row![
            fingerprint(
                strings::IDENTITY_CHANGED_PREVIOUS,
                shown.previous,
                shown.previous_display
            ),
            fingerprint(strings::IDENTITY_CHANGED_CURRENT, shown.current, None),
        ]
        .spacing(16);
        let forbidden = self.recipe.forbid_changed_identity_update;
        let mut buttons = row![].spacing(8);
        for (index, (label, decision)) in changed_choices(forbidden).iter().copied().enumerate() {
            let style = if index == 0 {
                style::button_primary
            } else {
                style::button_danger
            };
            let choice = key_button(text(label))
                .style(style)
                .on_press(self.message(Action::Trust(decision)));
            // Close comes first: it is what has focus (updating is never the default).
            buttons = buttons.push(if index == 0 {
                choice.id(REJECT_ID)
            } else {
                choice
            });
        }
        let mut lines = column![
            text(shown.title).size(16),
            text(strings::IDENTITY_CHANGED_WARNING)
                .size(13)
                .style(text::danger),
            fingerprints,
            text(shown.display).size(13),
        ]
        .spacing(10)
        .max_width(760);
        if forbidden {
            lines = lines.push(text(strings::CHANGED_IDENTITY_FORBIDDEN).size(13));
        }
        let lines = lines.push(buttons);
        container(lines).center(Length::Fill).into()
    }

    /// The identity question with its keyboard: Escape answers Reject (Close on a changed
    /// identity) from any focus and Enter presses only the focused button, with no default, so
    /// accepting needs focus on an accept button and a deliberate press. The question is a tab
    /// body, not a modal, so the app leaves Tab to the display: the wrapper moves focus between
    /// the question's buttons itself.
    fn identity_view<'a>(&'a self, prompt: &'a IdentityPrompt) -> Element<'a, TabMessage> {
        let scope = if prompt.previous.is_some() {
            "vnc-changed-identity"
        } else {
            "vnc-identity"
        };
        ModalKeys::new(scope)
            .cancel(self.message(Action::Trust(TrustDecision::Reject)))
            .with_tab_traversal()
            .wrap(self.identity_question(prompt))
    }

    fn identity_question<'a>(&'a self, prompt: &'a IdentityPrompt) -> Element<'a, TabMessage> {
        if let Some(changed) = prompt.changed_text() {
            return self.changed_view(changed);
        }
        let identity = &prompt.identity;
        let endpoint = crate::session::spec::endpoint(&identity.host, identity.port);
        let mut lines = column![
            text(strings::vnc_identity_title(identity.kind, &endpoint)).size(16),
            text(strings::vnc_identity_fingerprint(
                &identity.display_fingerprint
            ))
            .font(iced::Font::MONOSPACE),
        ]
        .spacing(8)
        .max_width(640);
        if let Some(error) = &identity.chain_error {
            lines = lines.push(text(strings::vnc_identity_chain_error(error)).size(13));
        }
        lines = lines.push(text(strings::VNC_IDENTITY_CHECK).size(13));
        // Reject first: it has focus and is what Escape answers. The accepting buttons are
        // plain secondary ones, reached with Tab and pressed on purpose.
        let buttons = row![
            key_button(text(strings::VNC_TRUST_REJECT))
                .id(REJECT_ID)
                .style(style::button_primary)
                .on_press(self.message(Action::Trust(TrustDecision::Reject))),
            key_button(text(strings::VNC_TRUST_ONCE))
                .style(style::button_secondary)
                .on_press(self.message(Action::Trust(TrustDecision::AcceptOnce))),
            key_button(text(strings::VNC_TRUST_STORE))
                .style(style::button_secondary)
                .on_press(self.message(Action::Trust(TrustDecision::AcceptAndStore))),
        ]
        .spacing(8);
        container(lines.push(buttons)).center(Length::Fill).into()
    }

    fn password_view(&self) -> Element<'_, TabMessage> {
        let id = self.id();
        let input = style::text_field(strings::VNC_PASSWORD_PLACEHOLDER, &self.draft)
            .id(PASSWORD_ID)
            .secure(true)
            .on_input(move |value| TabMessage {
                id,
                action: Action::PasswordInput(value),
            })
            .on_submit(self.message(Action::Reconnect))
            .width(280);
        let form = column![
            text(self.summary()).style(crate::theme::secondary_text),
            row![text(strings::VNC_PASSWORD_LABEL), input]
                .spacing(8)
                .align_y(Alignment::Center),
            key_button(text(strings::VNC_CONNECT)).on_press(self.message(Action::Reconnect)),
        ]
        .spacing(10)
        .max_width(640);
        container(form).center(Length::Fill).into()
    }
}

impl Chrome for VncTab {
    fn kind(&self) -> &str {
        KIND
    }

    fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
        VncTab::view(self, display)
    }

    fn update(&mut self, message: &ChromeMessage) -> Task<workspace::Message> {
        if let Some((combo, task)) = self.bar.chrome_update(message, Instant::now()) {
            if let Some(combo) = combo {
                self.send_combo(combo);
            }
            return task;
        }
        let Some(message) = message.payload::<TabMessage>() else {
            return Task::none();
        };
        let task = VncTab::update(self, message.clone());
        self.chrome_task(task)
    }

    fn keyboard_gained(&mut self) -> Task<workspace::Message> {
        let task = self.on_keyboard_gained();
        self.chrome_task(task)
    }

    fn signal(&self) -> Option<TabSignal> {
        let connection = match self.state {
            TabState::Idle => ConnState::Unknown,
            TabState::Connecting | TabState::Reconnecting { .. } => ConnState::Connecting,
            TabState::Connected => ConnState::Live,
            TabState::Closed { .. } => ConnState::Down,
        };
        Some(TabSignal {
            connection,
            prompting: self.waiting_for_answer(),
        })
    }

    fn sends_keys(&self) -> bool {
        self.can_send_keys()
    }
}

impl VncTab {
    /// `task`'s messages, addressed to this tab through the workspace.
    fn chrome_task(&self, task: Task<TabMessage>) -> Task<workspace::Message> {
        let id = self.id();
        task.map(move |message| workspace::Message::Chrome(ChromeMessage::new(id, message)))
    }
}

fn scale_mode(mode: VncScaleMode) -> ScaleMode {
    match mode {
        VncScaleMode::Smart => ScaleMode::Smart,
        VncScaleMode::Fit => ScaleMode::Fit,
        VncScaleMode::Actual => ScaleMode::Actual,
    }
}

/// The display's pointer shape for a server cursor (`None` when refused as malformed).
pub fn cursor_image(cursor: transitus_rfb::pseudo::cursor::CursorImage) -> Option<CursorImage> {
    let image = if cursor.is_hidden() {
        Ok(CursorImage::hidden())
    } else {
        CursorImage::new(
            u32::from(cursor.width),
            u32::from(cursor.height),
            (u32::from(cursor.hotspot_x), u32::from(cursor.hotspot_y)),
            cursor.rgba,
        )
    };
    image
        .map_err(|err| tracing::debug!(error = %err, "VNC cursor shape refused"))
        .ok()
}

/// Hands identity questions of connection `generation` to the tab and waits for the answer
/// (7-8 bounds the wait and fails closed).
struct TabPrompter {
    hub: Hub,
    tab: TabId,
    generation: u64,
}

impl IdentityPrompter for TabPrompter {
    fn confirm_identity<'a>(
        &'a self,
        identity: &'a PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision> {
        let (tx, rx) = oneshot::channel();
        let asked = self.hub.send(Message::Identity {
            tab: self.tab,
            generation: self.generation,
            identity: Box::new(identity.clone()),
            previous,
            reply: Reply::new(tx),
        });
        Box::pin(async move {
            if !asked {
                return TrustDecision::Unavailable;
            }
            rx.await.unwrap_or(TrustDecision::Unavailable)
        })
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::VncDisplaySettings;
    use transitus_rfb::security::{
        MemoryPinStore, NegotiatedSecurity, PinStore, TightAuth, VencryptSubtype,
    };
    use transitus_rfb::session::{ReconnectPolicy, SessionState};
    use transitus_rfb::version::ProtocolVersion;

    use super::*;
    use crate::vnc::VncKey;
    use crate::vnc::connect::VncTarget;

    fn tab() -> (VncTab, tokio::sync::mpsc::UnboundedReceiver<Message>) {
        tab_with_policy(false)
    }

    fn tab_with_policy(
        forbid_changed_identity_update: bool,
    ) -> (VncTab, tokio::sync::mpsc::UnboundedReceiver<Message>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let recipe = Recipe {
            target: VncTarget {
                key: VncKey::Quick {
                    host: "kvm.lan".into(),
                    port: 5900,
                    username: None,
                },
                title: "kvm".into(),
                host: "kvm.lan".into(),
                port: 5900,
                settings: VncDisplaySettings::default(),
                credential: None,
                chain: None,
                tab_title: Default::default(),
                folder: None,
            },
            vault: None,
            pins: Arc::new(MemoryPinStore::new()),
            forbid_changed_identity_update,
            chains: None,
            policy: ReconnectPolicy::default(),
            follow: None,
        };
        (VncTab::new(Arc::new(recipe), Hub(tx)).0, rx)
    }

    fn connected(tab: &mut VncTab, security: NegotiatedSecurity) {
        let info = SessionInfo {
            name: "desk".into(),
            width: 8,
            height: 8,
            state: SessionState {
                version: ProtocolVersion::Rfb38,
                security_type: security.security_type(),
                weak_auth: security.classification().is_weak(),
            },
            security,
        };
        let _ = tab.on_session_event(
            &mut RemoteDisplay::blank(),
            0,
            SessionEvent::Connected(info),
        );
    }

    #[test]
    fn the_warnings_follow_the_negotiated_security_and_stay_for_the_session() {
        let (mut tab, _hub) = tab();
        assert!(tab.warnings().is_empty(), "nothing before connecting");

        connected(&mut tab, NegotiatedSecurity::VncAuth);
        assert_eq!(
            tab.warnings(),
            vec![
                strings::VNC_WARNING_UNENCRYPTED,
                strings::VNC_WARNING_TUNNEL_HINT,
                strings::VNC_WARNING_LEGACY_CRYPTO
            ]
        );
        // Other traffic and even the end of the connection do not clear them.
        let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 0, SessionEvent::Bell);
        let closed = LinkState::Closed {
            error: Some("reset".into()),
        };
        let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 0, SessionEvent::Link(closed));
        assert_eq!(tab.warnings().len(), 3);

        connected(
            &mut tab,
            NegotiatedSecurity::VeNCrypt(VencryptSubtype::X509Vnc),
        );
        assert!(tab.warnings().is_empty(), "no warning for a TLS session");
        connected(&mut tab, NegotiatedSecurity::Tight(TightAuth::None));
        assert_eq!(tab.warnings().len(), 2);
        // Events of another connection number are ignored.
        let stale = SessionEvent::Link(LinkState::Connecting);
        let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 7, stale);
        assert_eq!(tab.state, TabState::Connected);
    }

    #[test]
    fn the_standing_warnings_are_single_lines() {
        for warning in [
            strings::VNC_WARNING_UNENCRYPTED,
            strings::VNC_WARNING_TUNNEL_HINT,
            strings::VNC_WARNING_LEGACY_CRYPTO,
        ] {
            assert!(!warning.contains('\n'), "{warning}");
            assert!(warning.len() <= 90, "short enough for the bar: {warning}");
        }
    }

    fn closed_with(error: &str) -> SessionEvent {
        SessionEvent::Link(LinkState::Closed {
            error: Some(error.to_owned()),
        })
    }

    #[test]
    fn a_server_that_needs_a_password_asks_for_it_and_the_typed_one_connects_and_claims_the_keyboard()
     {
        let (mut tab, _hub) = tab();
        let mut display = RemoteDisplay::blank();
        // No runtime: the first connection fails at once, as a number-1 connection.
        tab.start(TabId::test(1));
        assert_eq!(tab.generation, 1);

        let focus = tab.on_session_event(
            &mut display,
            1,
            closed_with(RfbError::CREDENTIALS_REQUIRED_TEXT),
        );
        assert_eq!(focus.units(), 1, "the password field gets focus");
        assert!(tab.asks_for_password());
        assert!(tab.summary().contains(strings::VNC_NEEDS_PASSWORD));
        assert!(!tab.summary().contains("Failed"), "{}", tab.summary());
        {
            let mut ui = Ui::new(tab.password_view());
            ui.focus(PASSWORD_ID);
            assert_eq!(ui.focused(), Some(Ui::<TabMessage>::named(PASSWORD_ID)));
        }

        // Any other end of the connection is a failure that names its reason.
        let other = tab.on_session_event(&mut display, 1, closed_with("reset"));
        assert_eq!(other.units(), 0);
        assert!(tab.summary().contains("Failed: reset"), "{}", tab.summary());

        let _ = tab.update(tab.message(Action::PasswordInput("hunter2".into())));
        let _ = tab.update(tab.message(Action::Reconnect));
        assert_eq!(tab.generation, 2);
        assert_eq!(
            tab.typed.as_deref().map(Vec::as_slice),
            Some(&b"hunter2"[..])
        );
        assert!(tab.draft.is_empty());
        let stale = SessionEvent::Link(LinkState::Connecting);
        let _ = tab.on_session_event(&mut display, 1, stale);
        assert!(!tab.is_current(1));

        let info = SessionInfo {
            name: "desk".into(),
            width: 8,
            height: 8,
            state: SessionState {
                version: ProtocolVersion::Rfb38,
                security_type: 16,
                weak_auth: true,
            },
            security: NegotiatedSecurity::Tight(TightAuth::VncAuth),
        };
        let _ = tab.on_session_event(&mut display, 2, SessionEvent::Connected(info));
        assert_eq!(tab.state, TabState::Connected);
        assert!(!tab.summary().contains("Failed"), "{}", tab.summary());
        assert_eq!(tab.refusal(), None);
        assert!(tab.take_keyboard_claim(), "typed into the password field");
        assert!(!tab.take_keyboard_claim(), "asked once");
    }

    #[test]
    fn the_keyboard_is_claimed_for_a_first_connect_but_not_a_plain_reconnect_or_view_only() {
        let (mut tab, _hub) = tab();
        assert!(!tab.take_keyboard_claim(), "nothing was started");
        tab.start(TabId::test(1));
        assert!(tab.take_keyboard_claim(), "the first connect");

        tab.reconnect();
        assert!(!tab.take_keyboard_claim(), "the bar's Reconnect leaves it");

        let _ = tab.update(tab.message(Action::PasswordInput("pw".into())));
        let _ = tab.update(tab.message(Action::ViewOnly(true)));
        tab.reconnect();
        assert!(!tab.take_keyboard_claim(), "view-only never types");
    }

    fn presented(data: &[u8]) -> PresentedIdentity {
        PresentedIdentity {
            host: "kvm.lan".into(),
            port: 5900,
            kind: IdentityKind::TlsCertificate,
            fingerprint: Fingerprint::of(data),
            display_fingerprint: Fingerprint::of(data).to_string(),
            chain_error: Some("UnknownIssuer".into()),
        }
    }

    /// Asks the tab (through its prompter and the hub, as a connection does) and returns the
    /// pending answer.
    async fn ask(
        tab: &mut VncTab,
        hub: &mut tokio::sync::mpsc::UnboundedReceiver<Message>,
        identity: &PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> tokio::task::JoinHandle<TrustDecision> {
        let prompter = TabPrompter {
            hub: tab.hub.clone(),
            tab: TabId::test(1),
            generation: 0,
        };
        let asked = identity.clone();
        let answer = tokio::spawn(async move { prompter.confirm_identity(&asked, previous).await });
        let Some(Message::Identity {
            identity: shown,
            previous: routed,
            reply,
            generation,
            ..
        }) = hub.recv().await
        else {
            panic!("an identity question");
        };
        assert_eq!(*shown, *identity);
        assert_eq!(routed, previous, "the previous fingerprint reaches the tab");
        let _ = tab.on_identity(generation, *shown, routed, reply);
        assert!(tab.prompt.is_some());
        answer
    }

    #[tokio::test]
    async fn an_unknown_identity_is_asked_in_the_tab_and_the_answer_reaches_the_connection() {
        let (mut tab, mut hub) = tab();
        let identity = presented(b"cert");
        let answer = ask(&mut tab, &mut hub, &identity, None).await;
        assert!(
            tab.prompt.as_ref().unwrap().changed_text().is_none(),
            "an unknown identity gets the unknown-identity prompt"
        );
        let _ = tab.update(tab.message(Action::Trust(TrustDecision::AcceptAndStore)));
        assert!(tab.prompt.is_none());
        assert_eq!(answer.await.unwrap(), TrustDecision::AcceptAndStore);
    }

    #[test]
    fn the_changed_identity_prompt_shows_both_fingerprints_and_maps_its_buttons() {
        let (tab, _hub) = tab();
        let previous = Fingerprint::of(b"old");
        let current = presented(b"new");
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let prompt = IdentityPrompt {
            identity: current.clone(),
            previous: Some(previous),
            previous_display: Some("aa-bb".into()),
            reply: Reply::new(tx),
        };
        let shown = prompt.changed_text().expect("a changed identity");
        assert_eq!(shown.previous, previous.to_string());
        assert_eq!(
            shown.previous_display.as_deref(),
            Some("Previously shown by the server: aa-bb")
        );
        assert_eq!(shown.current, current.fingerprint.to_string());
        assert_ne!(shown.previous, shown.current);
        assert!(shown.title.contains("kvm.lan:5900") && shown.title.contains("changed"));
        assert!(shown.display.contains(&current.display_fingerprint));
        // Builds without panicking.
        let _ = tab.changed_view(shown);

        // Close first (the default) answers Reject; only Update answers AcceptAndStore; there
        // is no trust-once.
        assert_eq!(
            CHANGED_CHOICES,
            [
                (strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject),
                (
                    strings::IDENTITY_CHANGED_UPDATE,
                    TrustDecision::AcceptAndStore
                ),
            ]
        );
        assert_eq!(strings::IDENTITY_CHANGED_UPDATE, "Update and connect");
        assert_eq!(strings::IDENTITY_CHANGED_CLOSE, "Close");
    }

    #[tokio::test]
    async fn the_changed_prompt_carries_the_display_form_the_old_pin_stored_when_there_is_one() {
        let old = Fingerprint::of(b"old");
        for (stored, expected) in [
            (Some("12-34"), Some("Previously shown by the server: 12-34")),
            (None, None),
        ] {
            let (mut tab, mut hub) = tab();
            tab.recipe
                .pins
                .pin("kvm.lan", 5900, IdentityKind::TlsCertificate, old, stored)
                .unwrap();
            let _answer = ask(&mut tab, &mut hub, &presented(b"new"), Some(old)).await;
            let shown = tab.prompt.as_ref().unwrap().changed_text().unwrap();
            assert_eq!(shown.previous_display.as_deref(), expected);
        }

        // An unknown identity has no previous form even if a stale pin were stored.
        let (mut tab, mut hub) = tab();
        tab.recipe
            .pins
            .pin(
                "kvm.lan",
                5900,
                IdentityKind::TlsCertificate,
                old,
                Some("12-34"),
            )
            .unwrap();
        let _answer = ask(&mut tab, &mut hub, &presented(b"new"), None).await;
        assert_eq!(tab.prompt.as_ref().unwrap().previous_display, None);
    }

    fn pin_both_kinds(tab: &VncTab) {
        for (kind, data) in [
            (IdentityKind::TlsCertificate, &b"cert"[..]),
            (IdentityKind::Ra2PublicKey, &b"key"[..]),
        ] {
            tab.recipe
                .pins
                .pin("kvm.lan", 5900, kind, Fingerprint::of(data), None)
                .unwrap();
        }
    }

    #[test]
    fn forgetting_clears_both_saved_identities_of_the_tabs_server_only_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (mut tab, _hub) = tab();
        Arc::make_mut(&mut tab.recipe).pins = Arc::new(crate::vnc::pins::FilePinStore::new(
            crate::vnc::pins::FilePinStore::default_path(dir.path()),
        ));
        pin_both_kinds(&tab);
        let other = Fingerprint::of(b"other");
        tab.recipe
            .pins
            .pin("kvm.lan", 5901, IdentityKind::TlsCertificate, other, None)
            .unwrap();
        connected(&mut tab, NegotiatedSecurity::VncAuth);

        let _ = tab.update(tab.message(Action::ForgetIdentity));

        for kind in [IdentityKind::TlsCertificate, IdentityKind::Ra2PublicKey] {
            assert_eq!(tab.recipe.pins.pinned("kvm.lan", 5900, kind), None);
        }
        assert_eq!(
            tab.recipe
                .pins
                .pinned("kvm.lan", 5901, IdentityKind::TlsCertificate),
            Some(other),
            "another port of the same host stays"
        );
        let note = tab.identity_note.clone().unwrap();
        assert!(
            note.starts_with("Forgot 2 saved identities for kvm.lan:5900"),
            "{note}"
        );
        assert_eq!(tab.state, TabState::Connected, "the open connection stays");
        let _ = tab.bar(None);

        tab.reconnect();
        assert_eq!(
            tab.identity_note, None,
            "a new connection clears the notice"
        );
    }

    #[test]
    fn forgetting_with_nothing_saved_says_so_and_a_failing_store_is_reported() {
        let (mut tab, _hub) = tab();
        let _ = tab.update(tab.message(Action::ForgetIdentity));
        assert_eq!(
            tab.identity_note.as_deref(),
            Some("No saved identity for kvm.lan:5900")
        );

        tab.recipe
            .pins
            .pin(
                "kvm.lan",
                5900,
                IdentityKind::Ra2PublicKey,
                Fingerprint::of(b"key"),
                None,
            )
            .unwrap();
        let _ = tab.update(tab.message(Action::ForgetIdentity));
        let note = tab.identity_note.clone().unwrap();
        assert!(note.starts_with("Forgot 1 saved identity for"), "{note}");

        struct Fixed;
        impl PinStore for Fixed {
            fn pinned(&self, _: &str, _: u16, _: IdentityKind) -> Option<Fingerprint> {
                Some(Fingerprint::of(b"x"))
            }
            fn pinned_display(&self, _: &str, _: u16, _: IdentityKind) -> Option<String> {
                None
            }
            fn pin(
                &self,
                _: &str,
                _: u16,
                _: IdentityKind,
                _: Fingerprint,
                _: Option<&str>,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        Arc::make_mut(&mut tab.recipe).pins = Arc::new(Fixed);
        let _ = tab.update(tab.message(Action::ForgetIdentity));
        let note = tab.identity_note.clone().unwrap();
        assert!(
            note.starts_with("Could not forget the saved identity for kvm.lan:5900"),
            "{note}"
        );
        assert!(note.contains("cannot forget"), "{note}");
    }

    #[tokio::test]
    async fn a_changed_identity_is_asked_with_both_fingerprints_and_close_or_update_answers() {
        for (choice, expected) in [
            (0, TrustDecision::Reject),
            (1, TrustDecision::AcceptAndStore),
        ] {
            let (mut tab, mut hub) = tab();
            let identity = presented(b"new");
            let answer = ask(&mut tab, &mut hub, &identity, Some(Fingerprint::of(b"old"))).await;
            let shown = tab.prompt.as_ref().unwrap().changed_text();
            assert!(shown.is_some(), "a changed identity gets its own prompt");

            let (label, decision) = CHANGED_CHOICES[choice];
            assert!(!label.is_empty());
            let _ = tab.update(tab.message(Action::Trust(decision)));
            assert!(tab.prompt.is_none());
            assert_eq!(answer.await.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn the_policy_leaves_a_changed_identity_prompt_with_close_and_the_policy_message() {
        assert_eq!(
            changed_choices(true),
            [(strings::IDENTITY_CHANGED_CLOSE, TrustDecision::Reject)],
            "no update option"
        );
        assert_eq!(changed_choices(false), CHANGED_CHOICES);
        assert_eq!(
            strings::CHANGED_IDENTITY_FORBIDDEN,
            "Your administrator does not allow accepting a changed server identity"
        );

        let (mut tab, mut hub) = tab_with_policy(true);
        let identity = presented(b"new");
        let answer = ask(&mut tab, &mut hub, &identity, Some(Fingerprint::of(b"old"))).await;
        let shown = tab
            .prompt
            .as_ref()
            .unwrap()
            .changed_text()
            .expect("changed");
        // Builds without panicking.
        let _ = tab.changed_view(shown);

        // Even a stray accept is answered as a rejection.
        let _ = tab.update(tab.message(Action::Trust(TrustDecision::AcceptAndStore)));
        assert_eq!(answer.await.unwrap(), TrustDecision::Reject);
    }

    #[tokio::test]
    async fn the_policy_does_not_touch_the_unknown_identity_prompt() {
        let (mut tab, mut hub) = tab_with_policy(true);
        let identity = presented(b"cert");
        let answer = ask(&mut tab, &mut hub, &identity, None).await;
        let _ = tab.update(tab.message(Action::Trust(TrustDecision::AcceptAndStore)));
        assert_eq!(answer.await.unwrap(), TrustDecision::AcceptAndStore);
    }

    #[test]
    fn view_only_follows_the_toggle_and_a_tab_without_a_connection_sends_nothing() {
        let (mut tab, _hub) = tab();
        assert!(
            !tab.view_only,
            "interactive unless the session says otherwise"
        );
        let _ = tab.update(tab.message(Action::ViewOnly(true)));
        assert!(tab.view_only);
        assert!(!Chrome::sends_keys(&tab));
        tab.send_input(vec![transitus_display::RemoteInputEvent::PointerMove {
            x: 1,
            y: 1,
        }]);
        assert_eq!(tab.state, TabState::Idle);
    }

    #[test]
    fn typed_keys_go_only_to_a_connected_interactive_tab() {
        let strokes =
            KeyStrokes::from_pieces(&[transitus_core::button_bar::Piece::Text("x".into())]);
        let (mut tab, _hub) = tab();

        for state in [
            TabState::Idle,
            TabState::Connecting,
            TabState::Reconnecting {
                attempt: 1,
                max_attempts: 3,
                reason: String::new(),
            },
            TabState::Closed { error: None },
        ] {
            tab.state = state;
            assert_eq!(tab.refusal(), Some(Refusal::NotConnected));
            assert_eq!(tab.type_keys(&strokes), Err(Refusal::NotConnected));
        }

        tab.state = TabState::Connected;
        assert_eq!(tab.refusal(), None);
        tab.prompt = Some(question(None));
        assert_eq!(
            tab.refusal(),
            Some(Refusal::NotConnected),
            "a tab asking about a server identity takes no keys"
        );
        tab.prompt = None;
        tab.view_only = true;
        assert_eq!(tab.refusal(), Some(Refusal::ViewOnly));
        assert_eq!(tab.type_keys(&strokes), Err(Refusal::ViewOnly));
        tab.state = TabState::Connecting;
        assert_eq!(
            tab.refusal(),
            Some(Refusal::NotConnected),
            "a tab that is not connected is refused first"
        );
    }

    // ---- keyboard (12-42) ----

    use iced::keyboard::key::Named;

    use crate::dialogs::keys::harness::{Ui, press, release};

    /// The answers the question published, as the names their actions debug-print to.
    fn answers(messages: &[TabMessage]) -> Vec<String> {
        messages.iter().map(|m| format!("{:?}", m.action)).collect()
    }

    fn question(previous: Option<Fingerprint>) -> IdentityPrompt {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        IdentityPrompt {
            identity: presented(b"new"),
            previous,
            previous_display: None,
            reply: Reply::new(tx),
        }
    }

    fn tab_key() -> iced::Event {
        press(Named::Tab, false)
    }

    #[test]
    fn an_unknown_identity_is_rejected_by_enter_on_the_focused_reject_and_by_escape() {
        let (tab, _hub) = tab();
        let prompt = question(None);
        for (focused, keys) in [
            (true, "enter"),
            (true, "space"),
            (true, "escape"),
            (false, "escape"),
        ] {
            let mut ui = Ui::new(tab.identity_view(&prompt));
            if focused {
                ui.focus(REJECT_ID);
                assert_eq!(ui.focused(), Some(Ui::<TabMessage>::named(REJECT_ID)));
            }
            let sent = match keys {
                "enter" => ui.tap(Named::Enter),
                "space" => ui.tap(Named::Space),
                _ => ui.send(&[press(Named::Escape, false)], None),
            };
            assert_eq!(
                answers(&sent),
                ["Trust(Reject)"],
                "{keys}, focused {focused}"
            );
        }
    }

    #[test]
    fn escape_rejects_an_identity_from_every_focus() {
        let (tab, _hub) = tab();
        for previous in [None, Some(Fingerprint::of(b"old"))] {
            let prompt = question(previous);
            for tabs in [None, Some(0), Some(1), Some(2)] {
                let mut ui = Ui::new(tab.identity_view(&prompt));
                if let Some(tabs) = tabs {
                    ui.focus(REJECT_ID);
                    for _ in 0..tabs {
                        ui.send(&[tab_key()], None);
                    }
                }
                let sent = ui.send(&[press(Named::Escape, false)], None);
                assert_eq!(answers(&sent), ["Trust(Reject)"], "after {tabs:?} tabs");
            }
        }
    }

    #[test]
    fn enter_with_nothing_focused_does_nothing_on_an_identity_question() {
        let (tab, _hub) = tab();
        for previous in [None, Some(Fingerprint::of(b"old"))] {
            let prompt = question(previous);
            let mut ui = Ui::new(tab.identity_view(&prompt));
            assert_eq!(ui.focused_position(), None, "nothing focused yet");
            assert!(ui.tap(Named::Enter).is_empty());
        }
    }

    #[test]
    fn accepting_an_unknown_identity_needs_tab_to_an_accept_button_and_a_press() {
        // The question is a tab body: the app leaves Tab to the display, so the question
        // moves focus itself.
        let (tab, _hub) = tab();
        let prompt = question(None);
        let mut ui = Ui::new(tab.identity_view(&prompt));
        ui.focus(REJECT_ID);
        ui.send(&[tab_key()], None);
        assert_eq!(ui.focused_position(), Some(1));
        assert_eq!(answers(&ui.tap(Named::Enter)), ["Trust(AcceptOnce)"]);
        ui.send(&[tab_key()], None);
        assert_eq!(ui.focused_position(), Some(2));
        assert_eq!(answers(&ui.tap(Named::Enter)), ["Trust(AcceptAndStore)"]);
    }

    #[test]
    fn no_amount_of_enter_or_escape_accepts_an_identity() {
        let (tab, _hub) = tab();
        for previous in [None, Some(Fingerprint::of(b"old"))] {
            let prompt = question(previous);
            let mut ui = Ui::new(tab.identity_view(&prompt));
            // Nothing focused: Enter sends nothing. On the focused Reject: only Reject.
            assert!(ui.tap(Named::Enter).is_empty());
            ui.focus(REJECT_ID);
            let mut all = ui.tap(Named::Enter);
            all.extend(ui.tap(Named::Enter));
            all.extend(ui.tap(Named::Enter));
            all.extend(ui.send(&[press(Named::Escape, false)], None));
            assert!(!all.is_empty());
            assert!(
                answers(&all).iter().all(|m| m == "Trust(Reject)"),
                "{:?}",
                answers(&all)
            );
        }
    }

    #[test]
    fn a_changed_identity_starts_on_close_and_updating_is_only_a_deliberate_press() {
        let (tab, _hub) = tab();
        let prompt = question(Some(Fingerprint::of(b"old")));
        let mut ui = Ui::new(tab.identity_view(&prompt));
        ui.focus(REJECT_ID);
        assert_eq!(ui.focused_position(), Some(0), "Close comes first");
        assert_eq!(answers(&ui.tap(Named::Enter)), ["Trust(Reject)"]);
        ui.send(&[tab_key()], None);
        assert_eq!(answers(&ui.tap(Named::Enter)), ["Trust(AcceptAndStore)"]);

        let (tab, _hub) = tab_with_policy(true);
        let mut ui = Ui::new(tab.identity_view(&prompt));
        assert_eq!(ui.focusables().len(), 1, "under the policy: Close only");
    }

    #[test]
    fn an_enter_held_down_from_before_the_question_cannot_answer_it() {
        let (tab, _hub) = tab();
        let prompt = question(None);
        let mut ui = Ui::new(tab.identity_view(&prompt));
        ui.focus(REJECT_ID);
        let mut events: Vec<iced::Event> = (0..20).map(|_| press(Named::Enter, true)).collect();
        events.push(release(Named::Enter));
        assert!(ui.send(&events, None).is_empty());
    }

    #[test]
    fn an_arriving_question_asks_for_focus_unless_it_belongs_to_an_older_connection() {
        let (mut tab, _hub) = tab();
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let current = tab.on_identity(0, presented(b"cert"), None, Reply::new(tx));
        assert_eq!(current.units(), 1, "Reject gets focus");
        assert!(tab.prompt.is_some());

        let (tab_two, _hub) = tab_with_policy(false);
        let mut tab_two = tab_two;
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let stale = tab_two.on_identity(9, presented(b"cert"), None, Reply::new(tx));
        assert_eq!(stale.units(), 0);
        assert!(tab_two.prompt.is_none(), "a stale question is dropped");
    }

    #[test]
    fn the_connect_clock_pauses_for_the_identity_question_and_a_failure_shows_the_panel() {
        use crate::widgets::connecting::probe as connecting;
        use crate::widgets::failure_panel::probe as failures;
        use transitus_rfb::session::DEFAULT_CONNECT_TIMEOUT;

        let (mut tab, _hub) = tab();
        tab.tab = Some(TabId::test(1));
        let mut display = RemoteDisplay::blank();
        tab.state = TabState::Connecting;
        tab.clock = Some(ConnectClock::start(
            Instant::now(),
            Some(DEFAULT_CONNECT_TIMEOUT),
        ));
        let shown = connecting::connecting(tab.view(&display));
        assert_eq!(shown.len(), 1);
        assert!(
            shown[0]
                .elapsed
                .as_deref()
                .is_some_and(|label| label.ends_with(" / 30s"))
        );

        let paused = |tab: &VncTab| tab.clock.is_some_and(|clock| clock.is_paused());
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let _ = tab.on_identity(0, presented(b"cert"), None, Reply::new(tx));
        assert!(paused(&tab), "the question waits on the user");
        let _ = tab.update(tab.message(Action::Trust(TrustDecision::AcceptOnce)));
        assert!(!paused(&tab), "answered");

        let timed_out = RfbError::TimedOut(DEFAULT_CONNECT_TIMEOUT).to_string();
        let _ = tab.on_session_event(&mut display, 0, closed_with(&timed_out));
        assert!(tab.clock.is_none());
        let reports = failures::reports(tab.view(&display));
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].reason, FailureReason::TimedOut);
        assert_eq!(reports[0].detail, timed_out);
        assert!(
            !tab.signal().expect("tracked").prompting,
            "a failure is not a question, even with no stored password"
        );

        // A refused password typed into the tab asks for it again rather than failing.
        let refused = RfbError::Authentication("bad password".into()).to_string();
        let _ = tab.on_session_event(&mut display, 0, closed_with(&refused));
        assert!(failures::reports(tab.view(&display)).is_empty());
        assert!(tab.signal().expect("tracked").prompting);

        let _ = tab.on_session_event(
            &mut display,
            0,
            closed_with(RfbError::CREDENTIALS_REQUIRED_TEXT),
        );
        assert!(
            failures::reports(tab.view(&display)).is_empty(),
            "a password the server needs is a question"
        );
    }

    #[test]
    fn the_tab_signal_follows_the_link_and_waits_while_a_question_is_open() {
        let (mut tab, _hub) = tab();
        let signal = |tab: &VncTab| tab.signal().expect("the chrome tracks its session");
        assert_eq!(signal(&tab), TabSignal::default(), "not started");

        let _ = tab.on_session_event(
            &mut RemoteDisplay::blank(),
            0,
            SessionEvent::Link(LinkState::Connecting),
        );
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let _ = tab.on_identity(0, presented(b"cert"), None, Reply::new(tx));
        assert_eq!(
            signal(&tab),
            TabSignal {
                connection: ConnState::Connecting,
                prompting: true,
            }
        );

        let _ = tab.update(tab.message(Action::Trust(TrustDecision::Reject)));
        assert!(!signal(&tab).prompting, "answered");

        connected(&mut tab, NegotiatedSecurity::VncAuth);
        assert_eq!(signal(&tab).connection, ConnState::Live);

        let closed = LinkState::Closed { error: None };
        let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 0, SessionEvent::Link(closed));
        assert_eq!(
            signal(&tab),
            TabSignal {
                connection: ConnState::Down,
                prompting: true,
            },
            "with no stored password the closed tab asks for one"
        );
    }

    /// Tabs to every control of the bar and presses Enter on it; the actions that published.
    fn press_every_bar_button(tab: &VncTab, keyboard: Option<bool>) -> Vec<String> {
        let mut ui = Ui::new(tab.bar(keyboard));
        let count = ui.focusables().len();
        let mut pressed = Vec::new();
        for _ in 0..count {
            ui.tab();
            pressed.extend(answers(&ui.tap(Named::Enter)));
        }
        pressed
    }

    /// 12-44: the bar's buttons take focus and answer Enter, so a keyboard-only user can
    /// reconnect or disconnect without the chord, switch view only and split the screens.
    #[test]
    fn every_bar_button_is_reached_by_tab_and_pressed_by_enter() {
        let (mut tab, _hub) = tab();
        assert_eq!(
            press_every_bar_button(&tab, None),
            ["ForgetIdentity", "ViewOnly(true)", "Reconnect"],
            "a closed tab offers Reconnect"
        );

        connected(&mut tab, NegotiatedSecurity::VncAuth);
        let pressed = press_every_bar_button(&tab, Some(false));
        assert_eq!(pressed.len(), 4, "{pressed:?}");
        assert!(pressed[0].starts_with("Monitors("), "{pressed:?}");
        assert_eq!(
            pressed[1..],
            ["ForgetIdentity", "ViewOnly(true)", "Disconnect"]
        );
    }

    /// The keyboard cue pill sits in the summary row, so the bar is one line shorter than two.
    #[test]
    fn the_keyboard_cue_pill_adds_no_height_to_the_bar() {
        use crate::dialogs::keys::harness::natural_height;

        let (mut tab, _hub) = tab();
        connected(&mut tab, NegotiatedSecurity::VncAuth);
        let bare = natural_height(tab.bar(None));
        for captured in [false, true] {
            let cued = natural_height(tab.bar(Some(captured)));
            assert!(
                (cued - bare).abs() < 0.01,
                "captured {captured}: {cued} with the pill, {bare} without"
            );
        }
    }

    /// 12-49: the bar says whether the display holds the keyboard while the display is the tab
    /// body, and says nothing where the display is not on screen.
    #[test]
    fn the_bar_shows_whether_the_display_holds_the_keyboard_only_while_it_shows_the_display() {
        let (mut tab, _hub) = tab();
        let mut display = RemoteDisplay::blank();
        assert_eq!(tab.keyboard_cue(&display), None, "not connected yet");

        connected(&mut tab, NegotiatedSecurity::VncAuth);
        assert_eq!(tab.keyboard_cue(&display), Some(false));
        let _ = display.update(display.claim_message(transitus_display::Modifiers::default()));
        assert_eq!(tab.keyboard_cue(&display), Some(true), "captured");
        let _ = display.release_keyboard();
        assert_eq!(tab.keyboard_cue(&display), Some(false), "released");

        drop(tab.view(&display));

        tab.prompt = Some(question(None));
        assert_eq!(
            tab.keyboard_cue(&display),
            None,
            "a question replaces the display"
        );
        tab.prompt = None;
        tab.split_shown = Some((SplitSource::ServerReported, 2));
        assert_eq!(
            tab.keyboard_cue(&display),
            None,
            "the screens are in their own windows"
        );
    }
}
