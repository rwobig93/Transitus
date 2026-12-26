//! One VNC tab ([`VncTab`], the [`Chrome`] of a workspace remote display tab): the
//! connection behind the display and its bar (state, view-only, disconnect/reconnect); its
//! standing security warnings feed the status bar pill.
//!
//! The display is the tab's `Content::RemoteDisplay`, routed by the workspace like an RDP one:
//! its input and resize requests reach the app as `workspace::Event::RemoteDisplay`
//! and are handled by `VncSessions::on_workspace_event`; full screen is the window's
//! (`WindowModes`, which tells the action bar). Bar messages reach the tab through the
//! workspace ([`TabMessage`], or the action bar's own, inside a `ChromeMessage`, routed by
//! display id); connection events come through the app's VNC hub (`super::Message`, routed by
//! tab id).
//! Closing the tab drops the tab and with it this chrome, which aborts its connection task.
//!
//! The questions of a connection (server identity, a password for a server that does not prove
//! its identity, password) are dialogs of `super::prompt`, owned by `VncSessions`; the tab is
//! told whether one waits on it ([`VncTab::set_asking`]), which pauses its connect clock and
//! marks the tab.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use iced::widget::{container, row, text};
use iced::{Alignment, Element, Length, Task};
use tokio::sync::oneshot;
use transitus_core::model::VncScaleMode;
use transitus_core::sync::MutexExt;
use transitus_display::{
    ClipboardBridge, ClipboardContent, ClipboardError, CursorImage, Framebuffer, ScaleMode,
    SharedFramebuffer,
};
use transitus_rfb::multimonitor::{
    ExtendedDesktopSize, LayoutError, LayoutReason, LayoutStatus, ScreenLayout, SetDesktopSize,
};
use transitus_rfb::pseudo::ServerFeatures;
use transitus_rfb::security::{
    BoxFuture, Fingerprint, IdentityKind, IdentityPrompter, PresentedIdentity, TrustDecision,
    UnverifiedLogin,
};
use transitus_rfb::session::{ConnectionTask, LinkState, SessionEvent, SessionHandle, SessionInfo};
use transitus_rfb::{FailureKind, RfbFailure};
use transitus_ssh::jump::ChainConnector;
use transitus_vault::Vault;
use zeroize::Zeroizing;

use super::connect::{Follow, Password, Recipe, Stored, StoredRead, failure_report};
use super::input::{KeyStrokes, MAX_EVENTS, Outbound, Refusal, VncInput};
use super::multimonitor::{MonitorSplit, MonitorTarget, Request, SplitSource};
use super::prompt::{Asked, LoginConsent};
use super::retry::Retargets;
use super::{Hub, Message, Reply, VncKey};
use crate::remote_attempts::FirstConnect;
use crate::remote_profiles::RemoteLook;
use crate::session::failure_cause::{Endpoint, FailureCause};
use crate::session::status_bar::{ClippedLine, SessionDetails, clean_remote_text};
use crate::strings;
use crate::style;
use crate::widgets::action_bar::{KeyCombo, TabBar};
use crate::widgets::connecting::{ConnectClock, ConnectStage, ConnectingView, cancel_button};
use crate::widgets::failure_panel::{self, FailurePanel, FailureReason, FailureReport};
use crate::widgets::remote_display::{self, RemoteDisplay, cue};
use crate::widgets::ui::ButtonKind;
use crate::workspace::{self, Chrome, ChromeMessage, ConnState, TabId, TabSignal, TitleRule};

/// The name of a VNC tab in the saved layout; a restored one is a placeholder until
/// `VncSessions::restore` reconnects it in place.
pub const KIND: &str = "vnc";

/// Longest desktop name shown.
const MAX_NAME: usize = 80;

/// A connection event with the server data it announced, taken from the connection
/// ([`VncTab::take`]).
pub enum Taken {
    Event(SessionEvent),
    Cursor(transitus_rfb::pseudo::cursor::CursorImage),
    Layouts(Vec<ExtendedDesktopSize>),
    ClipboardText(String),
}

impl From<SessionEvent> for Taken {
    fn from(event: SessionEvent) -> Self {
        Self::Event(event)
    }
}

/// A message for the VNC tab whose display has [`id`](TabMessage::id).
#[derive(Clone, Debug)]
pub struct TabMessage {
    id: u64,
    action: Action,
}

#[derive(Clone, Debug)]
enum Action {
    Reconnect,
    /// End the connection or the attempt in progress.
    Disconnect,
    ViewOnly(bool),
    /// Drop the saved certificate and RA2 key pins of the tab's server.
    ForgetIdentity,
    LocalClipboard(Option<String>),
    ClipboardSent(Result<(), ClipboardError>),
    /// Split, span or fit the monitor windows; handled by the app through the hub.
    Monitors(Request),
    /// Make the display hold the keyboard (`true`) or not; handled by the app through the hub.
    SetKeyboard(bool),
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
        reason: RfbFailure,
    },
    Closed {
        error: Option<RfbFailure>,
    },
}

struct Live {
    handle: SessionHandle,
    _task: ConnectionTask,
}

/// What [`VncTab::set_look`] changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LookChange {
    pub action_bar: bool,
    pub title: bool,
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
    /// A script's run holds the tab: the user's key chords are not sent.
    held: bool,
    input: VncInput,
    clipboard: ClipboardBridge,
    /// Whether the clipboard event being handled may reach the local clipboard.
    admits_server_copy: bool,
    /// The local text last offered to the server, so a refocus does not resend it.
    offered: Option<String>,
    /// A question of `super::prompt` waits on the tab (set by `VncSessions`).
    asking: bool,
    /// The password the latest connect was given by the password dialog.
    #[cfg(test)]
    spawned_with: Option<Vec<u8>>,
    /// The connection ended because the server needs a password nobody gave.
    needs_password: bool,
    /// The credential was chosen at the password dialog: one that is not a password fails the
    /// connect instead of leaving the server to ask.
    chosen_credential: bool,
    /// The stored password of the connect in progress is being fetched from its credential
    /// source off the UI thread; set to `true` when the user disconnects meanwhile.
    fetching: Option<Arc<AtomicBool>>,
    /// The stored credential of the latest connect links to a source the policy blocks.
    source_blocked: bool,
    /// The connect clock while connecting or reconnecting, paused while a question is open.
    clock: Option<ConnectClock>,
    /// The attempts of the first connect, until it comes up or gives up.
    first_connect: FirstConnect,
    /// Why the attempt before the one in progress failed, as the connecting card says it.
    last_attempt_error: Option<String>,
    /// The kind of I/O error behind the error the connection closes with next.
    error_source: Option<(std::io::ErrorKind, Option<String>)>,
    /// What went wrong when the connection ended with an error.
    failure: Option<FailureReport>,
    /// The display takes the keyboard when the connection comes up (a first connect, or one the
    /// password dialog started), unless the tab is view-only.
    claim_on_connect: bool,
    /// A restored tab behind another waits for its first showing before it connects.
    start_pending: bool,
    /// The monitor framebuffers the session also draws into, the server's last screen
    /// layout, how the desktop is split (source, windows) and the last layout problem.
    split: MonitorSplit,
    layout: Option<ScreenLayout>,
    split_shown: Option<(SplitSource, usize)>,
    layout_note: Option<String>,
    /// What forgetting the saved server identity did, until the next connect.
    identity_note: Option<String>,
    /// The servers the user let the password go to without proof of identity while the tab
    /// is open.
    unverified_logins: UnverifiedLogins,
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
            held: false,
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
            admits_server_copy: false,
            offered: None,
            asking: false,
            #[cfg(test)]
            spawned_with: None,
            needs_password: false,
            chosen_credential: false,
            fetching: None,
            source_blocked: false,
            clock: None,
            first_connect: FirstConnect::default(),
            last_attempt_error: None,
            error_source: None,
            failure: None,
            claim_on_connect: false,
            start_pending: false,
            split: MonitorSplit::default(),
            layout: None,
            split_shown: None,
            layout_note: None,
            identity_note: None,
            unverified_logins: UnverifiedLogins::default(),
            last_cursor: None,
            bar: TabBar::collapsed(&KeyCombo::ALL),
        };
        (tab, display)
    }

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

    /// Whether the framebuffer has the size the server announced at the connect: the session
    /// sizes the 1x1 placeholder only after it reports the connect.
    pub fn has_server_size(&self) -> bool {
        self.info
            .as_ref()
            .is_some_and(|info| self.desktop_size() == (info.width, info.height))
    }

    /// The server's last accepted screen layout.
    pub fn layout(&self) -> Option<&ScreenLayout> {
        self.layout.as_ref()
    }

    pub fn scale_mode(&self) -> ScaleMode {
        scale_mode(self.recipe.target.settings.scale)
    }

    /// Whether the bar shows its chords: the resolved unit of the tab's session.
    pub fn action_bar(&self) -> bool {
        self.recipe.target.action_bar
    }

    /// The display id [`TabMessage`]s are routed by.
    pub fn id(&self) -> u64 {
        self.display
    }

    /// Whether `generation` is the running connection's (older events are dropped).
    pub fn is_current(&self, generation: u64) -> bool {
        generation == self.generation
    }

    /// Tests: the connection `generation` negotiated `security`.
    #[cfg(test)]
    pub(crate) fn negotiated(
        &mut self,
        display: &mut RemoteDisplay,
        generation: u64,
        security: transitus_rfb::security::NegotiatedSecurity,
    ) {
        use transitus_rfb::session::SessionState;
        use transitus_rfb::version::ProtocolVersion;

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
            identity: None,
        };
        let _ = self.on_session_event(display, generation, SessionEvent::Connected(info));
    }

    #[allow(
        dead_code,
        reason = "query API for VNC multi-monitor and the automation API; the tests read it"
    )]
    pub fn state(&self) -> &TabState {
        &self.state
    }

    #[allow(
        dead_code,
        reason = "query API for VNC multi-monitor and the automation API; the tests read it"
    )]
    pub fn info(&self) -> Option<&SessionInfo> {
        self.info.as_ref()
    }

    /// The standing security warnings of the session: listed by the status bar pill for its
    /// whole life, with no way to dismiss them (`security.md` section 4).
    pub fn warnings(&self) -> Vec<&'static str> {
        let Some(info) = &self.info else {
            return Vec::new();
        };
        let classification = info.classification();
        let mut warnings = Vec::new();
        if classification.is_unencrypted() {
            warnings.push(strings::VNC_WARNING_UNENCRYPTED);
            // A recommendation, not a requirement: only when not tunnelled already.
            if self.recipe.target.chain.is_none() {
                warnings.push(strings::VNC_WARNING_TUNNEL_HINT);
            }
        }
        if classification.legacy_crypto {
            warnings.push(strings::VNC_WARNING_LEGACY_CRYPTO);
        }
        warnings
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
    /// connected, not view-only and not held by a script's run.
    pub fn can_send_keys(&self) -> bool {
        self.live.is_some() && self.state == TabState::Connected && !self.view_only && !self.held
    }

    /// Sends `combo` to the server, when the tab takes key chords.
    pub fn send_combo(&mut self, combo: KeyCombo) {
        if self.can_send_keys() {
            self.send_input(combo.events());
        }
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

    /// Carries the tab under `key` from now on, with `follow` to read its saved session by.
    /// The live connection is kept; a one-time connect is one no longer.
    pub fn rebind(&mut self, key: VncKey, follow: Option<Follow>) {
        let recipe = Arc::make_mut(&mut self.recipe);
        recipe.target.key = key;
        recipe.target.one_time = None;
        recipe.follow = follow;
    }

    /// The key the tab carries.
    pub fn key(&self) -> &VncKey {
        &self.recipe.target.key
    }

    /// Whether the tab is a one-time connect's, which keeps its target on a reconnect.
    pub fn is_one_time(&self) -> bool {
        self.recipe.target.one_time.is_some()
    }

    /// The session Save as new session prefills: a one-time connect's, else the one the quick
    /// key names; `None` for a saved session's tab.
    pub fn adhoc_session(&self) -> Option<transitus_core::model::Session> {
        self.recipe
            .target
            .one_time
            .as_ref()
            .and_then(crate::session::spec::OneTimeLogin::to_saved_session)
            .or_else(|| self.key().to_saved_session())
    }

    /// The saved session the tab's one-time connect started from.
    pub fn one_time_source(&self) -> Option<transitus_core::model::SessionId> {
        self.recipe.target.one_time.as_ref()?.source
    }

    /// Follows the action bar flag and the tab title a profile change gave the session; tells
    /// what changed. Nothing about the connection changes.
    pub fn set_look(&mut self, look: RemoteLook) -> LookChange {
        let target = &self.recipe.target;
        let change = LookChange {
            action_bar: target.action_bar != look.action_bar,
            title: target.tab_title != look.tab_title,
        };
        if change.action_bar || change.title {
            let target = &mut Arc::make_mut(&mut self.recipe).target;
            target.action_bar = look.action_bar;
            target.tab_title = look.tab_title;
        }
        change
    }

    /// What the tab shows as its title, with the user the session or its credential signs in
    /// with (`vault` reads the credential's).
    pub fn title_rule(&self, vault: Option<&Mutex<Vault>>) -> TitleRule {
        self.recipe.target.title_rule(vault)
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
        if self.state != TabState::Connected || self.asking {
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
            prompting: self.asking,
        })
    }

    fn sends_keys(&self) -> bool {
        self.can_send_keys()
    }

    fn set_held(&mut self, held: bool) {
        self.held = held;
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
/// (VNC trust bounds the wait and fails closed).
struct TabPrompter {
    hub: Hub,
    tab: TabId,
    generation: u64,
    unverified_logins: UnverifiedLogins,
}

/// The endpoints a tab's connections may send the password to without proof of the server's
/// identity, because the user answered "Send for this tab". Shared by every connection of the
/// tab and dropped with it.
#[derive(Clone, Default)]
struct UnverifiedLogins(Arc<Mutex<HashSet<(String, u16)>>>);

impl UnverifiedLogins {
    fn allows(&self, login: &UnverifiedLogin) -> bool {
        self.0
            .lock_recover()
            .contains(&(login.host.clone(), login.port))
    }

    fn allow(&self, login: &UnverifiedLogin) {
        self.0
            .lock_recover()
            .insert((login.host.clone(), login.port));
    }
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

    fn confirm_unverified_login<'a>(&'a self, login: &'a UnverifiedLogin) -> BoxFuture<'a, bool> {
        if self.unverified_logins.allows(login) {
            return Box::pin(async { true });
        }
        let (tx, rx) = oneshot::channel();
        let asked = self.hub.send(Message::UnverifiedLogin {
            tab: self.tab,
            generation: self.generation,
            login: Box::new(login.clone()),
            reply: Reply::new(tx),
        });
        Box::pin(async move {
            if !asked {
                return false;
            }
            match rx.await {
                Ok(LoginConsent::ForTab) => {
                    self.unverified_logins.allow(login);
                    true
                }
                Ok(LoginConsent::Once) => true,
                Ok(LoginConsent::Refuse) | Err(_) => false,
            }
        })
    }
}

mod connection;
mod monitors;
#[cfg(test)]
mod tests;
mod ui;
