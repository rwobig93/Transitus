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
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use iced::widget::{column, container, row, text};
use iced::{Alignment, Element, Length, Task};
use tokio::sync::oneshot;
use transitus_core::model::VncScaleMode;
use transitus_display::{
    ClipboardBridge, ClipboardContent, ClipboardError, CursorImage, Framebuffer, ScaleMode,
    SharedFramebuffer,
};
use transitus_rfb::multimonitor::{
    LayoutError, LayoutReason, LayoutStatus, ScreenLayout, SetDesktopSize,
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
    /// The local text last offered to the server, so a refocus does not resend it.
    offered: Option<String>,
    /// A question of `super::prompt` waits on the tab (set by `VncSessions`).
    asking: bool,
    /// The password the latest connect was given by the password dialog.
    #[cfg(test)]
    spawned_with: Option<Vec<u8>>,
    /// The connection ended because the server needs a password nobody gave.
    needs_password: bool,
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
            offered: None,
            asking: false,
            #[cfg(test)]
            spawned_with: None,
            needs_password: false,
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

    // ---- Multi-monitor (driven by `VncSessions`) ----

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

    /// The pointer shape the server last sent.
    pub fn last_cursor(&self) -> Option<&CursorImage> {
        self.last_cursor.as_ref()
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
        self.connect_with(None);
    }

    /// Connects with `typed`, a password from the password dialog that replaces the stored
    /// one for this connection only. Without one the stored password is read first; a linked
    /// credential's is fetched off the UI thread and the connection starts when
    /// [`Message::StoredRead`] brings it ([`Self::stored_read`]).
    fn connect_with(&mut self, typed: Option<&[u8]>) {
        let Some(tab) = self.tab else {
            return;
        };
        #[cfg(test)]
        {
            self.spawned_with = typed.map(<[u8]>::to_vec);
        }
        self.start_pending = false;
        self.live = None;
        self.needs_password = false;
        self.fetching = None;
        self.source_blocked = false;
        self.generation += 1;
        if tokio::runtime::Handle::try_current().is_err() {
            self.close(Some(RfbFailure::message(
                FailureKind::Transport,
                strings::VNC_NO_RUNTIME,
            )));
            return;
        }
        if let Some(typed) = typed {
            self.spawn_connection(Password::Typed(typed));
            return;
        }
        match self.recipe.stored_read() {
            StoredRead::Now(stored) => self.connect_stored(&stored),
            StoredRead::Fetch(read) => {
                let cancelled = Arc::new(AtomicBool::new(false));
                self.fetching = Some(Arc::clone(&cancelled));
                let hub = self.hub.clone();
                let generation = self.generation;
                tokio::spawn(async move {
                    let stored = read.await;
                    hub.send(Message::StoredRead {
                        tab,
                        generation,
                        stored: Arc::new(stored),
                    })
                });
                self.state = TabState::Connecting;
                self.failure = None;
                let timeout = self.recipe.target.connect.per_attempt();
                self.clock = Some(ConnectClock::start(Instant::now(), Some(timeout)));
            }
        }
    }

    /// The stored password of connection `generation` was fetched from its source: the
    /// connection starts with it, unless the user disconnected meanwhile.
    pub fn stored_read(&mut self, generation: u64, stored: &Stored) {
        if !self.is_current(generation) {
            return;
        }
        let Some(cancelled) = self.fetching.take() else {
            return;
        };
        if cancelled.load(Ordering::SeqCst) {
            self.close(None);
            return;
        }
        self.connect_stored(stored);
    }

    fn connect_stored(&mut self, stored: &Stored) {
        self.source_blocked = stored.blocked;
        let password = stored.password.as_deref().map(Vec::as_slice);
        self.spawn_connection(Password::Stored(password));
    }

    /// Starts the connection of the current generation, signing in with `password`.
    fn spawn_connection(&mut self, password: Password<'_>) {
        let Some(tab) = self.tab else {
            return;
        };
        let generation = self.generation;
        let prompter = Arc::new(TabPrompter {
            hub: self.hub.clone(),
            tab,
            generation,
            unverified_logins: self.unverified_logins.clone(),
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
        match self.recipe.spawn(
            self.framebuffer.clone(),
            self.split.clone(),
            password,
            tab,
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
                let timeout = self.recipe.target.connect.per_attempt();
                self.clock = Some(ConnectClock::start(Instant::now(), Some(timeout)));
            }
            Err(error) => self.close(Some(RfbFailure::message(FailureKind::Transport, error))),
        }
    }

    /// The connection ended, for good (`error` is why, `None` when the user closed it).
    fn close(&mut self, error: Option<RfbFailure>) {
        let was_connected = matches!(
            self.state,
            TabState::Connected | TabState::Reconnecting { .. }
        );
        let attempts = self.first_connect.gave_up();
        let sentence = self.cause_sentence();
        self.failure = error
            .as_ref()
            .map(|error| failure_report(error, was_connected, attempts, sentence.as_deref()));
        self.error_source = None;
        self.clock = None;
        self.last_attempt_error = None;
        self.state = TabState::Closed { error };
    }

    /// The cause the closing error's I/O kind names, in plain words. It names the endpoint that
    /// failed: the jump host the error names, else the server's machine and port unless a jump
    /// host may be the one that failed.
    fn cause_sentence(&self) -> Option<String> {
        let (io, at) = self.error_source.as_ref()?;
        let cause = FailureCause::of_io(*io)?;
        let target = &self.recipe.target;
        let endpoint = at.as_deref().and_then(Endpoint::parse).or_else(|| {
            target.chain.is_none().then(|| Endpoint {
                host: target.host.clone(),
                port: target.port,
            })
        });
        Some(cause.sentence_at(endpoint.as_ref()))
    }

    /// A first-connect attempt starts: its clock counts from now against the limit of one
    /// attempt.
    fn attempt_started(&mut self, attempt: u32, of: u32) {
        let per_attempt = self.recipe.target.connect.per_attempt();
        let attempt = self.first_connect.begin(attempt, of, per_attempt);
        let stage = ConnectStage::Attempt {
            attempt: attempt.attempt,
            of: attempt.of,
        };
        self.clock = Some(ConnectClock::start(Instant::now(), Some(per_attempt)).at(stage));
        self.sync_clock();
    }

    /// Pauses the connect clock while a question waits on the tab.
    fn sync_clock(&mut self) {
        let paused = self.asking;
        if let Some(clock) = &mut self.clock {
            clock.set_paused(paused, Instant::now());
        }
    }

    /// Whether a question waits on the tab; `VncSessions` keeps it in step with its dialogs.
    pub fn set_asking(&mut self, asking: bool) {
        self.asking = asking;
        self.sync_clock();
    }

    /// Whether a question of connection `generation` still applies: an identity question
    /// while that connection runs, a password question while it stays ended.
    pub fn still_asks(&self, generation: u64, asked: Asked) -> bool {
        self.is_current(generation)
            && match asked {
                Asked::Identity | Asked::Login => self.live.is_some(),
                Asked::Password => self.can_reconnect(),
            }
    }

    /// What the server showed for the pinned identity when `previous` says `identity` changed
    /// from it and the pin kept it (asked before the question is answered, the pin is still the
    /// old one).
    pub fn previous_display(
        &self,
        identity: &PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> Option<String> {
        previous.and_then(|_| {
            let pins = &self.recipe.pins;
            pins.pinned_display(&identity.host, identity.port, identity.kind)
        })
    }

    /// Admin policy: a changed server identity cannot be accepted.
    pub fn forbids_changed_update(&self) -> bool {
        self.recipe.forbid_changed_identity_update
    }

    /// Ends the connection and keeps the tab, as the tab menu and Ctrl+Shift+D do. A connect
    /// still fetching its stored password ends when the fetch returns.
    pub fn disconnect(&self) {
        if let Some(cancelled) = &self.fetching {
            cancelled.store(true, Ordering::SeqCst);
        }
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

    /// Starts a new connection, as the bar's Reconnect does. A password typed into the password
    /// dialog before is not used again: the server asks for it again.
    pub fn reconnect(&mut self) {
        self.identity_note = None;
        self.connect();
    }

    /// Connects again with `password`, typed into the password dialog. It serves this
    /// connection (and its own automatic reconnects) only and is wiped when the call returns.
    pub fn use_password(&mut self, password: Zeroizing<Vec<u8>>) {
        self.claim_on_connect = true;
        self.identity_note = None;
        self.connect_with(Some(&password));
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

    /// Carries the tab under `key` from now on, with `follow` to read its saved session by.
    /// The live connection is kept.
    pub fn rebind(&mut self, key: VncKey, follow: Option<Follow>) {
        let recipe = Arc::make_mut(&mut self.recipe);
        recipe.target.key = key;
        recipe.follow = follow;
    }

    /// The key the tab carries.
    pub fn key(&self) -> &VncKey {
        &self.recipe.target.key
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
            SessionEvent::Link(LinkState::Connecting {
                attempt,
                of,
                last_error,
            }) => {
                self.state = TabState::Connecting;
                self.last_attempt_error = last_error.map(|error| {
                    strings::connect_attempt_failed(attempt.saturating_sub(1), of, &error.summary)
                });
                self.attempt_started(attempt, of);
            }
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
            SessionEvent::ErrorSource { io, at } => self.error_source = Some((io, at)),
            SessionEvent::Link(LinkState::Closed { error }) => {
                self.needs_password = error
                    .as_ref()
                    .is_some_and(|error| error.kind == FailureKind::CredentialsRequired);
                self.close(error);
                self.live = None;
                self.claim_on_connect = false;
            }
            SessionEvent::Connected(info) => {
                self.info = Some(info);
                self.first_connect.connected();
                self.state = TabState::Connected;
                self.clock = None;
                self.last_attempt_error = None;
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
            Action::Reconnect => {
                if let Some(tab) = self.tab {
                    self.hub.send(Message::Reconnect { tab });
                }
            }
            Action::Disconnect => {
                if !self.held {
                    self.disconnect();
                }
            }
            Action::ViewOnly(view_only) => {
                self.view_only = view_only;
                if let Some(handle) = self.handle() {
                    handle.set_view_only(view_only);
                }
            }
            Action::ForgetIdentity => self.forget_identity(),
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
            // for "Fit remote to monitors"); the scale mode fits the image and the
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

    /// The tab body around `display`: the bar, then the display, the failure or the state,
    /// whichever the connection calls for. Questions are dialogs over the window, not bodies.
    pub fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, workspace::Message> {
        let id = self.id();
        let wrap =
            move |message: TabMessage| workspace::Message::Chrome(ChromeMessage::new(id, message));
        let body: Element<'_, workspace::Message> =
            if let Some((source, windows)) = self.split_shown {
                // The screens are in their own windows; drawing the desktop here as well
                // would only upload it twice.
                let server = source == SplitSource::ServerReported;
                container(
                    text(strings::vnc_split_summary(windows, server))
                        .style(crate::theme::secondary_text),
                )
                .center(Length::Fill)
                .into()
            } else if self.shows_display() {
                let chords = self.action_bar() && self.can_send_keys();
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
            } else if let Some(clock) = &self.clock {
                let heading = match self.state {
                    TabState::Reconnecting { .. } => strings::CONNECT_RECONNECTING,
                    _ => strings::CONNECT_CONNECTING,
                };
                let mut card = ConnectingView::new(heading, Some(clock), Instant::now())
                    .line(self.recipe.target.route())
                    .controls(cancel_button(wrap(self.message(Action::Disconnect))));
                if let Some(error) = &self.last_attempt_error {
                    card = card.line(error.clone());
                }
                card.view()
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

    /// Whether the body is the remote display: connected (or reconnecting) with the screens not
    /// in their own windows.
    fn shows_display(&self) -> bool {
        self.split_shown.is_none()
            && self.info.is_some()
            && matches!(
                self.state,
                TabState::Connected | TabState::Reconnecting { .. }
            )
    }

    /// The keyboard cue of the bar: whether `display` holds the keyboard, shown while
    /// the display is. `None` when the body is something else, where "click the display" would
    /// mislead.
    fn keyboard_cue(&self, display: &RemoteDisplay) -> Option<bool> {
        self.shows_display().then(|| display.has_keyboard())
    }

    /// The multi-monitor buttons of the bar: split when connected, span and fit (when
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

    /// Where the tab stands as the password dialog says it, with the policy's word when the
    /// stored credential's source is blocked.
    pub fn password_summary(&self) -> String {
        let summary = self.summary();
        if self.source_blocked {
            format!("{summary}; {}", strings::CREDENTIAL_SOURCE_BLOCKED)
        } else {
            summary
        }
    }

    /// Whether the ended connection calls for the password dialog: no password is stored, and
    /// the server needs one or refused the one typed in.
    pub fn wants_password(&self) -> bool {
        matches!(self.state, TabState::Closed { .. })
            && !self.recipe.has_stored_password()
            && (self.needs_password
                || self
                    .failure
                    .as_ref()
                    .is_some_and(|report| report.reason == FailureReason::SignInFailed))
    }

    /// Whether a question waits on the tab.
    #[cfg(test)]
    pub fn is_asking(&self) -> bool {
        self.asking
    }

    /// What the failure panel reports once no question waits on the tab: the connection ended
    /// with an error (a cancelled password question leaves it, with Retry).
    fn failure_shown(&self) -> Option<&FailureReport> {
        self.failure.as_ref().filter(|_| !self.asking)
    }

    fn state_label(&self) -> String {
        match &self.state {
            TabState::Idle | TabState::Connecting => strings::VNC_STATE_CONNECTING.to_owned(),
            TabState::Connected => strings::VNC_STATE_CONNECTED.to_owned(),
            TabState::Reconnecting {
                attempt,
                max_attempts,
                reason,
            } => strings::vnc_state_reconnecting(*attempt, *max_attempts, &reason.summary),
            TabState::Closed { .. } if self.needs_password => {
                strings::VNC_NEEDS_PASSWORD.to_owned()
            }
            TabState::Closed { error: None } => strings::VNC_STATE_DISCONNECTED.to_owned(),
            TabState::Closed { error: Some(error) } => strings::vnc_state_failed(&error.summary),
        }
    }

    /// What the tab says about itself in the details window: the summary, the connection,
    /// security and desktop facts, and the standing warnings.
    pub fn details(&self) -> SessionDetails {
        let info = self.info.as_ref();
        let target = &self.recipe.target;
        SessionDetails::new(self.summary())
            .section(
                strings::SESSION_DETAILS_CONNECTION,
                [
                    (
                        strings::SESSION_DETAIL_PROTOCOL,
                        Some(strings::VNC_PROTOCOL_LABEL.to_owned()),
                    ),
                    (strings::SESSION_DETAIL_ENDPOINT, Some(target.address())),
                    (strings::SESSION_DETAIL_ROUTE, target.jump_route()),
                    (strings::SESSION_DETAIL_STATE, Some(self.state_label())),
                ],
            )
            .section(
                strings::SESSION_DETAILS_SECURITY,
                [
                    (
                        strings::SESSION_DETAIL_SECURITY_TYPE,
                        info.map(|info| strings::vnc_negotiated(info.security)),
                    ),
                    (
                        strings::SESSION_DETAIL_PROTECTION,
                        info.map(|info| strings::vnc_protection(info.classification())),
                    ),
                    (
                        strings::SESSION_DETAIL_IDENTITY_KIND,
                        info.and_then(|info| info.identity.as_ref())
                            .map(|identity| {
                                strings::vnc_identity_kind_label(identity.kind).to_owned()
                            }),
                    ),
                    (
                        strings::SESSION_DETAIL_IDENTITY_FINGERPRINT,
                        info.and_then(|info| info.identity.as_ref())
                            .map(|identity| clean_remote_text(&identity.fingerprint, MAX_NAME)),
                    ),
                ],
            )
            .section(
                strings::SESSION_DETAILS_SESSION,
                [
                    (
                        strings::SESSION_DETAIL_DESKTOP_SIZE,
                        info.map(|info| {
                            strings::session_detail_size(info.width.into(), info.height.into())
                        }),
                    ),
                    (
                        strings::SESSION_DETAIL_DESKTOP_NAME,
                        info.map(|info| clean_remote_text(&info.name, MAX_NAME))
                            .filter(|name| !name.is_empty()),
                    ),
                ],
            )
            .warnings(self.warnings().into_iter().map(str::to_owned))
    }

    /// The bar's line: the connection state, the server and what was negotiated.
    pub fn summary(&self) -> String {
        let state = self.state_label();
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
        let mode = if self.view_only {
            strings::VNC_INTERACTIVE
        } else {
            strings::VNC_VIEW_ONLY
        };
        let toggle = ButtonKind::Secondary
            .compact(mode)
            .on_press(self.message(Action::ViewOnly(!self.view_only)));
        let forget = ButtonKind::Secondary
            .compact(strings::VNC_FORGET_IDENTITY)
            .on_press(self.message(Action::ForgetIdentity));
        let mut summary = row![].spacing(8).align_y(Alignment::Center);
        if let Some(captured) = keyboard {
            summary = summary.push(cue::view(captured));
        }
        summary = summary.push(ClippedLine::new(self.summary(), 13).view());
        for (label, request) in self.monitor_buttons() {
            summary = summary.push(
                ButtonKind::Secondary
                    .compact(label)
                    .on_press(self.message(Action::Monitors(request))),
            );
        }
        let summary = summary.push(forget).push(toggle);
        let mut lines = column![summary].spacing(2);
        if let Some(note) = &self.identity_note {
            lines = lines.push(ClippedLine::new(note.as_str(), 13).view());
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
        self.lock().contains(&(login.host.clone(), login.port))
    }

    fn allow(&self, login: &UnverifiedLogin) {
        self.lock().insert((login.host.clone(), login.port));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<(String, u16)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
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

#[cfg(test)]
mod tests {
    use transitus_core::model::VncDisplaySettings;
    use transitus_rfb::RfbError;
    use transitus_rfb::security::{
        MemoryPinStore, NegotiatedSecurity, PinStore, TightAuth, VencryptSubtype,
    };
    use transitus_rfb::session::{ReconnectPolicy, SessionState};
    use transitus_rfb::version::ProtocolVersion;

    use transitus_core::model::CredentialRef;

    use super::*;
    use crate::session_lock::link_fixture::LinkedVault;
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
                action_bar: true,
                connect: transitus_core::model::ConnectAttemptsSettings::VNC,
                inherited_login: None,
            },
            vault: None,
            sources: crate::session_lock::ExternalSources::default(),
            pins: Arc::new(MemoryPinStore::new()),
            forbid_changed_identity_update,
            chains: None,
            policy: ReconnectPolicy::default(),
            follow: None,
        };
        (VncTab::new(Arc::new(recipe), Hub(tx)).0, rx)
    }

    fn connected(tab: &mut VncTab, security: NegotiatedSecurity) {
        tab.negotiated(&mut RemoteDisplay::blank(), 0, security);
    }

    /// A tab whose target signs in with `credential` of `linked`'s vault, to a closed port.
    fn tab_reading(
        linked: &LinkedVault,
        credential: CredentialRef,
    ) -> (VncTab, tokio::sync::mpsc::UnboundedReceiver<Message>) {
        let (tab, rx) = tab();
        let mut recipe = (*tab.recipe).clone();
        recipe.target.host = "127.0.0.1".into();
        recipe.target.port = 1;
        recipe.target.credential = Some(credential);
        recipe.vault = Some(Arc::clone(&linked.vault));
        recipe.sources = linked.sources.clone();
        let (tx, rx2) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        (VncTab::new(Arc::new(recipe), Hub(tx)).0, rx2)
    }

    #[tokio::test]
    async fn a_linked_password_is_read_off_the_ui_thread_before_the_connection_starts() {
        let linked = LinkedVault::new(None, "from the source");
        let elsewhere = linked.fetches_elsewhere();
        let (mut tab, mut hub) = tab_reading(&linked, linked.link);

        tab.start(TabId::test(1));

        assert_eq!(
            linked.fake.fetches(),
            0,
            "start returned before the source was read"
        );
        assert_eq!(tab.state, TabState::Connecting);
        assert!(tab.live.is_none(), "no connection before the password");
        let Some(Message::StoredRead {
            generation, stored, ..
        }) = hub.recv().await
        else {
            panic!("the fetched password comes back");
        };
        assert_eq!(linked.fake.fetches(), 1);
        assert!(
            elsewhere.load(Ordering::SeqCst),
            "fetched off the calling thread"
        );
        assert_eq!(
            stored.password.as_deref().map(Vec::as_slice),
            Some(b"from the source".as_slice())
        );
        tab.stored_read(generation, &stored);
        assert!(tab.live.is_some(), "the connection started with it");
    }

    #[tokio::test]
    async fn a_disconnect_while_the_password_is_read_ends_the_connect() {
        let linked = LinkedVault::new(None, "from the source");
        let (mut tab, mut hub) = tab_reading(&linked, linked.link);

        tab.start(TabId::test(1));
        tab.disconnect();
        let Some(Message::StoredRead {
            generation, stored, ..
        }) = hub.recv().await
        else {
            panic!("the fetched password comes back");
        };
        tab.stored_read(generation, &stored);

        assert!(tab.live.is_none(), "no connection after the disconnect");
        assert!(matches!(tab.state, TabState::Closed { error: None }));
    }

    #[tokio::test]
    async fn cancel_on_the_connecting_card_ends_the_connect_unless_a_run_holds_the_tab() {
        let linked = LinkedVault::new(None, "from the source");
        let (mut tab, mut hub) = tab_reading(&linked, linked.link);
        tab.start(TabId::test(1));
        assert_eq!(tab.state, TabState::Connecting);

        tab.held = true;
        let _ = tab.update(tab.message(Action::Disconnect));
        assert!(!tab.fetching.as_ref().unwrap().load(Ordering::SeqCst));

        tab.held = false;
        let _ = tab.update(tab.message(Action::Disconnect));
        let Some(Message::StoredRead {
            generation, stored, ..
        }) = hub.recv().await
        else {
            panic!("the fetched password comes back");
        };
        tab.stored_read(generation, &stored);
        assert!(tab.live.is_none(), "no connection after the cancel");
        assert!(matches!(tab.state, TabState::Closed { error: None }));
    }

    #[tokio::test]
    async fn a_link_to_a_blocked_source_connects_without_it_and_names_the_policy() {
        let linked = LinkedVault::new(None, "from the source");
        let blocked = linked.blocked_link();
        let (mut tab, _hub) = tab_reading(&linked, blocked);

        tab.start(TabId::test(1));

        assert!(tab.live.is_some(), "nothing to read off the UI thread");
        assert!(
            tab.password_summary()
                .ends_with(strings::CREDENTIAL_SOURCE_BLOCKED),
            "{}",
            tab.password_summary()
        );
        assert_eq!(linked.fake.fetches(), 0);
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
            error: Some(RfbFailure::message(FailureKind::Transport, "reset")),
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
        let stale = SessionEvent::Link(LinkState::Connecting {
            attempt: 1,
            of: 1,
            last_error: None,
        });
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

    #[test]
    fn the_bar_draws_no_warning_line_but_keeps_the_identity_and_layout_notes() {
        use crate::credential_origin::probe::texts;

        let (mut tab, _hub) = tab();
        connected(&mut tab, NegotiatedSecurity::VncAuth);
        let warnings = tab.warnings();
        assert_eq!(warnings.len(), 3, "the pill still gets every warning");
        tab.identity_note = Some("The server identity changed".to_owned());
        tab.layout_note = Some("The server refused the layout".to_owned());

        let shown = texts(tab.bar(None));

        for warning in warnings {
            assert!(
                !shown.iter().any(|text| text == warning),
                "{warning}: {shown:?}"
            );
        }
        assert!(
            shown.contains(&"The server identity changed".to_owned()),
            "{shown:?}"
        );
        assert!(
            shown.contains(&"The server refused the layout".to_owned()),
            "{shown:?}"
        );
    }

    fn closed_with(error: &str) -> SessionEvent {
        closed_by(RfbFailure::message(FailureKind::Transport, error))
    }

    /// The connection closes on `error`, before it ever came up.
    fn closed_on(error: &RfbError) -> SessionEvent {
        closed_by(RfbFailure::of(error, false))
    }

    fn closed_by(failure: RfbFailure) -> SessionEvent {
        SessionEvent::Link(LinkState::Closed {
            error: Some(failure),
        })
    }

    fn connecting(attempt: u32, of: u32) -> SessionEvent {
        SessionEvent::Link(LinkState::Connecting {
            attempt,
            of,
            last_error: (attempt > 1).then(|| {
                RfbFailure::of(
                    &RfbError::Io(std::io::ErrorKind::ConnectionRefused.into()),
                    false,
                )
            }),
        })
    }

    /// A tab showing its connect, each attempt limited to 20 seconds.
    fn attempting() -> (VncTab, RemoteDisplay) {
        let (mut tab, _hub) = tab();
        Arc::make_mut(&mut tab.recipe).target.connect =
            transitus_core::model::ConnectAttemptsSettings {
                timeout_secs: 20,
                attempts: 3,
            };
        tab.tab = Some(TabId::test(1));
        (tab, RemoteDisplay::blank())
    }

    fn clock_label(tab: &VncTab, display: &RemoteDisplay) -> String {
        use crate::widgets::connecting::probe as connecting;

        let shown = connecting::connecting(tab.view(display));
        assert_eq!(shown.len(), 1);
        shown[0].elapsed.clone().expect("a clock")
    }

    #[test]
    fn each_attempt_shows_its_number_against_the_limit_of_one_attempt() {
        let (mut tab, mut display) = attempting();

        for number in 1..=3 {
            let _ = tab.on_session_event(&mut display, 0, connecting(number, 3));
            let label = clock_label(&tab, &display);
            assert!(
                label.starts_with(&format!("Attempt {number} of 3 - "))
                    && label.ends_with(" / 20s"),
                "{label}"
            );
            assert_eq!(tab.state, TabState::Connecting);
        }
    }

    #[test]
    fn a_single_attempt_shows_the_time_without_attempt_words() {
        let (mut tab, mut display) = attempting();

        let _ = tab.on_session_event(&mut display, 0, connecting(1, 1));

        let label = clock_label(&tab, &display);
        assert!(!label.contains("Attempt"), "{label}");
        assert!(label.ends_with(" / 20s"), "{label}");
    }

    #[test]
    fn the_status_bar_says_the_summary_of_a_lost_link_and_not_the_raw_error() {
        let (mut tab, mut display) = attempting();
        let raw = RfbError::Io(std::io::Error::other("[io @ x.rs:1] os error 10054"));
        let reconnecting = SessionEvent::Link(LinkState::Reconnecting {
            attempt: 1,
            max_attempts: 3,
            delay: std::time::Duration::from_secs(1),
            reason: RfbFailure::of(&raw, true),
        });
        let _ = tab.on_session_event(&mut display, 0, reconnecting);
        let summary = tab.summary();
        assert!(
            summary.contains("Connection lost; reconnect 1 of 3"),
            "{summary}"
        );
        assert!(!summary.contains("os error"), "{summary}");
    }

    #[test]
    fn the_details_hold_the_security_the_identity_and_the_desktop_once_negotiated() {
        use transitus_rfb::security::{
            IdentityKind, NegotiatedSecurity, ServerIdentity, VencryptSubtype,
        };

        let (mut tab, mut display) = attempting();
        let before = tab.details();
        assert_eq!(before.lines_of(strings::SESSION_DETAILS_SECURITY), None);
        assert_eq!(before.lines_of(strings::SESSION_DETAILS_SESSION), None);

        tab.negotiated(
            &mut display,
            0,
            NegotiatedSecurity::VeNCrypt(VencryptSubtype::X509None),
        );
        tab.info.as_mut().expect("info").identity = Some(ServerIdentity {
            kind: IdentityKind::TlsCertificate,
            fingerprint: "AB:CD".into(),
        });
        let details = tab.details();
        let row = strings::session_detail_row;
        assert_eq!(
            details.lines_of(strings::SESSION_DETAILS_SECURITY),
            Some(
                [
                    row(
                        strings::SESSION_DETAIL_SECURITY_TYPE,
                        &strings::vnc_negotiated(NegotiatedSecurity::VeNCrypt(
                            VencryptSubtype::X509None
                        ))
                    ),
                    row(strings::SESSION_DETAIL_PROTECTION, "Encrypted"),
                    row(strings::SESSION_DETAIL_IDENTITY_KIND, "TLS certificate"),
                    row(strings::SESSION_DETAIL_IDENTITY_FINGERPRINT, "AB:CD"),
                ]
                .as_slice()
            )
        );
        assert_eq!(
            details.lines_of(strings::SESSION_DETAILS_SESSION),
            Some(
                [
                    row(strings::SESSION_DETAIL_DESKTOP_SIZE, "8x8"),
                    row(strings::SESSION_DETAIL_DESKTOP_NAME, "desk"),
                ]
                .as_slice()
            )
        );
    }

    #[test]
    fn a_later_attempt_says_why_the_one_before_failed_until_the_connection_comes_up() {
        let (mut tab, mut display) = attempting();

        let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
        assert_eq!(tab.last_attempt_error, None);
        let _ = tab.on_session_event(&mut display, 0, connecting(2, 3));
        assert_eq!(
            tab.last_attempt_error.as_deref(),
            Some("Attempt 1 of 3 failed: Could not connect"),
            "the summary, not the raw error"
        );
        let _ = tab.on_session_event(&mut display, 0, closed_with("refused"));
        assert_eq!(tab.last_attempt_error, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_that_gave_up_after_several_attempts_leads_with_them_and_keeps_the_whole_error()
     {
        use crate::widgets::failure_panel::probe as failures;

        let (mut tab, mut display) = attempting();
        for number in 1..=3 {
            let _ = tab.on_session_event(&mut display, 0, connecting(number, 3));
            tokio::time::advance(std::time::Duration::from_secs(22)).await;
        }
        assert!(
            failures::reports(tab.view(&display)).is_empty(),
            "the attempts in between are not failures"
        );

        let timed_out = RfbError::TimedOut(std::time::Duration::from_secs(20));
        let _ = tab.on_session_event(&mut display, 0, closed_on(&timed_out));
        let timed_out = timed_out.to_string();

        let reports = failures::reports(tab.view(&display));
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].reason, FailureReason::TimedOut);
        assert!(
            reports[0]
                .short
                .starts_with("Could not connect after 3 attempts (20s each, "),
            "{}",
            reports[0].short
        );
        assert_eq!(reports[0].detail, timed_out);
    }

    #[test]
    fn a_connect_made_once_reports_only_its_error() {
        use crate::widgets::failure_panel::probe as failures;

        let (mut tab, mut display) = attempting();
        let _ = tab.on_session_event(&mut display, 0, connecting(1, 1));
        let refused = RfbError::Io(std::io::Error::other("[io @ x.rs:1] os error 111"));
        let _ = tab.on_session_event(&mut display, 0, closed_on(&refused));

        let reports = failures::reports(tab.view(&display));
        assert_eq!(reports[0].short, "Could not connect");
        assert_eq!(reports[0].detail, refused.to_string());
    }

    #[test]
    fn a_refused_connect_says_which_port_nothing_answered_on() {
        use crate::widgets::failure_panel::probe as failures;

        let (mut tab, mut display) = attempting();
        let target = &mut Arc::make_mut(&mut tab.recipe).target;
        target.host = "vnc.lan".to_owned();
        target.port = 5901;
        let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
        let _ = tab.on_session_event(
            &mut display,
            0,
            SessionEvent::ErrorSource {
                io: std::io::ErrorKind::ConnectionRefused,
                at: None,
            },
        );
        let _ = tab.on_session_event(
            &mut display,
            0,
            closed_with("rfb transport I/O error: timed out after 20 s"),
        );

        let reports = failures::reports(tab.view(&display));
        assert!(
            reports[0].short.contains("port 5901 of vnc.lan")
                && reports[0].short.contains("refused"),
            "the kind decides, not the words: {}",
            reports[0].short
        );
        assert_eq!(
            reports[0].detail,
            "rfb transport I/O error: timed out after 20 s"
        );
    }

    /// The failure panel text of a tab behind a jump chain whose connect ended with `source`.
    fn refused_through_a_jump_host(at: Option<&str>) -> String {
        use crate::widgets::failure_panel::probe as failures;

        let (mut tab, mut display) = attempting();
        let target = &mut Arc::make_mut(&mut tab.recipe).target;
        target.host = "vnc.lan".to_owned();
        target.port = 5901;
        target.chain =
            Some(transitus_ssh::jump::ProxyChain::direct("vnc.lan", 5901).expect("chain"));
        let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
        let _ = tab.on_session_event(
            &mut display,
            0,
            SessionEvent::ErrorSource {
                io: std::io::ErrorKind::ConnectionRefused,
                at: at.map(str::to_owned),
            },
        );
        let _ = tab.on_session_event(&mut display, 0, closed_with("connect failed: refused"));
        failures::reports(tab.view(&display))[0].short.clone()
    }

    #[test]
    fn a_refusing_jump_host_is_named_in_the_failure_panel() {
        let short = refused_through_a_jump_host(Some("jump.lan:2222"));
        assert!(
            short.contains("port 2222 of jump.lan") && short.contains("refused"),
            "{short}"
        );
        assert!(
            !short.contains("vnc.lan"),
            "the destination did not refuse: {short}"
        );
    }

    #[test]
    fn an_unnamed_hop_failure_does_not_blame_the_destination() {
        let short = refused_through_a_jump_host(None);
        assert!(!short.contains("vnc.lan"), "{short}");
    }

    #[test]
    fn a_connection_that_was_lost_after_coming_up_does_not_report_the_first_connect() {
        use crate::widgets::failure_panel::probe as failures;

        let (mut tab, mut display) = attempting();
        let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
        let _ = tab.on_session_event(&mut display, 0, connecting(2, 3));
        connected(&mut tab, NegotiatedSecurity::VncAuth);
        let reset = RfbError::Io(std::io::Error::other("[io @ x.rs:1] os error 104"));
        let lost = SessionEvent::Link(LinkState::Closed {
            error: Some(RfbFailure::of(&reset, true)),
        });
        let _ = tab.on_session_event(&mut display, 0, lost);

        let reports = failures::reports(tab.view(&display));
        assert_eq!(reports[0].reason, FailureReason::ConnectionLost);
        assert_eq!(reports[0].short, "Connection lost");
        assert_eq!(reports[0].detail, reset.to_string());
    }

    #[test]
    fn a_refusal_after_retried_attempts_is_a_refusal_not_a_failed_connect() {
        use crate::widgets::failure_panel::probe as failures;

        let (mut tab, mut display) = attempting();
        let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
        let _ = tab.on_session_event(&mut display, 0, connecting(2, 3));
        let _ = tab.on_session_event(
            &mut display,
            0,
            closed_on(&RfbError::Authentication("wrong password".into())),
        );

        let reports = failures::reports(tab.view(&display));
        assert_eq!(reports[0].reason, FailureReason::SignInFailed);
        assert!(
            !reports[0].short.contains("attempts"),
            "{}",
            reports[0].short
        );
    }

    #[test]
    fn a_server_that_needs_a_password_wants_it_and_the_typed_one_connects_and_claims_the_keyboard()
    {
        let (mut tab, _hub) = tab();
        let mut display = RemoteDisplay::blank();
        // No runtime: the first connection fails at once, as a number-1 connection.
        tab.start(TabId::test(1));
        assert_eq!(tab.generation, 1);

        let none = tab.on_session_event(&mut display, 1, closed_on(&RfbError::CredentialsRequired));
        assert_eq!(none.units(), 0, "the tab itself asks nothing");
        assert!(tab.wants_password(), "the dialog asks for it");
        assert!(tab.summary().contains(strings::VNC_NEEDS_PASSWORD));
        assert!(!tab.summary().contains("Failed"), "{}", tab.summary());

        // Any other end of the connection is a failure that names its reason.
        let _ = tab.on_session_event(&mut display, 1, closed_with("reset"));
        assert!(!tab.wants_password());
        assert!(tab.summary().contains("Failed: reset"), "{}", tab.summary());
        let _ = tab.on_session_event(
            &mut display,
            1,
            closed_on(&RfbError::Protocol("[io @ x.rs:1] os error 5".into())),
        );
        assert!(
            tab.summary()
                .contains("Failed: Server sent something unexpected"),
            "{}",
            tab.summary()
        );
        assert!(!tab.summary().contains("os error"), "{}", tab.summary());
        // A refused password is asked for again (no stored one to fall back on).
        let refused = RfbError::Authentication("bad password".into());
        let _ = tab.on_session_event(&mut display, 1, closed_on(&refused));
        assert!(tab.wants_password());

        tab.use_password(Zeroizing::new(b"hunter2".to_vec()));
        assert_eq!(tab.generation, 2);
        assert_eq!(tab.spawned_with.as_deref(), Some(&b"hunter2"[..]));
        let stale = SessionEvent::Link(LinkState::Connecting {
            attempt: 1,
            of: 1,
            last_error: None,
        });
        let _ = tab.on_session_event(&mut display, 1, stale);
        assert!(!tab.is_current(1));
        tab.reconnect();
        assert_eq!(tab.generation, 3);
        assert_eq!(
            tab.spawned_with, None,
            "a later reconnect does not reuse the typed password"
        );
        assert!(
            tab.take_keyboard_claim(),
            "the password dialog connected it"
        );
        let _ = tab.on_session_event(&mut display, 3, closed_on(&RfbError::CredentialsRequired));
        assert!(tab.wants_password(), "the dialog asks for it again");

        tab.use_password(Zeroizing::new(b"pw".to_vec()));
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
            identity: None,
        };
        let generation = tab.generation;
        let _ = tab.on_session_event(&mut display, generation, SessionEvent::Connected(info));
        assert_eq!(tab.state, TabState::Connected);
        assert!(!tab.wants_password());
        assert!(!tab.summary().contains("Failed"), "{}", tab.summary());
        assert_eq!(tab.refusal(), None);
        assert!(tab.take_keyboard_claim(), "typed into the password dialog");
        assert!(!tab.take_keyboard_claim(), "asked once");
    }

    #[test]
    fn a_user_disconnect_wants_no_password_dialog() {
        let (mut tab, _hub) = tab();
        tab.start(TabId::test(1));
        let closed = LinkState::Closed { error: None };
        let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 1, SessionEvent::Link(closed));
        assert!(tab.can_reconnect());
        assert!(!tab.wants_password(), "the user ended it");
    }

    #[test]
    fn the_bars_reconnect_asks_the_app_and_leaves_the_tab_as_it_is() {
        let (mut tab, mut hub) = tab();
        tab.start(TabId::test(1));
        let closed = LinkState::Closed { error: None };
        let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 1, SessionEvent::Link(closed));
        while hub.try_recv().is_ok() {}

        let _ = tab.update(tab.message(Action::Reconnect));
        assert!(tab.can_reconnect(), "the app reconnects, not the tab");
        assert!(
            matches!(hub.try_recv(), Ok(Message::Reconnect { tab }) if tab == TabId::test(1)),
            "the request goes to the app"
        );
    }

    #[test]
    fn the_keyboard_is_claimed_for_a_first_connect_but_not_a_plain_reconnect_or_view_only() {
        let (mut tab, _hub) = tab();
        assert!(!tab.take_keyboard_claim(), "nothing was started");
        tab.start(TabId::test(1));
        assert!(tab.take_keyboard_claim(), "the first connect");

        tab.reconnect();
        assert!(!tab.take_keyboard_claim(), "the bar's Reconnect leaves it");

        let _ = tab.update(tab.message(Action::ViewOnly(true)));
        tab.use_password(Zeroizing::new(b"pw".to_vec()));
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

    #[tokio::test]
    async fn the_prompter_hands_the_question_to_the_hub_and_the_answer_reaches_the_connection() {
        let (tab, mut hub) = tab();
        let prompter = TabPrompter {
            hub: tab.hub.clone(),
            tab: TabId::test(1),
            generation: 3,
            unverified_logins: UnverifiedLogins::default(),
        };
        let identity = presented(b"cert");
        let previous = Some(Fingerprint::of(b"old"));
        let asked = identity.clone();
        let answer = tokio::spawn(async move { prompter.confirm_identity(&asked, previous).await });
        let Some(Message::Identity {
            tab: routed_tab,
            generation,
            identity: shown,
            previous: routed,
            reply,
        }) = hub.recv().await
        else {
            panic!("an identity question");
        };
        assert_eq!((routed_tab, generation), (TabId::test(1), 3));
        assert_eq!(*shown, identity);
        assert_eq!(routed, previous, "the previous fingerprint travels with it");
        assert!(reply.send(TrustDecision::AcceptAndStore));
        assert_eq!(answer.await.unwrap(), TrustDecision::AcceptAndStore);

        // A question nobody answers fails closed.
        let prompter = TabPrompter {
            hub: tab.hub.clone(),
            tab: TabId::test(1),
            generation: 3,
            unverified_logins: UnverifiedLogins::default(),
        };
        let answer = tokio::spawn(async move { prompter.confirm_identity(&identity, None).await });
        drop(hub.recv().await);
        assert_eq!(answer.await.unwrap(), TrustDecision::Unavailable);
    }

    #[tokio::test]
    async fn send_for_this_tab_stops_the_unverified_password_question_for_that_server_only() {
        let (tab, mut hub) = tab();
        let prompter = Arc::new(TabPrompter {
            hub: tab.hub.clone(),
            tab: TabId::test(1),
            generation: 3,
            unverified_logins: tab.unverified_logins.clone(),
        });
        let login = |host: &str| UnverifiedLogin {
            host: host.into(),
            port: 5900,
            security_type: 2,
        };
        let ask = |login: UnverifiedLogin| {
            let prompter = prompter.clone();
            tokio::spawn(async move { prompter.confirm_unverified_login(&login).await })
        };
        let answer = |message: Option<Message>, consent: LoginConsent| {
            let Some(Message::UnverifiedLogin {
                tab,
                generation,
                reply,
                ..
            }) = message
            else {
                panic!("an unverified password question");
            };
            assert_eq!((tab, generation), (TabId::test(1), 3));
            assert!(reply.send(consent));
        };

        let once = ask(login("kvm.lan"));
        answer(hub.recv().await, LoginConsent::Once);
        assert!(once.await.unwrap());
        let refused = ask(login("kvm.lan"));
        answer(hub.recv().await, LoginConsent::Refuse);
        assert!(!refused.await.unwrap(), "Send this time is not remembered");

        let remembered = ask(login("kvm.lan"));
        answer(hub.recv().await, LoginConsent::ForTab);
        assert!(remembered.await.unwrap());
        assert!(ask(login("kvm.lan")).await.unwrap(), "not asked again");
        assert!(hub.try_recv().is_err());

        // Another server of the same tab, and a new tab, are asked again.
        let other = ask(login("other.lan"));
        answer(hub.recv().await, LoginConsent::Refuse);
        assert!(!other.await.unwrap());
        let (fresh, _hub) = tab_with_policy(false);
        assert!(!fresh.unverified_logins.allows(&login("kvm.lan")));
    }

    #[test]
    fn the_changed_question_carries_the_display_form_the_old_pin_stored_when_there_is_one() {
        let old = Fingerprint::of(b"old");
        for (stored, expected) in [(Some("12-34"), Some("12-34")), (None, None)] {
            let (tab, _hub) = tab();
            tab.recipe
                .pins
                .pin("kvm.lan", 5900, IdentityKind::TlsCertificate, old, stored)
                .unwrap();
            assert_eq!(
                tab.previous_display(&presented(b"new"), Some(old))
                    .as_deref(),
                expected
            );
            // An unknown identity has no previous form even if a stale pin were stored.
            assert_eq!(tab.previous_display(&presented(b"new"), None), None);
        }
        let (tab, _hub) = tab_with_policy(true);
        assert!(tab.forbids_changed_update());
        assert!(!self::tab().0.forbids_changed_update());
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
                reason: RfbFailure::message(FailureKind::Transport, ""),
            },
            TabState::Closed { error: None },
        ] {
            tab.state = state;
            assert_eq!(tab.refusal(), Some(Refusal::NotConnected));
            assert_eq!(tab.type_keys(&strokes), Err(Refusal::NotConnected));
        }

        tab.state = TabState::Connected;
        assert_eq!(tab.refusal(), None);
        tab.set_asking(true);
        assert_eq!(
            tab.refusal(),
            Some(Refusal::NotConnected),
            "a tab asking about a server identity takes no keys"
        );
        tab.set_asking(false);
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

    // ---- keyboard ----

    use iced::keyboard::key::Named;

    use crate::dialogs::keys::harness::Ui;

    /// The answers the question published, as the names their actions debug-print to.
    fn answers(messages: &[TabMessage]) -> Vec<String> {
        messages.iter().map(|m| format!("{:?}", m.action)).collect()
    }

    #[test]
    fn the_connect_clock_pauses_while_a_question_waits_and_a_failure_shows_the_panel() {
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

        let paused = |tab: &VncTab| tab.clock.as_ref().is_some_and(|clock| clock.is_paused());
        tab.set_asking(true);
        assert!(paused(&tab), "the question waits on the user");
        assert_eq!(
            connecting::connecting(tab.view(&display)).len(),
            1,
            "the question is a dialog over the window: the tab keeps its body"
        );
        tab.set_asking(false);
        assert!(!paused(&tab), "answered");

        let timed_out = RfbError::TimedOut(DEFAULT_CONNECT_TIMEOUT);
        let _ = tab.on_session_event(&mut display, 0, closed_on(&timed_out));
        let timed_out = timed_out.to_string();
        assert!(tab.clock.is_none());
        let reports = failures::reports(tab.view(&display));
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].reason, FailureReason::TimedOut);
        assert_eq!(reports[0].detail, timed_out);
        assert!(
            !tab.signal().expect("tracked").prompting,
            "a failure is not a question, even with no stored password"
        );

        // A password the server needs is a question: while its dialog waits the tab shows no
        // failure; cancelled, the failure stays with Retry.
        let _ = tab.on_session_event(&mut display, 0, closed_on(&RfbError::CredentialsRequired));
        assert!(tab.wants_password());
        tab.set_asking(true);
        assert!(failures::reports(tab.view(&display)).is_empty());
        assert!(tab.signal().expect("tracked").prompting);
        tab.set_asking(false);
        let reports = failures::reports(tab.view(&display));
        assert_eq!(reports.len(), 1, "cancelled: the failure panel and Retry");
        assert_eq!(reports[0].reason, FailureReason::SignInFailed);
        assert!(!tab.signal().expect("tracked").prompting);
    }

    #[test]
    fn the_tab_signal_follows_the_link_and_waits_while_a_question_is_open() {
        let (mut tab, _hub) = tab();
        let signal = |tab: &VncTab| tab.signal().expect("the chrome tracks its session");
        assert_eq!(signal(&tab), TabSignal::default(), "not started");

        let _ = tab.on_session_event(
            &mut RemoteDisplay::blank(),
            0,
            SessionEvent::Link(LinkState::Connecting {
                attempt: 1,
                of: 1,
                last_error: None,
            }),
        );
        tab.set_asking(true);
        assert_eq!(
            signal(&tab),
            TabSignal {
                connection: ConnState::Connecting,
                prompting: true,
            }
        );

        tab.set_asking(false);
        assert!(!signal(&tab).prompting, "answered");

        connected(&mut tab, NegotiatedSecurity::VncAuth);
        assert_eq!(signal(&tab).connection, ConnState::Live);

        let closed = LinkState::Closed { error: None };
        let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 0, SessionEvent::Link(closed));
        assert_eq!(
            signal(&tab),
            TabSignal {
                connection: ConnState::Down,
                prompting: false,
            },
            "a tab the user disconnected asks nothing"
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

    /// The bar's buttons take focus and answer Enter, so a keyboard-only user can switch view
    /// only and split the screens; neither a closed nor a connected tab has a Reconnect or
    /// Disconnect button (the tab menu and the chords reconnect and close it).
    #[test]
    fn every_bar_button_is_reached_by_tab_and_pressed_by_enter() {
        let (mut tab, _hub) = tab();
        assert_eq!(
            press_every_bar_button(&tab, None),
            ["ForgetIdentity", "ViewOnly(true)"],
            "a closed tab has no Reconnect button"
        );
        assert!(
            !crate::credential_origin::probe::texts(tab.bar(None))
                .iter()
                .any(|text| text.contains("Reconnect")),
            "a closed tab's bar has no Reconnect"
        );

        connected(&mut tab, NegotiatedSecurity::VncAuth);
        let pressed = press_every_bar_button(&tab, Some(false));
        assert_eq!(pressed.len(), 3, "{pressed:?}");
        assert!(pressed[0].starts_with("Monitors("), "{pressed:?}");
        assert_eq!(pressed[1..], ["ForgetIdentity", "ViewOnly(true)"]);
        assert!(
            !crate::credential_origin::probe::texts(tab.bar(None))
                .iter()
                .any(|text| text.contains("Disconnect")),
            "a connected tab's bar has no Disconnect"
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

    /// The bar says whether the display holds the keyboard while the display is the tab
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

        tab.set_asking(true);
        assert_eq!(
            tab.keyboard_cue(&display),
            Some(false),
            "a question is a dialog over the window, the display stays the body"
        );
        tab.set_asking(false);
        tab.split_shown = Some((SplitSource::ServerReported, 2));
        assert_eq!(
            tab.keyboard_cue(&display),
            None,
            "the screens are in their own windows"
        );
    }
}
