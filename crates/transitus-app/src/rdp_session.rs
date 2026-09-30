//! RDP sessions (7-2): one remote display tab per session, connected by `transitus_rdp`.
//!
//! # Lifecycle of an RDP tab
//!
//! Connect (session tree, quick connect, restored layout) -> the account dialog (user name,
//! remembered per session for this run; the password from the session's vault credential, or
//! typed) -> the tab opens with a [`RemoteDisplay`] -> the session starts once the display
//! reported its size (or after [`START_FALLBACK`]) so the first desktop already fits -> its
//! events come back as [`Message::Event`]: connection state (the shared
//! `session::connect::SessionConnection` machine), desktop size and negotiated scale, pointer
//! shapes, frames -> the display's input and resize requests go to the session
//! ([`RdpSessions::on_workspace_event`]) -> closing the tab drops the session, which ends its
//! thread and connection.
//!
//! # Security
//!
//! Server certificates are checked by `transitus_rdp` (OS store, then the pins in
//! `<data>/rdp/certificates`); an untrusted one becomes a dialog here and nothing is accepted
//! without the user. NLA is on unless the session opts out, and then the status bar shows a
//! standing warning for the life of the tab. Passwords come from the vault or the dialog, live
//! in `Secret`s and are never logged; manual reconnects ask again. Sessions with a proxy or
//! jump host are refused (not connected directly) until tunnelling is wired (follow-up), and so
//! is an app-wide custom proxy.

pub mod prompt;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Length, Task, window};
use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, ProtocolConfig, RDP_DEFAULT_RECONNECT_ATTEMPTS, RdpSecurity, Session, SessionId,
};
use transitus_core::settings::{EffectiveSettings, ProxyMode};
use transitus_core::storage::{LoadError, TypedStore};
use transitus_display::{DisplayRequest, KeyboardLayout};
use transitus_rdp::{
    BoxFuture, CertificateTrust, Credentials, DEFAULT_KEYBOARD_LAYOUT, DesktopLayout, Dialer,
    FilePinStore, RdpConfig, RdpEvent, RdpSession, Reconnector, SessionEnv, TrustDecision,
    TrustPrompter, UntrustedCertificate,
};
use transitus_vault::{EntryKind, Vault};

use self::prompt::{AccountRequest, Outcome, PromptQueue, TrustAsk, TrustReply};
use crate::dialogs;
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::session::connect::{ConnectionState, SessionConnection};
use crate::session::status_bar::{BarAction, clean_remote_text};
use crate::strings;
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::window_modes::{self, WindowModes};
use crate::workspace::{self, Content, LiveGuard, LiveTracker, TabId};

/// Backups kept by the session store opened for connecting (reads only).
const STORE_BACKUPS: usize = 5;
/// How long a new session waits for its display to report a size before it connects anyway.
pub const START_FALLBACK: Duration = Duration::from_millis(750);

/// The key an RDP tab carries (kept apart from terminal session keys, so the terminal
/// integration skips these tabs on a layout restore).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RdpKey {
    Saved(SessionId),
    Quick { host: String, port: u16 },
}

impl fmt::Display for RdpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Saved(id) => write!(f, "rdp:saved:{}", id.0),
            Self::Quick { host, port } => write!(f, "rdp:quick:{host}:{port}"),
        }
    }
}

impl FromStr for RdpKey {
    type Err = ();

    fn from_str(key: &str) -> Result<Self, ()> {
        let rest = key.strip_prefix("rdp:").ok_or(())?;
        if let Some(id) = rest.strip_prefix("saved:") {
            let id = uuid::Uuid::parse_str(id).map_err(|_| ())?;
            return Ok(Self::Saved(SessionId(id)));
        }
        let quick = rest.strip_prefix("quick:").ok_or(())?;
        let (host, port) = quick.rsplit_once(':').ok_or(())?;
        let port = port.parse().map_err(|_| ())?;
        (!host.is_empty())
            .then(|| Self::Quick {
                host: host.to_owned(),
                port,
            })
            .ok_or(())
    }
}

/// What to connect: a saved RDP session or a quick connect.
#[derive(Clone, Debug, PartialEq)]
pub struct RdpTarget {
    pub key: RdpKey,
    pub title: String,
    pub host: String,
    pub port: u16,
    pub security: RdpSecurity,
    pub credential: Option<CredentialRef>,
    pub scale_percent: Option<u32>,
    pub reconnect_attempts: u32,
}

impl RdpTarget {
    /// The target of a saved session; `None` when it is not an RDP session, an error text when
    /// it cannot be connected.
    pub fn from_session(session: &Session, proxy: &ProxyMode) -> Option<Result<Self, String>> {
        let ProtocolConfig::Rdp(rdp) = &session.protocol else {
            return None;
        };
        if rdp.proxy.is_some() || matches!(proxy, ProxyMode::Custom(_)) {
            return Some(Err(strings::RDP_PROXY_UNSUPPORTED.to_owned()));
        }
        Some(Ok(Self {
            key: RdpKey::Saved(session.id),
            title: session.name.clone(),
            host: rdp.host.clone(),
            port: rdp.port,
            security: rdp.security,
            credential: rdp.credential,
            scale_percent: rdp.display.scale_percent,
            reconnect_attempts: rdp.reconnect_attempts,
        }))
    }

    /// A quick connect: NLA, no credential, the default reconnects.
    pub fn quick(request: &QuickConnect, proxy: &ProxyMode) -> Option<Result<Self, String>> {
        if request.protocol != QuickProtocol::Rdp {
            return None;
        }
        if matches!(proxy, ProxyMode::Custom(_)) {
            return Some(Err(strings::RDP_PROXY_UNSUPPORTED.to_owned()));
        }
        let key = RdpKey::Quick {
            host: request.host.clone(),
            port: request.port,
        };
        let target = Self {
            key,
            title: String::new(),
            host: request.host.clone(),
            port: request.port,
            security: RdpSecurity::Nla,
            credential: None,
            scale_percent: None,
            reconnect_attempts: RDP_DEFAULT_RECONNECT_ATTEMPTS,
        };
        Some(Ok(Self {
            title: target.endpoint(),
            ..target
        }))
    }

    /// `host:port` for dialogs and the status bar.
    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Every event of the RDP integration. Routed by `App::update` to [`RdpSessions::update`].
#[derive(Clone, Debug)]
pub enum Message {
    /// An event of `tab`'s session number `generation`.
    Event {
        tab: TabId,
        generation: u64,
        event: RdpEvent,
    },
    /// That session's event stream ended (its thread finished).
    Ended { tab: TabId, generation: u64 },
    /// The display did not report its size in time; connect with what there is.
    StartDue { tab: TabId, generation: u64 },
    /// A session asks about an untrusted server certificate.
    Trust(TrustAsk),
    /// The dialogs.
    Prompt(prompt::Message),
    /// A button of the status bar.
    Bar(TabId, BarAction),
}

/// What the app has to run after an RDP call: the integration's own task and a task of the
/// windows (a tab opened in its own window in Session-list mode).
#[must_use]
pub struct Effects {
    pub task: Task<Message>,
    pub windows: Task<window_modes::Message>,
}

impl Effects {
    fn none() -> Self {
        Self::task(Task::none())
    }

    fn task(task: Task<Message>) -> Self {
        Self {
            task,
            windows: Task::none(),
        }
    }
}

/// Sends certificate questions from the session threads to the UI.
struct AppPrompter(mpsc::UnboundedSender<TrustAsk>);

impl TrustPrompter for AppPrompter {
    fn ask(&self, certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        let (tx, rx) = oneshot::channel();
        let sent = self.0.send(TrustAsk {
            certificate,
            reply: TrustReply::new(tx),
        });
        Box::pin(async move {
            match sent {
                // No answer (the dialog was dropped) is a rejection.
                Ok(()) => rx.await.unwrap_or(TrustDecision::Reject),
                Err(_) => TrustDecision::Reject,
            }
        })
    }
}

/// One RDP tab.
struct Entry {
    target: RdpTarget,
    connection: SessionConnection,
    session: Option<RdpSession>,
    /// Numbers the sessions of this tab; events of older ones are ignored.
    generation: u64,
    /// The credentials of a session that waits for its display size.
    waiting: Option<Credentials>,
    /// The size the display asked for last (the connect-time desktop).
    request: Option<DisplayRequest>,
    desktop: Option<(u32, u32, f32)>,
    reconnect: Option<(u32, u32)>,
    /// The latest reason the server or the connection gave.
    reason: Option<String>,
    _guard: Option<LiveGuard>,
}

/// The RDP session registry. See the module docs.
pub struct RdpSessions {
    data_dir: Option<PathBuf>,
    vault: Option<Arc<Mutex<Vault>>>,
    trust: Option<Arc<CertificateTrust>>,
    prompter: Arc<AppPrompter>,
    asks: Option<mpsc::UnboundedReceiver<TrustAsk>>,
    prompts: PromptQueue,
    entries: BTreeMap<TabId, Entry>,
    /// User names entered this run, by tab key (the model has none).
    usernames: HashMap<String, String>,
    tracker: Option<LiveTracker>,
}

impl fmt::Debug for RdpSessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RdpSessions")
            .field("sessions", &self.entries.len())
            .field("prompts", &self.prompts)
            .finish_non_exhaustive()
    }
}

impl Default for RdpSessions {
    fn default() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            data_dir: None,
            vault: None,
            trust: None,
            prompter: Arc::new(AppPrompter(tx)),
            asks: Some(rx),
            prompts: PromptQueue::default(),
            entries: BTreeMap::new(),
            usernames: HashMap::new(),
            tracker: None,
        }
    }
}

impl RdpSessions {
    /// Connects for real: saved sessions and certificate pins in `data_dir`, passwords from
    /// `vault` when unlocked.
    pub fn open_system(&mut self, data_dir: &Path, vault: Option<Arc<Mutex<Vault>>>) {
        let pins = FilePinStore::new(FilePinStore::default_path(data_dir));
        self.trust = Some(Arc::new(CertificateTrust::new(Arc::new(pins))));
        self.data_dir = Some(data_dir.to_owned());
        self.vault = vault;
    }

    /// Counts sessions with the windows' tracker (leak tests).
    pub fn set_tracker(&mut self, tracker: LiveTracker) {
        self.tracker = Some(tracker);
    }

    /// The task that delivers certificate questions; start it once at boot.
    pub fn prompt_task(&mut self) -> Task<Message> {
        match self.asks.take() {
            Some(rx) => Task::run(stream(rx), Message::Trust),
            None => Task::none(),
        }
    }

    #[cfg(test)]
    pub fn has_prompt(&self) -> bool {
        !self.prompts.is_empty()
    }

    /// Whether `tab` is an RDP tab.
    #[cfg(test)]
    pub fn contains(&self, tab: TabId) -> bool {
        self.entries.contains_key(&tab)
    }

    #[cfg(test)]
    pub fn state(&self, tab: TabId) -> Option<&ConnectionState> {
        self.entries.get(&tab).map(|entry| entry.connection.state())
    }

    // ---- Connecting ----

    /// Connects saved session `id` when it is an RDP session; `None` for any other protocol
    /// (the terminal integration connects those).
    pub fn connect_saved(
        &mut self,
        id: SessionId,
        effective: &EffectiveSettings,
    ) -> Option<Effects> {
        let session = self.load(id)?;
        let target = RdpTarget::from_session(&session, &effective.proxy)?;
        Some(self.ask_account(target, None))
    }

    /// Connects a quick connect when it is RDP; `None` otherwise.
    pub fn connect_quick(
        &mut self,
        request: &QuickConnect,
        effective: &EffectiveSettings,
    ) -> Option<Effects> {
        let target = RdpTarget::quick(request, &effective.proxy)?;
        Some(self.ask_account(target, None))
    }

    fn load(&self, id: SessionId) -> Option<Session> {
        let store = TypedStore::<Session>::open(self.data_dir.as_deref()?, STORE_BACKUPS).ok()?;
        match store.load(id) {
            Ok(loaded) => Some(loaded.into_value()),
            Err(LoadError::NotFound(_)) => None,
            Err(err) => {
                tracing::warn!(error = %err, "a saved session could not be read");
                None
            }
        }
    }

    /// Opens the account dialog for `target` (into `tab`, a restored or disconnected tab).
    fn ask_account(&mut self, target: Result<RdpTarget, String>, tab: Option<TabId>) -> Effects {
        let target = match target {
            Ok(target) => target,
            Err(notice) => {
                self.prompts.notice(notice);
                return Effects::none();
            }
        };
        let needs_password = self.vault_password(target.credential).is_none();
        let username = self
            .usernames
            .get(&target.key.to_string())
            .cloned()
            .unwrap_or_default();
        self.prompts.ask_account(
            AccountRequest {
                target,
                tab,
                needs_password,
            },
            username,
        );
        Effects::task(focus_input())
    }

    /// The password of `credential` from the unlocked vault.
    fn vault_password(&self, credential: Option<CredentialRef>) -> Option<Secret<String>> {
        let vault = self.vault.as_ref()?;
        let vault = vault.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = vault.get_entry(credential?).ok()?.into_value();
        match entry.kind {
            EntryKind::Password(password) => Some(password),
            EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => None,
        }
    }

    /// Opens (or reuses) the tab and waits for its display size before connecting.
    fn open(
        &mut self,
        request: AccountRequest,
        username: String,
        password: Option<Secret<String>>,
        windows: &mut WindowModes,
    ) -> Effects {
        let AccountRequest { target, tab, .. } = request;
        let key = target.key.to_string();
        let password = match password.or_else(|| self.vault_password(target.credential)) {
            Some(password) => password,
            None => {
                // The vault locked between the dialog and now: ask again.
                return self.ask_account(Ok(target), tab);
            }
        };
        self.usernames.insert(key.clone(), username.clone());
        let credentials = Credentials::new(&username, password);
        let mut window_task = Task::none();
        let tab = match tab.filter(|tab| display(windows, *tab).is_some()) {
            Some(tab) => tab,
            None => {
                let (placement, task) = windows.open_session(
                    target.title.clone(),
                    Some(key),
                    Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
                );
                window_task = task;
                placement.tab
            }
        };
        if let Some(display) = display(windows, tab) {
            display
                .input_mut()
                .set_keyboard_layout(Some(KeyboardLayout(DEFAULT_KEYBOARD_LAYOUT)));
        }
        let previous = self.entries.remove(&tab);
        let entry = Entry {
            generation: previous.as_ref().map_or(0, |entry| entry.generation) + 1,
            request: previous.and_then(|entry| entry.request),
            target,
            connection: SessionConnection::new(),
            session: None,
            waiting: Some(credentials),
            desktop: None,
            reconnect: None,
            reason: None,
            _guard: self.tracker.as_ref().map(LiveTracker::guard),
        };
        let generation = entry.generation;
        let known_size = entry.request.is_some();
        self.entries.insert(tab, entry);
        let task = if known_size {
            self.start(tab, windows)
        } else {
            // The timer is created when iced runs the task (on its runtime), not here.
            let wait = async { tokio::time::sleep(START_FALLBACK).await };
            Task::perform(wait, move |()| Message::StartDue { tab, generation })
        };
        Effects {
            task,
            windows: window_task,
        }
    }

    /// Starts the waiting session of `tab`.
    fn start(&mut self, tab: TabId, windows: &mut WindowModes) -> Task<Message> {
        let Some(framebuffer) = display(windows, tab).map(|d| d.framebuffer().clone()) else {
            return Task::none();
        };
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Task::none();
        };
        let Some(credentials) = entry.waiting.take() else {
            return Task::none();
        };
        let Some(trust) = self.trust.clone() else {
            entry
                .connection
                .not_started(strings::SESSION_NOT_AVAILABLE.to_owned());
            return Task::none();
        };
        let target = &entry.target;
        let mut config = RdpConfig::new(target.host.clone(), target.port, credentials);
        config.security = target.security;
        if let Some(request) = entry.request {
            config.desktop = DesktopLayout::from_request(request, target.scale_percent);
        }
        let env = SessionEnv {
            dialer: Dialer::tcp(target.host.clone(), target.port),
            trust,
            prompter: self.prompter.clone(),
            reconnect: Reconnector::policy(target.reconnect_attempts),
            scale_override: target.scale_percent,
        };
        let (session, events) = match RdpSession::spawn(config, env, framebuffer) {
            Ok(started) => started,
            Err(err) => {
                entry.connection.not_started(strings::rdp_not_started(&err));
                return Task::none();
            }
        };
        entry.session = Some(session);
        let generation = entry.generation;
        Task::run(ended(stream(events)), move |event| match event {
            Some(event) => Message::Event {
                tab,
                generation,
                event,
            },
            None => Message::Ended { tab, generation },
        })
    }

    /// Ends the tab's session and keeps the tab.
    pub fn disconnect(&mut self, tab: TabId) {
        if let Some(entry) = self.entries.get_mut(&tab) {
            entry.connection.disconnect_by_user();
            entry.waiting = None;
            if let Some(session) = &entry.session {
                session.disconnect();
            }
        }
    }

    /// Forgets the tab's session: its thread and connection end now.
    pub fn close(&mut self, tab: TabId) {
        self.entries.remove(&tab);
    }

    // ---- Updates ----

    pub fn update(&mut self, message: Message, windows: &mut WindowModes) -> Effects {
        match message {
            Message::Event {
                tab,
                generation,
                event,
            } => {
                self.on_event(tab, generation, event, windows);
                Effects::none()
            }
            Message::Ended { tab, generation } => {
                if let Some(entry) = self.current(tab, generation) {
                    entry.connection.pump_ended();
                    entry.session = None;
                }
                Effects::none()
            }
            Message::StartDue { tab, generation } => {
                if self.current(tab, generation).is_some() {
                    return Effects::task(self.start(tab, windows));
                }
                Effects::none()
            }
            Message::Trust(ask) => {
                self.prompts.ask_trust(ask);
                Effects::task(focus_input())
            }
            Message::Prompt(message) => match self.prompts.update(message) {
                Outcome::Connect {
                    request,
                    username,
                    password,
                } => self.open(request, username, password, windows),
                Outcome::None => Effects::none(),
            },
            Message::Bar(tab, BarAction::Disconnect) => {
                self.disconnect(tab);
                Effects::none()
            }
            Message::Bar(tab, BarAction::Reconnect) => match self.entries.get(&tab) {
                Some(entry) => {
                    let target = entry.target.clone();
                    self.ask_account(Ok(target), Some(tab))
                }
                None => Effects::none(),
            },
            Message::Bar(_, BarAction::Sftp) => Effects::none(),
        }
    }

    /// The entry of `tab` if `generation` is its current session.
    fn current(&mut self, tab: TabId, generation: u64) -> Option<&mut Entry> {
        self.entries
            .get_mut(&tab)
            .filter(|entry| entry.generation == generation)
    }

    fn on_event(
        &mut self,
        tab: TabId,
        generation: u64,
        event: RdpEvent,
        windows: &mut WindowModes,
    ) {
        let Some(entry) = self.current(tab, generation) else {
            return;
        };
        match event {
            RdpEvent::State(state) => {
                entry.connection.on_state(state);
                if entry.connection.state().is_connected() {
                    entry.reconnect = None;
                }
            }
            RdpEvent::Error(reason) => {
                entry.reason = Some(clean_remote_text(&reason, 300));
                entry.connection.set_connect_error(Some(reason));
            }
            RdpEvent::Connected(_) => entry.reason = None,
            RdpEvent::Reconnecting {
                attempt,
                max_attempts,
                ..
            } => entry.reconnect = Some((attempt, max_attempts)),
            RdpEvent::Desktop {
                width,
                height,
                scale,
            } => {
                entry.desktop = Some((width, height, scale));
                if let Some(display) = display(windows, tab) {
                    display.set_negotiated_scale(scale);
                }
            }
            RdpEvent::Cursor(cursor) => {
                if let Some(display) = display(windows, tab) {
                    match cursor {
                        Some(cursor) => display.set_cursor(cursor),
                        None => display.clear_cursor(),
                    }
                }
            }
            // The message itself makes iced redraw the display.
            RdpEvent::Frame => {}
        }
    }

    /// What the windows' workspaces report about RDP tabs.
    pub fn on_workspace_event(
        &mut self,
        window: window::Id,
        event: workspace::Event,
        effective: &EffectiveSettings,
        windows: &mut WindowModes,
    ) -> Effects {
        match event {
            workspace::Event::RemoteDisplay { tab, event } => {
                self.on_display(tab, window, event, windows)
            }
            workspace::Event::TabClosed { tab, .. } => {
                self.close(tab);
                Effects::none()
            }
            workspace::Event::LayoutRestored => self.restore(window, &effective.proxy, windows),
            workspace::Event::TerminalResized { .. } | workspace::Event::TabDraggedOut { .. } => {
                Effects::none()
            }
        }
    }

    fn on_display(
        &mut self,
        tab: TabId,
        window: window::Id,
        event: remote_display::Event,
        windows: &mut WindowModes,
    ) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        match event {
            remote_display::Event::Input(input) => {
                if let Some(session) = &entry.session {
                    session.send_input(input);
                }
                Effects::none()
            }
            remote_display::Event::Resize(request) => {
                entry.request = Some(request);
                if let Some(session) = &entry.session {
                    session.request_display(request);
                    Effects::none()
                } else if entry.waiting.is_some() {
                    Effects::task(self.start(tab, windows))
                } else {
                    Effects::none()
                }
            }
            remote_display::Event::ToggleFullscreen => Effects {
                task: Task::none(),
                windows: toggle_fullscreen(window),
            },
        }
    }

    /// Asks for the accounts of the restored RDP tabs of `window`, to connect them in place.
    fn restore(
        &mut self,
        window: window::Id,
        proxy: &ProxyMode,
        windows: &mut WindowModes,
    ) -> Effects {
        let keys: Vec<(TabId, RdpKey)> = windows
            .workspace(window)
            .map(|workspace| {
                workspace
                    .tabs()
                    .filter(|tab| tab.content().display().is_some())
                    .filter_map(|tab| Some((tab.id(), tab.session()?.parse().ok()?)))
                    .collect()
            })
            .unwrap_or_default();
        let mut effects = Effects::none();
        for (tab, key) in keys {
            let target = match key {
                RdpKey::Saved(id) => self
                    .load(id)
                    .and_then(|session| RdpTarget::from_session(&session, proxy)),
                RdpKey::Quick { host, port } => RdpTarget::quick(
                    &QuickConnect {
                        protocol: QuickProtocol::Rdp,
                        host,
                        port,
                    },
                    proxy,
                ),
            };
            if let Some(target) = target {
                let next = self.ask_account(target, Some(tab));
                effects = Effects {
                    task: Task::batch([effects.task, next.task]),
                    windows: effects.windows,
                };
            }
        }
        effects
    }

    // ---- View ----

    /// The status bar of `window`'s active tab when it is an RDP tab.
    pub fn bar(&self, windows: &WindowModes, window: window::Id) -> Option<Element<'_, Message>> {
        let tab = windows.workspace(window)?.active_tab()?.id();
        let entry = self.entries.get(&tab)?;
        Some(bar_view(tab, entry))
    }

    /// Draws the first pending dialog over `base`.
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Element<'a, M> {
        match self.prompts.view() {
            Some(dialog) => dialogs::modal(base, dialog.map(Message::Prompt).map(wrap)),
            None => base,
        }
    }
}

/// The remote display of `tab`, in whichever window it is.
fn display(windows: &mut WindowModes, tab: TabId) -> Option<&mut RemoteDisplay> {
    let window = windows.find_tab(tab)?;
    windows.workspace_mut(window)?.display_mut(tab)
}

impl Entry {
    /// The summary line: protocol, endpoint, state, security, desktop, reconnect attempt.
    fn summary(&self) -> String {
        let state = self.connection.state();
        let mut parts = vec![
            strings::RDP_PROTOCOL_LABEL.to_owned(),
            self.target.endpoint(),
            strings::connection_state_label(state),
            strings::rdp_security_label(self.target.security).to_owned(),
        ];
        if let Some((width, height, scale)) = self.desktop {
            parts.push(strings::rdp_desktop(width, height, scale));
        }
        if let (ConnectionState::Reconnecting, Some((attempt, max))) = (state, self.reconnect) {
            parts.push(strings::rdp_reconnect_attempt(attempt, max));
        }
        parts.join(strings::STATUS_SEPARATOR)
    }

    /// The standing warnings, shown in every state for the life of the tab.
    fn warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        if self.target.security == RdpSecurity::TlsOnly {
            warnings.push(strings::RDP_NLA_OFF_WARNING);
        }
        warnings
    }
}

impl RdpSessions {
    /// The status summary and standing warnings of `tab` (tests and diagnostics).
    #[cfg(test)]
    fn status(&self, tab: TabId) -> Option<(String, Vec<&'static str>)> {
        let entry = self.entries.get(&tab)?;
        Some((entry.summary(), entry.warnings()))
    }
}

/// The summary line, the action button, the standing warnings and the last reason.
fn bar_view(tab: TabId, entry: &Entry) -> Element<'_, Message> {
    let state = entry.connection.state();
    let action = if state.is_disconnected() {
        button(text(strings::SESSION_RECONNECT).size(12))
            .padding([1, 8])
            .on_press(Message::Bar(tab, BarAction::Reconnect))
    } else {
        button(text(strings::SESSION_DISCONNECT).size(12))
            .padding([1, 8])
            .style(button::secondary)
            .on_press(Message::Bar(tab, BarAction::Disconnect))
    };
    let summary = row![text(entry.summary()).size(13), space::horizontal(), action]
        .spacing(8)
        .align_y(Alignment::Center);
    let mut lines = column![summary].spacing(2);
    for warning in entry.warnings() {
        lines = lines.push(text(warning).size(13).style(text::danger));
    }
    if let (ConnectionState::Disconnected(_), Some(reason)) = (state, &entry.reason) {
        lines = lines.push(text(strings::rdp_server_reason(reason)).size(12));
    }
    container(lines)
        .padding([2, 8])
        .width(Length::Fill)
        .style(container::rounded_box)
        .into()
}

/// Flips window `window` between windowed and full screen.
fn toggle_fullscreen(window: window::Id) -> Task<window_modes::Message> {
    window::mode(window)
        .then(move |mode| {
            let next = if mode == window::Mode::Fullscreen {
                window::Mode::Windowed
            } else {
                window::Mode::Fullscreen
            };
            window::set_mode::<()>(window, next)
        })
        .discard()
}

/// Focuses the first input of the dialog.
fn focus_input<T: Send + 'static>() -> Task<T> {
    iced::widget::operation::focus(prompt::INPUT_ID)
}

/// A tokio receiver as a stream (iced tasks run streams).
fn stream<T: Send + 'static>(
    rx: impl Receiver<T>,
) -> impl iced::futures::Stream<Item = T> + Send + 'static {
    iced::futures::stream::unfold(rx, |mut rx| async move {
        let item = rx.next().await?;
        Some((item, rx))
    })
}

/// `stream`'s items, then one `None` when it ends.
fn ended<T: Send + 'static>(
    items: impl iced::futures::Stream<Item = T> + Send + 'static,
) -> impl iced::futures::Stream<Item = Option<T>> + Send + 'static {
    use iced::futures::StreamExt as _;
    items
        .map(Some)
        .chain(iced::futures::stream::once(async { None }))
}

trait Receiver<T>: Send + 'static {
    fn next(&mut self) -> impl std::future::Future<Output = Option<T>> + Send;
}

impl<T: Send + 'static> Receiver<T> for mpsc::Receiver<T> {
    fn next(&mut self) -> impl std::future::Future<Output = Option<T>> + Send {
        self.recv()
    }
}

impl<T: Send + 'static> Receiver<T> for mpsc::UnboundedReceiver<T> {
    fn next(&mut self) -> impl std::future::Future<Output = Option<T>> + Send {
        self.recv()
    }
}

#[cfg(test)]
mod tests;
