//! RDP sessions: one remote display tab per session, connected by `transitus_rdp`.
//!
//! # Lifecycle of an RDP tab
//!
//! Connect (session tree, quick connect, restored layout) -> the account dialog (user name,
//! remembered per session for this run; the password from the session's vault credential, or
//! typed) -> the tab opens with a [`RemoteDisplay`] -> the session starts once the display
//! reported its size (or after [`START_FALLBACK`] while the tab is shown; a tab behind another
//! waits for its first showing) so the first desktop already fits -> its
//! events come back as [`Message::Event`]: connection state (the shared
//! `session::connect::SessionConnection` machine), desktop size and negotiated scale, pointer
//! shapes, frames -> the display's input and resize requests go to the session
//! ([`RdpSessions::on_workspace_event`]) -> closing the tab drops the session, which ends its
//! thread and connection. The tab body ([`tab::RdpTab`]) is the display until the session
//! starts and again once it drew the desktop, the state in between, and why the session ended,
//! with Retry and Edit credentials, when it is not connected.
//!
//! # Security
//!
//! Server certificates are checked by `transitus_rdp` (OS store, then the pins in
//! `<data>/rdp/certificates`); an untrusted one becomes a dialog here and nothing is accepted
//! without the user. NLA is on unless the session opts out, and then the status bar shows a
//! standing warning for the life of the tab. Passwords come from the vault or the dialog, live
//! in `Secret`s and are never logged. The vault credentials of a connect (server and RD
//! Gateway) are read once when it starts, a linked credential's off the UI thread
//! ([`vault_read`]); manual reconnects ask again unless the tab holds the
//! server's auto-reconnect cookie ([`resume`]). After a refused sign-in a connect of the tab
//! never sends a refused account again without the user: it asks for the password (or the RD
//! Gateway account) unless the vault's account differs from every one refused since the tab last
//! connected, which it tells by a salted digest of user name and password kept in memory, never
//! the password itself; an edited credential connects at once. Automatic reconnects ask nothing: a
//! saved session is read again before each and stops them when an edit needs the user
//! ([`retry`]). Sessions with a proxy or
//! jump host, and sessions behind an app-wide custom proxy, connect through the chain
//! (`RdpTarget::dialer`): the certificate pins, NLA and Kerberos still name the RDP host, not
//! the tunnel, and a session whose chain cannot be opened never falls back to a direct
//! connection. A session with an RD Gateway reaches the server through it ([`gateway`]):
//! never together with a chain, never directly, with the gateway's own certificate pins
//! (`<data>/rdp/gateway-certificates`) and account. The clipboard ([`channels`]) is
//! shared both ways unless the session or the admin policy (or the RD Gateway) turns it off;
//! the shared folder is off unless the session turns it on and the policy allows it, and is a
//! standing warning. Smart card sign-in ([`channels`])
//! turns NLA off for that session alone, asks for and sends no password, and adds its own
//! standing warning. A credential the session inherits from a protocol profile is used (the
//! certificate is checked before CredSSP or the logon), named in the certificate question, and
//! keeps its user name out of the routing cookie sent before the TLS handshake.
//!
//! # Multi-monitor
//!
//! The account dialog also asks where the desktop goes ([`monitor_picker`]): the tab, or full
//! screen on all or some local monitors (`crate::monitors`), optionally spanned as one remote
//! monitor. Then the tab stays as the session's handle (status bar, disconnect, reconnect)
//! and the session connects at once into one framebuffer per monitor, shown by a group of
//! monitor windows (`crate::monitor_windows`). Closing any of them, Exit full screen on the
//! action bar of one or Ctrl+Alt+Enter in one closes the group and disconnects; a session that
//! ends closes the group; closing the tab does both.

mod account;
pub mod channels;
mod events;
pub mod gateway;
pub mod keys;
mod launch;
pub mod monitor_picker;
pub mod prompt;
pub mod resume;
pub mod retry;
mod status;
pub mod tab;
mod target;
mod vault_read;
pub mod webauthn;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use iced::{Element, Task};
use tokio::sync::{mpsc, oneshot};
use transitus_core::model::{
    ProfileProtocol, RdpChannelGate, RdpChannelSettings, RdpMonitorChoice, RdpSettings, Session,
    SessionId,
};
use transitus_core::settings::{
    EffectiveSettings, LockedFields, ProxyMode, SiteAllowlist, Tightened,
};
use transitus_core::sync::MutexExt;
use transitus_core::tab_title::TabTitle;
use transitus_display::{ClipboardError, DisplayRequest, KeyCombo, Monitor};
use transitus_proto::transport::{TransportEvent, TransportState};
use transitus_rdp::{
    BoxFuture, CertificateRole, CertificateTrust, Credentials, DesktopLayout, FilePinStore,
    Fingerprint, MultiMonitor, RdpConfig, RdpEvent, RdpSession, RoutingCookie, TrustDecision,
    TrustPrompter, UntrustedCertificate,
};

use self::account::SignInGuard;
use self::channels::{PASTE_FALLBACK, TabChannels};
use self::gateway::GatewayAccount;
use self::monitor_picker::MonitorSetup;
use self::prompt::{AccountRequest, PromptQueue, TrustAsk, TrustReply};
use self::resume::TabResume;
use self::retry::SavedRetry;
use self::tab::{RdpTab, SharedSnapshot, Snapshot, TabAction};
pub use self::target::{RdpKey, RdpTarget};
use self::vault_read::VaultPasswords;
use self::webauthn::{BackendSource, WebAuthnAsk, WebAuthnStatus};
use crate::dialogs;
use crate::dialogs::home::DialogOwner;
use crate::monitor_windows::MonitorGroup;
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::remote_attempts::FirstConnect;
use crate::remote_profiles::{ProfileInputs, QuickProfile};
use crate::session::ChainSource;
use crate::session::connect::{ConnectionState, SessionConnection};
use crate::session::prompt::SavedCredentials;
use crate::session::spec::{OneTimeLogin, OneTimePlan, PlanTarget, SavedResolver, SavedSession};
use crate::session::status_bar::BarAction;
use crate::session_lock::VaultSlot;
use crate::strings;
use crate::sync::Slot;
use crate::widgets::remote_display::{CLIPBOARD_GRACE, RemoteDisplay};
use crate::window_modes::{self, WindowModes};
use crate::workspace::{LiveGuard, LiveTracker, TabId, TitleRule};

/// Longest failure reason the connecting card shows between two attempts, in characters.
const RETRY_REASON_CHARS: usize = 120;

/// How long a new session waits for its display to report a size before it connects anyway.
pub const START_FALLBACK: Duration = Duration::from_millis(750);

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
    /// A session thread asks about, or reports, a WebAuthn ceremony.
    WebAuthn(WebAuthnAsk),
    /// The dialogs.
    Prompt(prompt::Message),
    /// A connect whose credential needs no dialog.
    Connect(Box<DirectConnect>),
    /// A connect whose linked credentials were fetched from their sources off the UI thread.
    VaultRead(Box<VaultRead>),
    /// A button of the status bar.
    Bar(TabId, BarAction),
    /// A button of the tab body ([`RdpTab`]).
    Tab(TabId, TabAction),
    /// The server's clipboard text arrived (or its transfer failed or timed out).
    ClipboardReceived {
        tab: TabId,
        generation: u64,
        result: Result<String, ClipboardError>,
    },
    /// The local clipboard, read to offer it to the server; `paste` is the paste hold it
    /// was read for.
    LocalClipboard {
        tab: TabId,
        generation: u64,
        text: Option<String>,
        paste: Option<u64>,
    },
    /// An offer of local clipboard text ended.
    ClipboardSent {
        tab: TabId,
        generation: u64,
        result: Result<(), ClipboardError>,
    },
    /// The fallback of paste hold `hold` is due: its input goes whatever the server said.
    PasteDue {
        tab: TabId,
        generation: u64,
        hold: u64,
    },
}

impl Message {
    /// The tab whose remote display frame this message announces.
    pub fn traffic_tab(&self) -> Option<TabId> {
        match self {
            Self::Event {
                tab,
                event: RdpEvent::Frame,
                ..
            } => Some(*tab),
            _ => None,
        }
    }
}

/// A connect the vault credential answers completely (username, and password or smart card), or
/// a manual reconnect that resumes the server's session with the tab's account ([`resume`]), so
/// no account dialog is shown; the monitors are the run or saved choice.
#[derive(Clone, Debug)]
pub struct DirectConnect {
    request: AccountRequest,
    username: String,
    monitors: Option<MonitorSetup>,
    /// The password is the one the tab's previous session signed in with.
    resume: bool,
}

/// A connect that waited for its vault credentials ([`vault_read`]) and goes on with them.
#[derive(Clone, Debug)]
pub struct VaultRead {
    target: RdpTarget,
    tab: Option<TabId>,
    retype: Retype,
    card_sign_in: bool,
    passwords: VaultPasswords,
}

/// What the account dialog asks for even when the vault has it: the server password or the RD
/// Gateway account that Edit credentials or a refused sign-in names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Retype {
    password: bool,
    gateway: bool,
}

/// What the app has to run after an RDP call.
pub type Effects = window_modes::Effects<Message>;

/// Sends the certificate questions of one tab's session threads to the UI, naming the inherited
/// credential the session signs in to the server with (`sign_in`), or to its RD Gateway with
/// (`gateway_sign_in`).
struct AppPrompter {
    asks: mpsc::UnboundedSender<TrustAsk>,
    tab: TabId,
    sign_in: Option<String>,
    gateway_sign_in: Option<String>,
}

impl TrustPrompter for AppPrompter {
    fn ask(&self, certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        let (tx, rx) = oneshot::channel();
        let sign_in = match certificate.role {
            CertificateRole::Server => self.sign_in.clone(),
            CertificateRole::Gateway => self.gateway_sign_in.clone(),
        };
        let sent = self.asks.send(TrustAsk {
            certificate,
            reply: TrustReply::new(tx),
            tab: self.tab,
            sign_in,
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

/// The server and RD Gateway certificate trust of one tab: the app-wide trusts scoped to the
/// tab on first use, so "Trust for this session" lasts across the tab's connects and ends with
/// the tab.
#[derive(Default)]
struct TabTrust {
    server: Option<Arc<CertificateTrust>>,
    gateway: Option<Arc<CertificateTrust>>,
}

impl TabTrust {
    fn server(&mut self, shared: &CertificateTrust) -> Arc<CertificateTrust> {
        Self::scope(&mut self.server, shared)
    }

    fn gateway(&mut self, shared: &CertificateTrust) -> Arc<CertificateTrust> {
        Self::scope(&mut self.gateway, shared)
    }

    fn scope(
        slot: &mut Option<Arc<CertificateTrust>>,
        shared: &CertificateTrust,
    ) -> Arc<CertificateTrust> {
        slot.get_or_insert_with(|| Arc::new(shared.scoped()))
            .clone()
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
    /// The attempts of the first connect, until it comes up or gives up.
    first_connect: FirstConnect,
    /// The I/O error kind and `host:port` behind the error that arrives next.
    error_source: Option<(std::io::ErrorKind, Option<String>)>,
    /// The server the connection was redirected to (`host:port`), when it is not the saved one.
    redirected: Option<String>,
    /// The certificate the server presented on the current connection.
    certificate: Option<Fingerprint>,
    /// The latest reason the server or the connection gave.
    reason: Option<String>,
    /// The monitors the desktop is shown on instead of the tab, and their windows while
    /// open.
    monitors: Option<MonitorSetup>,
    group: Option<MonitorGroup>,
    /// The KLID announced to the server and given to the displays' input mappers.
    keyboard_layout: u32,
    /// Clipboard and shared folder, set when the session starts.
    channels: TabChannels,
    /// The ceremony in progress and the sites the administrator's list refused.
    webauthn: WebAuthnStatus,
    /// The gates a policy change made stricter while this session held what they forbid; shown
    /// as warnings until the next connect, which resolves the policy again.
    tightened: Vec<Tightened>,
    /// Why the current connection draws without the graphics pipeline: it failed on an earlier
    /// connection of this session. Shown as a warning until a session started by hand connects.
    graphics_fallback: Option<String>,
    /// The session drew the desktop (a frame arrived).
    first_frame: bool,
    /// The latest attempt ended in a refused sign-in; cleared once connected. A retry asks for
    /// the password then unless the vault's account is not one `server_sign_in` saw refused.
    auth_failed: bool,
    /// The RD Gateway refused the gateway account (or its policies the connection) this
    /// session: the next try asks for the gateway account, not the server's password, unless
    /// the vault's gateway account is not one `gateway_sign_in` saw refused.
    gateway_refused: bool,
    /// The server accounts the tab signs in with and saw refused since it last connected.
    server_sign_in: SignInGuard,
    /// The RD Gateway accounts likewise.
    gateway_sign_in: SignInGuard,
    /// The gateway account of a session that waits for its display size.
    gateway_account: Option<GatewayAccount>,
    /// Where an automatic reconnect of a saved session went ([`retry`]).
    retargeted: Slot<RdpTarget>,
    /// The server's auto-reconnect cookie and the account a manual reconnect resumes with.
    resume: TabResume,
    /// The certificates trusted for this tab only.
    trust: TabTrust,
    /// What the tab body shows ([`RdpTab`]).
    chrome: SharedSnapshot,
    _guard: Option<LiveGuard>,
}

/// The RDP session registry. See the module docs.
pub struct RdpSessions {
    data_dir: Option<PathBuf>,
    vault: VaultSlot,
    trust: Option<Arc<CertificateTrust>>,
    /// The RD Gateways' certificates, kept apart from the servers'.
    gateway_trust: Option<Arc<CertificateTrust>>,
    trust_asks: mpsc::UnboundedSender<TrustAsk>,
    asks: Option<mpsc::UnboundedReceiver<TrustAsk>>,
    /// WebAuthn questions and reports of the session threads, and their receiver until the
    /// prompt task takes it.
    webauthn_asks: mpsc::UnboundedSender<WebAuthnAsk>,
    webauthn_rx: Option<mpsc::UnboundedReceiver<WebAuthnAsk>>,
    /// Finds the platform's authenticator access (tests replace it).
    webauthn_backend: BackendSource,
    /// The administrator's WebAuthn site list as of the latest connect.
    sites: Option<SiteAllowlist>,
    /// The buttons of the tab bodies, and their receiver until the prompt task takes it.
    tab_actions: mpsc::UnboundedSender<(TabId, TabAction)>,
    tab_action_rx: Option<mpsc::UnboundedReceiver<(TabId, TabAction)>>,
    prompts: PromptQueue,
    entries: BTreeMap<TabId, Entry>,
    /// User names entered this run, by tab key (the model has none); the account dialog
    /// prefills the credential's username before them.
    usernames: HashMap<String, String>,
    /// RD Gateway user names entered this run, by tab key.
    gateway_usernames: HashMap<String, String>,
    /// The monitor choice made this run that differs from the session's saved one, by tab
    /// key.
    monitor_choices: HashMap<String, RdpMonitorChoice>,
    /// Lists the local monitors (the platform's; tests replace it).
    monitor_source: fn() -> Vec<Monitor>,
    tracker: Option<LiveTracker>,
    /// The channels the admin policy allows, as of the latest connect.
    gate: RdpChannelGate,
    /// The proxy settings as of the latest connect, to read a saved session again on reconnect.
    proxy: ProxyMode,
    locked_proxy: bool,
    /// Reads the protocol profiles connects resolve over.
    profiles: ProfileInputs,
    /// Opens the chains of sessions behind jump hosts or proxies (set by the app).
    chains: Option<ChainSource>,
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
        let (webauthn_asks, webauthn_rx) = mpsc::unbounded_channel();
        let (tab_actions, tab_action_rx) = mpsc::unbounded_channel();
        Self {
            data_dir: None,
            vault: VaultSlot::default(),
            trust: None,
            gateway_trust: None,
            trust_asks: tx,
            asks: Some(rx),
            webauthn_asks,
            webauthn_rx: Some(webauthn_rx),
            webauthn_backend: transitus_rdp::channels::webauthn::platform_backend,
            sites: None,
            tab_actions,
            tab_action_rx: Some(tab_action_rx),
            prompts: PromptQueue::default(),
            entries: BTreeMap::new(),
            usernames: HashMap::new(),
            gateway_usernames: HashMap::new(),
            monitor_choices: HashMap::new(),
            monitor_source: crate::monitors::local_monitors,
            tracker: None,
            gate: RdpChannelGate::default(),
            proxy: ProxyMode::default(),
            locked_proxy: false,
            profiles: ProfileInputs::default(),
            chains: None,
        }
    }
}

impl RdpSessions {
    /// Connects for real: saved sessions and certificate pins in `data_dir` (the RD Gateways'
    /// apart from the servers'), passwords from `vault` when unlocked.
    /// `forbid_changed_identity_update` is the admin policy: the trust layer refuses a
    /// changed certificate and the prompt offers no update.
    pub fn open_system(
        &mut self,
        data_dir: &Path,
        vault: VaultSlot,
        forbid_changed_identity_update: bool,
    ) {
        let trust = |pins: FilePinStore| {
            Arc::new(
                CertificateTrust::new(Arc::new(pins))
                    .with_forbid_changed_update(forbid_changed_identity_update),
            )
        };
        self.trust = Some(trust(FilePinStore::new(FilePinStore::default_path(
            data_dir,
        ))));
        self.gateway_trust = Some(trust(FilePinStore::gateways(data_dir)));
        self.prompts
            .set_forbid_changed_update(forbid_changed_identity_update);
        self.data_dir = Some(data_dir.to_owned());
        self.profiles = ProfileInputs::with_vault(vault.clone());
        self.vault = vault;
    }

    /// Applies the admin policy to the certificates decided and the prompts shown from now
    /// on; the pins and certificates accepted so far stay.
    pub fn set_forbid_changed_update(&mut self, forbid: bool) {
        for trust in self.trust.iter().chain(&self.gateway_trust) {
            trust.set_forbid_changed_update(forbid);
        }
        self.prompts.set_forbid_changed_update(forbid);
    }

    /// Connects sessions with a jump host or proxy through `chains`, which shares the terminal
    /// sessions' host key checks and prompts.
    pub fn use_chains(&mut self, chains: Option<ChainSource>) {
        self.chains = chains;
    }

    /// Counts sessions with the windows' tracker (leak tests).
    pub fn set_tracker(&mut self, tracker: LiveTracker) {
        self.tracker = Some(tracker);
    }

    /// The task that delivers certificate questions and the tab bodies' buttons; start it once
    /// at boot.
    pub fn prompt_task(&mut self) -> Task<Message> {
        let asks = self
            .asks
            .take()
            .map(|rx| Task::run(stream(rx), Message::Trust));
        let webauthn = self
            .webauthn_rx
            .take()
            .map(|rx| Task::run(stream(rx), Message::WebAuthn));
        let tabs = self
            .tab_action_rx
            .take()
            .map(|rx| Task::run(stream(rx), |(tab, action)| Message::Tab(tab, action)));
        Task::batch(asks.into_iter().chain(webauthn).chain(tabs))
    }

    /// Whether a prompt dialog is waiting.
    pub fn has_prompt(&self) -> bool {
        !self.prompts.is_empty()
    }

    /// Lists `saved` at the account dialogs, as the vault stands now.
    pub fn refresh_saved(&mut self, saved: &SavedCredentials) {
        self.prompts.refresh_saved(saved);
    }

    /// Whether a certificate question waits; the periodic update runs meanwhile so the question
    /// goes when its session vanishes.
    pub fn has_trust_question(&self) -> bool {
        self.prompts.has_trust()
    }

    /// Whether a security key touch dialog waits; its countdown needs a redraw every second.
    pub fn has_touch_countdown(&self) -> bool {
        self.prompts.has_touch()
    }

    /// Who the dialog on screen is for.
    pub fn dialog_owner(&self) -> Option<DialogOwner> {
        self.prompts.front_owner()
    }

    /// The tabs an account dialog or a certificate question waits on.
    pub fn tabs_waiting(&self) -> impl Iterator<Item = TabId> + '_ {
        self.prompts.tabs_waiting()
    }

    /// Starts, pauses and stops the connect clocks of the tabs at `now`; a tab's is paused
    /// while `paused` says a prompt waits on it.
    pub fn sync_connect_clocks(&mut self, now: std::time::Instant, paused: impl Fn(TabId) -> bool) {
        self.prompts.prune();
        for (tab, entry) in &mut self.entries {
            if entry.connection.sync_clock(now, paused(*tab)) {
                entry.sync_chrome(*tab);
            }
        }
    }

    /// Drops every tab's cookie and held account, for the tabs' live sessions too: a locked
    /// vault takes back what lets a reconnect skip the account dialog.
    pub fn forget_resume(&mut self) {
        for entry in self.entries.values_mut() {
            entry.resume.forget();
        }
    }

    /// The session Save as new session prefills for RDP tab `tab`: a one-time connect's, else
    /// the one its quick key names; `None` for a saved session's tab.
    pub fn adhoc_session(&self, tab: TabId) -> Option<Session> {
        let target = &self.entries.get(&tab)?.target;
        target
            .one_time
            .as_ref()
            .and_then(OneTimeLogin::to_saved_session)
            .or_else(|| target.key.to_saved_session())
    }

    /// The saved session the one-time connect of RDP tab `tab` started from.
    pub fn one_time_source(&self, tab: TabId) -> Option<SessionId> {
        self.entries.get(&tab)?.target.one_time.as_ref()?.source
    }

    /// The key of RDP tab `tab`.
    pub fn key(&self, tab: TabId) -> Option<&RdpKey> {
        self.entries.get(&tab).map(|entry| &entry.target.key)
    }

    /// The tab's connection state (the automation host reports it).
    pub fn state(&self, tab: TabId) -> Option<&ConnectionState> {
        self.entries.get(&tab).map(|entry| entry.connection.state())
    }

    /// Connects saved session `id` when it is an RDP session; `None` for any other protocol
    /// (the terminal integration connects those).
    pub fn connect_saved(
        &mut self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<Effects> {
        self.remember_policy(effective, locked);
        let target = self.saved_target(id, &effective.proxy, locked.proxy)?;
        Some(self.ask_account(target, None, false))
    }

    /// [`Self::connect_saved`] for a script or the local API: a session whose tag credential, or
    /// a jump host's, is not known before the vault's first unlock is refused. The reconnects of
    /// a session that was connected are those of any other.
    pub fn connect_unattended(
        &mut self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<Effects> {
        self.remember_policy(effective, locked);
        let target = self.profiles.unattended().saved_target(
            self.data_dir.as_deref(),
            id,
            &effective.proxy,
            locked.proxy,
        )?;
        Some(self.ask_account(target, None, false))
    }

    /// Connects a one-time connect resolved to `plan` when it opens RDP; `None` otherwise. The
    /// saved session is connected as stored, another protocol's session like a quick connect
    /// (`spec::one_time`).
    pub fn connect_one_time(
        &mut self,
        plan: &OneTimePlan,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<Effects> {
        if plan.protocol() != ProfileProtocol::Rdp {
            return None;
        }
        self.remember_policy(effective, locked);
        let target = match &plan.target {
            PlanTarget::Session(session) => self.profiles.one_time_target(
                self.data_dir.as_deref(),
                session.id,
                &plan.login,
                &effective.proxy,
                locked.proxy,
            ),
            PlanTarget::Quick { request, .. } => {
                self.quick_target(request, request.port_typed, &effective.proxy)
            }
        }?;
        let login = plan.login.clone();
        Some(self.ask_account(
            target.map(|target| target.with_one_time(login)),
            None,
            false,
        ))
    }

    /// Keeps the settings a connect reads, as of this connect.
    fn remember_policy(&mut self, effective: &EffectiveSettings, locked: &LockedFields) {
        self.gate = effective.rdp_channels;
        self.sites.clone_from(&effective.rdp_webauthn_sites);
        self.proxy.clone_from(&effective.proxy);
        self.locked_proxy = locked.proxy;
    }

    /// Connects a quick connect when it is RDP; `None` otherwise.
    pub fn connect_quick(
        &mut self,
        request: &QuickConnect,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<Effects> {
        if request.protocol != QuickProtocol::Rdp {
            return None;
        }
        self.remember_policy(effective, locked);
        let target = self.quick_target(request, request.port_typed, &effective.proxy)?;
        Some(self.ask_account(target, None, false))
    }

    /// The target of a quick connect over the default profile as it is now.
    fn quick_target(
        &self,
        request: &QuickConnect,
        port_typed: bool,
        proxy: &ProxyMode,
    ) -> Option<Result<RdpTarget, String>> {
        let profiles = self.profiles.load(self.data_dir.as_deref());
        let defaults = QuickProfile::new(&profiles, ProfileProtocol::Rdp, port_typed);
        RdpTarget::quick(request, &defaults, proxy)
    }

    /// The target of saved session `id` with its jump host sessions resolved from the store;
    /// `None` when it is gone or not an RDP session.
    fn saved_target(
        &self,
        id: SessionId,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<RdpTarget, String>> {
        self.profiles
            .saved_target(self.data_dir.as_deref(), id, proxy, locked_proxy)
    }

    /// The hook that reads the saved session of `tab` again before each automatic reconnect of
    /// the session starting now (its channels planned from `channels`), and points the tab at
    /// where that reconnect goes; `None` for a quick or one-time tab, which keeps its target.
    fn saved_retry(&mut self, tab: TabId, channels: RdpChannelSettings) -> Option<SavedRetry> {
        let entry = self.entries.get_mut(&tab)?;
        // A one-time connect keeps the target it connected with.
        if entry.target.one_time.is_some() {
            return None;
        }
        let saved =
            SavedResolver::for_key(self.data_dir.as_deref(), &entry.target.key.to_string())?;
        entry.retargeted = Slot::default();
        Some(SavedRetry {
            saved,
            tab,
            running: entry.target.clone(),
            channels,
            gate: self.gate,
            proxy: self.proxy.clone(),
            locked_proxy: self.locked_proxy,
            profiles: self.profiles.clone(),
            chains: self.chains.clone(),
            retargeted: entry.retargeted.clone(),
            gateway: None,
        })
    }

    /// The settings the session of `key` resolves to now: a saved session over its profile, a
    /// quick connect over the default profile; `None` for a session that is gone or no longer
    /// RDP.
    fn resolved_settings(&self, key: &RdpKey) -> Option<RdpSettings> {
        match key {
            RdpKey::Saved(id) => {
                let dir = self.data_dir.as_deref()?;
                let resolved = self.profiles.resolve(dir, SavedSession::found(dir, *id)?);
                resolved.saved.session.protocol.rdp()
            }
            RdpKey::Quick { .. } => {
                let profiles = self.profiles.load(self.data_dir.as_deref());
                Some(QuickProfile::new(&profiles, ProfileProtocol::Rdp, true).rdp())
            }
        }
    }

    /// The channel settings the session of `key` resolves to now; the defaults (the
    /// clipboard both ways, nothing else) when it is gone.
    fn channel_settings(&self, key: &RdpKey) -> RdpChannelSettings {
        self.resolved_settings(key)
            .map_or_else(RdpChannelSettings::default, |settings| settings.channels())
    }

    /// The monitors the session of `key` resolves to; the tab when none or when the choice is
    /// not valid.
    fn saved_monitors(&self, key: &RdpKey) -> RdpMonitorChoice {
        self.resolved_settings(key)
            .map(|settings| settings.monitors)
            .filter(|monitors| monitors.validate().is_ok())
            .unwrap_or_default()
    }

    /// Where the account dialog's monitor picker starts: what was picked for `key` this run,
    /// else the saved choice.
    fn monitor_choice(&self, key: &RdpKey) -> RdpMonitorChoice {
        self.monitor_choices
            .get(&key.to_string())
            .cloned()
            .unwrap_or_else(|| self.saved_monitors(key))
    }

    /// Keeps `chosen` for this run when it is not the saved choice.
    fn remember_monitors(&mut self, key: &RdpKey, chosen: RdpMonitorChoice) {
        if chosen == self.saved_monitors(key) {
            self.monitor_choices.remove(&key.to_string());
        } else {
            self.monitor_choices.insert(key.to_string(), chosen);
        }
    }

    /// The monitor windows of `group` closed: their session ends; the tab stays.
    pub fn monitor_groups_closed(&mut self, groups: &[MonitorGroup]) {
        let tabs: Vec<TabId> = self
            .entries
            .iter_mut()
            .filter(|(_, entry)| entry.group.is_some_and(|group| groups.contains(&group)))
            .map(|(tab, entry)| {
                entry.group = None;
                *tab
            })
            .collect();
        for tab in tabs {
            if !self
                .entries
                .get(&tab)
                .is_some_and(|entry| entry.connection.state().is_disconnected())
            {
                self.disconnect(tab);
            }
        }
    }

    /// Closes the monitor windows of `tab`'s session, if it has any open.
    fn close_monitor_windows(
        &mut self,
        tab: TabId,
        windows: &mut WindowModes,
    ) -> Task<window_modes::Message> {
        match self
            .entries
            .get_mut(&tab)
            .and_then(|entry| entry.group.take())
        {
            Some(group) => windows.close_monitor_windows(group),
            None => Task::none(),
        }
    }

    /// Ends the tab's session and keeps the tab.
    pub fn disconnect(&mut self, tab: TabId) {
        if let Some(entry) = self.entries.get_mut(&tab) {
            entry.connection.disconnect_by_user();
            entry.waiting = None;
            entry.gateway_account = None;
            // A session the user ended is not resumed.
            entry.resume.forget();
            entry.channels.release(entry.session.as_ref());
            if let Some(session) = &entry.session {
                session.disconnect();
            }
            entry.sync_chrome(tab);
        }
    }

    /// The snapshot of `tab`'s body, putting an [`RdpTab`] on the tab first when it has none.
    fn chrome(&self, windows: &mut WindowModes, tab: TabId, target: &RdpTarget) -> SharedSnapshot {
        if let Some((_, chrome)) = windows.display_tab_mut::<RdpTab>(tab) {
            chrome.set_action_bar(target.action_bar);
            chrome.set_bar_position(target.bar_position);
            return chrome.shared();
        }
        let Some(display) = display(windows, tab).map(|display| display.id()) else {
            return SharedSnapshot::default();
        };
        let chrome = RdpTab::new(tab, display, self.tab_actions.clone())
            .with_action_bar(target.action_bar)
            .with_bar_position(target.bar_position);
        let shared = chrome.shared();
        windows.attach_chrome(tab, Box::new(chrome));
        shared
    }

    /// Shows the current state of `tab` in its body.
    fn sync_chrome(&self, tab: TabId) {
        if let Some(entry) = self.entries.get(&tab) {
            entry.sync_chrome(tab);
        }
    }

    /// A button of `tab`'s body, when the body offers it now; a chord of the action bar goes to
    /// a connected session.
    fn on_tab_action(&mut self, tab: TabId, action: TabAction) -> Effects {
        if let TabAction::Send(combo) = action {
            self.send_combo(tab, combo);
            return Effects::none();
        }
        let Some(entry) = self.entries.get(&tab) else {
            return Effects::none();
        };
        if !entry.snapshot().actions().contains(&action) {
            return Effects::none();
        }
        match action {
            TabAction::Cancel => {
                self.disconnect(tab);
                Effects::none()
            }
            // A refused account is asked for again by any connect of the tab (`ask_with`).
            TabAction::Retry => self.ask_again(tab, Retype::default()),
            TabAction::EditCredentials => {
                // After the gateway refused its account, editing asks for that account.
                let retype = Retype {
                    password: entry.auth_failed || !entry.gateway_refused,
                    gateway: entry.gateway_refused,
                };
                self.ask_again(tab, retype)
            }
            TabAction::Send(_) => Effects::none(),
        }
    }

    /// Gives every open tab what its profiles hold now (a protocol profile was saved, deleted or
    /// made the default): the remote action bar and the tab title. A saved session is read again
    /// from the store, a quick tab resolves over the default profile; a tab whose saved session
    /// is gone keeps what it has. Tabs that did not change are not touched and nothing
    /// reconnects: connection units apply on the next connect.
    pub fn reapply_profiles(&mut self, windows: &mut WindowModes) {
        for (tab, entry) in &mut self.entries {
            let saved = match entry.target.key {
                RdpKey::Saved(id) => Some(id),
                RdpKey::Quick { .. } => None,
            };
            let Some(look) =
                self.profiles
                    .look(self.data_dir.as_deref(), saved, ProfileProtocol::Rdp)
            else {
                continue;
            };
            let target = &mut entry.target;
            let bar_changed = target.action_bar != look.action_bar;
            let position_changed = target.bar_position != look.bar_position;
            let title_changed = target.tab_title != look.tab_title;
            target.action_bar = look.action_bar;
            target.bar_position = look.bar_position;
            target.tab_title = look.tab_title;
            if bar_changed || position_changed {
                if let Some((_, chrome)) = windows.display_tab_mut::<RdpTab>(*tab) {
                    chrome.set_action_bar(look.action_bar);
                    chrome.set_bar_position(look.bar_position);
                }
                if let Some(group) = entry.group {
                    windows.set_monitor_action_bar(group, look.action_bar);
                    windows.set_monitor_bar_position(group, look.bar_position);
                }
            }
            if title_changed && let Some(user) = self.usernames.get(&target.key.to_string()) {
                let rule = TitleRule::new(
                    &target.tab_title,
                    &TabTitle::default(),
                    target.title_context(user),
                );
                windows.set_tab_title_rule(*tab, rule);
            }
        }
    }

    /// Makes RDP tab `tab` the tab of saved session `id` without reconnecting: its next connect
    /// reads the saved session, and the user names entered for it carry over. Returns whether
    /// `tab` is an RDP tab.
    pub fn rebind(&mut self, tab: TabId, id: SessionId) -> bool {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return false;
        };
        let old = entry.target.key.to_string();
        entry.target.key = RdpKey::Saved(id);
        entry.target.one_time = None;
        let new = entry.target.key.to_string();
        for names in [&mut self.usernames, &mut self.gateway_usernames] {
            if let Some(name) = names.remove(&old) {
                names.insert(new.clone(), name);
            }
        }
        true
    }

    /// Asks for the account of tab `tab` again and connects it.
    fn reconnect(&mut self, tab: TabId) -> Effects {
        self.ask_again(tab, Retype::default())
    }

    /// Asks for the account of tab `tab` (`retype`: what to ask for even when the vault has it)
    /// and connects it to the target it has now: a tab of a saved session reads the session
    /// again, so edits made since the tab opened apply; a quick or one-time tab keeps its
    /// target, and so does a tab whose session was deleted, with a notice.
    fn ask_again(&mut self, tab: TabId, retype: Retype) -> Effects {
        let Some(entry) = self.entries.get(&tab) else {
            return Effects::none();
        };
        let target = entry.target.clone();
        if let RdpKey::Saved(id) = target.key
            && target.one_time.is_none()
        {
            match self.saved_target(id, &self.proxy, self.locked_proxy) {
                Some(saved) => return self.ask_account_retyping(saved, Some(tab), retype),
                // Without a data directory there is no store to have lost the session from.
                None if self.data_dir.is_some() => self
                    .prompts
                    .notice(strings::TAB_MENU_SESSION_GONE.to_owned()),
                None => {}
            }
        }
        self.ask_account_retyping(Ok(target), Some(tab), retype)
    }

    /// Forgets the tab's session: its thread and connection end now.
    pub fn close(&mut self, tab: TabId) {
        self.entries.remove(&tab);
        // Its session is gone: questions it waits on are answered as denied or cancelled.
        self.prompts.end_webauthn(tab);
        self.prompts.prune();
    }

    /// The entry of `tab` if `generation` is its current session.
    fn current(&mut self, tab: TabId, generation: u64) -> Option<&mut Entry> {
        self.entries
            .get_mut(&tab)
            .filter(|entry| entry.generation == generation)
    }

    /// Whether `tab` is an RDP tab whose session takes input now (the tab menu's Send action).
    pub fn can_send_keys(&self, tab: TabId) -> bool {
        self.entries.get(&tab).is_some_and(|entry| {
            entry.session.is_some() && *entry.connection.state() == ConnectionState::Connected
        })
    }

    /// Sends `combo` to `tab`'s session, behind any input a paste holds back; whether `tab` is
    /// an RDP tab that could take it.
    pub fn send_combo(&mut self, tab: TabId, combo: KeyCombo) -> bool {
        if !self.can_send_keys(tab) {
            return false;
        }
        let Some(entry) = self.entries.get_mut(&tab) else {
            return false;
        };
        // No chord holds a paste key, so nothing new is held back here.
        let admitted = entry.channels.admit(combo.events());
        if let Some(session) = entry.session.as_ref().filter(|_| !admitted.send.is_empty()) {
            session.send_input(admitted.send);
        }
        true
    }

    /// Draws the first pending dialog over `base`; the caller picks the window
    /// ([`Self::dialog_owner`]).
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

/// Whether `tab` is the active tab of a tile, so its display is drawn and reports its size.
fn is_shown(windows: &WindowModes, tab: TabId) -> bool {
    windows
        .find_tab(tab)
        .and_then(|window| windows.workspace(window))
        .is_some_and(|workspace| workspace.visible_tabs().any(|shown| shown.id() == tab))
}

/// Runs `apply` on the tab's display and every display of its monitor windows.
fn for_each_display(
    windows: &mut WindowModes,
    tab: TabId,
    group: Option<MonitorGroup>,
    mut apply: impl FnMut(&mut RemoteDisplay),
) {
    if let Some(display) = display(windows, tab) {
        apply(display);
    }
    if let Some(group) = group {
        windows
            .monitor_displays_mut(group)
            .into_iter()
            .for_each(apply);
    }
}

/// Whether the tab's display or one of its monitor windows passes `test`.
fn any_display(
    windows: &mut WindowModes,
    tab: TabId,
    group: Option<MonitorGroup>,
    test: impl Fn(&RemoteDisplay) -> bool,
) -> bool {
    let mut passed = false;
    for_each_display(windows, tab, group, |display| passed |= test(display));
    passed
}

/// Whether the tab's display or one of its monitor windows holds the keyboard.
fn holds_keyboard(windows: &mut WindowModes, tab: TabId, group: Option<MonitorGroup>) -> bool {
    any_display(windows, tab, group, RemoteDisplay::has_keyboard)
}

/// Whether the user works in the tab's desktop, or just left it, so that a copy made there may
/// reach the local clipboard.
fn admits_server_copy(windows: &mut WindowModes, tab: TabId, group: Option<MonitorGroup>) -> bool {
    let now = std::time::Instant::now();
    any_display(windows, tab, group, |display| {
        display.had_keyboard_within(now, CLIPBOARD_GRACE)
    })
}

impl Entry {
    /// A first entry for `target`: connecting, nothing started yet.
    fn new(
        target: RdpTarget,
        chrome: SharedSnapshot,
        keyboard_layout: u32,
        guard: Option<LiveGuard>,
    ) -> Self {
        let timeout = target.connect.per_attempt();
        Self {
            target,
            connection: SessionConnection::new().with_timeout(Some(timeout)),
            session: None,
            generation: 1,
            waiting: None,
            request: None,
            desktop: None,
            reconnect: None,
            first_connect: FirstConnect::default(),
            error_source: None,
            redirected: None,
            certificate: None,
            reason: None,
            monitors: None,
            group: None,
            keyboard_layout,
            channels: TabChannels::default(),
            webauthn: WebAuthnStatus::default(),
            tightened: Vec::new(),
            graphics_fallback: None,
            first_frame: false,
            auth_failed: false,
            gateway_refused: false,
            server_sign_in: SignInGuard::default(),
            gateway_sign_in: SignInGuard::default(),
            gateway_account: None,
            retargeted: Slot::default(),
            resume: TabResume::default(),
            trust: TabTrust::default(),
            chrome,
            _guard: guard,
        }
    }

    /// The settings of the session the tab starts now, signing in with `credentials`, before
    /// its channels: the target, the desktop and the tab's auto-reconnect cookie.
    fn session_config(&self, credentials: Credentials) -> RdpConfig {
        let target = &self.target;
        let mut config = RdpConfig::new(target.host.clone(), target.port, credentials);
        config.security = target.security;
        if target.inherited_login.is_some() {
            config.routing_cookie = RoutingCookie::Empty;
        }
        config.keyboard_layout = self.keyboard_layout;
        if let Some(request) = self.request {
            config.desktop = DesktopLayout::from_request(request, target.scale_percent);
        }
        config.monitors = self
            .monitors
            .as_ref()
            .map(|setup| MultiMonitor::new(setup.layout.clone(), setup.span));
        config.resume = self.resume.cookie.clone();
        config
    }

    /// Keeps the first connect's attempts in step with the lifecycle: a connection that came up
    /// ends them, a connect that failed hands its summary to the connection before the failure.
    fn first_connect_state(&mut self, state: TransportState) {
        match state {
            TransportState::Connected => self.first_connect.connected(),
            TransportState::Failed(_) => {
                if let Some(summary) = self.first_connect.gave_up() {
                    self.connection
                        .on_event(&TransportEvent::ConnectGaveUp(summary));
                }
            }
            _ => {}
        }
    }

    /// Shows the target an automatic reconnect switched the session to, if it did.
    fn follow_retarget(&mut self) {
        if let Some(target) = self.retargeted.take() {
            self.target.follow(&target);
        }
    }

    /// Remembers the size the tab's display asked for; whether it differs from the last one.
    fn note_request(&mut self, request: DisplayRequest) -> bool {
        self.request.replace(request) != Some(request)
    }

    /// What the tab body shows now.
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            state: self.connection.state().clone(),
            reason: self.reason.clone(),
            reconnect: self.reconnect,
            first_frame: self.first_frame,
            awaiting_start: self.waiting.is_some(),
            gateway_refused: self.gateway_refused,
            io_sentence: self.connection.io_sentence(),
            clock: self.connection.clock().cloned(),
            input: self.session.as_ref().map(RdpSession::input),
            barrier: self.channels.typing(),
        }
    }

    fn sync_chrome(&self, tab: TabId) {
        let snapshot = self.snapshot();
        let mut shown = self.chrome.lock_recover();
        if shown.body() != snapshot.body() {
            tracing::debug!(?tab, from = ?shown.body(), to = ?snapshot.body(), "rdp tab body changed");
        }
        *shown = snapshot;
    }

    /// Reads the local clipboard for this session to offer, for paste hold `paste` if any.
    fn read_local_clipboard(&self, tab: TabId, paste: Option<u64>) -> Task<Message> {
        let generation = self.generation;
        iced::clipboard::read().map(move |text| Message::LocalClipboard {
            tab,
            generation,
            text,
            paste,
        })
    }

    /// Releases paste hold `hold` after [`PASTE_FALLBACK`] if the server has not answered.
    fn paste_fallback(&self, tab: TabId, hold: u64) -> Task<Message> {
        let generation = self.generation;
        let wait = async { tokio::time::sleep(PASTE_FALLBACK).await };
        Task::perform(wait, move |()| Message::PasteDue {
            tab,
            generation,
            hold,
        })
    }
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
