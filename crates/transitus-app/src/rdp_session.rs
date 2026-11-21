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
//! server's auto-reconnect cookie ([`resume`]), and after a refused sign-in they ask for the
//! password even when the vault has one. Automatic reconnects ask nothing: a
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

pub mod channels;
pub mod gateway;
pub mod keys;
pub mod monitor_picker;
pub mod prompt;
pub mod resume;
pub mod retry;
pub mod tab;
mod vault_read;
pub mod webauthn;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use iced::{Element, Task, window};
use tokio::sync::{mpsc, oneshot};
use transitus_core::logging::Secret;
use transitus_core::model::{
    ConnectAttemptsSettings, CredentialRef, GatewayCredential, ProfileProtocol, ProtocolConfig,
    ProxyChoice, RdpBarPosition, RdpChannelGate, RdpChannelSettings, RdpGatewayUsage,
    RdpMonitorChoice, RdpSecurity, RdpSettings, RemoteDesktopUiSettings, Session, SessionId,
};
use transitus_core::settings::{
    EffectiveSettings, LockedFields, ProxyMode, SiteAllowlist, Tightened,
};
use transitus_core::tab_title::{TabTitle, TitleContext};
use transitus_display::{
    ClipboardError, DesktopSurfaces, DisplayRequest, KeyCombo, KeyboardLayout, Monitor,
};
use transitus_proto::attempts::Retrying;
use transitus_proto::transport::{TransportError, TransportEvent, TransportState};
use transitus_rdp::{
    BoxFuture, CertificateRole, CertificateTrust, ConnectAttempts, Connection, Credentials,
    DesktopLayout, Dialer, FilePinStore, Fingerprint, H264Library, MultiMonitor, RdpConfig,
    RdpEvent, RdpSession, RoutingCookie, SessionEnv, TrustDecision, TrustPrompter,
    UntrustedCertificate, sync_stream,
};
use transitus_ssh::jump::{ChainConnector, ProxyChain, SessionLookup};

use self::channels::{PASTE_FALLBACK, TabChannels};
use self::gateway::{GatewayAccount, GatewayLeg, GatewayTarget};
use self::monitor_picker::{MonitorPicker, MonitorSetup};
use self::prompt::{AccountRequest, GatewayAsk, Outcome, PromptQueue, TrustAsk, TrustReply};
use self::resume::TabResume;
use self::retry::{Retargeted, SavedRetry};
use self::tab::{RdpTab, SharedSnapshot, Snapshot, TabAction};
use self::vault_read::{Reading, VaultPasswords};
use self::webauthn::{
    AppWebAuthnPrompter, BackendSource, PolicySiteFilter, TouchAsk, WebAuthnAsk, WebAuthnStatus,
    WebAuthnWiring,
};
use crate::credential_origin::{InheritedCredentialPolicy, InheritedUse, Transport};
use crate::dialogs;
use crate::dialogs::home::DialogOwner;
use crate::keyboard_layout::KeyboardLayoutChoice;
use crate::monitor_windows::MonitorGroup;
use crate::panels::session_tree::{QuickConnect, QuickProtocol, key_address, parse_key_address};
use crate::remote_attempts::FirstConnect;
use crate::remote_profiles::{ProfileInputs, QuickProfile, ResolvedSession};
use crate::session::ChainSource;
use crate::session::connect::{ConnectError, ConnectionState, DisconnectReason, SessionConnection};
use crate::session::spec::{
    CredentialUsername, SavedResolver, SavedSession, folder_for_title, local_username, quick_chain,
    session_chain,
};
use crate::session::status_bar::{
    BarAction, SessionDetails, SessionSegment, SftpButton, clean_remote_text, offered_actions,
};
use crate::session_lock::VaultSlot;
use crate::strings;
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::window_modes::{self, WindowModes};
use crate::workspace::{self, Content, LiveGuard, LiveTracker, TabId, TitleRule};

/// Longest failure reason the connecting card shows between two attempts, in characters.
const RETRY_REASON_CHARS: usize = 120;

/// How long a new session waits for its display to report a size before it connects anyway.
pub const START_FALLBACK: Duration = Duration::from_millis(750);

/// The key an RDP tab carries (kept apart from terminal session keys, so the terminal
/// integration skips these tabs on a layout restore).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RdpKey {
    Saved(SessionId),
    /// A connect bar entry; `username` is the `user@` typed with it.
    Quick {
        host: String,
        port: u16,
        username: Option<String>,
    },
}

impl RdpKey {
    /// The user typed with a quick connect.
    fn quick_username(&self) -> Option<&str> {
        match self {
            Self::Quick { username, .. } => username.as_deref(),
            Self::Saved(_) => None,
        }
    }

    /// The session that saves a quick connect, to prefill the session editor; `None` for a
    /// saved key.
    pub fn to_saved_session(&self) -> Option<Session> {
        let Self::Quick {
            host,
            port,
            username,
        } = self
        else {
            return None;
        };
        QuickConnect {
            protocol: QuickProtocol::Rdp,
            username: username.clone(),
            host: host.clone(),
            port: *port,
            port_typed: true,
        }
        .to_saved_session()
    }
}

impl fmt::Display for RdpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Saved(id) => write!(f, "rdp:saved:{}", id.0),
            Self::Quick {
                host,
                port,
                username,
            } => write!(
                f,
                "rdp:quick:{}",
                key_address(username.as_deref(), host, *port)
            ),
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
        let (username, host, port) = parse_key_address(quick).ok_or(())?;
        Ok(Self::Quick {
            host,
            port,
            username,
        })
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
    /// The per-attempt timeout and the total attempts of a connect; the attempts also bound the
    /// reconnects after a lost connection.
    pub connect: ConnectAttemptsSettings,
    /// Jump hosts and proxies before the server (the tunnel); `None` connects directly.
    pub chain: Option<Box<ProxyChain>>,
    /// What the session's tab shows; the default profile's choice for a quick connect.
    pub tab_title: TabTitle,
    /// The name of the saved session's folder, read only when the tab title shows it.
    pub folder: Option<String>,
    /// Whether the tab shows the remote action bar's chords: the resolved unit.
    pub action_bar: bool,
    /// The edge of the display the remote action bar sits on: the resolved unit.
    pub bar_position: RdpBarPosition,
    /// The credential a protocol profile gave, always used (the certificate is checked before
    /// CredSSP or the logon); the certificate question names it and the user name stays out of
    /// the routing cookie sent before the TLS handshake.
    pub inherited_login: Option<InheritedUse>,
    /// The RD Gateway the server is reached through ([`gateway`]); never together with `chain`.
    pub gateway: Option<GatewayTarget>,
}

impl RdpTarget {
    /// The target of a saved session; `None` when it is not an RDP session, an error text when
    /// it cannot be connected. `session` is resolved (every unit at its effective value, see
    /// [`ProfileInputs::resolve`]) and `lookup` resolves jump-host sessions the same way. While
    /// the admin policy locks the proxy (`locked_proxy`) the session's own proxy, inherited or
    /// not, is ignored and only the app-wide `proxy` applies.
    pub fn from_session<L: SessionLookup + ?Sized>(
        session: &Session,
        lookup: &L,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<Self, String>> {
        let ProtocolConfig::Rdp(rdp) = &session.protocol else {
            return None;
        };
        let settings = rdp.settings();
        let connection = session.protocol.effective_connection();
        // A gateway is dialled directly or not at all (a locked proxy refuses it too).
        let (gateway, chain) = match settings.gateway.via() {
            Some(gateway) => {
                let own_route = connection.connect_through != ProxyChoice::Direct;
                match GatewayTarget::resolve(
                    gateway,
                    own_route,
                    proxy,
                    (&rdp.host, rdp.dial_port()),
                ) {
                    Ok(gateway) => (Some(gateway), None),
                    Err(refused) => return Some(Err(refused)),
                }
            }
            None => match session_chain(session, lookup, proxy, locked_proxy) {
                Ok(chain) => (None, chain),
                Err(err) => return Some(Err(err.to_string())),
            },
        };
        Some(Ok(Self {
            key: RdpKey::Saved(session.id),
            title: session.name.clone(),
            host: rdp.host.clone(),
            port: rdp.dial_port(),
            security: settings.security,
            credential: connection.login.credential.id(),
            scale_percent: settings.scale.percent(),
            connect: rdp.connect_settings(),
            chain: chain.map(Box::new),
            tab_title: session.terminal.tab_title.clone(),
            folder: None,
            action_bar: rdp
                .action_bar
                .unwrap_or_else(|| RemoteDesktopUiSettings::builtin().action_bar),
            bar_position: settings.action_bar_position,
            inherited_login: None,
            gateway,
        }))
    }

    /// The target of `resolved`, with what of its login (and of its gateway's) a protocol
    /// profile gave; `None` when it is not an RDP session.
    pub fn from_resolved(
        resolved: &ResolvedSession,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<Self, String>> {
        let target = Self::from_session(
            &resolved.saved.session,
            &resolved.lookup(),
            proxy,
            locked_proxy,
        )?;
        let inherited =
            InheritedCredentialPolicy::decide(Transport::Rdp, resolved.inherited_login.clone());
        Some(target.map(|mut target| {
            if let Some(gateway) = &mut target.gateway {
                gateway.inherited = match gateway.credential {
                    GatewayCredential::SameAsSession => inherited.clone(),
                    GatewayCredential::Use(_) => InheritedCredentialPolicy::decide(
                        Transport::Rdp,
                        resolved.inherited_gateway.clone(),
                    ),
                    GatewayCredential::Ask => None,
                };
            }
            Self {
                inherited_login: inherited,
                ..target
            }
        }))
    }

    /// The question line about the inherited credential this target signs in with.
    fn sign_in_note(&self) -> Option<String> {
        InheritedUse::note_of(self.inherited_login.as_ref())
    }

    /// A quick connect: the behaviour and port of the default profile (`defaults`), no
    /// credential or jump host; the app-wide proxy applies. A typed `user@` starts the account
    /// dialog's user field.
    pub fn quick(
        request: &QuickConnect,
        defaults: &QuickProfile,
        proxy: &ProxyMode,
    ) -> Option<Result<Self, String>> {
        if request.protocol != QuickProtocol::Rdp {
            return None;
        }
        let port = defaults.port(request.port);
        let chain = match quick_chain(&request.host, port, proxy) {
            Ok(chain) => chain,
            Err(err) => return Some(Err(err.to_string())),
        };
        let settings = defaults.rdp();
        let title = QuickConnect {
            port,
            ..request.clone()
        }
        .title();
        Some(Ok(Self {
            key: RdpKey::Quick {
                host: request.host.clone(),
                port,
                username: request.username.clone(),
            },
            title,
            host: request.host.clone(),
            port,
            security: settings.security,
            credential: None,
            scale_percent: settings.scale.percent(),
            connect: defaults.connect(),
            chain: chain.map(Box::new),
            tab_title: defaults.tab_title(),
            folder: None,
            action_bar: defaults.action_bar(),
            bar_position: settings.action_bar_position,
            inherited_login: None,
            gateway: None,
        }))
    }

    /// The properties the tab title can show; `user` is the account the connection signs in with.
    pub fn title_context(&self, user: &str) -> TitleContext {
        TitleContext {
            session: self.title.clone(),
            host: Some(self.host.clone()),
            port: Some(self.port),
            user: Some(user.to_owned()),
            protocol: "rdp",
            folder: self.folder.clone(),
            title: None,
        }
    }

    /// `host:port` for dialogs and the status bar.
    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Opens the byte stream of every connection attempt: direct TCP, the chain through
    /// `chains` (the hops log in as the local user and ask their prompts for `tab`), or the RD
    /// Gateway through `gateway`, the session's gateway leg; a target with a gateway and no leg
    /// is not dialled at all. The server is still addressed by `host`, so certificate pins and
    /// NLA are not tied to the tunnel.
    pub fn dialer(
        &self,
        chains: Option<&ChainSource>,
        tab: TabId,
        gateway: Option<&GatewayLeg>,
    ) -> Result<Dialer, String> {
        if let Some(target) = &self.gateway {
            let leg = gateway.ok_or_else(|| strings::SESSION_NOT_AVAILABLE.to_owned())?;
            return Ok(leg.dialer(
                target,
                &self.host,
                self.port,
                self.connect.per_attempt() / 2,
            ));
        }
        let Some(chain) = &self.chain else {
            return Ok(Dialer::tcp(self.host.clone(), self.port));
        };
        let connector = chains
            .and_then(|chains| chains(&local_username(), Some(tab)))
            .ok_or_else(|| strings::SESSION_NOT_AVAILABLE.to_owned())?;
        Ok(Self::chain_dialer(connector, ProxyChain::clone(chain)))
    }

    /// A dialer that opens `chain` anew for each attempt, reconnects included. A tunnel has no
    /// local socket address, so the server is told an unspecified one.
    /// A server redirection is followed through the same hops to the new destination (the system
    /// proxy bypass list is not asked again for it).
    pub fn chain_dialer(connector: ChainConnector, chain: ProxyChain) -> Dialer {
        let destination = chain.destination();
        let (host, port) = (destination.host.clone(), destination.port);
        Dialer::routed(host, port, move |host, port| {
            let connector = connector.clone();
            let destination = chain.destination();
            let chain = if (destination.host.as_str(), destination.port) == (host, port) {
                Ok(chain.clone())
            } else {
                ProxyChain::new(chain.hops().to_vec(), host, port)
            };
            Box::pin(async move {
                let chain = chain.map_err(io::Error::other)?;
                let tunnel = connector
                    .open(&chain)
                    .await
                    .map_err(|error| TransportError::from(error).into_io())?;
                Ok(Connection::tunnelled(sync_stream(tunnel)))
            })
        })
    }

    /// `hop -> hop -> server` when the connection goes through a chain, `RD Gateway gateway ->
    /// server` through a gateway.
    pub fn route(&self) -> Option<String> {
        if let Some(gateway) = &self.gateway {
            return Some(gateway.route(&self.endpoint()));
        }
        self.chain.as_deref().map(ProxyChain::describe)
    }

    /// Whether `other` connects the same way: the same endpoint, security mode, route, gateway
    /// and reconnect count.
    pub fn connects_like(&self, other: &Self) -> bool {
        self.host == other.host
            && self.port == other.port
            && self.security == other.security
            && self.chain == other.chain
            && self.same_gateway(other)
            && self.connect == other.connect
    }

    /// This target under the admin policy `gate`: refused when the policy requires an RD Gateway and
    /// the session has none, and sent through the gateway on every connection when it does.
    pub fn under(mut self, gate: &RdpChannelGate) -> Result<Self, &'static str> {
        if !gate.permits_route(self.gateway.is_some()) {
            return Err(strings::RDP_GATEWAY_REQUIRED);
        }
        if let Some(gateway) = &mut self.gateway
            && gate.gateway_required
        {
            gateway.usage = RdpGatewayUsage::Always;
        }
        Ok(self)
    }

    /// Whether `other` goes through the same RD Gateway signed in to the same way, or neither
    /// has one.
    pub fn same_gateway(&self, other: &Self) -> bool {
        match (&self.gateway, &other.gateway) {
            (Some(ours), Some(theirs)) => ours.same_as(theirs),
            (None, None) => true,
            _ => false,
        }
    }

    /// Takes `other`'s endpoint, security mode, route and connect attempts (what an automatic
    /// reconnect applies); the names, the credential, where it came from and the display scale
    /// stay.
    pub fn follow(&mut self, other: &Self) {
        self.host.clone_from(&other.host);
        self.port = other.port;
        self.security = other.security;
        self.chain.clone_from(&other.chain);
        self.connect = other.connect.clone();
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

/// What the account dialog asks for even when the vault has it: the server password after the
/// server refused the sign-in, the RD Gateway account after the gateway refused its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Retype {
    password: bool,
    gateway: bool,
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
    /// The session drew the desktop (a frame arrived).
    first_frame: bool,
    /// The latest attempt ended in a refused sign-in; cleared once connected. Every retry
    /// asks for the password then.
    auth_failed: bool,
    /// The RD Gateway refused the gateway account (or its policies the connection) this
    /// session: the next try asks for the gateway account, not the server's password.
    gateway_refused: bool,
    /// The gateway account of a session that waits for its display size.
    gateway_account: Option<GatewayAccount>,
    /// Where an automatic reconnect of a saved session went ([`retry`]).
    retargeted: Retargeted,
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
    /// The OpenH264 library the admin policy names, as of the latest connect; `None` looks in
    /// the data folder.
    h264_library: Option<PathBuf>,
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
            h264_library: None,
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

    /// Whether `tab` is an RDP tab.
    #[cfg(test)]
    pub fn contains(&self, tab: TabId) -> bool {
        self.entries.contains_key(&tab)
    }

    /// The key of RDP tab `tab`.
    pub fn key(&self, tab: TabId) -> Option<&RdpKey> {
        self.entries.get(&tab).map(|entry| &entry.target.key)
    }

    /// The tab's connection state (the automation host reports it).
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
        locked: &LockedFields,
    ) -> Option<Effects> {
        self.remember_policy(effective, locked);
        let target = self.saved_target(id, &effective.proxy, locked.proxy)?;
        Some(self.ask_account(target, None, false))
    }

    /// Keeps the settings a connect reads, as of this connect.
    fn remember_policy(&mut self, effective: &EffectiveSettings, locked: &LockedFields) {
        self.gate = effective.rdp_channels;
        self.sites.clone_from(&effective.rdp_webauthn_sites);
        self.h264_library.clone_from(&effective.rdp_h264_library);
        self.proxy.clone_from(&effective.proxy);
        self.locked_proxy = locked.proxy;
    }

    /// Where a connect looks for Cisco's OpenH264 library: the administrator's path, else the
    /// `openh264` folder of the data folder.
    fn h264_library(&self) -> Option<H264Library> {
        match &self.h264_library {
            Some(path) => Some(H264Library::at(path.clone())),
            None => self.data_dir.as_deref().and_then(H264Library::in_data_dir),
        }
    }

    /// Connects a quick connect when it is RDP; `None` otherwise.
    pub fn connect_quick(
        &mut self,
        request: &QuickConnect,
        effective: &EffectiveSettings,
    ) -> Option<Effects> {
        if request.protocol != QuickProtocol::Rdp {
            return None;
        }
        self.gate = effective.rdp_channels;
        self.sites.clone_from(&effective.rdp_webauthn_sites);
        self.h264_library.clone_from(&effective.rdp_h264_library);
        self.proxy.clone_from(&effective.proxy);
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
        let dir = self.data_dir.as_deref()?;
        let resolved = self.profiles.resolve(dir, SavedSession::found(dir, id)?);
        let session = &resolved.saved.session;
        let mut target = RdpTarget::from_resolved(&resolved, proxy, locked_proxy)?;
        if let Ok(target) = &mut target {
            target.folder = folder_for_title(dir, session);
            target.action_bar = resolved.action_bar;
        }
        Some(target)
    }

    /// The hook that reads the saved session of `tab` again before each automatic reconnect of
    /// the session starting now (its channels planned from `channels`), and points the tab at
    /// where that reconnect goes; `None` for a quick tab, which keeps its target.
    fn saved_retry(&mut self, tab: TabId, channels: RdpChannelSettings) -> Option<SavedRetry> {
        let entry = self.entries.get_mut(&tab)?;
        let saved =
            SavedResolver::for_key(self.data_dir.as_deref(), &entry.target.key.to_string())?;
        entry.retargeted = Retargeted::default();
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

    /// Opens the account dialog for `target` (into `tab`, a restored or disconnected tab). With
    /// `force_password` it asks for the password even when the vault has one; the typed one is
    /// used for this connect only.
    fn ask_account(
        &mut self,
        target: Result<RdpTarget, String>,
        tab: Option<TabId>,
        force_password: bool,
    ) -> Effects {
        let retype = Retype {
            password: force_password,
            gateway: false,
        };
        self.ask_account_retyping(target, tab, retype)
    }

    /// [`Self::ask_account`], asking for what `retype` names even when the vault has it. The
    /// vault credentials are read first; a linked one is fetched off the UI thread and the connect
    /// goes on at [`Message::VaultRead`].
    fn ask_account_retyping(
        &mut self,
        target: Result<RdpTarget, String>,
        tab: Option<TabId>,
        retype: Retype,
    ) -> Effects {
        let force_password = retype.password;
        let target = match target {
            Ok(target) => target,
            Err(notice) => {
                self.prompts.notice(notice);
                return Effects::task(focus_input());
            }
        };
        if !self.gate.permits(target.security) {
            self.prompts
                .notice(strings::RDP_TLS_ONLY_FORBIDDEN.to_owned());
            return Effects::task(focus_input());
        }
        let target = match target.under(&self.gate) {
            Ok(target) => target,
            Err(notice) => {
                self.prompts.notice(notice.to_owned());
                return Effects::task(focus_input());
            }
        };
        // A session signing in with its smart card sends no password.
        let card_sign_in = self
            .gate
            .signs_in_with_card(&self.channel_settings(&target.key));
        if target
            .gateway
            .as_ref()
            .is_some_and(|gateway| gateway.refuses_card_sign_in(card_sign_in))
        {
            self.prompts
                .notice(strings::RDP_GATEWAY_RPCH_SMART_CARD.to_owned());
            return Effects::task(focus_input());
        }
        // Read once for the whole connect: what is asked for again is not read.
        let server = target
            .credential
            .filter(|_| !card_sign_in && !force_password);
        let gateway = target
            .gateway
            .as_ref()
            .and_then(|gateway| gateway.credential.id())
            .filter(|_| !retype.gateway);
        match VaultPasswords::start(&self.vault, server, gateway) {
            Reading::Ready(passwords) => {
                self.ask_with(target, tab, retype, card_sign_in, passwords)
            }
            Reading::Fetching(read) => {
                let waiting = VaultRead {
                    target,
                    tab,
                    retype,
                    card_sign_in,
                    passwords: VaultPasswords::default(),
                };
                Effects::task(Task::perform(read, move |passwords| {
                    Message::VaultRead(Box::new(VaultRead {
                        passwords,
                        ..waiting
                    }))
                }))
            }
        }
    }

    /// The rest of [`Self::ask_account_retyping`] once the vault credentials are read: connect
    /// at once when they answer everything, else open the account dialog.
    fn ask_with(
        &mut self,
        target: RdpTarget,
        tab: Option<TabId>,
        retype: Retype,
        card_sign_in: bool,
        passwords: VaultPasswords,
    ) -> Effects {
        let force_password = retype.password;
        let needs_password = !card_sign_in && (force_password || !passwords.has_server_password());
        let key = target.key.to_string();
        let credential_username = passwords.server_username().or_else(|| {
            CredentialUsername::read(self.vault.get().as_deref(), target.credential).found()
        });
        let monitors =
            MonitorPicker::new((self.monitor_source)(), &self.monitor_choice(&target.key));
        let gateway = self.gateway_ask(&target, card_sign_in, retype.gateway, &passwords);
        let request = AccountRequest {
            target,
            tab,
            needs_password,
            card_sign_in,
            gateway,
            passwords,
        };
        // The credentials answer everything the dialog would ask: connect without it.
        if !force_password
            && !needs_password
            && request.gateway.is_none()
            && let Some(username) = credential_username.clone()
        {
            let direct = DirectConnect {
                request,
                username,
                monitors: monitors.setup(),
                resume: false,
            };
            return Effects::task(Task::done(Message::Connect(Box::new(direct))));
        }
        if let Some(username) = self.resume_username(&request, retype) {
            let direct = DirectConnect {
                request,
                username,
                monitors: monitors.setup(),
                resume: true,
            };
            return Effects::task(Task::done(Message::Connect(Box::new(direct))));
        }
        let username = credential_username
            .or_else(|| self.usernames.get(&key).cloned())
            .or_else(|| request.target.key.quick_username().map(str::to_owned))
            .unwrap_or_default();
        self.prompts.ask_account(request, username, monitors);
        Effects::task(focus_input())
    }

    /// The user name a reconnect of `request`'s tab resumes the server's session with, instead
    /// of asking: the tab holds the server's auto-reconnect cookie and the account that signed
    /// in, and neither server nor RD Gateway refused a sign-in and nothing is to be typed again.
    fn resume_username(&self, request: &AccountRequest, retype: Retype) -> Option<String> {
        let entry = self.entries.get(&request.tab?)?;
        let refused = entry.auth_failed || entry.gateway_refused;
        if refused || retype.password || retype.gateway || request.gateway.is_some() {
            return None;
        }
        entry
            .resume
            .username_for(&entry.target, &request.target)
            .map(str::to_owned)
    }

    /// Whether the vault is there and unlocked: what was read from it before the account
    /// dialog serves the connect only then.
    fn vault_unlocked(&self) -> bool {
        self.vault.get().is_some_and(|vault| {
            vault
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_unlocked()
        })
    }

    /// The RD Gateway account vault entry `id` gave this connect (`passwords`), when it has a
    /// user name and a password.
    fn vault_account(
        &self,
        id: CredentialRef,
        passwords: &VaultPasswords,
    ) -> Option<GatewayAccount> {
        let password = passwords.gateway_password()?;
        let username = passwords
            .gateway_username()
            .or_else(|| CredentialUsername::read(self.vault.get().as_deref(), Some(id)).found())?;
        Some(GatewayAccount::new(&username, password))
    }

    /// The RD Gateway part of the account dialog for `target`; `None` without a gateway or when
    /// nothing about it needs asking. It is asked each time for "Ask", when the gateway's vault
    /// entry lacks a user name or a readable password, when the session's own account cannot
    /// serve (a smart card sign-in has no password), and with `retype` (the gateway refused).
    fn gateway_ask(
        &self,
        target: &RdpTarget,
        card_sign_in: bool,
        retype: bool,
        passwords: &VaultPasswords,
    ) -> Option<GatewayAsk> {
        let gateway = target.gateway.as_ref()?;
        let ask = retype
            || match gateway.credential {
                GatewayCredential::SameAsSession => card_sign_in,
                GatewayCredential::Ask => true,
                GatewayCredential::Use(id) => self.vault_account(id, passwords).is_none(),
            };
        if !ask {
            return None;
        }
        let username = passwords
            .gateway_username()
            .or_else(|| {
                CredentialUsername::read(self.vault.get().as_deref(), gateway.credential.id())
                    .found()
            })
            .or_else(|| self.gateway_usernames.get(&target.key.to_string()).cloned())
            .unwrap_or_default();
        Some(GatewayAsk {
            endpoint: gateway.endpoint.authority(),
            username,
        })
    }

    /// The account that signs in to `target`'s RD Gateway: the one the dialog asked for
    /// (`typed`), else the session's account (`signed_in`: user name, password) for "Same as the
    /// session", else the gateway's vault entry as `passwords` read it. `Ok(None)` without a
    /// gateway; `Err` when it is not at hand (the vault locked after the dialog) and has to be
    /// asked for.
    fn gateway_account(
        &self,
        target: &RdpTarget,
        typed: Option<GatewayAccount>,
        signed_in: (&str, &Secret<String>),
        card_sign_in: bool,
        passwords: &VaultPasswords,
    ) -> Result<Option<GatewayAccount>, ()> {
        let (username, password) = signed_in;
        let Some(gateway) = &target.gateway else {
            return Ok(None);
        };
        if let Some(typed) = typed {
            return Ok(Some(typed));
        }
        match gateway.credential {
            GatewayCredential::SameAsSession if !card_sign_in => Ok(Some(GatewayAccount::new(
                username,
                Secret::new(password.expose_secret().clone()),
            ))),
            GatewayCredential::Use(id) => self.vault_account(id, passwords).map(Some).ok_or(()),
            GatewayCredential::SameAsSession | GatewayCredential::Ask => Err(()),
        }
    }

    /// Opens (or reuses) the tab and waits for its display size before connecting (a
    /// multi-monitor session connects at once).
    fn open(
        &mut self,
        request: AccountRequest,
        username: String,
        password: Option<Secret<String>>,
        gateway: Option<GatewayAccount>,
        monitors: Option<MonitorSetup>,
        windows: &mut WindowModes,
    ) -> Effects {
        let AccountRequest {
            target,
            tab,
            card_sign_in,
            passwords,
            ..
        } = request;
        // Read when the connect started; a vault locked since takes them back.
        let passwords = if self.vault_unlocked() {
            passwords
        } else {
            VaultPasswords::default()
        };
        let key = target.key.to_string();
        let password = if card_sign_in {
            // The card signs in at the server's screen; no password is looked up or sent.
            Secret::new(String::new())
        } else {
            match password.or_else(|| passwords.server_password()) {
                Some(password) => password,
                None => {
                    // The vault locked between the dialog and now: ask again.
                    return self.ask_account(Ok(target), tab, false);
                }
            }
        };
        let Ok(gateway) = self.gateway_account(
            &target,
            gateway,
            (&username, &password),
            card_sign_in,
            &passwords,
        ) else {
            return self.ask_account(Ok(target), tab, false);
        };
        if let Some(gateway) = &gateway {
            self.gateway_usernames
                .insert(key.clone(), gateway.account().to_owned());
        }
        self.usernames.insert(key.clone(), username.clone());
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
        windows.set_tab_title_rule(
            tab,
            TitleRule::new(
                &target.tab_title,
                &TabTitle::default(),
                target.title_context(&username),
            ),
        );
        let chrome = self.chrome(windows, tab, &target);
        // Read once per session; the server keeps the layout it is told until the next connect.
        let keyboard_layout = KeyboardLayoutChoice::detect().klid;
        if let Some(display) = display(windows, tab) {
            display
                .input_mut()
                .set_keyboard_layout(Some(KeyboardLayout(keyboard_layout)));
        }
        let previous = self.entries.remove(&tab);
        // The previous session's monitor windows go with it.
        if let Some(group) = previous.as_ref().and_then(|entry| entry.group) {
            window_task = Task::batch([window_task, windows.close_monitor_windows(group)]);
        }
        let mut entry = Entry::new(
            target,
            chrome,
            keyboard_layout,
            self.tracker.as_ref().map(LiveTracker::guard),
        );
        entry.gateway_account = gateway;
        entry.monitors = monitors;
        if let Some(previous) = previous {
            entry.generation = previous.generation + 1;
            entry.auth_failed = previous.auth_failed;
            entry.request = previous.request;
            entry.resume = previous.resume;
            entry
                .resume
                .signing_in(Some(&previous.target), &entry.target, &username, &password);
        } else {
            entry
                .resume
                .signing_in(None, &entry.target, &username, &password);
        }
        entry.waiting = Some(Credentials::new(&username, password));
        let generation = entry.generation;
        let known_size = entry.request.is_some() || entry.monitors.is_some();
        self.prompts.end_webauthn(tab);
        self.entries.insert(tab, entry);
        let started = if known_size {
            self.start(tab, windows)
        } else {
            self.sync_chrome(tab);
            // The timer is created when iced runs the task (on its runtime), not here.
            let wait = async { tokio::time::sleep(START_FALLBACK).await };
            Effects::task(Task::perform(wait, move |()| Message::StartDue {
                tab,
                generation,
            }))
        };
        Effects {
            task: started.task,
            windows: Task::batch([window_task, started.windows]),
        }
    }

    /// Starts the waiting session of `tab`: into the tab's display, or into one
    /// framebuffer per monitor, opening the monitor windows.
    fn start(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let effects = self.launch(tab, windows);
        self.sync_chrome(tab);
        effects
    }

    fn launch(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let Some(framebuffer) = display(windows, tab).map(|d| d.framebuffer().clone()) else {
            return Effects::none();
        };
        let gate = self.gate;
        if let Some(entry) = self.entries.get_mut(&tab)
            && !gate.permits(entry.target.security)
        {
            entry.waiting = None;
            entry
                .connection
                .not_started(strings::RDP_TLS_ONLY_FORBIDDEN.to_owned());
            return Effects::none();
        }
        if let Some(entry) = self.entries.get_mut(&tab)
            && !gate.permits_route(entry.target.gateway.is_some())
        {
            entry.waiting = None;
            entry
                .connection
                .not_started(strings::RDP_GATEWAY_REQUIRED.to_owned());
            return Effects::none();
        }
        let Some(key) = self.entries.get(&tab).map(|entry| entry.target.key.clone()) else {
            return Effects::none();
        };
        let settings = self.channel_settings(&key);
        let (channel_config, channels, channel_notice) = TabChannels::plan(&settings, self.gate);
        if let Some(notice) = channel_notice {
            self.prompts.notice(notice);
        }
        let retry = self.saved_retry(tab, settings);
        let webauthn_backend = self.webauthn_backend;
        let sites = self.sites.clone();
        let webauthn_asks = self.webauthn_asks.clone();
        let h264_library = self.h264_library();
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        let Some(credentials) = entry.waiting.take() else {
            return Effects::none();
        };
        let Some(shared) = self.trust.as_deref() else {
            entry
                .connection
                .not_started(strings::SESSION_NOT_AVAILABLE.to_owned());
            return Effects::none();
        };
        let trust = entry.trust.server(shared);
        let surfaces = match &entry.monitors {
            Some(setup) => match DesktopSurfaces::per_monitor(&setup.layout) {
                Ok(surfaces) => surfaces,
                Err(err) => {
                    entry.connection.not_started(strings::rdp_not_started(&err));
                    return Effects::none();
                }
            },
            None => DesktopSurfaces::whole(framebuffer),
        };
        let mut config = entry.session_config(credentials);
        let target = &entry.target;
        let keyboard_layout = entry.keyboard_layout;
        config.channels = channel_config;
        let mut channels = channels;
        channels.redirect_webauthn(
            &mut config.channels,
            WebAuthnWiring {
                backend: webauthn_backend,
                prompter: Arc::new(AppWebAuthnPrompter::new(
                    webauthn_asks.clone(),
                    tab,
                    entry.generation,
                    target.title.clone(),
                )),
                remote_host: target.host.clone(),
                sites: sites.map(|sites| {
                    Arc::new(PolicySiteFilter::new(
                        sites,
                        webauthn_asks,
                        tab,
                        entry.generation,
                    )) as Arc<dyn transitus_rdp::channels::webauthn::SiteFilter>
                }),
            },
        );
        channels.offer_h264(&mut config.channels, h264_library);
        entry.channels = channels;
        entry.webauthn = WebAuthnStatus::default();
        entry.tightened.clear();
        // The gateway account goes into the leg the session (and its reconnects) dials with.
        let gateway_account = entry.gateway_account.take();
        let leg = match (&target.gateway, gateway_account, &self.gateway_trust) {
            (None, _, _) => None,
            (Some(_), Some(account), Some(shared)) => Some(Arc::new(GatewayLeg::new(
                entry.trust.gateway(shared),
                account,
                config.client_name.clone(),
            ))),
            (Some(_), _, _) => {
                entry
                    .connection
                    .not_started(strings::SESSION_NOT_AVAILABLE.to_owned());
                return Effects::none();
            }
        };
        let dialer = match target.dialer(self.chains.as_ref(), tab, leg.as_deref()) {
            Ok(dialer) => dialer,
            Err(notice) => {
                entry.connection.not_started(notice);
                return Effects::none();
            }
        };
        let env = SessionEnv {
            dialer,
            trust,
            gateway_trust: leg.as_ref().map(|leg| leg.trust()),
            prompter: Arc::new(AppPrompter {
                asks: self.trust_asks.clone(),
                tab,
                sign_in: target.sign_in_note(),
                gateway_sign_in: target
                    .gateway
                    .as_ref()
                    .and_then(GatewayTarget::sign_in_note),
            }),
            connect: ConnectAttempts::from(&target.connect),
            scale_override: target.scale_percent,
        };
        let started = match retry {
            Some(retry) => RdpSession::spawn_refreshing(
                config,
                env,
                surfaces.clone(),
                Box::new(retry.with_gateway(leg)),
            ),
            None => RdpSession::spawn(config, env, surfaces.clone()),
        };
        let (session, events) = match started {
            Ok(started) => started,
            Err(err) => {
                entry.connection.not_started(strings::rdp_not_started(&err));
                return Effects::none();
            }
        };
        entry.session = Some(session);
        let monitor_windows = match &entry.monitors {
            Some(setup) => {
                let (group, task) = windows.open_monitor_windows(
                    tab,
                    &setup.layout,
                    surfaces.framebuffers().cloned(),
                    setup.placement_scale,
                );
                for display in windows.monitor_displays_mut(group) {
                    display
                        .input_mut()
                        .set_keyboard_layout(Some(KeyboardLayout(keyboard_layout)));
                }
                windows.set_monitor_action_bar(group, entry.target.action_bar);
                windows.set_monitor_bar_position(group, entry.target.bar_position);
                entry.group = Some(group);
                task
            }
            None => Task::none(),
        };
        let generation = entry.generation;
        Effects {
            task: Task::run(ended(stream(events)), move |event| match event {
                Some(event) => Message::Event {
                    tab,
                    generation,
                    event,
                },
                None => Message::Ended { tab, generation },
            }),
            windows: monitor_windows,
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

    /// The account dialog of a tab was cancelled: a tab without an entry gets the failure body
    /// (Retry, Edit credentials) instead of a bare display. A tab that has an entry keeps it.
    fn show_cancelled(&mut self, request: AccountRequest, windows: &mut WindowModes) {
        let Some(tab) = request.tab else {
            return;
        };
        if self.entries.contains_key(&tab) || display(windows, tab).is_none() {
            return;
        }
        let chrome = self.chrome(windows, tab, &request.target);
        let mut entry = Entry::new(
            request.target,
            chrome,
            KeyboardLayoutChoice::detect().klid,
            self.tracker.as_ref().map(LiveTracker::guard),
        );
        entry.connection.disconnect_by_user();
        entry.sync_chrome(tab);
        self.entries.insert(tab, entry);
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
            TabAction::Retry | TabAction::EditCredentials => {
                // After the gateway refused its account, editing asks for that account.
                let edit = action == TabAction::EditCredentials;
                let retype = Retype {
                    password: entry.auth_failed || (edit && !entry.gateway_refused),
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
        let Some(entry) = self.entries.get(&tab) else {
            return Effects::none();
        };
        let retype = Retype {
            password: entry.auth_failed,
            gateway: entry.gateway_refused,
        };
        self.ask_again(tab, retype)
    }

    /// Asks for the account of tab `tab` (`retype`: what to ask for even when the vault has it)
    /// and connects it to the target it has now: a tab of a saved session reads the session
    /// again, so edits made since the tab opened apply; a quick tab keeps its target, and so
    /// does a tab whose session was deleted, with a notice.
    fn ask_again(&mut self, tab: TabId, retype: Retype) -> Effects {
        let Some(entry) = self.entries.get(&tab) else {
            return Effects::none();
        };
        let target = entry.target.clone();
        if let RdpKey::Saved(id) = target.key {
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

    // ---- Updates ----

    pub fn update(&mut self, message: Message, windows: &mut WindowModes) -> Effects {
        match message {
            Message::Event {
                tab,
                generation,
                event,
            } => {
                // A session that gave up on its certificate question (timeout) takes the
                // dialog down with it.
                self.prompts.prune();
                let effects = self.on_event(tab, generation, event, windows);
                // A ceremony that ended takes its questions down with it.
                self.prompts.prune();
                effects
            }
            Message::Ended { tab, generation } => {
                self.prompts.prune();
                let Some(entry) = self.current(tab, generation) else {
                    return Effects::none();
                };
                entry.connection.pump_ended();
                entry.session = None;
                entry
                    .resume
                    .session_ended(entry.auth_failed || entry.gateway_refused);
                entry.channels.release(None);
                entry.webauthn.finished();
                entry.sync_chrome(tab);
                self.prompts.end_webauthn(tab);
                Effects {
                    task: Task::none(),
                    windows: self.close_monitor_windows(tab, windows),
                }
            }
            Message::StartDue { tab, generation } => {
                // A tab that is not shown reports no size, so it would connect at the default
                // one; it waits for the size of its first showing (`on_display`).
                if self.current(tab, generation).is_some() && is_shown(windows, tab) {
                    return self.start(tab, windows);
                }
                Effects::none()
            }
            Message::Trust(ask) => {
                self.prompts.ask_trust(ask);
                Effects::task(focus_input())
            }
            Message::WebAuthn(ask) => self.on_webauthn(ask),
            Message::Connect(direct) => {
                let DirectConnect {
                    request,
                    username,
                    monitors,
                    resume,
                } = *direct;
                // Gone since (the user disconnected): the vault or the dialog answers instead.
                let password = request
                    .tab
                    .filter(|_| resume)
                    .and_then(|tab| self.entries.get(&tab))
                    .and_then(|entry| entry.resume.password());
                self.open(request, username, password, None, monitors, windows)
            }
            Message::VaultRead(read) => {
                let VaultRead {
                    target,
                    tab,
                    retype,
                    card_sign_in,
                    passwords,
                } = *read;
                // The tab was closed while its credentials were fetched.
                if tab.is_some_and(|tab| display(windows, tab).is_none()) {
                    return Effects::none();
                }
                self.ask_with(target, tab, retype, card_sign_in, passwords)
            }
            Message::Prompt(message) => match self.prompts.update(message) {
                Outcome::Connect {
                    request,
                    username,
                    password,
                    gateway,
                    monitors,
                } => {
                    self.remember_monitors(&request.target.key, monitors.choice());
                    let monitors = monitors.setup();
                    self.open(*request, username, password, gateway, monitors, windows)
                }
                Outcome::Cancelled { request } => {
                    self.show_cancelled(*request, windows);
                    if self.prompts.is_empty() {
                        Effects::none()
                    } else {
                        Effects::task(focus_input())
                    }
                }
                Outcome::Focus => Effects::task(focus_input()),
                Outcome::None => Effects::none(),
            },
            Message::Bar(tab, BarAction::Disconnect) => {
                self.disconnect(tab);
                Effects::none()
            }
            Message::Bar(tab, BarAction::Reconnect) => self.reconnect(tab),
            Message::Bar(_, BarAction::Sftp | BarAction::Details) => Effects::none(),
            Message::Tab(tab, action) => self.on_tab_action(tab, action),
            Message::ClipboardReceived {
                tab,
                generation,
                result,
            } => match self.current(tab, generation) {
                Some(entry) => Effects::task(entry.channels.received(result)),
                None => Effects::none(),
            },
            Message::LocalClipboard {
                tab,
                generation,
                text,
                paste,
            } => match self.current(tab, generation) {
                Some(Entry {
                    session: Some(session),
                    channels,
                    ..
                }) => Effects::task(channels.local(session, text, paste).map(move |result| {
                    Message::ClipboardSent {
                        tab,
                        generation,
                        result,
                    }
                })),
                _ => Effects::none(),
            },
            Message::ClipboardSent {
                tab,
                generation,
                result,
            } => {
                if let Err(err) = result {
                    tracing::debug!(error = %strings::rdp_clipboard_failed(&err), "RDP clipboard");
                }
                if let Some(entry) = self.current(tab, generation) {
                    entry.channels.answered(entry.session.as_ref());
                }
                Effects::none()
            }
            Message::PasteDue {
                tab,
                generation,
                hold,
            } => {
                if let Some(entry) = self.current(tab, generation) {
                    entry.channels.expired(entry.session.as_ref(), hold);
                }
                Effects::none()
            }
        }
    }

    /// A question or report of a tab's WebAuthn ceremony.
    fn on_webauthn(&mut self, ask: WebAuthnAsk) -> Effects {
        match ask {
            WebAuthnAsk::Allow(ask) => {
                if !self.entries.contains_key(&ask.tab) {
                    ask.reply.send(false);
                    return Effects::none();
                }
                self.prompts.ask_webauthn(ask);
                return Effects::task(focus_input());
            }
            WebAuthnAsk::Pin(ask) => {
                if !self.entries.contains_key(&ask.tab) {
                    ask.reply.send(None);
                    return Effects::none();
                }
                self.prompts.ask_webauthn_pin(ask);
                return Effects::task(focus_input());
            }
            WebAuthnAsk::Touch {
                tab,
                generation,
                rp_id,
                deadline,
                cancel,
            } => {
                let Some(entry) = self.current(tab, generation) else {
                    return Effects::none();
                };
                entry.webauthn.touch(&rp_id);
                entry.sync_chrome(tab);
                self.prompts.ask_webauthn_touch(TouchAsk {
                    tab,
                    rp_id,
                    deadline,
                    cancel,
                });
                return Effects::task(focus_input());
            }
            WebAuthnAsk::Done { tab, generation } => {
                if let Some(entry) = self.current(tab, generation) {
                    entry.webauthn.finished();
                    entry.sync_chrome(tab);
                }
                self.prompts.end_webauthn_pin(tab);
                self.prompts.end_webauthn_touch(tab);
            }
            WebAuthnAsk::Refused {
                tab,
                generation,
                rp_id,
            } => {
                if let Some(entry) = self.current(tab, generation)
                    && entry.webauthn.refused(&rp_id)
                {
                    entry.sync_chrome(tab);
                }
            }
        }
        Effects::none()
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
    ) -> Effects {
        let Some(entry) = self.current(tab, generation) else {
            return Effects::none();
        };
        let group = entry.group;
        match event {
            RdpEvent::State(state) => {
                entry.follow_retarget();
                entry.first_connect_state(state);
                entry.connection.on_state(state);
                match entry.connection.state() {
                    ConnectionState::Connected => {
                        entry.reconnect = None;
                        entry.auth_failed = false;
                        entry.gateway_refused = false;
                    }
                    // A gateway refusal says nothing about the server's account.
                    ConnectionState::Disconnected(DisconnectReason::AuthFailed { .. }) => {
                        entry.auth_failed |= !entry.gateway_refused;
                    }
                    _ => {}
                }
                // A paste waiting on a connection that dropped does not wait for its answer.
                if !matches!(entry.connection.state(), ConnectionState::Connected) {
                    entry.channels.release(entry.session.as_ref());
                }
                entry.sync_chrome(tab);
                // An ended session takes its monitor windows with it.
                if entry.connection.state().is_disconnected() {
                    return Effects {
                        task: Task::none(),
                        windows: self.close_monitor_windows(tab, windows),
                    };
                }
            }
            RdpEvent::Error(failure) => {
                entry.reason = Some(clean_remote_text(&failure.summary, 300));
                let mut error = ConnectError::from(failure.detail);
                error.summary = Some(failure.summary);
                if let Some((io, at)) = entry.error_source.take() {
                    error.io = Some(io);
                    error.at = at;
                }
                entry.connection.set_connect_error(Some(error));
                entry.sync_chrome(tab);
            }
            RdpEvent::ErrorSource { io, at } => entry.error_source = Some((io, at)),
            RdpEvent::Connected(info) => {
                entry.reason = None;
                // What the gateway turned off stays off for this tab's session.
                if let Some(limits) = info.gateway_limits {
                    entry.channels.limit(limits, entry.session.as_ref());
                }
                entry.channels.connected_h264(info.h264_unavailable);
                // A reconnect after a lost link starts at the saved server again.
                entry.redirected =
                    (info.endpoint != entry.target.endpoint()).then_some(info.endpoint);
                entry.certificate = Some(info.certificate);
                entry.sync_chrome(tab);
            }
            RdpEvent::GatewaySignInRefused => {
                entry.gateway_refused = true;
                entry.sync_chrome(tab);
            }
            RdpEvent::Redirecting { endpoint } => {
                entry.redirected = Some(endpoint);
                entry.sync_chrome(tab);
            }
            // The failure that ended the attempt before arrives as `RdpEvent::Error`; the tab stays
            // connecting until the last attempt gives up.
            RdpEvent::ConnectAttempt { attempt, of } => {
                let attempt =
                    entry
                        .first_connect
                        .begin(attempt, of, entry.target.connect.per_attempt());
                entry.connection.on_event(&TransportEvent::Attempt(attempt));
                entry.sync_chrome(tab);
            }
            RdpEvent::ConnectRetrying {
                failed,
                of,
                delay,
                reason,
            } => {
                entry
                    .connection
                    .on_event(&TransportEvent::Retrying(Retrying {
                        failed,
                        of,
                        after: delay,
                        last_error: clean_remote_text(&reason.summary, RETRY_REASON_CHARS),
                    }));
                entry.sync_chrome(tab);
            }
            RdpEvent::Reconnecting {
                attempt,
                max_attempts,
                ..
            } => {
                entry.reconnect = Some((attempt, max_attempts));
                entry.sync_chrome(tab);
            }
            RdpEvent::Desktop {
                width,
                height,
                scale,
            } => {
                entry.desktop = Some((width, height, scale));
                for_each_display(windows, tab, group, |display| {
                    display.set_negotiated_scale(scale);
                });
            }
            RdpEvent::Cursor(cursor) => {
                for_each_display(windows, tab, group, |display| match &cursor {
                    Some(cursor) => display.set_cursor(cursor.clone()),
                    None => display.clear_cursor(),
                });
            }
            // The message itself makes iced redraw the display; the first one shows it.
            RdpEvent::Frame => {
                if !entry.first_frame {
                    entry.first_frame = true;
                    entry.sync_chrome(tab);
                }
                if let Some(workspace) = windows
                    .find_tab(tab)
                    .and_then(|window| windows.workspace_mut(window))
                {
                    workspace.mark_changed(tab);
                }
            }
            RdpEvent::ClipboardOffered => {
                if let Some(session) = &entry.session {
                    return Effects::task(entry.channels.offered(session, tab, generation));
                }
            }
            RdpEvent::WebAuthnRequested { rp_id, .. } => {
                entry.webauthn.requested(&rp_id);
                entry.sync_chrome(tab);
            }
            RdpEvent::WebAuthnFinished => {
                entry.webauthn.finished();
                entry.sync_chrome(tab);
            }
            RdpEvent::WebAuthnUnsupported => {
                entry.channels.note_webauthn_unsupported();
                entry.sync_chrome(tab);
            }
        }
        Effects::none()
    }

    /// What the windows' workspaces report about RDP tabs.
    pub fn on_workspace_event(
        &mut self,
        window: window::Id,
        event: workspace::Event,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        self.gate = effective.rdp_channels;
        self.sites.clone_from(&effective.rdp_webauthn_sites);
        self.h264_library.clone_from(&effective.rdp_h264_library);
        match event {
            workspace::Event::RemoteDisplay { tab, event } => self.on_display(tab, event, windows),
            workspace::Event::TabClosed { tab, .. } => {
                let monitors = self.close_monitor_windows(tab, windows);
                self.close(tab);
                Effects {
                    task: Task::none(),
                    windows: monitors,
                }
            }
            workspace::Event::KeyboardGained { tab } => {
                // Coming back to the display offers what was copied elsewhere meanwhile.
                let read = self.entries.get_mut(&tab).and_then(|entry| {
                    (entry.session.is_some() && entry.channels.wants_refocus())
                        .then(|| entry.read_local_clipboard(tab, None))
                });
                Effects::task(read.unwrap_or_else(Task::none))
            }
            workspace::Event::LayoutRestored => {
                self.remember_policy(effective, locked);
                self.restore(window, &effective.proxy, locked.proxy, windows)
            }
            workspace::Event::TerminalResized { .. }
            | workspace::Event::TerminalZoomed { .. }
            | workspace::Event::TabDraggedOut { .. }
            | workspace::Event::ConnectRequested(_)
            | workspace::Event::OpenSession(_)
            | workspace::Event::TabAction { .. }
            | workspace::Event::ReconnectRequested { .. }
            | workspace::Event::ViewFile(_)
            | workspace::Event::FilesResized(_)
            | workspace::Event::FailureDetail { .. }
            | workspace::Event::OpenSettings(_)
            | workspace::Event::CancelHold { .. }
            | workspace::Event::CloseHeldRequested { .. } => Effects::none(),
        }
    }

    fn on_display(
        &mut self,
        tab: TabId,
        event: remote_display::Event,
        windows: &mut WindowModes,
    ) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        match event {
            remote_display::Event::Input(input) => {
                let Some(session) = &entry.session else {
                    return Effects::none();
                };
                // A click into the display offers what was copied elsewhere meanwhile.
                let click = entry.channels.wants_local(&input);
                let admitted = entry.channels.admit(input);
                if !admitted.send.is_empty() {
                    session.send_input(admitted.send);
                }
                let read = match admitted.hold {
                    Some(hold) => Task::batch([
                        entry.read_local_clipboard(tab, Some(hold)),
                        entry.paste_fallback(tab, hold),
                    ]),
                    None if click => entry.read_local_clipboard(tab, None),
                    None => Task::none(),
                };
                // Input held for a paste goes at once when the keyboard left the display.
                if entry.channels.holds_input() && !holds_keyboard(windows, tab, entry.group) {
                    entry.channels.release(Some(session));
                }
                Effects::task(read)
            }
            remote_display::Event::Resize(request) => {
                let changed = entry.note_request(request);
                if entry.monitors.is_some() {
                    // The monitor layout is fixed; the tab's size is kept for later.
                    Effects::none()
                } else if let Some(session) = &entry.session {
                    if changed {
                        session.request_display(request);
                    }
                    Effects::none()
                } else if entry.waiting.is_some() {
                    self.start(tab, windows)
                } else {
                    Effects::none()
                }
            }
            // Full screen is the window's (`WindowModes`), which never reports it here.
            remote_display::Event::ToggleFullscreen => Effects::none(),
        }
    }

    /// Asks for the accounts of the restored RDP tabs of `window`, to connect them in place.
    fn restore(
        &mut self,
        window: window::Id,
        proxy: &ProxyMode,
        locked_proxy: bool,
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
                RdpKey::Saved(id) => self.saved_target(id, proxy, locked_proxy),
                RdpKey::Quick {
                    host,
                    port,
                    username,
                } => self.quick_target(
                    &QuickConnect {
                        protocol: QuickProtocol::Rdp,
                        username,
                        host,
                        port,
                        port_typed: true,
                    },
                    true,
                    proxy,
                ),
            };
            if let Some(target) = target {
                let next = self.ask_account(target, Some(tab), false);
                effects = Effects {
                    task: Task::batch([effects.task, next.task]),
                    windows: effects.windows,
                };
            }
        }
        effects
    }

    // ---- View ----
    /// The status bar segment of `window's active tab when it is an RDP tab.
    pub fn segment(
        &self,
        windows: &WindowModes,
        window: window::Id,
    ) -> Option<Element<'_, Message>> {
        let workspace = windows.workspace(window)?;
        let tab = workspace.active_tab()?.id();
        let entry = self.entries.get(&tab)?;
        let cue = entry.keyboard_cue(workspace.active_tab()?.content().display());
        Some(segment_view(tab, entry, cue))
    }

    /// What RDP tab `tab` says about itself, if it is an RDP tab (the details window).
    pub fn details(&self, tab: TabId) -> Option<SessionDetails> {
        Some(entry_details(self.entries.get(&tab)?))
    }

    /// The actions the status bar of RDP tab `tab` offers (none when `tab` is not an RDP tab);
    /// the keyboard shortcuts act only on these.
    pub fn offered_actions(&self, tab: TabId) -> Vec<BarAction> {
        self.entries.get(&tab).map_or_else(Vec::new, |entry| {
            offered_actions(entry.connection.state(), SftpButton::Hidden)
        })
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

/// Whether the tab's display or one of its monitor windows holds the keyboard.
fn holds_keyboard(windows: &mut WindowModes, tab: TabId, group: Option<MonitorGroup>) -> bool {
    let mut held = false;
    for_each_display(windows, tab, group, |display| {
        held |= display.has_keyboard();
    });
    held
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
            first_frame: false,
            auth_failed: false,
            gateway_refused: false,
            gateway_account: None,
            retargeted: Retargeted::default(),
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
        }
    }

    fn sync_chrome(&self, tab: TabId) {
        let snapshot = self.snapshot();
        let mut shown = self.chrome.lock().unwrap_or_else(PoisonError::into_inner);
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

    /// The certificate of the current connection as `sha256:<hex>`, once connected.
    fn certificate_fingerprint(&self) -> Option<String> {
        self.certificate
            .as_ref()
            .map(|fingerprint| format!("{fingerprint:?}"))
    }

    /// The summary line: protocol, endpoint, state, security, route, desktop, reconnect attempt.
    fn summary(&self) -> String {
        let state = self.connection.state();
        let mut parts = vec![
            strings::RDP_PROTOCOL_LABEL.to_owned(),
            self.target.endpoint(),
        ];
        if let Some(endpoint) = &self.redirected {
            parts.push(strings::rdp_redirected(endpoint));
        }
        parts.push(strings::connection_state_label(state));
        parts.push(strings::rdp_security_label(self.security()).to_owned());
        if let Some(route) = self.target.route() {
            parts.push(strings::session_route(&route));
        }
        if let Some((width, height, scale)) = self.desktop {
            parts.push(strings::rdp_desktop(width, height, scale));
        }
        if let Some((rp_id, touch)) = self.webauthn.current() {
            parts.push(if touch {
                strings::rdp_webauthn_touch_status(rp_id)
            } else {
                strings::rdp_webauthn_status(rp_id)
            });
        }
        if let Some(setup) = &self.monitors {
            parts.push(strings::rdp_on_monitors(setup.layout.len(), setup.span));
        }
        if let (ConnectionState::Reconnecting, Some((attempt, max))) = (state, self.reconnect) {
            parts.push(strings::rdp_reconnect_attempt(attempt, max));
        }
        parts.join(strings::STATUS_SEPARATOR)
    }

    /// The security the session connects with: its own choice, or TLS only while it signs in
    /// with its smart card.
    fn security(&self) -> RdpSecurity {
        if self.channels.signs_in_with_card() {
            RdpSecurity::TlsOnly
        } else {
            self.target.security
        }
    }

    /// The keyboard cue of the status bar: whether `display` holds the keyboard, shown
    /// while the session is up and the drawn desktop is the tab body (not on its monitor
    /// windows).
    fn keyboard_cue(&self, display: Option<&RemoteDisplay>) -> Option<bool> {
        let display = display?;
        (self.connection.state().is_connected() && self.first_frame && self.group.is_none())
            .then(|| display.has_keyboard())
    }

    /// The standing warnings, shown in every state for the life of the tab.
    fn warnings(&self) -> Vec<Cow<'static, str>> {
        let mut warnings = Vec::new();
        if self.security() == RdpSecurity::TlsOnly {
            warnings.push(Cow::Borrowed(strings::RDP_NLA_OFF_WARNING));
        }
        if self.channels.signs_in_with_card() {
            warnings.push(Cow::Borrowed(strings::RDP_SMARTCARD_SIGN_IN_WARNING));
        }
        if self.channels.shares_drive_read_only() {
            warnings.push(Cow::Borrowed(strings::RDP_DRIVE_SHARED_READ_ONLY_WARNING));
        } else if self.channels.shares_drive() {
            warnings.push(Cow::Borrowed(strings::RDP_DRIVE_SHARED_WARNING));
        }
        if self.channels.shares_smartcard() {
            warnings.push(Cow::Borrowed(strings::RDP_SMARTCARD_SHARED_WARNING));
        }
        let limited = self.channels.gateway_limits();
        if limited.clipboard_off {
            warnings.push(Cow::Borrowed(strings::RDP_GATEWAY_CLIPBOARD_OFF_WARNING));
        }
        if limited.drive_off {
            warnings.push(Cow::Borrowed(strings::RDP_GATEWAY_DRIVE_OFF_WARNING));
        }
        if limited.webauthn_off {
            warnings.push(Cow::Borrowed(strings::RDP_GATEWAY_WEBAUTHN_OFF_WARNING));
        }
        if self.channels.webauthn_unavailable() {
            warnings.push(Cow::Borrowed(strings::RDP_WEBAUTHN_UNAVAILABLE_WARNING));
        }
        if self.channels.webauthn_unsupported() {
            warnings.push(Cow::Borrowed(strings::RDP_WEBAUTHN_UNSUPPORTED_WARNING));
        }
        if let Some(reason) = self.channels.h264_unavailable() {
            warnings.push(Cow::Owned(strings::rdp_h264_unavailable(reason)));
        }
        warnings.extend(
            self.webauthn
                .blocked()
                .iter()
                .map(|rp_id| Cow::Owned(strings::rdp_webauthn_site_blocked(rp_id))),
        );
        warnings.extend(
            self.tightened
                .iter()
                .map(|&tightened| Cow::Owned(strings::policy_tightened(tightened))),
        );
        warnings
    }

    /// Whether this connected session holds what `tightened` now forbids.
    fn uses(&self, tightened: Tightened) -> bool {
        self.connection.state().is_connected()
            && match tightened {
                Tightened::RdpTlsOnly => self.security() == RdpSecurity::TlsOnly,
                other => self.channels.uses(other),
            }
    }
}

impl RdpSessions {
    /// The status summary and standing warnings of `tab` (tests and diagnostics).
    #[cfg(test)]
    fn status(&self, tab: TabId) -> Option<(String, Vec<Cow<'static, str>>)> {
        let entry = self.entries.get(&tab)?;
        Some((entry.summary(), entry.warnings()))
    }

    /// Warns every connected session that holds a feature a policy change just forbade; none is
    /// disconnected. A reconnect resolves the policy again and drops the warning.
    pub fn policy_tightened(&mut self, tightened: &[Tightened]) {
        for entry in self.entries.values_mut() {
            for &gate in tightened {
                if entry.uses(gate) && !entry.tightened.contains(&gate) {
                    entry.tightened.push(gate);
                }
            }
        }
    }
}

/// What an RDP tab says about itself: its summary and standing warnings.
fn entry_details(entry: &Entry) -> SessionDetails {
    SessionDetails::new(entry.summary())
        .section(
            strings::SESSION_DETAILS_CONNECTION,
            [
                (
                    strings::SESSION_DETAIL_PROTOCOL,
                    Some(strings::RDP_PROTOCOL_LABEL.to_owned()),
                ),
                (
                    strings::SESSION_DETAIL_ENDPOINT,
                    Some(entry.target.endpoint()),
                ),
                (strings::SESSION_DETAIL_ROUTE, entry.target.route()),
                (
                    strings::SESSION_DETAIL_STATE,
                    Some(strings::connection_state_label(entry.connection.state())),
                ),
            ],
        )
        .section(
            strings::SESSION_DETAILS_SECURITY,
            [
                (
                    strings::SESSION_DETAIL_SECURITY_TYPE,
                    Some(strings::rdp_security_label(entry.security()).to_owned()),
                ),
                (
                    strings::SESSION_DETAIL_CERTIFICATE_FINGERPRINT,
                    entry.certificate_fingerprint(),
                ),
            ],
        )
        .section(
            strings::SESSION_DETAILS_SESSION,
            [(
                strings::SESSION_DETAIL_DESKTOP_SIZE,
                entry
                    .desktop
                    .map(|(width, height, _)| strings::session_detail_size(width, height)),
            )],
        )
        .warnings(entry.warnings().into_iter().map(Cow::into_owned))
}

/// The one-line segment led by the keyboard cue (`keyboard`: whether the display holds the
/// keyboard, when it is shown); the warnings are the status bar pill and
/// the reason is in the tab body.
fn segment_view(tab: TabId, entry: &Entry, keyboard: Option<bool>) -> Element<'_, Message> {
    let details = entry_details(entry);
    let mut segment =
        SessionSegment::new(details).on_details(Message::Bar(tab, BarAction::Details));
    if let Some(captured) = keyboard {
        segment = segment.lead(remote_display::cue::view(captured));
    }
    segment.view()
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
