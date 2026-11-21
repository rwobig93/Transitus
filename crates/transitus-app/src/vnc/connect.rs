//! What a VNC tab connects to ([`VncTarget`]) and how ([`Recipe`]): the route (direct TCP or a
//! Proxy chain), the credentials (vault reference, or a password typed into the password
//! dialog), the security types the session's preference allows, the server identity trust (pins
//! on disk, questions as dialogs over the tab's window) and the framebuffer the session decodes
//! into. A credential or user name inherited from a protocol profile is used only when every
//! security type the session may negotiate checks the server first, or with the cleartext
//! opt-in ([`VncTarget::inheriting`]).

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use transitus_core::model::{
    ConnectAttemptsSettings, CredentialRef, ProtocolConfig, RemoteDesktopUiSettings, Session,
    VncDisplaySettings, VncSecurityPreference,
};
use transitus_core::settings::ProxyMode;
use transitus_core::storage::Loaded;
use transitus_core::tab_title::{TabTitle, TitleContext};
use transitus_display::{Framebuffer, Rect, SharedFramebuffer};
use transitus_proto::attempts::{AttemptSummary, ConnectAttempts};
use transitus_proto::transport::TransportError;
use transitus_rfb::security::BoxFuture;
use transitus_rfb::security::{
    ArdSecurity, Credentials, IdentityPrompter, MsLogonIiSecurity, NoneSecurity, PinStore,
    Ra2Security, Ra2Variant, SecurityNegotiator, SecurityRegistry, ServerTrust, TightSecurity,
    VENCRYPT_ID, VencryptSecurity, VncAuthSecurity,
};
use transitus_rfb::session::{
    Connect, ConnectionTask, DrawOp, FramebufferSink, ReconnectPolicy, RfbConnection, SessionEvent,
    SessionHandle, SessionOptions,
};
use transitus_rfb::{FailureKind, RfbFailure};
use transitus_ssh::jump::{ChainConnector, ProxyChain, SessionLookup};
use transitus_vault::{EntryKind, Opened, SourceError, Vault, VaultEntry, VaultError};
use zeroize::Zeroizing;

use super::VncKey;
use super::multimonitor::{MonitorSplit, SplitSink};
use super::retry::{Retargets, SavedRetry};
use crate::credential_origin::{
    InheritedCredentialPolicy, InheritedLogin, InheritedUse, Transport,
};
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::remote_profiles::{ProfileInputs, QuickProfile, ResolvedSession};
use crate::session::ChainSource;
use crate::session::spec::{
    CredentialUsername, SavedResolver, endpoint, local_username, quick_chain, session_chain,
};
use crate::session_lock::{ExternalSources, Reader, is_source_blocked};
use crate::strings;
use crate::widgets::failure_panel::{FailureReason, FailureReport};
use crate::workspace::{TabId, TitleRule};

/// TCP keepalive idle time, so a silently dead link is noticed and reconnected.
const TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// A VNC connection target resolved from a saved session or a quick connect.
#[derive(Clone, Debug, PartialEq)]
pub struct VncTarget {
    /// The key the tab carries in a saved layout, to reconnect it on restore.
    pub key: VncKey,
    pub title: String,
    pub host: String,
    pub port: u16,
    pub settings: VncDisplaySettings,
    pub credential: Option<CredentialRef>,
    /// Jump hosts and proxies before the server (the tunnel); `None` connects directly.
    pub chain: Option<ProxyChain>,
    /// What the session's tab shows; the default profile's choice for a quick connect.
    pub tab_title: TabTitle,
    /// The name of the saved session's folder, read only when the tab title shows it.
    pub folder: Option<String>,
    /// The credential or user name a protocol profile gave and what this connection does with
    /// it ([`Self::inheriting`]); the identity question names one that is used.
    pub inherited_login: Option<InheritedUse>,
    /// Whether the tab shows the remote action bar's chords: the resolved unit.
    pub action_bar: bool,
    /// The per-attempt timeout and the total attempts of a connect; the attempts also bound the
    /// reconnects after a lost connection.
    pub connect: ConnectAttemptsSettings,
}

/// The security types a VNC session's display settings let it negotiate.
pub struct SecurityChoice<'a>(pub &'a VncDisplaySettings);

impl SecurityChoice<'_> {
    /// The security types the session allows: all, or the one it pins.
    pub fn registry(&self) -> SecurityRegistry {
        let mut registry = SecurityRegistry::new();
        match self.0.security {
            VncSecurityPreference::Auto => return SecurityRegistry::with_extended(),
            VncSecurityPreference::None => {
                registry.register(Arc::new(NoneSecurity));
            }
            VncSecurityPreference::VncAuth => {
                registry.register(Arc::new(VncAuthSecurity));
            }
            VncSecurityPreference::VeNCrypt => {
                registry.register(Arc::new(VencryptSecurity));
            }
            VncSecurityPreference::Tight => {
                registry.register(Arc::new(TightSecurity));
            }
            VncSecurityPreference::Ra2 => {
                for variant in Ra2Variant::ALL {
                    registry.register(Arc::new(Ra2Security(variant)));
                }
            }
            VncSecurityPreference::Ard => {
                registry.register(Arc::new(ArdSecurity));
            }
            VncSecurityPreference::MsLogonIi => {
                registry.register(Arc::new(MsLogonIiSecurity));
            }
        }
        registry
    }

    /// Whether every security type the session may negotiate checks the server's identity
    /// before credentials cross: VeNCrypt over TLS (its certificate) and RA2 (its key). VeNCrypt
    /// Plain, allowed by `allow_plaintext_credentials`, does not.
    pub fn authenticates_server(&self) -> bool {
        let registry = self.registry();
        let authenticates = |id: u8| match id {
            VENCRYPT_ID => !self.0.allow_plaintext_credentials,
            id => Ra2Variant::from_id(id).is_some(),
        };
        (0..=u8::MAX)
            .filter(|id| registry.contains(*id))
            .all(authenticates)
    }

    /// Whether the negotiation guards against downgrades
    /// ([`SecurityNegotiator::guard_unverified_servers`]): under Auto, where the server's offer
    /// decides the type. A type the user chose is used as chosen.
    pub fn guards_downgrade(&self) -> bool {
        self.0.security == VncSecurityPreference::Auto
    }
}

impl VncTarget {
    /// `None` when `session` is not a VNC session. `session` is resolved (every unit at its
    /// effective value, see `ProfileInputs::resolve`) and `lookup` resolves jump-host sessions
    /// the same way; `locked_proxy` (the policy locks the proxy) ignores the session's own jump
    /// host, inherited or not.
    pub fn from_session<L: SessionLookup + ?Sized>(
        session: &Session,
        lookup: &L,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Option<Result<Self, String>> {
        let ProtocolConfig::Vnc(config) = &session.protocol else {
            return None;
        };
        // The resolution: jump sessions, cycle checks and the app-wide proxy.
        let chain = match session_chain(session, lookup, proxy, locked_proxy) {
            Ok(chain) => chain,
            Err(err) => return Some(Err(err.to_string())),
        };
        Some(Ok(Self {
            key: VncKey::Saved(session.id),
            title: session.name.clone(),
            host: config.host.clone(),
            port: config.dial_port(),
            settings: VncDisplaySettings {
                // A resolved session with no user name carries an empty one.
                username: config
                    .display
                    .username
                    .clone()
                    .filter(|name| !name.is_empty()),
                ..config.display_settings()
            },
            credential: session
                .protocol
                .effective_connection()
                .login
                .credential
                .id(),
            chain,
            tab_title: session.terminal.tab_title.clone(),
            folder: None,
            inherited_login: None,
            action_bar: config
                .action_bar
                .unwrap_or_else(|| RemoteDesktopUiSettings::builtin().action_bar),
            connect: config.connect_settings(),
        }))
    }

    /// The target of `resolved`, its inherited login decided ([`Self::inheriting`]); `None`
    /// when it is not a VNC session.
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
        Some(target.map(|target| target.inheriting(resolved.inherited_login.clone())))
    }

    /// This target with `inherited` (what of its login a profile gave) decided: used when every
    /// security type the session may negotiate checks the server's identity first, or when the
    /// session or its profile allows sending it unencrypted; otherwise taken out, so the
    /// connection goes on as if the session had none (the password question asks).
    pub fn inheriting(mut self, inherited: Option<InheritedLogin>) -> Self {
        let transport = Transport::Vnc {
            authenticates_server: self.authenticates_server(),
        };
        let decided = InheritedCredentialPolicy::decide(transport, inherited);
        if let Some(withheld) = decided.as_ref().filter(|used| used.withheld()) {
            if withheld.login.credential {
                self.credential = None;
            }
            if withheld.login.user_name {
                self.settings.username = None;
            }
        }
        self.inherited_login = decided;
        self
    }

    /// Whether every security type the session may negotiate checks the server's identity first
    /// ([`SecurityChoice::authenticates_server`]).
    pub fn authenticates_server(&self) -> bool {
        SecurityChoice(&self.settings).authenticates_server()
    }

    /// `None` when the request is not VNC. The behaviour and port of the default profile
    /// (`defaults`); no jump host, and no credential or profile user name unless the default
    /// profile allows sending them unencrypted. The app-wide proxy applies. A typed `user@` is
    /// the username, as a saved session's would be.
    pub fn quick(
        request: &QuickConnect,
        defaults: &QuickProfile,
        proxy: &ProxyMode,
    ) -> Option<Result<Self, String>> {
        if request.protocol != QuickProtocol::Vnc {
            return None;
        }
        let port = defaults.port(request.port);
        let chain = match quick_chain(&request.host, port, proxy) {
            Ok(chain) => chain,
            Err(err) => return Some(Err(err.to_string())),
        };
        let settings = defaults.vnc();
        let login = defaults.cleartext_login().filter(|login| {
            login.credential.is_some() || (request.username.is_none() && login.user_name.is_some())
        });
        let username = request
            .username
            .clone()
            .or_else(|| login.as_ref().and_then(|login| login.user_name.clone()));
        // A typed `user@` wins over the profile's user name, which is then not inherited.
        let inherited = login.as_ref().map(|login| InheritedLogin {
            user_name: login.inherited.user_name && request.username.is_none(),
            ..login.inherited.clone()
        });
        let title = QuickConnect {
            port,
            ..request.clone()
        }
        .title();
        Some(Ok(Self {
            key: VncKey::Quick {
                host: request.host.clone(),
                port,
                username: request.username.clone(),
            },
            title,
            host: request.host.clone(),
            port,
            settings: VncDisplaySettings {
                security: settings.security,
                allow_plaintext_credentials: settings.allow_plaintext_credentials,
                username,
                view_only: settings.view_only,
                scale: settings.scale,
                clipboard: settings.clipboard,
            },
            credential: login.as_ref().and_then(|login| login.credential),
            chain,
            tab_title: defaults.tab_title(),
            folder: None,
            inherited_login: None,
            action_bar: defaults.action_bar(),
            connect: defaults.connect(),
        }
        .inheriting(inherited)))
    }

    /// What the tab shows, with the account the session or its credential signs in with as the
    /// user.
    pub fn title_rule(&self, vault: Option<&Mutex<Vault>>) -> TitleRule {
        let user = self
            .saved_username()
            .or_else(|| CredentialUsername::read(vault, self.credential).found());
        TitleRule::new(
            &self.tab_title,
            &TabTitle::default(),
            TitleContext {
                session: self.title.clone(),
                host: Some(self.host.clone()),
                port: Some(self.port),
                user,
                protocol: "vnc",
                folder: self.folder.clone(),
                title: None,
            },
        )
    }

    /// Whether `other` reaches the same server the same way: host, port and jump chain.
    pub fn same_endpoint(&self, other: &Self) -> bool {
        self.host == other.host && self.port == other.port && self.chain == other.chain
    }

    /// Whether connecting `other` opens the same stream and negotiates the same way: the
    /// endpoint, the credential, the username and the security settings.
    pub fn connects_like(&self, other: &Self) -> bool {
        let (mine, theirs) = (&self.settings, &other.settings);
        self.same_endpoint(other)
            && self.credential == other.credential
            && mine.security == theirs.security
            && mine.username == theirs.username
            && mine.allow_plaintext_credentials == theirs.allow_plaintext_credentials
    }

    /// Whether SSH jump hosts log in as the same user for `other` (with the same credential).
    pub fn hops_like(&self, other: &Self) -> bool {
        self.saved_username() == other.saved_username()
    }

    /// `host:port`, or the route through the jump hosts.
    pub fn route(&self) -> String {
        self.jump_route().unwrap_or_else(|| self.address())
    }

    /// `host:port`.
    pub fn address(&self) -> String {
        endpoint(&self.host, self.port)
    }

    /// The jump hosts to the server, if the session goes through any.
    pub fn jump_route(&self) -> Option<String> {
        self.chain.as_ref().map(|chain| chain.describe())
    }

    /// The security types the session allows: all, or the one it pins.
    pub fn registry(&self) -> SecurityRegistry {
        SecurityChoice(&self.settings).registry()
    }

    /// The username saved with the session, if it is not blank.
    fn saved_username(&self) -> Option<String> {
        self.settings
            .username
            .clone()
            .filter(|name| !name.trim().is_empty())
    }

    /// The username SSH jump hosts log in with: the session's, else `credential_username` (the
    /// credential's), else the local user's.
    pub fn hop_username(&self, credential_username: Option<String>) -> String {
        self.saved_username()
            .or(credential_username)
            .unwrap_or_else(local_username)
    }
}

/// Any byte stream the session can run over.
pub trait VncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> VncIo for T {}

/// The password a connection signs in with.
#[derive(Clone, Copy)]
pub enum Password<'a> {
    /// Typed into the password dialog; it also serves the connection's own automatic
    /// reconnects to the same server.
    Typed(&'a [u8]),
    /// The stored one, read before the connection started; `None` when there is none.
    Stored(Option<&'a [u8]>),
}

/// The stored password as a connect read it.
#[derive(Clone, Default)]
pub struct Stored {
    pub password: Option<Zeroizing<Vec<u8>>>,
    /// The credential links to a source the administrator policy blocks.
    pub blocked: bool,
}

impl Stored {
    fn of(read: transitus_vault::Result<Loaded<VaultEntry>>) -> Self {
        match read {
            Ok(loaded) => Self {
                password: match loaded.into_value().kind {
                    EntryKind::Password(secret) => {
                        Some(Zeroizing::new(secret.expose_secret().as_bytes().to_vec()))
                    }
                    EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => None,
                },
                blocked: false,
            },
            Err(err) if is_source_blocked(&err) => Self {
                password: None,
                blocked: true,
            },
            Err(
                VaultError::Locked
                | VaultError::EntryNotFound(_)
                | VaultError::Source {
                    error: SourceError::Locked,
                    ..
                },
            ) => Self::default(),
            Err(err) => {
                tracing::warn!(error = %err, "the VNC credential could not be read from the vault");
                Self::default()
            }
        }
    }
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stored")
            .field("password", &self.password.is_some())
            .field("blocked", &self.blocked)
            .finish()
    }
}

/// Reading the stored password of a connect: done, or a link's fetch from its source.
pub enum StoredRead {
    Now(Stored),
    Fetch(BoxFuture<'static, Stored>),
}

/// How a tab's connections are made, kept for reconnects.
#[derive(Clone)]
pub struct Recipe {
    pub target: VncTarget,
    pub vault: Option<Arc<Mutex<Vault>>>,
    /// The rules link entries of the vault are read by.
    pub sources: ExternalSources,
    pub pins: Arc<dyn PinStore>,
    /// Admin policy: a changed server identity is never accepted.
    pub forbid_changed_identity_update: bool,
    /// Needed when the target has a chain.
    pub chains: Option<ChainConnector>,
    pub policy: ReconnectPolicy,
    /// A saved session's tab: its automatic reconnects read the session again.
    pub follow: Option<Follow>,
}

/// What the automatic reconnect of a saved session's tab reads the session with (see
/// `super::retry`).
#[derive(Clone)]
pub struct Follow {
    pub saved: SavedResolver,
    pub proxy: ProxyMode,
    /// The admin policy locks the proxy: a session's own jump host is ignored.
    pub locked_proxy: bool,
    /// What protocol profiles resolve over.
    pub profiles: ProfileInputs,
    /// Opens a chain connector for an edited jump route; without it such an edit stops the
    /// retries.
    pub chains: Option<ChainSource>,
}

impl std::fmt::Debug for Recipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recipe")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl Recipe {
    /// Whether a stored password is available (vault unlocked, credential set, a linked
    /// credential's source unlocked). Calls no source, so it is cheap to ask often.
    pub fn has_stored_password(&self) -> bool {
        let (Some(credential), Some(vault)) = (self.target.credential, self.vault.as_ref()) else {
            return false;
        };
        self.sources.password_ready(vault, credential)
    }

    /// The stored password, a linked credential's read from its source with the vault
    /// released. Blocking: for the automatic reconnects ([`SavedRetry`]), which run off the UI
    /// thread; a connect the tab starts reads it with [`Self::stored_read`].
    fn stored_password(&self) -> Option<Zeroizing<Vec<u8>>> {
        let credential = self.target.credential?;
        let vault = self.vault.as_ref()?;
        Stored::of(self.sources.read(vault, credential, Reader::Unattended)).password
    }

    /// Starts reading the stored password for a connect the tab starts: a local entry at once,
    /// a linked credential's from its source off the UI thread (a source may take seconds). A
    /// locked source that unlocks by asking is asked about once more through the source unlock
    /// hub (the connect of a saved session waited for its dialog already, see
    /// `SessionLock::defer_sources`, so a skip a moment ago is not asked again).
    pub fn stored_read(&self) -> StoredRead {
        let (Some(credential), Some(vault)) = (self.target.credential, self.vault.as_ref()) else {
            return StoredRead::Now(Stored::default());
        };
        match self.sources.open(vault, credential) {
            Ok(Opened::Local(loaded)) => StoredRead::Now(Stored::of(Ok(loaded))),
            Ok(Opened::External(pending)) => {
                let sources = self.sources.clone();
                let vault = Arc::clone(vault);
                StoredRead::Fetch(Box::pin(async move {
                    Stored::of(sources.fetch_asking(vault, pending, Reader::Attended).await)
                }))
            }
            Err(err) => StoredRead::Now(Stored::of(Err(err))),
        }
    }

    /// The connection's options and reconnect policy with the target's per-attempt timeout and
    /// attempts: the first connect and every reconnect after a loss make that many tries.
    fn connect_limits(&self) -> (SessionOptions, ReconnectPolicy) {
        let options = SessionOptions {
            view_only: self.target.settings.view_only,
            connect: ConnectAttempts::from(&self.target.connect),
            ..SessionOptions::default()
        };
        let policy = ReconnectPolicy {
            max_attempts: self.target.connect.max_attempts(),
            ..self.policy
        };
        (options, policy)
    }

    /// This recipe connecting `target` instead.
    pub fn with_target(&self, target: VncTarget) -> Self {
        Self {
            target,
            ..self.clone()
        }
    }

    /// Whether the target names a credential the vault cannot give now (locked, missing or
    /// unreadable).
    pub fn credential_unreadable(&self) -> bool {
        let Some(credential) = self.target.credential else {
            return false;
        };
        let Some(vault) = self.vault.as_ref() else {
            return true;
        };
        !self.sources.readable(vault, credential)
    }

    /// The credential's username from the unlocked vault.
    pub fn stored_username(&self) -> Option<String> {
        CredentialUsername::read(self.vault.as_deref(), self.target.credential).found()
    }

    /// The session's username, else the credential's; the typed password when there is one,
    /// else the stored one (read now, blocking).
    fn credentials(&self, typed: Option<&[u8]>) -> Credentials {
        match typed {
            Some(password) => self.credentials_with(Password::Typed(password)),
            None => {
                let stored = self.stored_password();
                self.credentials_with(Password::Stored(stored.as_deref().map(Vec::as_slice)))
            }
        }
    }

    /// The session's username, else the credential's, and `password`.
    fn credentials_with(&self, password: Password<'_>) -> Credentials {
        let mut credentials = Credentials::new();
        if let Some(username) = self
            .target
            .saved_username()
            .or_else(|| self.stored_username())
        {
            credentials = credentials.with_username(username);
        }
        match password {
            Password::Typed(password) | Password::Stored(Some(password)) => {
                credentials.with_password(password)
            }
            Password::Stored(None) => credentials,
        }
    }

    /// The negotiator of an automatic reconnect: the typed password, else the stored one, read
    /// now (blocking, off the UI thread).
    pub fn negotiator(
        &self,
        typed: Option<&[u8]>,
        prompter: Arc<dyn IdentityPrompter>,
    ) -> SecurityNegotiator {
        self.negotiator_with(self.credentials(typed), prompter)
    }

    fn negotiator_with(
        &self,
        credentials: Credentials,
        prompter: Arc<dyn IdentityPrompter>,
    ) -> SecurityNegotiator {
        SecurityNegotiator::new(self.target.host.clone(), self.target.port)
            .with_registry(self.target.registry())
            .with_credentials(credentials)
            .with_trust(
                ServerTrust::new(self.pins.clone(), prompter)
                    .with_forbid_changed_update(self.forbid_changed_identity_update),
            )
            .allow_plaintext_credentials(self.target.settings.allow_plaintext_credentials)
            .guard_unverified_servers(SecurityChoice(&self.target.settings).guards_downgrade())
    }

    /// Opens the target's stream for each attempt: TCP, or a tunnel through the jump chain.
    pub fn connector(&self) -> Result<Connect<Box<dyn VncIo>>, String> {
        let connect: Connect<Box<dyn VncIo>> = match &self.target.chain {
            None => {
                let address = (self.target.host.clone(), self.target.port);
                Arc::new(move || -> BoxFuture<'static, io::Result<Box<dyn VncIo>>> {
                    let address = address.clone();
                    Box::pin(async move {
                        let tcp = tokio::net::TcpStream::connect(address).await?;
                        let _ = tcp.set_nodelay(true);
                        if let Err(err) =
                            transitus_proto::keepalive::apply_tcp_keepalive(&tcp, TCP_KEEPALIVE)
                        {
                            tracing::debug!(error = %err, "TCP keepalive could not be enabled");
                        }
                        Ok(Box::new(tcp) as Box<dyn VncIo>)
                    })
                })
            }
            Some(chain) => {
                let connector = self
                    .chains
                    .clone()
                    .ok_or_else(|| "jump hosts are not available yet".to_owned())?;
                let chain = chain.clone();
                Arc::new(move || -> BoxFuture<'static, io::Result<Box<dyn VncIo>>> {
                    let connector = connector.clone();
                    let chain = chain.clone();
                    Box::pin(async move {
                        let tunnel = connector
                            .open(&chain)
                            .await
                            .map_err(|error| TransportError::from(error).into_io())?;
                        Ok(Box::new(tunnel) as Box<dyn VncIo>)
                    })
                })
            }
        };
        Ok(connect)
    }

    /// Starts a connection that signs in with `password`, decodes into `framebuffer` (and the
    /// monitor windows of `split`, VNC multi-monitor) and reports through `deliver`. A saved
    /// session's automatic reconnects read the session again and tell `retargets` what they
    /// switched to; a jump route they open asks its questions for `tab`.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        &self,
        framebuffer: SharedFramebuffer,
        split: MonitorSplit,
        password: Password<'_>,
        tab: TabId,
        prompter: Arc<dyn IdentityPrompter>,
        deliver: impl Fn(SessionEvent) -> bool + Send + Sync + 'static,
        retargets: Retargets,
    ) -> Result<(SessionHandle, ConnectionTask), String> {
        let connect = self.connector()?;
        let negotiator = self.negotiator_with(self.credentials_with(password), prompter.clone());
        let typed = match password {
            Password::Typed(typed) => Some(typed),
            Password::Stored(_) => None,
        };
        let (options, policy) = self.connect_limits();
        let sink = Box::new(SplitSink::new(framebuffer, split));
        let respec = self.follow.clone().map(|follow| {
            let running = Arc::new(self.clone());
            SavedRetry::new(follow, running, typed, tab, prompter, retargets).hook()
        });
        Ok(RfbConnection::spawn_respec(
            connect, negotiator, options, policy, sink, deliver, respec,
        ))
    }
}

/// What the failure a VNC connection closed with says, as a failure report: the panel leads
/// with the summary and the whole error stays the detail. `was_connected`: the link had been
/// up, so a transport error is a lost connection rather than a failed connect. `sentence` is
/// the cause in plain words when the link reported the kind of I/O error behind the failure;
/// the panel then says it instead of the summary.
pub fn failure_report(
    failure: &RfbFailure,
    was_connected: bool,
    attempts: Option<AttemptSummary>,
    sentence: Option<&str>,
) -> FailureReport {
    let reason = match failure.kind {
        FailureKind::Transport if was_connected => FailureReason::ConnectionLost,
        FailureKind::Transport => FailureReason::ConnectFailed,
        // The saved session stopped the automatic reconnects of a link that was lost.
        FailureKind::Stopped => FailureReason::ConnectionLost,
        FailureKind::TimedOut => FailureReason::TimedOut,
        FailureKind::Untrusted => FailureReason::Untrusted,
        FailureKind::SignIn | FailureKind::CredentialsRequired => FailureReason::SignInFailed,
        FailureKind::Protocol => FailureReason::Protocol,
    };
    let report = FailureReport::new(reason, failure.detail.as_str());
    // Only a connect that never came up is tried again, so only it leads with the attempts.
    let tried = attempts.filter(AttemptSummary::retried).filter(|_| {
        matches!(
            reason,
            FailureReason::ConnectFailed | FailureReason::TimedOut
        )
    });
    match (tried, sentence) {
        (Some(attempts), Some(sentence)) => {
            report.with_line(&strings::connect_failed_after(&attempts, Some(sentence)))
        }
        (Some(attempts), None) => report.with_line(&strings::connect_failed_after(&attempts, None)),
        (None, Some(sentence)) => report.with_line(sentence),
        (None, None) => report.with_line(&failure.summary),
    }
}

/// Writes decoded updates into the display's framebuffer, one lock per update.
pub struct DisplaySink(pub SharedFramebuffer);

impl FramebufferSink for DisplaySink {
    fn apply(&mut self, ops: &[DrawOp]) -> Result<(), String> {
        Self::apply_to(&mut self.0.lock(), ops)
    }
}

impl DisplaySink {
    /// Applies one update's steps to a locked framebuffer (the split sink shares it).
    pub fn apply_to(framebuffer: &mut Framebuffer, ops: &[DrawOp]) -> Result<(), String> {
        for op in ops {
            let result = match op {
                DrawOp::Resize { width, height } => {
                    let size = (u32::from(*width), u32::from(*height));
                    if (framebuffer.width(), framebuffer.height()) == size {
                        Ok(())
                    } else {
                        framebuffer.resize(size.0, size.1)
                    }
                }
                DrawOp::Pixels {
                    x,
                    y,
                    width,
                    height,
                    rgba,
                    ..
                } => framebuffer.apply_update(rect(*x, *y, *width, *height), rgba),
                DrawOp::Copy {
                    src_x,
                    src_y,
                    x,
                    y,
                    width,
                    height,
                } => framebuffer.copy_rect(
                    rect(*src_x, *src_y, *width, *height),
                    u32::from(*x),
                    u32::from(*y),
                ),
            };
            result.map_err(|err| err.to_string())?;
        }
        Ok(())
    }
}

fn rect(x: u16, y: u16, width: u16, height: u16) -> Rect {
    Rect::new(
        u32::from(x),
        u32::from(y),
        u32::from(width),
        u32::from(height),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use transitus_rfb::RfbError;
    use transitus_rfb::security::{
        Fingerprint, IdentityKind, NegotiatedSecurity, PresentedIdentity, UntrustedReason,
        UntrustedServer,
    };

    use transitus_core::model::{
        FolderId, ProxyRef, SessionId, SshAuthMethod, SshSessionConfig, TerminalSettings,
        VncSessionConfig,
    };
    use transitus_display::Framebuffer;

    use super::*;

    fn vnc(proxy: Option<ProxyRef>, security: VncSecurityPreference) -> Session {
        Session {
            accent: None,
            id: SessionId::random(),
            name: "kvm".into(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Vnc(VncSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: "10.0.0.5".into(),
                port: Some(5901),
                display: VncDisplaySettings {
                    security,
                    ..VncDisplaySettings::default()
                }
                .into(),
                credential: None,
                proxy: proxy.map(Into::into),
                action_bar: None,
                allow_cleartext_credential: None,
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    /// The reason every kind of `RfbError` maps to; a new kind fails to compile here until it
    /// is classified.
    fn expected(error: &RfbError) -> FailureReason {
        match error {
            RfbError::Io(_) => FailureReason::ConnectFailed,
            RfbError::TimedOut(_) => FailureReason::TimedOut,
            RfbError::UntrustedServer(_)
            | RfbError::DowngradeRefused
            | RfbError::PasswordWithheld => FailureReason::Untrusted,
            RfbError::SecurityHandshakeFailed(_)
            | RfbError::CredentialsRequired
            | RfbError::Authentication(_) => FailureReason::SignInFailed,
            RfbError::MalformedVersion(_)
            | RfbError::UnsupportedVersion { .. }
            | RfbError::InvalidTransition(_)
            | RfbError::NoCommonSecurityType { .. }
            | RfbError::UnregisteredEncoding(_)
            | RfbError::Protocol(_) => FailureReason::Protocol,
        }
    }

    #[test]
    fn every_kind_of_vnc_error_maps_to_its_failure_reason_and_keeps_the_whole_text() {
        let untrusted = UntrustedServer {
            identity: PresentedIdentity {
                host: "kvm".into(),
                port: 5901,
                kind: IdentityKind::TlsCertificate,
                fingerprint: Fingerprint::of(b"cert"),
                display_fingerprint: "ab:cd".into(),
                chain_error: None,
            },
            reason: UntrustedReason::PromptTimedOut,
        };
        let errors = [
            RfbError::Io(io::ErrorKind::ConnectionRefused.into()),
            RfbError::TimedOut(Duration::from_secs(30)),
            RfbError::UntrustedServer(Box::new(untrusted)),
            RfbError::DowngradeRefused,
            RfbError::PasswordWithheld,
            RfbError::SecurityHandshakeFailed("too many attempts".into()),
            RfbError::CredentialsRequired,
            RfbError::Authentication("bad password".into()),
            RfbError::MalformedVersion([0; 12]),
            RfbError::UnsupportedVersion { major: 4, minor: 0 },
            RfbError::InvalidTransition("init"),
            RfbError::NoCommonSecurityType {
                offered: vec![99],
                left_out: Vec::new(),
            },
            RfbError::UnregisteredEncoding(42),
            RfbError::Protocol("short rectangle".into()),
        ];
        for error in &errors {
            let text = error.to_string();
            let failure = RfbFailure::of(error, false);
            let report = failure_report(&failure, false, None, None);
            assert_eq!(report.reason, expected(error), "{text}");
            assert_eq!(report.detail, text);
            assert_eq!(report.short, failure.summary, "the panel says the summary");
            assert!(!report.short.contains("os error"), "{}", report.short);
            assert!(!report.short.contains('['), "{}", report.short);
        }

        let gave_up = RfbFailure::of(&RfbError::Io(io::ErrorKind::ConnectionReset.into()), true)
            .with_detail("gave up after 5 reconnect attempts".into());
        let report = failure_report(&gave_up, true, None, None);
        assert_eq!(report.reason, FailureReason::ConnectionLost);
        assert_eq!(report.short, "Connection lost");
        assert_eq!(report.detail, "gave up after 5 reconnect attempts");
    }

    #[test]
    fn a_cause_sentence_leads_the_panel_ahead_of_the_summary() {
        let failure = RfbFailure::of(
            &RfbError::Io(io::ErrorKind::ConnectionRefused.into()),
            false,
        );
        let report = failure_report(
            &failure,
            false,
            None,
            Some("kvm:5901 refused the connection"),
        );
        assert_eq!(report.short, "kvm:5901 refused the connection");
        assert!(report.detail.contains("transport I/O error"));
    }

    #[test]
    fn every_reason_a_saved_tab_stops_reconnecting_reports_a_lost_connection() {
        use crate::session::spec::SavedStop;

        let reasons = [
            strings::saved_stop(&SavedStop::Gone),
            strings::saved_stop(&SavedStop::ProtocolChanged("SSH")),
            strings::saved_stop(&SavedStop::Unreadable("the read timed out".into())),
            strings::saved_stop(&SavedStop::Invalid("it has no host")),
            strings::VNC_RETRY_STOP_CREDENTIAL.to_owned(),
            strings::VNC_RETRY_STOP_VAULT.to_owned(),
            strings::VNC_RETRY_STOP_TYPED.to_owned(),
            strings::VNC_RETRY_STOP_JUMP_LOGIN.to_owned(),
            strings::VNC_RETRY_STOP_ENDPOINT.to_owned(),
            strings::vnc_retry_stop_route("the jump host timed out"),
        ];
        for reason in reasons {
            let failure = RfbFailure::message(FailureKind::Stopped, reason.clone());
            let report = failure_report(&failure, true, None, None);
            assert_eq!(report.reason, FailureReason::ConnectionLost, "{reason}");
            assert_eq!(report.detail, reason);
        }
    }

    #[test]
    fn a_saved_session_resolves_its_jump_chain_and_security_preference() {
        let jump = Session {
            accent: None,
            id: SessionId::random(),
            name: "bastion".into(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "bastion.lan".into(),
                port: Some(22),
                auth_method: Some(SshAuthMethod::Password),
                algorithm_profile: None,
                credential: None,
                proxy: None,
                transfer_mode: Default::default(),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        };
        let target = vnc(
            Some(ProxyRef::Session(jump.id)),
            VncSecurityPreference::VncAuth,
        );
        let store: HashMap<SessionId, Session> =
            [(jump.id, jump.clone()), (target.id, target.clone())].into();

        let resolved = VncTarget::from_session(&target, &store, &ProxyMode::System, false)
            .expect("a VNC session")
            .expect("resolves");
        assert_eq!(resolved.route(), "bastion -> kvm");
        assert!(resolved.chain.is_some());
        let registry = resolved.registry();
        assert!(registry.contains(2) && !registry.contains(1) && !registry.contains(19));

        let direct = VncTarget::from_session(
            &vnc(None, VncSecurityPreference::Auto),
            &store,
            &ProxyMode::System,
            false,
        )
        .unwrap()
        .unwrap();
        assert!(direct.chain.is_none());
        assert!(direct.registry().contains(19));
        assert!(VncTarget::from_session(&jump, &store, &ProxyMode::System, false).is_none());

        let locked = VncTarget::from_session(&target, &store, &ProxyMode::System, true)
            .expect("a VNC session")
            .expect("resolves");
        assert!(locked.chain.is_none());
        assert_eq!(locked.route(), "10.0.0.5:5901");
    }

    #[test]
    fn the_sink_resizes_draws_and_copies_and_refuses_out_of_bounds_updates() {
        let shared = SharedFramebuffer::new(Framebuffer::new(1, 1).unwrap());
        let mut sink = DisplaySink(shared.clone());
        sink.apply(&[
            DrawOp::Resize {
                width: 4,
                height: 2,
            },
            DrawOp::Pixels {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
                encoding: 0,
                rgba: vec![9, 8, 7, 255],
            },
            DrawOp::Copy {
                src_x: 0,
                src_y: 0,
                x: 3,
                y: 1,
                width: 1,
                height: 1,
            },
        ])
        .unwrap();
        {
            let framebuffer = shared.lock();
            assert_eq!((framebuffer.width(), framebuffer.height()), (4, 2));
            let last = &framebuffer.pixels()[(4 + 3) * 4..];
            assert_eq!(last, &[9, 8, 7, 255]);
        }
        assert!(
            sink.apply(&[DrawOp::Pixels {
                x: 4,
                y: 0,
                width: 1,
                height: 1,
                encoding: 0,
                rgba: vec![0; 4],
            }])
            .is_err()
        );
    }

    /// A quick-connect recipe whose credential `alice-pw` (username `alice`) sits in an
    /// unlocked vault; `saved` is the session's own username.
    fn recipe_with_credential(saved: Option<&str>) -> (Recipe, tempfile::TempDir) {
        use transitus_core::logging::Secret;
        use transitus_rfb::security::MemoryPinStore;
        use transitus_vault::{MasterPasswordKek, VaultEntry};

        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("vault");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("alice-pw".to_owned())))
            .with_username("alice")
            .expect("a valid username");
        vault.put_entry(&entry).expect("store the credential");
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
                settings: VncDisplaySettings {
                    username: saved.map(str::to_owned),
                    ..VncDisplaySettings::default()
                },
                credential: Some(entry.id),
                chain: None,
                tab_title: TabTitle::default(),
                folder: None,
                action_bar: true,
                connect: ConnectAttemptsSettings::VNC,
                inherited_login: None,
            },
            vault: Some(Arc::new(Mutex::new(vault))),
            sources: crate::session_lock::ExternalSources::default(),
            pins: Arc::new(MemoryPinStore::new()),
            forbid_changed_identity_update: false,
            chains: None,
            policy: ReconnectPolicy::default(),
            follow: None,
        };
        (recipe, dir)
    }

    #[test]
    fn a_reconnect_does_not_unlock_a_source_from_a_vault_entry_when_the_policy_forbids_it() {
        use transitus_core::logging::Secret;
        use transitus_core::model::{
            SourceConfig, SourceKind as ConfigKind, SourceUnlock as ConfigUnlock,
        };
        use transitus_vault::{
            CredentialSource, ExternalKind, ExternalLink, FakeSource, LinkEntry,
        };

        let (mut recipe, _dir) = recipe_with_credential(None);
        let vault = recipe.vault.clone().expect("vault");
        let fake = FakeSource::new("kdbx pass");
        let item = fake.add_item("host", Some("dba"), "from the source");
        let link = LinkEntry::new(ExternalLink {
            source: fake.id(),
            item,
            expects: ExternalKind::Password,
        });
        let unlock = VaultEntry::new(EntryKind::Password(Secret::new("kdbx pass".to_owned())));
        {
            let mut vault = vault.lock().expect("vault");
            vault.attach_source(fake.clone());
            vault.put_link(&link).expect("link");
            vault.put_entry(&unlock).expect("unlock entry");
        }
        recipe.target.credential = Some(link.id);
        recipe.sources.set_rule_for_tests(
            SourceConfig {
                id: fake.id().0,
                name: "Team KeePass".to_owned(),
                kind: ConfigKind::KeePass {
                    database: std::env::temp_dir().join("team.kdbx"),
                    key_file: None,
                },
                unlock: ConfigUnlock::VaultEntry(unlock.id),
            },
            true,
        );

        assert!(recipe.stored_password().is_none());
        assert!(!fake.is_unlocked());
    }

    #[test]
    fn the_connection_takes_its_timeout_and_attempts_from_the_target() {
        let (mut recipe, _dir) = recipe_with_credential(None);
        recipe.target.connect = ConnectAttemptsSettings {
            timeout_secs: 12,
            attempts: 4,
        };

        let (options, policy) = recipe.connect_limits();

        assert_eq!(
            options.connect,
            ConnectAttempts::limited(4, std::time::Duration::from_secs(12))
        );
        assert_eq!(policy.max_attempts, 4, "reconnects make as many tries");
    }

    #[test]
    fn the_session_username_comes_before_the_credential_username_and_a_locked_vault_gives_none() {
        let hop = |recipe: &Recipe| recipe.target.hop_username(recipe.stored_username());
        let login = |recipe: &Recipe| recipe.credentials(None).username().map(str::to_owned);

        let (recipe, _dir) = recipe_with_credential(None);
        assert_eq!(login(&recipe).as_deref(), Some("alice"));
        assert_eq!(hop(&recipe), "alice");

        let (recipe, _dir) = recipe_with_credential(Some("operator"));
        assert_eq!(login(&recipe).as_deref(), Some("operator"));
        assert_eq!(hop(&recipe), "operator");

        let (recipe, _dir) = recipe_with_credential(Some("  "));
        assert_eq!(
            login(&recipe).as_deref(),
            Some("alice"),
            "a blank one is none"
        );

        let (recipe, _dir) = recipe_with_credential(None);
        recipe
            .vault
            .as_deref()
            .expect("vault")
            .lock()
            .expect("vault")
            .lock();
        assert_eq!(login(&recipe), None);
        assert!(!recipe.has_stored_password());
        assert_eq!(hop(&recipe), local_username());
    }

    /// A login the default profile "Lab" gives (its credential and user name), sent unencrypted
    /// when `allowed_by` opted in.
    fn lab_login(
        allowed_by: Option<transitus_core::profiles::protocol::FieldSource>,
    ) -> InheritedLogin {
        InheritedLogin {
            from: transitus_core::profiles::protocol::FieldSource::DefaultProfile {
                id: transitus_core::model::ProtocolProfileId::random(),
                name: "Lab".into(),
            },
            credential: true,
            user_name: true,
            cleartext_allowed_by: allowed_by,
        }
    }

    #[test]
    fn a_pinned_ms_logon_ii_registers_only_that_type() {
        use transitus_rfb::security::MS_LOGON_II_ID;
        let settings = VncDisplaySettings {
            security: VncSecurityPreference::MsLogonIi,
            ..VncDisplaySettings::default()
        };
        let registry = SecurityChoice(&settings).registry();
        assert!(registry.contains(MS_LOGON_II_ID));
        assert_eq!((0..=u8::MAX).filter(|id| registry.contains(*id)).count(), 1);
    }

    #[test]
    fn an_inherited_password_reaches_the_negotiator_only_where_every_type_checks_the_server() {
        use crate::credential_origin::Verdict;
        use VncSecurityPreference as Preference;
        use transitus_core::profiles::protocol::FieldSource;

        let password = |recipe: &Recipe| recipe.credentials(None).password().map(<[u8]>::to_vec);
        let stored = Some(b"alice-pw".to_vec());
        for (security, plaintext, checks) in [
            (Preference::Auto, false, false),
            (Preference::None, false, false),
            (Preference::VncAuth, false, false),
            (Preference::Tight, false, false),
            (Preference::Ard, false, false),
            (Preference::VeNCrypt, false, true),
            (Preference::VeNCrypt, true, false),
            (Preference::Ra2, false, true),
        ] {
            let case = format!("{security:?}, plaintext {plaintext}");
            let (recipe, _dir) = recipe_with_credential(None);
            let mut target = recipe.target.clone();
            target.settings.security = security;
            target.settings.allow_plaintext_credentials = plaintext;
            assert_eq!(target.authenticates_server(), checks, "{case}");

            let own = recipe.with_target(target.clone().inheriting(None));
            assert_eq!(
                password(&own),
                stored,
                "{case}: a session-set credential as before"
            );
            assert_eq!(own.target.inherited_login, None);

            let inherited = recipe.with_target(target.clone().inheriting(Some(lab_login(None))));
            let verdict = &inherited
                .target
                .inherited_login
                .as_ref()
                .expect("inherited")
                .verdict;
            if checks {
                assert_eq!(password(&inherited), stored, "{case}");
                assert_eq!(*verdict, Verdict::Use, "{case}");
            } else {
                assert_eq!(
                    password(&inherited),
                    None,
                    "{case}: the negotiator gets no password"
                );
                assert_eq!(inherited.credentials(None).username(), None, "{case}");
                assert!(
                    !inherited.has_stored_password(),
                    "{case}: the password question asks"
                );
                assert_eq!(*verdict, Verdict::Withhold, "{case}");
            }

            let opted =
                recipe.with_target(target.inheriting(Some(lab_login(Some(FieldSource::Session)))));
            assert_eq!(password(&opted), stored, "{case}: the opt-in sends it");
            let verdict = &opted
                .target
                .inherited_login
                .as_ref()
                .expect("inherited")
                .verdict;
            assert_eq!(
                matches!(verdict, Verdict::UseUnencrypted { .. }),
                !checks,
                "{case}: {verdict:?}"
            );
        }
    }

    /// Answers the question about a password for an unverified server with `agree`, counting
    /// the questions.
    struct Consent {
        agree: bool,
        asked: Mutex<Vec<u8>>,
    }

    impl IdentityPrompter for Consent {
        fn confirm_identity<'a>(
            &'a self,
            _identity: &'a PresentedIdentity,
            _previous: Option<Fingerprint>,
        ) -> BoxFuture<'a, transitus_rfb::security::TrustDecision> {
            Box::pin(async { transitus_rfb::security::TrustDecision::Reject })
        }

        fn confirm_unverified_login<'a>(
            &'a self,
            login: &'a transitus_rfb::security::UnverifiedLogin,
        ) -> BoxFuture<'a, bool> {
            self.asked.lock().unwrap().push(login.security_type);
            let agree = self.agree;
            Box::pin(async move { agree })
        }
    }

    /// A server offering `types` (RFB 3.8) that answers a VNC auth choice with a challenge and
    /// success; returns every byte the client sent after its version line.
    async fn serve(mut io: tokio::io::DuplexStream, types: &'static [u8]) -> Vec<u8> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        io.write_all(b"RFB 003.008\n").await.unwrap();
        let mut greeting = [0u8; 12];
        io.read_exact(&mut greeting).await.unwrap();
        io.write_u8(types.len() as u8).await.unwrap();
        io.write_all(types).await.unwrap();
        let mut sent = Vec::new();
        let Ok(chosen) = io.read_u8().await else {
            return sent;
        };
        sent.push(chosen);
        if chosen == 2 {
            io.write_all(&[0x21; 16]).await.unwrap();
            let mut response = [0u8; 16];
            io.read_exact(&mut response).await.unwrap();
            sent.extend_from_slice(&response);
            io.write_u32(0).await.unwrap();
        }
        sent
    }

    /// Negotiates `recipe` with the stored password against a server offering `types`.
    async fn negotiate(
        recipe: &Recipe,
        agree: bool,
        types: &'static [u8],
    ) -> (Result<NegotiatedSecurity, RfbError>, Vec<u8>, Vec<u8>) {
        let consent = Arc::new(Consent {
            agree,
            asked: Mutex::new(Vec::new()),
        });
        let (client, server) = tokio::io::duplex(1024);
        let server = tokio::spawn(serve(server, types));
        let result = recipe
            .negotiator(None, consent.clone())
            .negotiate(client)
            .await
            .map(|negotiated| negotiated.security());
        let sent = server.await.unwrap();
        let asked = consent.asked.lock().unwrap().clone();
        (result, sent, asked)
    }

    fn pinned(recipe: &mut Recipe) {
        let pins = transitus_rfb::security::MemoryPinStore::new();
        pins.pin(
            &recipe.target.host,
            recipe.target.port,
            IdentityKind::TlsCertificate,
            Fingerprint::of(b"cert"),
            None,
        )
        .unwrap();
        recipe.pins = Arc::new(pins);
    }

    #[tokio::test]
    async fn auto_refuses_a_pinned_server_that_offers_only_types_without_server_proof() {
        let (mut recipe, _dir) = recipe_with_credential(None);
        assert_eq!(recipe.target.settings.security, VncSecurityPreference::Auto);
        pinned(&mut recipe);

        let (result, sent, asked) = negotiate(&recipe, true, &[30, 113, 2, 1]).await;
        assert!(
            matches!(result, Err(RfbError::DowngradeRefused)),
            "{result:?}"
        );
        assert!(sent.is_empty(), "no type was chosen and no password sent");
        assert!(asked.is_empty());
    }

    #[tokio::test]
    async fn auto_asks_before_the_password_goes_to_an_unpinned_server_over_vnc_auth() {
        let (recipe, _dir) = recipe_with_credential(None);

        let (result, sent, asked) = negotiate(&recipe, false, &[2, 1]).await;
        assert!(
            matches!(result, Err(RfbError::PasswordWithheld)),
            "{result:?}"
        );
        assert!(sent.is_empty(), "refused before the type was chosen");
        assert_eq!(asked, [2]);

        let (result, sent, asked) = negotiate(&recipe, true, &[2, 1]).await;
        assert_eq!(result.unwrap(), NegotiatedSecurity::VncAuth);
        assert_eq!(sent.len(), 17, "the choice and the response went out");
        assert_eq!(asked, [2]);
    }

    #[tokio::test]
    async fn a_security_type_the_session_chose_is_used_without_the_guard() {
        let (mut recipe, _dir) = recipe_with_credential(None);
        recipe.target.settings.security = VncSecurityPreference::VncAuth;
        pinned(&mut recipe);

        let (result, _sent, asked) = negotiate(&recipe, false, &[2]).await;
        assert_eq!(result.unwrap(), NegotiatedSecurity::VncAuth);
        assert!(asked.is_empty());
    }
}
