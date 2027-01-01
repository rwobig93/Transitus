//! Turning a [`ConnectSpec`] into a running connection: the transport for its protocol (SSH
//! directly or through a proxy chain, Telnet directly or tunnelled, serial), its keepalive,
//! algorithm profile and auth registry, all started under a `ConnectionLifecycle`.
//!
//! [`Connector`] is the seam: [`SystemConnector`] builds the real transports; tests swap in
//! fakes where hardware or the network is not available.
//!
//! # Defaults for what the model does not say (reported as gaps)
//!
//! - Connect attempts: SSH (direct or through a chain), SFTP, SCP and Telnet make the attempts
//!   the session resolves, each bounded by its per-attempt timeout (every hop of a chain too; a
//!   retry opens the whole chain again), with a fixed pause between them. Only a failure that
//!   may pass is tried again: never a refused sign-in or host key, a cancelled prompt or a
//!   sign-in that ran out of time.
//! - Reconnect: off for SSH and Telnet (a silent reconnect could hide a host key change),
//!   on for serial (serial support reconnect-on-unplug, always shown as "Reconnecting"); a saved serial
//!   session is read again before each attempt and stops reconnecting once it is gone or no
//!   longer a serial session with a port.
//! - Settings come resolved in the [`ConnectSpec`] (the session, else its protocol profile,
//!   else the policy and built-in baselines, see `spec`); a unit the spec leaves unset gets no
//!   default here.
//! - Keepalive: the resolved keepalive profile; none when it no longer loads. The jump hosts
//!   of an RDP, VNC or FTP chain, which has no keepalive choice, use the keepalive of the SSH
//!   default profile.
//! - Algorithms: the session's custom algorithm set, else its resolved SSH profile, else
//!   "Modern", each checked against the admin algorithm policy (see [`AlgorithmRules`]). Every
//!   jump host comes resolved, so its profile is the one its protocol profile gives it.
//! - Auth: every available method, the method of the assigned credential first, else the
//!   session's auth method (see [`AuthFactory`]);
//!   Kerberos delegation only when the session asks for it, never to a jump host.
//! - Agent forwarding, X11 forwarding and port forwards as the session asks, for the
//!   destination only; trusted X11 asks the user before every connection (and reconnect) and
//!   runs without X11 when not allowed. Port forwards start on every connect through
//!   [`SessionForwards`].
//! - SSH jump hosts sign in as their own session's username, else the username of their own
//!   vault credential, else the destination's username.

use std::borrow::Cow;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use tokio::sync::{broadcast, watch};
use transitus_core::model::{
    CredentialRef, InlineAlgorithms, KeepaliveProfile, KeepaliveProfileId, KnockSequence,
    ProfileChoice, ProfileProtocol, ProtocolConfig, SerialSessionConfig, SmartCardKeyChoice,
    SshAuthMethod, SshConfigProfile, SshConfigProfileId, SshSessionConfig,
};
use transitus_core::profiles::{PolicyBaseline, Profiles, ProtocolProfileSet};
use transitus_core::settings::UserSettings;
use transitus_core::storage::LoadError;
use transitus_core::sync::{MutexExt, RwLockExt};
use transitus_local::{
    LocalShellTransport, PtyBackend, ShellExit, ShellLaunch, SystemEnv, local_policy,
};
use transitus_proto::attempts::{AttemptEvent, ConnectAttempts};
use transitus_proto::keepalive::{CustomKeepaliveHook, KeepaliveHooks, ProtocolKeepaliveHook};
use transitus_proto::lifecycle::{ConnectionLifecycle, ReconnectPolicy, Refresh};
use transitus_proto::restriction::Restriction;
use transitus_proto::transport::{
    ConnectTarget, ErrorKind, Transport, TransportError, TransportEvent, TransportHalves,
    TransportState,
};
use transitus_serial::{PortBackend, SerialConfig, SerialControl, SerialTransport};
use transitus_ssh::BoxFuture;
use transitus_ssh::agent::{AgentSigner, SystemAgent};
use transitus_ssh::algorithms::ProfileError;
use transitus_ssh::auth::{AuthMethodKind, AuthOrder, AuthRegistry, OrderDecider, PasswordSource};
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::credentials::{CredentialError, CredentialProvider};
use transitus_ssh::error::SshError;
use transitus_ssh::events::SshEvent;
use transitus_ssh::fido::{CounterStore, FidoKeySource, FidoKeySpec, FidoSigner};
use transitus_ssh::gssapi::{KerberosBackend, KerberosConfig};
use transitus_ssh::hostkey::HostKeyPolicy;
use transitus_ssh::jump::{
    ChainConnector, ChainEnvironment, HopSetupError, ProxyChain, ProxyHop, SshHop, SshHopSetup,
};
use transitus_ssh::profile::{AlgorithmPolicy, AlgorithmProfile, ProfileLibrary, SelectError};
use transitus_ssh::prompt::{AuthPause, AuthPrompter};
use transitus_ssh::proxy::ProxyCredentials;
use transitus_ssh::pty::{
    PtyRequest, SessionControl, SessionRequest, SshChannelReader, SshChannelWriter,
};
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::signer::{KeySource, KeySpec, LocalKeySigner};
use transitus_ssh::smartcard::{KeyFilter, SmartCardSigner};
use transitus_ssh::transport::SshTransport;
use transitus_ssh::verifier::HostKeyVerifier;
use transitus_ssh::x11::{TrustedPrompt, X11Environment, X11ForwardConfig, X11Forwarder};
use transitus_telnet::{TelnetConfig, TelnetTransport, connect_target};
use transitus_vault::{EntryKind, Vault};

use super::connect::ConnectError;
use super::default_choices::{DefaultChoices, fallback_id};
use super::forwards::{SessionForwards, SocksLogins};
use super::prompt::{NotedVerifier, TabPrompter, TabVerifier};
use super::pump::PumpSources;
use super::spec::{ConnectSpec, CredentialUsername, SavedResolver, SessionKey, SshTarget, Target};
use super::status_bar::Warning;
use crate::credential_origin::InheritedUse;
use crate::session_lock::{ExternalSources, Reader, UnlockHub, VaultSlot, locked_source};
use crate::sync::Slot;
use crate::workspace::TabId;

mod auth;
mod chain;
mod system;
mod telnet_login;

#[cfg(test)]
pub use self::auth::UnlockingCredentials;
pub use self::auth::{AuthFactory, AuthSources};
#[cfg(test)]
use self::auth::{DEFAULT_KEYS, DelegationLog, existing_files};
pub use self::chain::ChainSshTransport;
pub use self::system::{ConnectEnv, LocalShells, SerialPorts, SystemConnector};

use self::chain::{AppChainEnv, Destination, SshShared};

/// The text of the error that ended the latest connect attempt. `ConnectionLifecycle` reports
/// only an [`ErrorKind`]; this keeps the words for the user.
pub type ErrorSlot = Slot<ConnectError>;

/// A transport that records the text of every failed connect in an [`ErrorSlot`] and is
/// otherwise its inner transport.
pub struct ErrorCapture<T> {
    inner: T,
    slot: ErrorSlot,
}

impl<T: Transport> ErrorCapture<T> {
    pub fn new(inner: T, slot: ErrorSlot) -> Self {
        Self { inner, slot }
    }

    /// `refresh` of the inner transport as a refresh of this wrapper: the text it stops with is
    /// recorded as the error, so it becomes the disconnect reason.
    fn refreshing(
        mut refresh: impl FnMut(&mut T, &mut ConnectTarget) -> Result<(), String> + Send + 'static,
    ) -> Refresh<Self> {
        Box::new(move |capture: &mut Self, target: &mut ConnectTarget| {
            refresh(&mut capture.inner, target).map_err(|reason| {
                capture.slot.set(Some(reason.clone().into()));
                TransportError::Connect(reason)
            })
        })
    }
}

impl<T: Transport> Transport for ErrorCapture<T> {
    async fn connect(&mut self, target: ConnectTarget) -> Result<(), TransportError> {
        let result = self.inner.connect(target).await;
        self.slot.set(result.as_ref().err().map(ConnectError::of));
        result
    }

    fn split(&mut self) -> TransportHalves {
        self.inner.split()
    }

    fn resize(
        &mut self,
        cols: u16,
        rows: u16,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner.resize(cols, rows)
    }

    fn close(&mut self) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner.close()
    }

    fn state(&self) -> TransportState {
        self.inner.state()
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.inner.subscribe_events()
    }
}

/// The live SSH client of a session, held weakly: it never keeps a closed connection alive.
/// (SFTP) and SCP open their channels on it; port forwards follow it
/// ([`ClientTap::subscribe`]).
#[derive(Clone, Debug)]
pub struct ClientTap(Arc<watch::Sender<Weak<SshClient>>>);

impl Default for ClientTap {
    fn default() -> Self {
        Self(Arc::new(watch::channel(Weak::new()).0))
    }
}

impl ClientTap {
    fn set(&self, client: Option<&Arc<SshClient>>) {
        self.0
            .send_replace(client.map_or_else(Weak::new, Arc::downgrade));
    }

    /// The client while the connection is up.
    pub fn get(&self) -> Option<Arc<SshClient>> {
        self.0.borrow().upgrade()
    }

    /// Sees every client the tap publishes (each connect and close); ends with the last tap.
    pub fn subscribe(&self) -> watch::Receiver<Weak<SshClient>> {
        self.0.subscribe()
    }
}

/// [`SshTransport`] with its live client published through a [`ClientTap`].
struct SshTap {
    inner: SshTransport,
    tap: ClientTap,
}

impl Transport for SshTap {
    async fn connect(&mut self, target: ConnectTarget) -> Result<(), TransportError> {
        self.tap.set(None);
        let result = self.inner.connect(target).await;
        self.tap.set(self.inner.client().as_ref());
        result
    }

    fn split(&mut self) -> TransportHalves {
        self.inner.split()
    }

    fn resize(
        &mut self,
        cols: u16,
        rows: u16,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner.resize(cols, rows)
    }

    fn close(&mut self) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.tap.set(None);
        self.inner.close()
    }

    fn state(&self) -> TransportState {
        self.inner.state()
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.inner.subscribe_events()
    }
}

/// A started connection, ready for the pump.
pub struct Launch {
    pub sources: PumpSources,
    pub errors: ErrorSlot,
    /// The live SSH client (SSH sessions).
    pub ssh_client: Option<ClientTap>,
    /// Standing warnings known before connecting (an option that cannot be used).
    pub warnings: Vec<Warning>,
    /// The session's port forwards, started by the registry on each connect (SSH).
    pub forwards: Option<SessionForwards>,
    /// Break/DTR/RTS for serial sessions.
    pub serial: Option<SerialControl>,
    /// How the local shell ended, once it has (local shell sessions).
    pub shell_exit: Option<watch::Receiver<Option<ShellExit>>>,
    /// SSH live-resource counters (clients, channels, tasks), for leak tests.
    pub ssh_probe: Option<ResourceProbe>,
}

impl Launch {
    /// Starts `transport` under a lifecycle, capturing its connect errors.
    pub fn spawn<T: Transport>(
        transport: T,
        target: ConnectTarget,
        policy: ReconnectPolicy,
        keepalive: Option<(KeepaliveProfile, KeepaliveHooks)>,
    ) -> Self {
        let errors = ErrorSlot::default();
        let transport = ErrorCapture::new(transport, errors.clone());
        Self::with_lifecycle(
            ConnectionLifecycle::spawn(transport, target, policy, keepalive),
            errors,
        )
    }

    /// Starts `transport` under a lifecycle that makes `attempts` at its first connect and never
    /// reconnects, capturing its connect errors.
    pub fn attempting<T: Transport>(
        transport: T,
        target: ConnectTarget,
        attempts: ConnectAttempts,
        keepalive: Option<(KeepaliveProfile, KeepaliveHooks)>,
    ) -> Self {
        let errors = ErrorSlot::default();
        let transport = ErrorCapture::new(transport, errors.clone());
        Self::with_lifecycle(
            ConnectionLifecycle::spawn_attempting(transport, target, attempts, keepalive),
            errors,
        )
    }

    /// [`spawn`](Self::spawn), with `refresh` run before every automatic reconnect: it may
    /// change the transport and the target, or stop reconnecting with the reason the tab shows.
    pub fn spawn_refreshing<T: Transport>(
        transport: T,
        target: ConnectTarget,
        policy: ReconnectPolicy,
        refresh: impl FnMut(&mut T, &mut ConnectTarget) -> Result<(), String> + Send + 'static,
    ) -> Self {
        let errors = ErrorSlot::default();
        let transport = ErrorCapture::new(transport, errors.clone());
        Self::with_lifecycle(
            ConnectionLifecycle::spawn_refreshing(
                transport,
                target,
                policy,
                None,
                ErrorCapture::refreshing(refresh),
            ),
            errors,
        )
    }

    fn with_lifecycle(lifecycle: ConnectionLifecycle, errors: ErrorSlot) -> Self {
        Self {
            sources: PumpSources {
                lifecycle,
                ssh_events: None,
                telnet_options: None,
            },
            errors,
            ssh_client: None,
            warnings: Vec::new(),
            forwards: None,
            serial: None,
            shell_exit: None,
            ssh_probe: None,
        }
    }
}

/// Starts connections. Called on the UI thread inside the tokio runtime; must not block.
pub trait Connector {
    /// Starts connecting `spec` for terminal tab `tab` with an initial terminal size of `cols`
    /// x `rows`; the connection's prompts are asked for `tab`. An `Err` is a configuration
    /// problem shown as the reason; network errors arrive through the lifecycle.
    fn launch(
        &self,
        tab: TabId,
        spec: &ConnectSpec,
        cols: u16,
        rows: u16,
    ) -> Result<Launch, String>;

    /// A chain connector whose SSH hops log in as `username`, with the same verifier,
    /// prompts and credentials as terminal sessions, for display protocols that tunnel.
    /// Its prompts are asked for `tab` when set, else for the hop's host.
    fn chain_connector(&self, _username: &str, _tab: Option<TabId>) -> Option<ChainConnector> {
        None
    }

    /// [`chain_connector`](Self::chain_connector) with the sender every hop of its chains
    /// reports SSH events to, for an owner that has no terminal session to hear them.
    fn chain_connector_with_events(
        &self,
        _username: &str,
        _tab: Option<TabId>,
    ) -> Option<(ChainConnector, broadcast::Sender<SshEvent>)> {
        None
    }

    /// Dials the shell-less SSH connections of file session `spec` (`files`). An `Err` is a
    /// configuration problem shown as the reason.
    fn dialer(&self, _spec: &ConnectSpec) -> Result<SshDialer, String> {
        Err(crate::strings::SESSION_NOT_AVAILABLE.to_owned())
    }
}

/// Dials authenticated SSH connections that run no shell, for file sessions (`files`): the
/// verifier, prompts, credentials, algorithms, jump chain and connect attempts a terminal
/// session to the same target uses, without agent or X11 forwarding and port forwards. Every
/// [`dial`](Self::dial) is a new connection, so a reconnect dials again.
#[derive(Clone)]
pub struct SshDialer {
    config: SshConnectConfig,
    verifier: Arc<dyn HostKeyVerifier>,
    registry: AuthRegistry,
    prompter: Arc<dyn AuthPrompter>,
    chain: Option<(ChainConnector, ProxyChain)>,
    attempts: ConnectAttempts,
    /// The standing notice that the port knock is not sent: through a jump host or proxy, or
    /// because the administrator forbids knocking.
    pub knock_notice: Option<String>,
}

impl SshDialer {
    /// The session's keepalive profile: its TCP keepalive is applied at connect, its protocol
    /// keepalive is the caller's to drive.
    pub fn keepalive(&self) -> Option<&KeepaliveProfile> {
        self.config.keepalive.as_ref()
    }

    /// What the connections report from now on, those of the jump hosts included.
    pub fn subscribe_events(&self) -> broadcast::Receiver<SshEvent> {
        self.config.events.subscribe()
    }

    /// Connects and authenticates (see [`dial_reporting`](Self::dial_reporting)).
    pub fn dial(&self) -> BoxFuture<'static, Result<SshClient, String>> {
        let dialing = self.dial_reporting(|_| {});
        Box::pin(async move { dialing.await.map_err(|error| error.text) })
    }

    /// Connects and authenticates, making the session's attempts (a retry opens the whole chain
    /// again); `report` hears each attempt as it starts and each pause before the next. The
    /// error is the last attempt's, its text after the attempts made when there were several.
    pub fn dial_reporting(
        &self,
        report: impl FnMut(AttemptEvent) + Send + 'static,
    ) -> BoxFuture<'static, Result<SshClient, ConnectError>> {
        let dialer = self.clone();
        Box::pin(async move {
            dialer
                .attempts
                .run(
                    || dialer.dial_once(),
                    |failed| failed.1,
                    |failed| failed.0.text.clone(),
                    report,
                )
                .await
                .map_err(|gave_up| {
                    let (mut error, _) = gave_up.error;
                    if gave_up.summary.retried() {
                        error.text = crate::strings::connect_failed_after_reason(
                            &gave_up.summary,
                            &error.text,
                        );
                    }
                    error
                })
        })
    }

    /// One attempt; the error is what failed and whether another attempt may pass.
    async fn dial_once(&self) -> Result<SshClient, (ConnectError, bool)> {
        let config = self.config.clone();
        let destination = format!("{}:{}", config.host, config.port);
        let (verifier, prompter) = (self.verifier.clone(), self.prompter.clone());
        match &self.chain {
            None => {
                let failed = |err: SshError| {
                    let (text, retryable) = (err.to_string(), err.retryable());
                    let error = TransportError::from(err);
                    (
                        ConnectError::described(text, &error, Some(&destination)),
                        retryable,
                    )
                };
                let mut client = SshClient::connect(config, verifier).await.map_err(failed)?;
                if let Err(err) = client.authenticate(&self.registry, prompter).await {
                    let _ = client.disconnect().await;
                    return Err(failed(err));
                }
                Ok(client)
            }
            Some((connector, chain)) => {
                let setup = SshHopSetup::new(config, verifier, self.registry.clone(), prompter);
                connector.open_ssh(chain, setup).await.map_err(|err| {
                    let (text, retryable) = (err.to_string(), err.retryable());
                    let error = TransportError::from(err);
                    (ConnectError::described(text, &error, None), retryable)
                })
            }
        }
    }
}

/// A value every clone shares and a connection reads when it starts: changing it reaches the
/// connections that follow and leaves the ones already running as they are.
#[derive(Debug)]
pub struct Shared<T>(Arc<RwLock<T>>);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: Default> Default for Shared<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> From<T> for Shared<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T> Shared<T> {
    pub fn new(value: T) -> Self {
        Self(Arc::new(RwLock::new(value)))
    }
}

impl<T: Clone> Shared<T> {
    pub fn get(&self) -> T {
        self.0.read_recover().clone()
    }
}

impl<T: PartialEq> Shared<T> {
    /// Stores `value`; false, with nothing written, when it is what the cell holds already.
    pub fn set(&self, value: T) -> bool {
        let mut held = self.0.write_recover();
        if *held == value {
            return false;
        }
        *held = value;
        true
    }
}

/// What limits the algorithms an SSH connection may use: which profiles the admin allows, and
/// whether the host key policy lets legacy host key algorithms into the offer. It also carries the
/// Settings value of the keepalive miss limit, read when a connection starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmRules {
    pub profiles: AlgorithmPolicy,
    pub host_keys: HostKeyPolicy,
    /// Unanswered protocol keepalive probes in a row after which a terminal session ends when its
    /// keepalive profile sets no limit of its own; `0` never ends it.
    pub keepalive_miss_limit: u32,
}

impl Default for AlgorithmRules {
    fn default() -> Self {
        Self {
            profiles: AlgorithmPolicy::default(),
            host_keys: HostKeyPolicy::default(),
            keepalive_miss_limit: UserSettings::DEFAULT_KEEPALIVE_MISS_LIMIT,
        }
    }
}

/// The profiles a connection uses, read from the data directory at connect time.
#[derive(Clone, Debug, Default)]
pub struct ProfileSet {
    pub keepalive: Option<KeepaliveProfile>,
    pub ssh_library: ProfileLibrary,
    pub rules: AlgorithmRules,
}

impl ProfileSet {
    /// Reads the keepalive profile of the connection's resolved choice (`keepalive`: none when it
    /// chooses no profile or none is resolved; when the one it names is gone, the profile the
    /// protocol default's `fallback` names, once) and every SSH algorithm profile. Problems are
    /// logged and leave the built-ins.
    pub fn load(
        data_dir: &Path,
        keepalive: Option<ProfileChoice<KeepaliveProfileId>>,
        fallback: Option<ProfileChoice<KeepaliveProfileId>>,
    ) -> Self {
        let keepalives = Profiles::<KeepaliveProfile>::open(data_dir).ok();
        let keepalive = keepalives.as_ref().and_then(|profiles| match keepalive {
            Some(ProfileChoice::Use(id)) => Self::keepalive_profile(profiles, id, fallback),
            Some(ProfileChoice::Off) | None => None,
        });
        let ssh = Profiles::<SshConfigProfile>::open(data_dir).ok();
        let stored: Vec<SshConfigProfile> = ssh
            .iter()
            .flat_map(|profiles| {
                let entries = profiles.store.list().unwrap_or_default();
                entries
                    .into_iter()
                    .filter_map(|entry| profiles.store.load(entry.id).ok())
            })
            .collect();
        let (ssh_library, rejected) = ProfileLibrary::load(stored.iter());
        for (id, err) in rejected {
            tracing::warn!(?id, error = %err, "invalid SSH algorithm profile skipped");
        }
        Self {
            keepalive,
            ssh_library,
            rules: AlgorithmRules::default(),
        }
    }

    /// This set for a terminal session, whose protocol keepalive ends the connection once its miss
    /// limit is reached: a keepalive profile that sets no limit takes the Settings value in
    /// `rules`. File sessions keep the keepalive profile as stored.
    fn ending_on_misses(mut self) -> Self {
        let settings = self.rules.keepalive_miss_limit;
        self.keepalive = self
            .keepalive
            .map(|profile| profile.with_miss_limit_default(settings));
        self
    }

    /// The keepalive choice of the SSH default profile under `data_dir`, for a connection that
    /// resolves no session of its own (the jump hosts of an RDP, VNC or FTP chain).
    pub fn default_keepalive(data_dir: &Path) -> Option<ProfileChoice<KeepaliveProfileId>> {
        DefaultChoices::of(data_dir, ProfileProtocol::Ssh).keepalive
    }

    fn keepalive_profile(
        profiles: &Profiles<KeepaliveProfile>,
        id: KeepaliveProfileId,
        fallback: Option<ProfileChoice<KeepaliveProfileId>>,
    ) -> Option<KeepaliveProfile> {
        match profiles.store.load(id) {
            Ok(profile) => Some(profile),
            Err(LoadError::NotFound(_)) => {
                let other = fallback_id(id, fallback);
                tracing::warn!(chosen = ?id, ?other, "the session's keepalive profile is gone");
                profiles
                    .store
                    .load(other?)
                    .inspect_err(|err| tracing::warn!(error = %err, "keepalive profile unreadable"))
                    .ok()
            }
            Err(err) => {
                tracing::warn!(error = %err, "keepalive profile unreadable");
                None
            }
        }
    }

    /// The profile of a session's resolved algorithm choice (its own, else its protocol
    /// profile's), else "Modern", under the admin policy; no fallback on failure.
    pub fn ssh_profile(
        &self,
        resolved: Option<SshConfigProfileId>,
    ) -> Result<&AlgorithmProfile, ConfigError> {
        self.ssh_library
            .select(resolved, &self.rules.profiles)
            .map_err(ConfigError::Select)
    }

    /// The algorithms a session (or jump host) connects with: its custom set when it has one,
    /// validated like a saved profile and under the same admin policy, else its profile.
    pub fn algorithms(
        &self,
        profile: Option<SshConfigProfileId>,
        custom: Option<&InlineAlgorithms>,
    ) -> Result<Cow<'_, AlgorithmProfile>, ConfigError> {
        let Some(custom) = custom else {
            return self.ssh_profile(profile).map(Cow::Borrowed);
        };
        let custom = AlgorithmProfile::try_from(custom).map_err(ConfigError::Invalid)?;
        self.rules
            .profiles
            .check(&custom)
            .map_err(ConfigError::Select)?;
        Ok(Cow::Owned(custom))
    }
}

/// Why the settings of an SSH connection cannot be turned into a connect config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The port knock sequence is not valid; the text says which step and limit.
    Knock(String),
    /// The algorithm profile cannot be selected: it is gone, or the admin policy refuses it.
    Select(SelectError),
    /// The algorithm profile or the session's own algorithm set does not validate.
    Invalid(ProfileError),
    /// The host key policy leaves the profile without any host key algorithm to offer; `by` is
    /// the setting that holds them back.
    HostKeys {
        error: ProfileError,
        by: Restriction,
    },
}

impl ConfigError {
    /// The setting that refused the configuration, when one did.
    pub fn restriction(&self) -> Option<Restriction> {
        match self {
            Self::Select(error) => error.restriction(),
            Self::HostKeys { by, .. } => Some(*by),
            Self::Knock(_) | Self::Invalid(_) => None,
        }
    }

    /// The error a transport reports for it: a refusing setting is carried along, so the failure
    /// panel names it.
    pub fn into_transport(self) -> TransportError {
        let text = self.to_string();
        match self.restriction() {
            Some(by) => TransportError::Restricted {
                text,
                kind: ErrorKind::Connect,
                by,
            },
            None => TransportError::Connect(text),
        }
    }

    /// The launch for a configuration that cannot connect. A refusing setting is reported by a
    /// connection that fails at once, so the tab shows the failure panel with that setting; any
    /// other problem is the reason the session did not start.
    fn into_launch(self) -> Result<Launch, String> {
        if self.restriction().is_none() {
            return Err(self.to_string());
        }
        Ok(Launch::spawn(
            Refused {
                error: self,
                events: broadcast::channel(1).0,
            },
            ConnectTarget::new(""),
            ReconnectPolicy::default(),
            None,
        ))
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Knock(text) => f.write_str(text),
            Self::Select(error) => error.fmt(f),
            Self::Invalid(error) | Self::HostKeys { error, .. } => error.fmt(f),
        }
    }
}

impl From<ConfigError> for String {
    fn from(error: ConfigError) -> Self {
        error.to_string()
    }
}

/// A transport that never connects: its connect fails with the configuration error that kept the
/// real one from being built.
struct Refused {
    error: ConfigError,
    events: broadcast::Sender<TransportEvent>,
}

impl Transport for Refused {
    async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
        Err(self.error.clone().into_transport())
    }

    fn split(&mut self) -> TransportHalves {
        unreachable!("a refused connection never connects")
    }

    async fn resize(&mut self, _cols: u16, _rows: u16) -> Result<(), TransportError> {
        Ok(())
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        Ok(())
    }

    fn state(&self) -> TransportState {
        TransportState::Closed
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.events.subscribe()
    }
}

/// Telnet through a proxy chain: the chain's tunnel carries the Telnet protocol
/// (`TelnetTransport::attach_stream`).
pub struct TunneledTelnet {
    inner: TelnetTransport,
    connector: ChainConnector,
    chain: ProxyChain,
}

impl Transport for TunneledTelnet {
    async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
        let tunnel = self.connector.open(&self.chain).await?;
        self.inner.attach_stream(tunnel).await
    }

    fn split(&mut self) -> TransportHalves {
        self.inner.split()
    }

    fn resize(
        &mut self,
        cols: u16,
        rows: u16,
    ) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner.resize(cols, rows)
    }

    fn close(&mut self) -> impl Future<Output = Result<(), TransportError>> + Send {
        self.inner.close()
    }

    fn state(&self) -> TransportState {
        self.inner.state()
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.inner.subscribe_events()
    }
}

#[cfg(test)]
mod tests;
