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
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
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
use transitus_ssh::profile::{
    AlgorithmPolicy, AlgorithmProfile, LegacyReport, ProfileLibrary, SelectError,
};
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
use crate::workspace::TabId;

// ---------------------------------------------------------------------------------------------
// Error capture
// ---------------------------------------------------------------------------------------------

/// The text of the error that ended the latest connect attempt. `ConnectionLifecycle` reports
/// only an [`ErrorKind`]; this keeps the words for the user.
#[derive(Clone, Debug, Default)]
pub struct ErrorSlot(Arc<Mutex<Option<ConnectError>>>);

impl ErrorSlot {
    fn set(&self, error: Option<ConnectError>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = error;
    }

    /// Takes the recorded error, if any.
    pub fn take(&self) -> Option<ConnectError> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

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

// ---------------------------------------------------------------------------------------------
// Launch
// ---------------------------------------------------------------------------------------------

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
    /// The algorithm profile's standing legacy warning (SSH).
    pub legacy: Option<LegacyReport>,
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
            legacy: None,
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
    /// The algorithm profile's standing legacy warning, when it needs one.
    pub legacy: Option<String>,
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

// ---------------------------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------------------------

/// Which credential sources a registry may use. Everything is on in the app; tests switch off
/// what depends on the machine (agent, `~/.ssh`, Kerberos, cards, security keys).
#[derive(Clone, Debug)]
pub struct AuthSources {
    pub agent: bool,
    /// Directory holding the default identity files (`~/.ssh`); `None` for none.
    pub key_dir: Option<PathBuf>,
    pub kerberos: bool,
    pub smart_card: bool,
    pub security_keys: bool,
}

impl AuthSources {
    /// Every source this machine offers.
    pub fn system() -> Self {
        Self {
            agent: true,
            key_dir: home_dir().map(|home| home.join(".ssh")),
            kerberos: true,
            smart_card: true,
            security_keys: true,
        }
    }

    /// Only prompts (password, keyboard-interactive, passphrases) and stored credentials.
    pub fn prompts_only() -> Self {
        Self {
            agent: false,
            key_dir: None,
            kerberos: false,
            smart_card: false,
            security_keys: false,
        }
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
}

/// OpenSSH's default identity files, in its order.
const DEFAULT_KEYS: [&str; 3] = ["id_ed25519", "id_ecdsa", "id_rsa"];
/// OpenSSH's default security key files.
const DEFAULT_SK_KEYS: [&str; 2] = ["id_ed25519_sk", "id_ecdsa_sk"];

/// Test-only record, per thread, of the delegation flag of each Kerberos backend a registry
/// built: a registry does not expose the backend's configuration.
#[cfg(test)]
struct DelegationLog;

#[cfg(test)]
thread_local! {
    static DELEGATIONS: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
impl DelegationLog {
    fn record(backend: &KerberosBackend) {
        DELEGATIONS.with_borrow_mut(|log| log.push(backend.config().delegate_credentials));
    }

    /// The flags recorded since the last call.
    fn take() -> Vec<bool> {
        DELEGATIONS.with_borrow_mut(std::mem::take)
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
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl<T: PartialEq> Shared<T> {
    /// Stores `value`; false, with nothing written, when it is what the cell holds already.
    pub fn set(&self, value: T) -> bool {
        let mut held = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if *held == value {
            return false;
        }
        *held = value;
        true
    }
}

/// Builds a session's (or a jump hop's) [`AuthRegistry`] from its configuration.
#[derive(Clone)]
pub struct AuthFactory {
    pub sources: AuthSources,
    /// The app's vault, read each time a registry is built: empty without one.
    pub vault: VaultSlot,
    /// Where a stored credential read while the vault is locked asks the user to unlock it.
    pub unlock: Option<UnlockHub>,
    /// Shared by every session so FIDO counter checks span connections.
    pub counters: Arc<dyn CounterStore>,
    /// The effective `pkcs11_module_path` setting, read each time a registry is built.
    pub pkcs11_module: Shared<Option<PathBuf>>,
}

/// Reads stored credentials from the vault; when it is locked, asks the user to unlock it (at
/// most once for the registry it belongs to) and reads again. Skipping leaves the read failing
/// as locked, so authentication goes on to the password prompt.
///
/// A credential that links to an external source is read with the vault released
/// ([`ExternalSources`]); a locked source unlocks from its vault entry when it has one, else
/// the user is asked through the source's hub (also at most once per registry) and the read
/// runs once more. Without a hub (an unattended connect) nobody is asked.
pub struct UnlockingCredentials {
    vault: Arc<Mutex<Vault>>,
    sources: ExternalSources,
    unlock: Option<UnlockHub>,
    asked: AtomicBool,
    asked_source: AtomicBool,
    /// Held while an unlock waits, so the authentication timeout leaves it out.
    pause: Option<AuthPause>,
}

impl UnlockingCredentials {
    pub fn new(vault: Arc<Mutex<Vault>>, unlock: UnlockHub) -> Self {
        Self {
            unlock: Some(unlock),
            ..Self::unattended(vault)
        }
    }

    /// Credentials for a connect nobody watches: nothing is ever asked.
    pub fn unattended(vault: Arc<Mutex<Vault>>) -> Self {
        Self {
            vault,
            sources: ExternalSources::default(),
            unlock: None,
            asked: AtomicBool::new(false),
            asked_source: AtomicBool::new(false),
            pause: None,
        }
    }

    /// Reads link entries by the app's `sources` rules.
    pub fn with_sources(mut self, sources: ExternalSources) -> Self {
        self.sources = sources;
        self
    }

    /// Holds `pause` while an unlock waits on the user.
    pub fn with_pause(mut self, pause: AuthPause) -> Self {
        self.pause = Some(pause);
        self
    }

    fn reader(&self) -> Reader {
        if self.unlock.is_some() {
            Reader::Attended
        } else {
            Reader::Unattended
        }
    }

    /// One read; a locked source is asked about once, while the user can answer.
    async fn read(&self, credential: CredentialRef) -> Result<EntryKind, CredentialError> {
        let reader = self.reader();
        let mut read = self
            .sources
            .read_off_thread(Arc::clone(&self.vault), credential, reader)
            .await;
        if let Some(source) = locked_source(&read)
            && reader == Reader::Attended
            && !self.asked_source.swap(true, Ordering::SeqCst)
        {
            let held = self.pause.as_ref().map(AuthPause::hold);
            let unlocked = self.sources.hub().ask(source).await;
            drop(held);
            if unlocked {
                read = self
                    .sources
                    .read_off_thread(Arc::clone(&self.vault), credential, reader)
                    .await;
            }
        }
        let loaded = read.map_err(CredentialError::from)?;
        if loaded.used_backup() {
            tracing::warn!("ssh credential was read from a vault backup and may be stale");
        }
        Ok(loaded.into_value().kind)
    }
}

impl CredentialProvider for UnlockingCredentials {
    fn resolve(
        &self,
        credential: CredentialRef,
    ) -> BoxFuture<'_, Result<EntryKind, CredentialError>> {
        Box::pin(async move {
            let first = self.read(credential).await;
            let Some(unlock) = &self.unlock else {
                return first;
            };
            if !matches!(first, Err(CredentialError::Locked))
                || self.asked.swap(true, Ordering::SeqCst)
            {
                return first;
            }
            let held = self.pause.as_ref().map(AuthPause::hold);
            let unlocked = unlock.ask().await;
            drop(held);
            if unlocked {
                self.read(credential).await
            } else {
                first
            }
        })
    }
}

/// Lets the credential assigned to a session (or a jump hop) decide its method: read once when
/// each authentication starts, a key puts `publickey` first and a password puts `password`
/// then `keyboard-interactive` first. A credential that cannot be read (deleted, or the vault
/// unlock skipped) leaves the session's own order.
struct CredentialOrder {
    provider: Arc<dyn CredentialProvider>,
    credential: CredentialRef,
}

impl CredentialOrder {
    fn for_kind(kind: &EntryKind) -> AuthOrder {
        match kind {
            EntryKind::Password(_) => AuthFactory::preferring(&[
                AuthMethodKind::Password,
                AuthMethodKind::KeyboardInteractive,
            ]),
            EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => {
                AuthFactory::preferring(&[AuthMethodKind::PublicKey])
            }
        }
    }
}

impl OrderDecider for CredentialOrder {
    fn decide(&self) -> BoxFuture<'_, Option<AuthOrder>> {
        Box::pin(async move {
            match self.provider.resolve(self.credential).await {
                Ok(kind) => Some(Self::for_kind(&kind)),
                Err(err) => {
                    tracing::info!(
                        error = %err,
                        "the session's credential cannot be read; its authentication setting applies"
                    );
                    None
                }
            }
        })
    }
}

impl AuthFactory {
    /// The same factory for a connection nobody is watching: a locked vault reads as locked
    /// and never asks for an unlock.
    fn unattended(&self) -> Self {
        Self {
            unlock: None,
            ..self.clone()
        }
    }

    /// The attempt order: `none` first (it discovers the server's methods), then the
    /// session's method, then the rest in the default order.
    pub fn order(method: &SshAuthMethod) -> AuthOrder {
        let preferred = match method {
            SshAuthMethod::Password => AuthMethodKind::Password,
            SshAuthMethod::KeyboardInteractive => AuthMethodKind::KeyboardInteractive,
            SshAuthMethod::PublicKey | SshAuthMethod::Agent => AuthMethodKind::PublicKey,
        };
        Self::preferring(&[preferred])
    }

    /// `none`, then `preferred`, then the rest in the default order.
    fn preferring(preferred: &[AuthMethodKind]) -> AuthOrder {
        AuthOrder::new(
            [AuthMethodKind::None]
                .into_iter()
                .chain(preferred.iter().copied())
                .chain(AuthOrder::DEFAULT),
        )
    }

    /// Reads the vault; an unlock it asks for holds `pause` (an authentication's) meanwhile.
    fn credentials(&self, pause: Option<&AuthPause>) -> Option<Arc<dyn CredentialProvider>> {
        let vault = self.vault.get()?;
        let sources = self.vault.sources().clone();
        Some(match &self.unlock {
            Some(unlock) => {
                let provider =
                    UnlockingCredentials::new(vault, unlock.clone()).with_sources(sources);
                Arc::new(match pause {
                    Some(pause) => provider.with_pause(pause.clone()),
                    None => provider,
                })
            }
            None => Arc::new(UnlockingCredentials::unattended(vault).with_sources(sources)),
        })
    }

    /// The Kerberos backend a registry gets when the sources include Kerberos; it delegates
    /// the ticket only when the session asks for it.
    pub fn kerberos(&self, delegate_credentials: bool) -> Option<KerberosBackend> {
        self.sources.kerberos.then(|| {
            let backend = KerberosBackend::system(KerberosConfig {
                delegate_credentials,
                ..KerberosConfig::default()
            });
            #[cfg(test)]
            DelegationLog::record(&backend);
            backend
        })
    }

    /// The registry: the credential's key first, then agent keys and the default key
    /// files, security keys, smart cards, Kerberos (delegating the ticket
    /// when `delegate_credentials`), the stored password and finally a password prompt.
    /// While the vault is locked a stored credential first asks for the vault to be unlocked;
    /// without a vault, or when that is skipped, the password is asked for instead. A
    /// `smartcard_key` restricts the smart card signers to that key.
    ///
    /// A stored credential decides which method goes first ([`CredentialOrder`]); `method`
    /// applies only without one, or when it cannot be read. A stored password also answers
    /// the server's keyboard-interactive password question.
    pub fn registry(
        &self,
        method: &SshAuthMethod,
        credential: Option<CredentialRef>,
        delegate_credentials: bool,
        smartcard_key: Option<&SmartCardKeyChoice>,
    ) -> AuthRegistry {
        let mut registry = AuthRegistry::standard(Self::order(method));
        let credentials = self.credentials(Some(registry.pause()));
        let stored = credential.zip(credentials.clone());
        if let Some((credential, provider)) = &stored {
            registry
                .set_decider(Arc::new(CredentialOrder {
                    provider: provider.clone(),
                    credential: *credential,
                }))
                .register_keyboard_interactive_password(provider.clone(), *credential);
        }
        // The credential's key goes before the agent's keys, which could otherwise use up the
        // server's authentication attempts first.
        if let Some((credential, _)) = &stored {
            registry.register_signer(Arc::new(LocalKeySigner::new(
                vec![KeySpec::new(KeySource::Vault(*credential))],
                credentials.clone(),
            )));
        }
        if self.sources.agent {
            registry.register_signer(Arc::new(AgentSigner::new(Arc::new(SystemAgent::detect()))));
        }
        let key_dir = self.sources.key_dir.as_deref();
        let keys: Vec<KeySpec> = existing_files(key_dir, &DEFAULT_KEYS)
            .map(|path| KeySpec::new(KeySource::File(path)))
            .collect();
        if !keys.is_empty() {
            registry.register_signer(Arc::new(LocalKeySigner::new(keys, credentials.clone())));
        }
        if self.sources.security_keys {
            let specs: Vec<FidoKeySpec> = existing_files(key_dir, &DEFAULT_SK_KEYS)
                .map(|path| FidoKeySpec::new(FidoKeySource::File(path)))
                .collect();
            if !specs.is_empty() {
                match FidoSigner::platform(specs, self.counters.clone()) {
                    Ok(signer) => {
                        let signer = match &credentials {
                            Some(provider) => signer.with_credentials(provider.clone()),
                            None => signer,
                        };
                        registry.register_signer(Arc::new(signer));
                    }
                    Err(err) => tracing::info!(error = %err, "security keys unavailable"),
                }
            }
        }
        if self.sources.smart_card {
            let filter = smartcard_key.map(KeyFilter::from).unwrap_or_default();
            self.register_smart_card(&mut registry, &filter);
        }
        if let Some(kerberos) = self.kerberos(delegate_credentials) {
            registry.register_gssapi(Arc::new(kerberos));
        }
        if let (Some(credential), Some(provider)) = (credential, credentials) {
            registry.register_password(PasswordSource::Credential {
                provider,
                credential,
            });
        }
        registry.register_password(PasswordSource::Prompt);
        registry
    }

    /// The PKCS#11 signer, only when a module is configured: loading a discovered module for
    /// every connection would slow down everyone without a card.
    fn pkcs11_signer(&self, filter: &KeyFilter) -> Option<SmartCardSigner> {
        let module = self.pkcs11_module.get()?;
        match SmartCardSigner::pkcs11(Some(&module)) {
            Ok(signer) => Some(signer.with_filter(filter.clone())),
            Err(err) => {
                tracing::info!(error = %err, "PKCS#11 smart card signer unavailable");
                None
            }
        }
    }

    fn register_smart_card(&self, registry: &mut AuthRegistry, filter: &KeyFilter) {
        if let Some(signer) = self.pkcs11_signer(filter) {
            registry.register_signer(Arc::new(signer));
        }
        #[cfg(windows)]
        registry.register_signer(Arc::new(
            SmartCardSigner::windows_cng().with_filter(filter.clone()),
        ));
    }
}

fn existing_files<'a>(
    dir: Option<&'a Path>,
    names: &'a [&'a str],
) -> impl Iterator<Item = PathBuf> + 'a {
    names
        .iter()
        .filter_map(move |name| dir.map(|dir| dir.join(name)))
        .filter(|path| path.is_file())
}

// ---------------------------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------------------------
// SSH over a proxy chain
// ---------------------------------------------------------------------------------------------

/// Settings every SSH hop and the destination share.
#[derive(Clone)]
struct SshShared {
    username: String,
    verifier: Arc<dyn HostKeyVerifier>,
    prompter: Arc<dyn AuthPrompter>,
    auth: AuthFactory,
    profiles: ProfileSet,
    keepalive: Option<KeepaliveProfile>,
    /// Events of every hop and of the destination go to one stream: hop warnings stay visible,
    /// and the destination negotiates and authenticates last, so its values win.
    events: broadcast::Sender<SshEvent>,
    /// The admin policy forbids port knocking: no knock is sent to the destination or a hop.
    knock_forbidden: Shared<bool>,
    /// How long one attempt may take to connect and shake hands, at every hop and the
    /// destination.
    per_attempt: Duration,
}

impl SshShared {
    /// These settings with the host key question of `ssh`'s destination and of each jump host
    /// naming the login it inherits from a profile, if any.
    fn noting(mut self, ssh: &SshTarget) -> Self {
        for hop in &ssh.hop_logins {
            let note = hop.login.sign_in_note();
            self.verifier = NotedVerifier::wrap(self.verifier, &hop.host, hop.port, note);
        }
        let note = InheritedUse::note_of(ssh.inherited_login.as_ref());
        self.verifier = NotedVerifier::wrap(self.verifier, &ssh.host, ssh.port, note);
        self
    }

    fn config(
        &self,
        host: &str,
        port: u16,
        profile: Option<SshConfigProfileId>,
        custom: Option<&InlineAlgorithms>,
        knock: &KnockSequence,
    ) -> Result<SshConnectConfig, ConfigError> {
        // A stored sequence the policy keeps from being sent is not checked either.
        let knock = if self.knock_forbidden.get() {
            KnockSequence::default()
        } else {
            knock.clone()
        };
        // The reason names the step and the limit, never a port.
        knock
            .validate()
            .map_err(|err| ConfigError::Knock(crate::strings::knock_invalid(&err)))?;
        let mut config = SshConnectConfig::new(host, port, self.username.clone()).with_knock(knock);
        config.connect_timeout = self.per_attempt;
        let host_keys = &self.profiles.rules.host_keys;
        let algorithms = self.profiles.algorithms(profile, custom)?;
        algorithms
            .apply_to(&mut config, host_keys)
            .map_err(|error| match algorithms.withheld_under(host_keys) {
                Some(withheld) => ConfigError::HostKeys {
                    error,
                    by: withheld.by,
                },
                None => ConfigError::Invalid(error),
            })?;
        config.keepalive = self.keepalive.clone();
        config.events = self.events.clone();
        Ok(config)
    }

    /// The destination's config: its algorithms, agent and X11 forwarding.
    fn destination_config(
        &self,
        host: &str,
        port: u16,
        destination: &Destination,
    ) -> Result<SshConnectConfig, ConfigError> {
        let mut config = self.config(
            host,
            port,
            destination.profile,
            destination.custom.as_ref(),
            &destination.knock,
        )?;
        config.agent_forwarding = destination.agent_forwarding;
        config.agent_forwarding_off_by = destination.agent_forwarding_off_by;
        if let Some(x11) = &destination.x11 {
            x11.attach(&mut config);
        }
        Ok(config)
    }
}

/// What the destination of an SSH session asks for beyond what a jump host gets.
#[derive(Clone, Default)]
struct Destination {
    profile: Option<SshConfigProfileId>,
    custom: Option<InlineAlgorithms>,
    /// The knock sent before the destination is dialled: empty through a chain.
    knock: KnockSequence,
    agent_forwarding: bool,
    /// Why agent forwarding is off, for the warning about an agent channel the server opens.
    agent_forwarding_off_by: Option<Restriction>,
    /// X11 forwarding (trusted ones ask first); `None` when off or when it cannot be used.
    x11: Option<X11Forwarder>,
}

impl Destination {
    /// The session request with X11 forwarding when the destination has it.
    fn request(&self, request: SessionRequest) -> SessionRequest {
        match &self.x11 {
            Some(x11) => request.with_x11(x11),
            None => request,
        }
    }
}

/// Supplies each jump hop's settings from that hop's own saved session.
struct AppChainEnv(SshShared);

impl ChainEnvironment for AppChainEnv {
    fn ssh_hop<'a>(&'a self, hop: &'a SshHop) -> BoxFuture<'a, Result<SshHopSetup, HopSetupError>> {
        let setup = (|| {
            let ssh = hop.ssh_config();
            let mut config = self
                .0
                .config(
                    &hop.host,
                    hop.port,
                    ssh.and_then(|ssh| ssh.algorithm_profile),
                    ssh.and_then(|ssh| ssh.options.algorithm_override.as_ref()),
                    // Only a first hop that dials directly sends it; the client never knocks
                    // over a stream.
                    &ssh.and_then(|ssh| ssh.options.knock.clone())
                        .unwrap_or_default(),
                )
                .map_err(|error| HopSetupError(error.to_string()))?;
            let hop_name = ssh
                .and_then(SshSessionConfig::login_name)
                .map(str::to_owned)
                .or_else(|| {
                    CredentialUsername::read(self.0.auth.vault.get().as_deref(), hop.credential)
                        .found()
                });
            if let Some(name) = hop_name {
                config.username = name;
            }
            let method = ssh.map_or(SshAuthMethod::PublicKey, |ssh| {
                ssh.connection_settings().auth_method
            });
            let smartcard_key = ssh.and_then(|ssh| ssh.options.smartcard_key.as_ref()?.choice());
            let registry = self
                .0
                .auth
                .registry(&method, hop.credential, false, smartcard_key);
            Ok(SshHopSetup::new(
                config,
                self.0.verifier.clone(),
                registry,
                self.0.prompter.clone(),
            ))
        })();
        Box::pin(async move { setup })
    }

    fn proxy_credentials<'a>(
        &'a self,
        hop: &'a ProxyHop,
    ) -> BoxFuture<'a, Result<Option<ProxyCredentials>, CredentialError>> {
        Box::pin(async move {
            let Some(credential) = hop.credential else {
                return Ok(None);
            };
            let Some(username) = hop.username.clone() else {
                return Err(CredentialError::Vault(
                    "the proxy credential needs a user name".into(),
                ));
            };
            let provider = self.0.auth.credentials(None).ok_or_else(|| {
                CredentialError::Vault(
                    "there is no credential vault for the proxy credential".into(),
                )
            })?;
            ProxyCredentials::from_vault(provider.as_ref(), credential, username)
                .await
                .map(Some)
        })
    }
}

type ClientSlot = Arc<Mutex<Option<(Arc<SshClient>, SessionControl)>>>;

fn slot_lock(
    slot: &Mutex<Option<(Arc<SshClient>, SessionControl)>>,
) -> std::sync::MutexGuard<'_, Option<(Arc<SshClient>, SessionControl)>> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// SSH to the destination through a proxy chain: `ChainConnector::open_ssh` gives an
/// authenticated client that owns every hop; its session channel is the byte stream. Closing
/// disconnects the destination, which tears the hops down last-first.
pub struct ChainSshTransport {
    connector: ChainConnector,
    chain: ProxyChain,
    shared: SshShared,
    destination: Destination,
    registry: AuthRegistry,
    request: SessionRequest,
    live: ClientSlot,
    tap: ClientTap,
    io: Option<(SshChannelReader, SshChannelWriter)>,
    state: TransportState,
    events: broadcast::Sender<TransportEvent>,
}

impl ChainSshTransport {
    /// Keepalive hooks (`keepalive@openssh.com` to the destination, and the custom payload
    /// written through the session channel like typed input); they hold the client weakly, so
    /// a scheduler never keeps a closed chain alive.
    fn keepalive(&self) -> Option<(KeepaliveProfile, KeepaliveHooks)> {
        let profile = self.shared.keepalive.clone()?;
        let tap = self.tap.clone();
        let live = Arc::downgrade(&self.live);
        let timeout = transitus_ssh::client::DEFAULT_KEEPALIVE_REPLY_TIMEOUT;
        let hook = ProtocolKeepaliveHook::new(move || {
            let client = tap.get();
            async move {
                let client = client.ok_or(TransportError::Closed)?;
                client
                    .ping(timeout)
                    .await
                    .map_err(|err| TransportError::Keepalive(err.to_string()))
            }
        });
        Some((
            profile,
            KeepaliveHooks {
                protocol: Some(hook),
                custom_write: Some(CustomKeepaliveHook::new(move |payload| {
                    let control = live.upgrade().and_then(|slot| {
                        slot_lock(&slot)
                            .as_ref()
                            .map(|(_, control)| control.clone())
                    });
                    async move {
                        let control = control.ok_or(TransportError::Closed)?;
                        let bytes = transitus_ssh::transport::keepalive_bytes(&payload)?;
                        control
                            .send(bytes)
                            .await
                            .map_err(|err| TransportError::Keepalive(err.to_string()))
                    }
                })),
            },
        ))
    }

    fn set_state(&mut self, state: TransportState) {
        if self.state != state {
            self.state = state;
            let _ = self.events.send(TransportEvent::StateChanged(state));
        }
    }
}

async fn close_live(live: Option<(Arc<SshClient>, SessionControl)>) {
    if let Some((client, control)) = live {
        control.close().await;
        let _ = client.disconnect().await;
    }
}

impl Transport for ChainSshTransport {
    async fn connect(&mut self, _target: ConnectTarget) -> Result<(), TransportError> {
        self.tap.set(None);
        let previous = slot_lock(&self.live).take();
        close_live(previous).await;
        self.io = None;
        self.set_state(TransportState::Connecting);
        let result = async {
            let (host, port) = {
                let destination = self.chain.destination();
                (destination.host.clone(), destination.port)
            };
            let config = self
                .shared
                .destination_config(&host, port, &self.destination)
                .map_err(ConfigError::into_transport)?;
            let setup = SshHopSetup::new(
                config,
                self.shared.verifier.clone(),
                self.registry.clone(),
                self.shared.prompter.clone(),
            );
            let client = self.connector.open_ssh(&self.chain, setup).await?;
            let mut session = match client.open_session(&self.request).await {
                Ok(session) => session,
                Err(err) => {
                    let _ = client.disconnect().await;
                    return Err(TransportError::from(err));
                }
            };
            let io = session.take_io();
            Ok((client, session.control(), io))
        }
        .await;
        match result {
            Ok((client, control, io)) => {
                self.io = io;
                let client = Arc::new(client);
                self.tap.set(Some(&client));
                *slot_lock(&self.live) = Some((client, control));
                self.set_state(TransportState::Connected);
                Ok(())
            }
            Err(err) => {
                self.set_state(TransportState::Failed(err.kind()));
                Err(err)
            }
        }
    }

    fn split(&mut self) -> TransportHalves {
        let (reader, writer) = self
            .io
            .take()
            .expect("split called before connect, or more than once");
        TransportHalves {
            reader: Box::new(reader),
            writer: Box::new(writer),
        }
    }

    async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), TransportError> {
        let control = slot_lock(&self.live)
            .as_ref()
            .map(|(_, control)| control.clone())
            .ok_or(TransportError::Closed)?;
        control
            .resize(u32::from(cols), u32::from(rows))
            .await
            .map_err(TransportError::from)
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        self.tap.set(None);
        let live = slot_lock(&self.live).take();
        self.io = None;
        close_live(live).await;
        self.set_state(TransportState::Closed);
        Ok(())
    }

    fn state(&self) -> TransportState {
        self.state
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.events.subscribe()
    }
}

impl Drop for ChainSshTransport {
    fn drop(&mut self) {
        let live = slot_lock(&self.live).take();
        if live.is_some()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(close_live(live));
        }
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

// ---------------------------------------------------------------------------------------------
// The system connector
// ---------------------------------------------------------------------------------------------

/// Where serial ports come from.
#[derive(Clone)]
pub enum SerialPorts {
    System,
    #[cfg(test)]
    Fake(transitus_serial::fake::FakeBackend),
}

/// Where local shells run.
#[derive(Clone)]
pub enum LocalShells {
    System,
    #[cfg(test)]
    Fake(transitus_local::fake::FakePty),
}

/// Everything [`SystemConnector`] needs from the app, shared by every connection.
#[derive(Clone)]
pub struct ConnectEnv {
    /// Where profiles are read from; `None` uses the built-ins only.
    pub data_dir: Option<PathBuf>,
    /// One verifier for every connection and every jump hop.
    pub verifier: Arc<dyn HostKeyVerifier>,
    /// Auth, host key and PIN prompts go to the UI through this.
    pub prompter: Arc<dyn AuthPrompter>,
    pub auth: AuthFactory,
    pub serial_ports: SerialPorts,
    pub local_shells: LocalShells,
    /// Probe for chains, so a leak test sees every hop.
    pub chain_probe: ResourceProbe,
    /// The admin policy on SSH algorithm profiles and the host key policy of the verifier, read
    /// when a connection starts.
    pub rules: Shared<AlgorithmRules>,
    /// The admin policy forbids SSH port knocking, read whenever a connection builds its config.
    pub knock_forbidden: Shared<bool>,
    /// How long a trusted X11 question waits for an answer before it counts as a refusal.
    pub x11_prompt_timeout: Duration,
}

/// Builds the real transports. See the module docs.
pub struct SystemConnector {
    pub env: ConnectEnv,
}

impl SystemConnector {
    /// The profiles a connection of `protocol` uses; `keepalive` is the session's own keepalive
    /// profile, which the protocol default's replaces when it is gone.
    fn profiles(
        &self,
        keepalive: Option<ProfileChoice<KeepaliveProfileId>>,
        protocol: ProfileProtocol,
    ) -> ProfileSet {
        let mut profiles = self
            .env
            .data_dir
            .as_deref()
            .map(|dir| {
                ProfileSet::load(dir, keepalive, DefaultChoices::of(dir, protocol).keepalive)
            })
            .unwrap_or_default();
        profiles.rules = self.env.rules.get();
        profiles
    }

    /// What every SSH connection of one launch shares (destination and jump hops), each
    /// attempt of which may take `per_attempt` to connect and shake hands. With a `tab`, its
    /// prompts and host key questions are asked for that tab; the verifier behind them stays
    /// the one shared by every connection.
    fn shared(
        &self,
        username: &str,
        profiles: ProfileSet,
        tab: Option<TabId>,
        per_attempt: Duration,
    ) -> SshShared {
        let (verifier, prompter): (Arc<dyn HostKeyVerifier>, Arc<dyn AuthPrompter>) = match tab {
            Some(tab) => (
                Arc::new(TabVerifier::new(tab, self.env.verifier.clone())),
                Arc::new(TabPrompter::new(tab, self.env.prompter.clone())),
            ),
            None => (self.env.verifier.clone(), self.env.prompter.clone()),
        };
        SshShared {
            username: username.to_owned(),
            verifier,
            prompter,
            auth: self.env.auth.clone(),
            keepalive: profiles.keepalive.clone(),
            profiles,
            events: broadcast::channel(64).0,
            knock_forbidden: self.env.knock_forbidden.clone(),
            per_attempt,
        }
    }

    /// This connector without the unlock prompt, when `spec` was started by automation and
    /// there is a prompt to remove.
    fn without_unlock_prompts(&self, spec: &ConnectSpec) -> Option<Self> {
        (spec.unattended && self.env.auth.unlock.is_some()).then(|| Self {
            env: ConnectEnv {
                auth: self.env.auth.unattended(),
                ..self.env.clone()
            },
        })
    }

    fn chain_connector(&self, shared: SshShared) -> ChainConnector {
        let per_attempt = shared.per_attempt;
        ChainConnector::new(Arc::new(AppChainEnv(shared)))
            .with_probe(self.env.chain_probe.clone())
            .with_attempt_timeout(per_attempt)
    }

    fn launch_ssh(
        &self,
        tab: TabId,
        ssh: &SshTarget,
        keepalive: Option<ProfileChoice<KeepaliveProfileId>>,
        cols: u16,
        rows: u16,
    ) -> Result<Launch, String> {
        let username = ssh
            .username
            .clone()
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| "no username".to_owned())?;
        let options = &ssh.options;
        let profiles = self
            .profiles(keepalive, ProfileProtocol::Ssh)
            .ending_on_misses();
        let legacy =
            match profiles.algorithms(ssh.algorithm_profile, options.algorithm_override.as_ref()) {
                Ok(algorithms) => algorithms.legacy_report(),
                Err(error) => return error.into_launch(),
            };
        let attempts = ConnectAttempts::from(&ssh.connect);
        let shared = self
            .shared(&username, profiles, Some(tab), ssh.connect.per_attempt())
            .noting(ssh);
        let registry = self.env.auth.registry(
            &ssh.auth_method,
            ssh.credential,
            options.delegate_credentials,
            options.smartcard_key.as_ref(),
        );
        let mut destination = Destination {
            profile: ssh.algorithm_profile,
            custom: options.algorithm_override.clone(),
            knock: ssh.dialled_knock(),
            agent_forwarding: options.agent_forwarding,
            agent_forwarding_off_by: ssh.agent_forwarding_off_by(),
            x11: None,
        };
        // The direct connection's config; a chain builds the destination's on each connect.
        let mut config = match shared.destination_config(&ssh.host, ssh.port, &destination) {
            Ok(config) => config,
            Err(error) => return error.into_launch(),
        };
        if ssh.chain.is_some() {
            config.probe = self.env.chain_probe.clone();
        }
        let mut warnings: Vec<Warning> = ssh
            .denied
            .iter()
            .map(|feature| Warning::ForwardingDenied(*feature))
            .collect();
        warnings.extend(ssh.knock_warning(shared.knock_forbidden.get()));
        // Off, or taken out by the admin policy, never gets here with a mode.
        if let Some(x11_config) = X11ForwardConfig::from_settings(&options.x11) {
            let trusted = x11_config.trusted;
            let mut x11 =
                X11Forwarder::deferred(x11_config, X11Environment::from_process(), &config);
            if trusted {
                // Trusted mode is never on by itself: every connection asks the user first.
                x11 = x11.with_trusted_prompt(
                    TrustedPrompt::new(shared.prompter.clone(), ssh.host.as_str(), ssh.port)
                        .with_timeout(self.env.x11_prompt_timeout),
                );
            }
            x11.attach(&mut config);
            destination.x11 = Some(x11);
        }
        let request = destination.request(
            SessionRequest::shell(PtyRequest {
                cols: u32::from(cols),
                rows: u32::from(rows),
                ..PtyRequest::default()
            })
            .inherit_locale(),
        );
        let ssh_events = shared.events.subscribe();
        let tap = ClientTap::default();
        let mut launch = match &ssh.chain {
            None => {
                let probe = config.probe.clone();
                let transport = SshTransport::new(
                    config,
                    shared.verifier.clone(),
                    registry,
                    shared.prompter.clone(),
                    request,
                );
                let keepalive = transport.keepalive();
                let mut launch = Launch::attempting(
                    SshTap {
                        inner: transport,
                        tap: tap.clone(),
                    },
                    ConnectTarget::new(""),
                    attempts,
                    keepalive,
                );
                launch.ssh_probe = Some(probe);
                launch
            }
            Some(chain) => {
                let transport = ChainSshTransport {
                    connector: self.chain_connector(shared.clone()),
                    chain: chain.clone(),
                    destination,
                    shared,
                    registry,
                    request,
                    live: Arc::default(),
                    tap: tap.clone(),
                    io: None,
                    state: TransportState::Closed,
                    events: broadcast::channel(16).0,
                };
                let keepalive = transport.keepalive();
                let mut launch =
                    Launch::attempting(transport, ConnectTarget::new(""), attempts, keepalive);
                launch.ssh_probe = Some(self.env.chain_probe.clone());
                launch
            }
        };
        launch.sources.ssh_events = Some(ssh_events);
        launch.forwards = Some(SessionForwards {
            tap: tap.clone(),
            specs: options.forwards.clone(),
            policy: ssh.forward_policy,
            logins: SocksLogins::new(self.env.auth.vault.get())
                .with_sources(self.env.auth.vault.sources().clone()),
        });
        launch.ssh_client = Some(tap);
        launch.legacy = Some(legacy);
        launch.warnings = warnings;
        Ok(launch)
    }

    /// The dialer of a file session to `ssh`: the destination settings of
    /// [`launch_ssh`](Self::launch_ssh) without any forwarding.
    fn ssh_dialer(
        &self,
        ssh: &SshTarget,
        keepalive: Option<ProfileChoice<KeepaliveProfileId>>,
        protocol: ProfileProtocol,
    ) -> Result<SshDialer, String> {
        let username = ssh
            .username
            .clone()
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| "no username".to_owned())?;
        let options = &ssh.options;
        let profiles = self.profiles(keepalive, protocol);
        let legacy = profiles
            .algorithms(ssh.algorithm_profile, options.algorithm_override.as_ref())?
            .legacy_report();
        let shared = self
            .shared(&username, profiles, None, ssh.connect.per_attempt())
            .noting(ssh);
        let registry = self.env.auth.registry(
            &ssh.auth_method,
            ssh.credential,
            options.delegate_credentials,
            options.smartcard_key.as_ref(),
        );
        let destination = Destination {
            profile: ssh.algorithm_profile,
            custom: options.algorithm_override.clone(),
            knock: ssh.dialled_knock(),
            ..Destination::default()
        };
        let mut config = shared.destination_config(&ssh.host, ssh.port, &destination)?;
        let chain = ssh.chain.clone().map(|chain| {
            config.probe = self.env.chain_probe.clone();
            (self.chain_connector(shared.clone()), chain)
        });
        Ok(SshDialer {
            config,
            verifier: shared.verifier.clone(),
            registry,
            prompter: shared.prompter.clone(),
            chain,
            attempts: ConnectAttempts::from(&ssh.connect),
            legacy: legacy.needs_warning().then(|| legacy.summary()),
            knock_notice: ssh
                .knock_warning(shared.knock_forbidden.get())
                .map(|warning| warning.text()),
        })
    }

    fn launch_telnet(
        &self,
        tab: TabId,
        config: &transitus_core::model::TelnetSessionConfig,
        chain: Option<(&ProxyChain, &str)>,
        keepalive_choice: Option<ProfileChoice<KeepaliveProfileId>>,
        cols: u16,
        rows: u16,
    ) -> Result<Launch, String> {
        let profiles = self
            .profiles(keepalive_choice, ProfileProtocol::Telnet)
            .ending_on_misses();
        let keepalive_profile = profiles.keepalive.clone();
        let mut telnet = TelnetConfig::from_session(config);
        telnet.cols = cols;
        telnet.rows = rows;
        telnet.tcp_keepalive = keepalive_profile.as_ref().and_then(|p| p.tcp_keepalive);
        let transport = TelnetTransport::new(telnet);
        let options = transport.subscribe_options();
        let keepalive = keepalive_profile.map(|profile| {
            (
                profile,
                KeepaliveHooks {
                    protocol: Some(transport.keepalive_hook()),
                    custom_write: Some(transport.custom_keepalive_hook()),
                },
            )
        });
        let connect = config.connect_settings();
        let attempts = ConnectAttempts::from(&connect);
        let mut launch = match chain {
            None => Launch::attempting(transport, connect_target(config), attempts, keepalive),
            Some((chain, username)) => {
                let shared = self.shared(username, profiles, Some(tab), connect.per_attempt());
                let tunneled = TunneledTelnet {
                    inner: transport,
                    connector: self.chain_connector(shared),
                    chain: chain.clone(),
                };
                Launch::attempting(tunneled, ConnectTarget::new(""), attempts, keepalive)
            }
        };
        launch.sources.telnet_options = Some(options);
        Ok(launch)
    }

    /// A saved session's port is read again before every reconnect after an unplug, so a
    /// replug opens it with the settings saved now; a quick one keeps `serial`.
    fn launch_serial(&self, key: &SessionKey, serial: &SerialSessionConfig) -> Launch {
        let saved = SavedResolver::for_key(self.env.data_dir.as_deref(), &key.to_string());
        match &self.env.serial_ports {
            SerialPorts::System => serial_launch(
                SerialTransport::new(SerialConfig::from(serial)),
                serial,
                saved,
            ),
            #[cfg(test)]
            SerialPorts::Fake(backend) => serial_launch(
                SerialTransport::with_backend(backend.clone(), SerialConfig::from(serial)),
                serial,
                saved,
            ),
        }
    }

    fn launch_local_shell(&self, cols: u16, rows: u16) -> Launch {
        let shell = ShellLaunch::detect(&SystemEnv);
        match &self.env.local_shells {
            LocalShells::System => local_shell_launch(LocalShellTransport::new(shell), cols, rows),
            #[cfg(test)]
            LocalShells::Fake(pty) => local_shell_launch(
                LocalShellTransport::with_backend(pty.clone(), shell),
                cols,
                rows,
            ),
        }
    }
}

/// A local shell starts at the terminal's size and is never restarted by the link: the tab goes
/// down when the shell exits and a new shell is the user's reconnect.
fn local_shell_launch<B: PtyBackend>(
    transport: LocalShellTransport<B>,
    cols: u16,
    rows: u16,
) -> Launch {
    let transport = transport.with_size(cols, rows);
    let exit = transport.exit_watch();
    let target = ConnectTarget::new(ProtocolConfig::LOCAL_SHELL_TARGET);
    let mut launch = Launch::spawn(transport, target, local_policy(), None);
    launch.shell_exit = Some(exit);
    launch
}

fn serial_launch<B: PortBackend>(
    transport: SerialTransport<B>,
    serial: &SerialSessionConfig,
    saved: Option<SavedResolver>,
) -> Launch {
    let control = transport.control();
    let target = ConnectTarget::new(serial.port.clone());
    let policy = transitus_serial::reconnect_policy(transitus_serial::DEFAULT_RECONNECT_INTERVAL);
    let mut launch = match saved {
        Some(saved) => Launch::spawn_refreshing(transport, target, policy, move |port, target| {
            serial_again(&saved, port, target)
        }),
        None => Launch::spawn(transport, target, policy, None),
    };
    launch.serial = Some(control);
    launch
}

/// Points `transport` and `target` at the serial session `saved` as it is stored now, its line
/// settings resolved over the protocol profiles stored now; the text says why it can no longer
/// be connected.
fn serial_again<B: PortBackend>(
    saved: &SavedResolver,
    transport: &mut SerialTransport<B>,
    target: &mut ConnectTarget,
) -> Result<(), String> {
    // The line settings have no legacy or policy layer, so the profiles alone resolve them.
    let profiles = ProtocolProfileSet::load(saved.dir(), &PolicyBaseline::default());
    let saved = saved
        .read()
        .map_err(|stop| crate::strings::saved_stop(&stop))?
        .resolved(&profiles);
    let serial = saved
        .serial()
        .map_err(|stop| crate::strings::saved_stop(&stop))?;
    transport.reconfigure(SerialConfig::from(serial));
    *target = ConnectTarget::new(serial.port.clone());
    Ok(())
}

impl Connector for SystemConnector {
    fn chain_connector(&self, username: &str, tab: Option<TabId>) -> Option<ChainConnector> {
        let dir = self.env.data_dir.as_deref();
        let profiles = self.profiles(
            dir.and_then(ProfileSet::default_keepalive),
            ProfileProtocol::Ssh,
        );
        let shared = self.shared(
            username,
            profiles,
            tab,
            transitus_ssh::client::DEFAULT_CONNECT_TIMEOUT,
        );
        Some(self.chain_connector(shared))
    }

    fn dialer(&self, spec: &ConnectSpec) -> Result<SshDialer, String> {
        if let Some(quiet) = self.without_unlock_prompts(spec) {
            return quiet.dialer(spec);
        }
        match &spec.target {
            Target::Ssh(ssh) => self.ssh_dialer(
                ssh,
                spec.terminal.keepalive_profile,
                spec.profile_protocol(),
            ),
            Target::Ftp(_) | Target::Telnet { .. } | Target::Serial(_) | Target::LocalShell => {
                Err(crate::strings::SESSION_NOT_AVAILABLE.to_owned())
            }
        }
    }

    fn launch(
        &self,
        tab: TabId,
        spec: &ConnectSpec,
        cols: u16,
        rows: u16,
    ) -> Result<Launch, String> {
        if let Some(quiet) = self.without_unlock_prompts(spec) {
            return quiet.launch(tab, spec, cols, rows);
        }
        let keepalive = spec.terminal.keepalive_profile;
        match &spec.target {
            Target::Ssh(ssh) => self.launch_ssh(tab, ssh, keepalive, cols, rows),
            Target::Telnet {
                config,
                chain,
                username,
            } => self.launch_telnet(
                tab,
                config,
                chain
                    .as_ref()
                    .map(|chain| (chain, username.as_deref().unwrap_or_default())),
                keepalive,
                cols,
                rows,
            ),
            Target::Serial(serial) => Ok(self.launch_serial(&spec.key, serial)),
            Target::LocalShell => Ok(self.launch_local_shell(cols, rows)),
            // A file session opens a file-manager tab (`files`), never a terminal.
            Target::Ftp(_) => Err(crate::strings::SESSION_NOT_AVAILABLE.to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        FolderId, InlineCompression, ProtocolConfig, Session, SessionId, SshOptionSettings,
        SshSessionConfig, SshSessionOptions, TerminalSettings, TransferMode, X11Mode, X11Settings,
    };
    use transitus_core::storage::TypedStore;
    use transitus_ssh::forward::ForwardPolicy;
    use transitus_ssh::jump::JumpHop;
    use transitus_ssh::proxy::ProxyProtocol;
    use transitus_ssh::verifier::PinnedHostKeys;

    use super::super::prompt::PromptHub;
    use super::*;

    #[test]
    fn the_sessions_method_comes_right_after_none() {
        assert_eq!(
            AuthFactory::order(&SshAuthMethod::Password).kinds(),
            [
                AuthMethodKind::None,
                AuthMethodKind::Password,
                AuthMethodKind::PublicKey,
                AuthMethodKind::GssapiWithMic,
                AuthMethodKind::KeyboardInteractive,
            ]
        );
        assert_eq!(
            AuthFactory::order(&SshAuthMethod::Agent).kinds()[..2],
            [AuthMethodKind::None, AuthMethodKind::PublicKey]
        );
    }

    #[test]
    fn default_key_files_are_offered_only_when_they_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("id_ed25519"), b"not a key").expect("write");
        let found: Vec<PathBuf> = existing_files(Some(dir.path()), &DEFAULT_KEYS).collect();
        assert_eq!(found, [dir.path().join("id_ed25519")]);
        assert_eq!(existing_files(None, &DEFAULT_KEYS).count(), 0);
    }

    fn factory(sources: AuthSources) -> AuthFactory {
        AuthFactory {
            sources,
            vault: VaultSlot::default(),
            unlock: None,
            counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
            pkcs11_module: Shared::default(),
        }
    }

    #[test]
    fn kerberos_delegates_the_ticket_only_when_the_session_asks() {
        let with_kerberos = factory(AuthSources {
            kerberos: true,
            ..AuthSources::prompts_only()
        });
        for delegate in [false, true] {
            let backend = with_kerberos
                .kerberos(delegate)
                .expect("kerberos is a source");
            assert_eq!(backend.config().delegate_credentials, delegate);
        }
        assert!(
            factory(AuthSources::prompts_only())
                .kerberos(true)
                .is_none(),
            "no Kerberos source, no backend"
        );
    }

    fn custom(profile: &AlgorithmProfile) -> InlineAlgorithms {
        let stored = profile.to_core();
        InlineAlgorithms {
            compression: InlineCompression::of_names(&stored.compression),
            kex: stored.kex,
            host_key_algorithms: stored.host_key_algorithms,
            ciphers: stored.ciphers,
            macs: stored.macs,
            allow_legacy: stored.allow_legacy,
        }
    }

    fn under(policy: AlgorithmPolicy) -> ProfileSet {
        ProfileSet {
            rules: AlgorithmRules {
                profiles: policy,
                ..AlgorithmRules::default()
            },
            ..ProfileSet::default()
        }
    }

    #[test]
    fn a_custom_algorithm_set_wins_over_the_profile_and_is_validated() {
        let profiles = ProfileSet::default();
        let mut only_ctr = custom(&AlgorithmProfile::modern());
        only_ctr.ciphers = vec!["aes256-ctr".into()];

        let chosen = profiles
            .algorithms(Some(LEGACY_PROFILE), Some(&only_ctr))
            .expect("valid custom set");
        assert_eq!(chosen.name, AlgorithmProfile::INLINE_NAME);
        assert_eq!(chosen.cipher.len(), 1);

        only_ctr.ciphers = vec!["rot13".into()];
        let refused = profiles
            .algorithms(None, Some(&only_ctr))
            .expect_err("unknown cipher")
            .to_string();
        assert!(refused.contains("rot13"), "{refused}");
    }

    const LEGACY_PROFILE: SshConfigProfileId =
        transitus_ssh::profile::LEGACY_NETWORK_GEAR_PROFILE_ID;

    #[test]
    fn a_custom_algorithm_set_cannot_bypass_a_policy_forbidding_legacy_algorithms() {
        let profiles = under(AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        });
        let legacy = custom(&AlgorithmProfile::legacy_network_gear());

        let refused = profiles
            .algorithms(None, Some(&legacy))
            .expect_err("legacy custom set")
            .to_string();
        assert!(
            refused.contains("forbids legacy SSH algorithms")
                && refused.contains(AlgorithmProfile::INLINE_NAME),
            "{refused}"
        );
        assert!(
            profiles
                .algorithms(None, Some(&custom(&AlgorithmProfile::modern())))
                .is_ok()
        );
    }

    #[test]
    fn a_custom_algorithm_set_cannot_bypass_the_allowed_profile_list() {
        let profiles = under(AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(vec![transitus_ssh::profile::MODERN_PROFILE_ID]),
        });

        let refused = profiles
            .algorithms(None, Some(&custom(&AlgorithmProfile::modern())))
            .expect_err("a custom set is not an allowed profile")
            .to_string();
        assert!(
            refused.contains("does not allow SSH algorithm profile")
                && refused.contains(AlgorithmProfile::INLINE_NAME),
            "{refused}"
        );
        assert!(profiles.algorithms(None, None).is_ok(), "Modern is listed");
    }

    #[test]
    fn a_prompt_only_registry_plans_password_after_none() {
        let factory = factory(AuthSources::prompts_only());
        let registry = factory.registry(
            &SshAuthMethod::Password,
            Some(CredentialRef::random()),
            false,
            None,
        );
        let kinds: Vec<AuthMethodKind> = registry.plan().iter().map(|m| m.kind()).collect();
        assert_eq!(
            kinds,
            [
                AuthMethodKind::None,
                AuthMethodKind::Password,
                AuthMethodKind::KeyboardInteractive
            ],
            "no vault: the stored password is not registered, the prompt is"
        );
        assert!(registry.signers().is_empty());
    }

    #[test]
    fn the_sessions_smart_card_key_restricts_the_card_signer() {
        let mut factory = factory(AuthSources::prompts_only());
        factory.pkcs11_module = Some(PathBuf::from("no-such-module.so")).into();
        let choice = SmartCardKeyChoice {
            token_label: Some("work card".into()),
            key_label: Some("PIV AUTH".into()),
            key_id: Some("9a".into()),
            fingerprint: Some("SHA256:abc".into()),
        };

        let chosen = KeyFilter::from(&choice);
        assert_eq!(
            chosen,
            KeyFilter::default()
                .token_label("work card")
                .key_label("PIV AUTH")
                .key_id("9a")
                .fingerprint("SHA256:abc"),
            "every stored selector reaches the signer"
        );
        let signer = factory
            .pkcs11_signer(&chosen)
            .expect("a module is configured");
        assert_eq!(signer.filter(), &chosen);
        let any = factory
            .pkcs11_signer(&KeyFilter::default())
            .expect("a module");
        assert!(!any.filter().is_set(), "no choice offers every key");

        factory.pkcs11_module = None.into();
        assert!(factory.pkcs11_signer(&chosen).is_none());
    }

    fn stored_keepalive(dir: &Path, name: &str) -> KeepaliveProfile {
        let profile = KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: name.into(),
            protocol_keepalive: None,
            protocol_keepalive_count_max: None,
            tcp_keepalive: None,
            custom: None,
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        };
        Profiles::<KeepaliveProfile>::open(dir)
            .expect("store")
            .store
            .save(&profile)
            .expect("save");
        profile
    }

    #[test]
    fn the_sessions_keepalive_profile_wins_and_a_chain_takes_the_ssh_default_profiles() {
        use transitus_core::model::SshProtocolProfile;

        let dir = tempfile::tempdir().expect("tempdir");
        let default = stored_keepalive(dir.path(), "default");
        let chosen = stored_keepalive(dir.path(), "chosen");
        assert_eq!(
            ProfileSet::default_keepalive(dir.path()),
            Some(ProfileChoice::Off),
            "the built-in without an SSH default profile"
        );
        let mut ssh = SshProtocolProfile::empty("Default".to_owned());
        ssh.keepalive.keepalive = Some(ProfileChoice::Use(default.id));
        let mut profiles = Profiles::<SshProtocolProfile>::open(dir.path()).expect("open");
        profiles.store.save(&ssh).expect("save");
        profiles.set_default(Some(ssh.id)).expect("default");

        assert_eq!(
            ProfileSet::load(dir.path(), ProfileSet::default_keepalive(dir.path()), None).keepalive,
            Some(default),
            "the keepalive of the SSH default profile"
        );
        assert_eq!(
            ProfileSet::load(dir.path(), None, None).keepalive,
            None,
            "an unresolved choice gets no default here"
        );
        assert_eq!(
            ProfileSet::load(dir.path(), Some(ProfileChoice::Use(chosen.id)), None).keepalive,
            Some(chosen.clone())
        );
        assert_eq!(
            ProfileSet::load(
                dir.path(),
                Some(ProfileChoice::Use(KeepaliveProfileId::random())),
                None
            )
            .keepalive,
            None,
            "a choice that is gone, with no default to fall back on, sends no keepalive"
        );
        assert_eq!(
            ProfileSet::load(
                dir.path(),
                Some(ProfileChoice::Off),
                Some(ProfileChoice::Use(chosen.id))
            )
            .keepalive,
            None,
            "no keepalive, whatever the default"
        );
    }

    #[test]
    fn a_keepalive_profile_that_is_gone_falls_back_to_the_protocol_defaults_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let default = stored_keepalive(dir.path(), "default");
        let gone = Some(ProfileChoice::Use(KeepaliveProfileId::random()));
        let fallback = Some(ProfileChoice::Use(default.id));

        let loaded = |choice, fallback| ProfileSet::load(dir.path(), choice, fallback).keepalive;

        assert_eq!(loaded(gone, fallback), Some(default.clone()));
        assert_eq!(
            loaded(gone, Some(ProfileChoice::Off)),
            None,
            "a default of off"
        );
        assert_eq!(loaded(gone, None), None, "a protocol without keepalive");
        assert_eq!(
            loaded(gone, Some(ProfileChoice::Use(KeepaliveProfileId::random()))),
            None,
            "the default's profile is gone too"
        );
        assert_eq!(
            loaded(Some(ProfileChoice::Off), fallback),
            None,
            "off stays off"
        );
        let unreadable = stored_keepalive(dir.path(), "unreadable");
        let path = TypedStore::<KeepaliveProfile>::open(dir.path(), 1)
            .expect("store")
            .dir()
            .join(format!("{}.toml", unreadable.id.0));
        std::fs::write(path, "not toml at all {{{").expect("write");
        assert_eq!(
            loaded(Some(ProfileChoice::Use(unreadable.id)), fallback),
            None,
            "an unreadable file does not fall back"
        );
    }

    #[test]
    fn a_session_choice_applies_without_a_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        let chosen = stored_keepalive(dir.path(), "chosen");

        assert_eq!(
            ProfileSet::load(dir.path(), Some(ProfileChoice::Use(chosen.id)), None).keepalive,
            Some(chosen)
        );
        assert_eq!(ProfileSet::load(dir.path(), None, None).keepalive, None);
    }

    #[test]
    fn an_unreadable_ssh_profile_file_is_skipped_and_the_others_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ssh = Profiles::<SshConfigProfile>::open(dir.path()).expect("open");
        let mut good = AlgorithmProfile::modern().to_core();
        good.id = SshConfigProfileId::random();
        good.name = "good".into();
        ssh.store.save(&good).expect("save");
        let broken = TypedStore::<SshConfigProfile>::open(dir.path(), 1)
            .expect("store")
            .dir()
            .join(format!("{}.toml", SshConfigProfileId::random().0));
        std::fs::write(broken, "not toml at all {{{").expect("write");

        let profiles = ProfileSet::load(dir.path(), None, None);

        assert_eq!(
            profiles.ssh_profile(Some(good.id)).map(|p| p.id),
            Ok(good.id)
        );
        assert_eq!(
            profiles.ssh_profile(None).map(|p| p.id),
            Ok(AlgorithmProfile::modern().id),
            "a connection without a choice gets no default here"
        );
        assert!(profiles.ssh_library.get(good.id).is_some());
        assert_eq!(
            profiles.ssh_library.profiles().len(),
            AlgorithmProfile::builtins().len() + 1,
            "the built-ins and the one readable profile"
        );
    }

    #[test]
    fn the_built_in_profiles_apply_without_a_data_dir() {
        let profiles = ProfileSet::default();
        let modern = profiles.ssh_profile(None).expect("modern");
        assert!(!modern.legacy_report().needs_warning());
        assert!(
            profiles
                .ssh_profile(Some(SshConfigProfileId::random()))
                .is_err(),
            "an unknown profile fails instead of falling back"
        );
    }

    // ---- Jump hops and Kerberos delegation ----

    fn connector(kerberos: bool, profiles: AlgorithmPolicy) -> SystemConnector {
        SystemConnector {
            env: ConnectEnv {
                data_dir: None,
                verifier: Arc::new(PinnedHostKeys::new([])),
                prompter: Arc::new(PromptHub::new().0),
                auth: factory(AuthSources {
                    kerberos,
                    ..AuthSources::prompts_only()
                }),
                serial_ports: SerialPorts::System,
                local_shells: LocalShells::System,
                chain_probe: ResourceProbe::new(),
                rules: AlgorithmRules {
                    profiles,
                    ..AlgorithmRules::default()
                }
                .into(),
                knock_forbidden: Shared::default(),
                x11_prompt_timeout: transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT,
            },
        }
    }

    fn saved_hop(options: SshSessionOptions) -> SshHop {
        saved_hop_as(options, None)
    }

    fn saved_hop_as(options: SshSessionOptions, username: Option<&str>) -> SshHop {
        let session = Session {
            accent: None,
            id: SessionId::random(),
            name: "bastion".into(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "bastion.lan".into(),
                username: username.map(str::to_owned),
                options,
                ..SshSessionConfig::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        };
        SshHop::from_session(&session).expect("an SSH session is a jump host")
    }

    /// The limit of one attempt the tests' SSH connections share.
    const HOP_ATTEMPT: Duration = Duration::from_secs(7);

    /// What the chain's environment hands the connector for `hop`.
    async fn hop_setup(
        connector: &SystemConnector,
        hop: &SshHop,
    ) -> Result<SshHopSetup, HopSetupError> {
        let env = AppChainEnv(connector.shared(
            "alice",
            connector.profiles(None, ProfileProtocol::Ssh),
            None,
            HOP_ATTEMPT,
        ));
        env.ssh_hop(hop).await
    }

    #[tokio::test]
    async fn a_jump_hop_logs_in_with_its_saved_name_else_the_shared_one() {
        let open = connector(false, AlgorithmPolicy::default());
        let named = saved_hop_as(SshSessionOptions::default(), Some(" ops "));
        let blank = saved_hop_as(SshSessionOptions::default(), Some("  "));
        let unnamed = saved_hop(SshSessionOptions::default());

        for (hop, expected) in [(&named, "ops"), (&blank, "alice"), (&unnamed, "alice")] {
            let setup = hop_setup(&open, hop)
                .await
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(setup.config.username, expected);
            assert_eq!(
                setup.config.connect_timeout, HOP_ATTEMPT,
                "a hop connects within the limit of one attempt"
            );
        }
    }

    #[tokio::test]
    async fn a_jump_hop_without_a_name_logs_in_as_its_credentials_vault_username() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, _) = vault_with(dir.path(), Vec::new());
        let entry = transitus_vault::VaultEntry::new(stored_password("pw"))
            .with_username("ops")
            .expect("username");
        vault.lock().expect("vault").put_entry(&entry).expect("put");
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.auth.vault = VaultSlot::filled(vault);

        let mut credentialed = saved_hop(SshSessionOptions::default());
        credentialed.credential = Some(entry.id);
        let mut named = saved_hop_as(SshSessionOptions::default(), Some("root"));
        named.credential = Some(entry.id);

        for (hop, expected) in [(&credentialed, "ops"), (&named, "root")] {
            let setup = hop_setup(&connector, hop)
                .await
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(setup.config.username, expected);
        }
    }

    #[tokio::test]
    async fn a_jump_hop_never_forwards_the_agent_or_x11() {
        let hop = saved_hop(SshSessionOptions {
            agent_forwarding: Some(true),
            x11: Some(X11Settings {
                mode: X11Mode::Untrusted,
                ..X11Settings::default()
            }),
            ..SshSessionOptions::default()
        });

        let setup = hop_setup(&connector(false, AlgorithmPolicy::default()), &hop)
            .await
            .unwrap_or_else(|err| panic!("{err}"));

        assert!(!setup.config.agent_forwarding);
        assert!(setup.config.forwarding_agent.is_none());
        assert!(setup.config.inbound_channels.is_none());
    }

    #[tokio::test]
    async fn a_file_sessions_dialer_never_forwards_the_agent_x11_or_ports() {
        let target = SshTarget {
            options: SshOptionSettings {
                agent_forwarding: true,
                x11: X11Settings {
                    mode: X11Mode::Untrusted,
                    ..X11Settings::default()
                },
                forwards: vec![transitus_core::model::PortForwardSpec::Dynamic {
                    bind_addr: "127.0.0.1".into(),
                    bind_port: 1080,
                    allow_non_loopback_bind: false,
                    socks_auth_required: false,
                    credential: None,
                }],
                ..SshOptionSettings::default()
            },
            ..direct_target(false)
        };

        let dialer = connector(false, AlgorithmPolicy::default())
            .ssh_dialer(&target, None, ProfileProtocol::Ssh)
            .unwrap_or_else(|err| panic!("{err}"));

        assert!(!dialer.config.agent_forwarding);
        assert!(dialer.config.forwarding_agent.is_none());
        assert!(dialer.config.inbound_channels.is_none());
    }

    #[tokio::test]
    async fn a_jump_hops_own_algorithm_set_is_validated_and_subject_to_the_admin_policy() {
        let mut only_ctr = custom(&AlgorithmProfile::modern());
        only_ctr.ciphers = vec!["aes256-ctr".into()];
        let hop = |set: InlineAlgorithms| {
            saved_hop(SshSessionOptions {
                algorithm_override: Some(set),
                ..SshSessionOptions::default()
            })
        };
        let open = connector(false, AlgorithmPolicy::default());

        let setup = hop_setup(&open, &hop(only_ctr))
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(setup.config.algorithms.cipher.len(), 1, "the hop's own set");

        let forbid_legacy = connector(
            false,
            AlgorithmPolicy {
                forbid_legacy: true,
                allowed_profiles: None,
            },
        );
        let legacy = hop(custom(&AlgorithmProfile::legacy_network_gear()));
        let Err(refused) = hop_setup(&forbid_legacy, &legacy).await else {
            panic!("a legacy set on a hop must be refused under forbid_legacy");
        };
        assert!(
            refused.0.contains("forbids legacy SSH algorithms"),
            "{refused}"
        );

        let only_modern = connector(
            false,
            AlgorithmPolicy {
                forbid_legacy: false,
                allowed_profiles: Some(vec![transitus_ssh::profile::MODERN_PROFILE_ID]),
            },
        );
        let modern = hop(custom(&AlgorithmProfile::modern()));
        let Err(refused) = hop_setup(&only_modern, &modern).await else {
            panic!("a custom set on a hop is not a listed profile");
        };
        assert!(
            refused.0.contains("does not allow SSH algorithm profile"),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn a_chain_connector_source_built_earlier_reads_the_rules_set_later() {
        let open = connector(false, AlgorithmPolicy::default());
        // What the chain source of the registry holds: a clone of the environment.
        let earlier = SystemConnector {
            env: open.env.clone(),
        };
        let legacy = saved_hop(SshSessionOptions {
            algorithm_override: Some(custom(&AlgorithmProfile::legacy_network_gear())),
            ..SshSessionOptions::default()
        });
        assert!(hop_setup(&earlier, &legacy).await.is_ok(), "allowed first");

        assert!(open.env.rules.set(AlgorithmRules {
            profiles: AlgorithmPolicy {
                forbid_legacy: true,
                allowed_profiles: None,
            },
            ..AlgorithmRules::default()
        }));

        let Err(refused) = hop_setup(&earlier, &legacy).await else {
            panic!("the earlier source must see the new rule");
        };
        assert!(
            refused.0.contains("forbids legacy SSH algorithms"),
            "{refused}"
        );
    }

    #[test]
    fn a_registry_built_before_the_pkcs11_module_changed_reads_the_new_one() {
        let first = factory(AuthSources::prompts_only());
        let clone = first.clone();
        assert!(clone.pkcs11_module.get().is_none());
        assert!(first.pkcs11_module.set(Some(PathBuf::from("card.so"))));
        assert_eq!(clone.pkcs11_module.get(), Some(PathBuf::from("card.so")));
        assert!(
            !first.pkcs11_module.set(Some(PathBuf::from("card.so"))),
            "the same value is not a change"
        );
    }

    fn direct_target(delegate_credentials: bool) -> SshTarget {
        SshTarget {
            host: "127.0.0.1".into(),
            port: 1,
            username: Some("alice".into()),
            auth_method: SshAuthMethod::Password,
            credential: None,
            algorithm_profile: None,
            transfer_mode: TransferMode::default(),
            chain: None,
            denied: Vec::new(),
            options: SshOptionSettings {
                delegate_credentials,
                ..SshOptionSettings::default()
            },
            forward_policy: ForwardPolicy::LOOPBACK_ONLY,
            inherited_login: None,
            hop_logins: Vec::new(),
            connect: transitus_core::model::ConnectAttemptsSettings::SSH,
        }
    }

    #[tokio::test]
    async fn the_destinations_delegation_flag_reaches_the_registry() {
        let connector = connector(true, AlgorithmPolicy::default());
        DelegationLog::take();
        for delegate in [true, false] {
            let _launch = connector
                .launch_ssh(TabId::test(1), &direct_target(delegate), None, 80, 24)
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(DelegationLog::take(), [delegate]);
        }
    }

    // Delegation is destination-only: a hop never gets the ticket, whatever its own session says.
    #[tokio::test]
    async fn a_jump_hop_never_delegates_even_when_its_saved_session_opts_in() {
        let connector = connector(true, AlgorithmPolicy::default());
        DelegationLog::take();
        for delegate in [true, false] {
            let hop = saved_hop(SshSessionOptions {
                delegate_credentials: Some(delegate),
                ..SshSessionOptions::default()
            });
            hop_setup(&connector, &hop)
                .await
                .unwrap_or_else(|err| panic!("{err}"));
            assert_eq!(DelegationLog::take(), [false]);
        }
        let ad_hoc = SshHop::ad_hoc("bastion.lan", 22);
        hop_setup(&connector, &ad_hoc)
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            DelegationLog::take(),
            [false],
            "no saved session, no delegation"
        );
    }

    /// A connector over a locked vault whose locked reads ask to be unlocked; the session lock
    /// owns the unlock hub and must stay alive.
    fn locked_vault_connector(
        dir: &std::path::Path,
    ) -> (SystemConnector, crate::session_lock::SessionLock) {
        let kek = transitus_vault::MasterPasswordKek::for_tests(
            transitus_core::logging::Secret::new("pw".to_owned()),
        )
        .expect("kek");
        let vault = Vault::create(dir, &kek).expect("create vault");
        let mut lock = crate::session_lock::SessionLock::new(Some(vault));
        lock.lock();
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.auth.vault = lock.vault_slot();
        connector.env.auth.unlock = Some(lock.unlock_hub());
        (connector, lock)
    }

    fn quick_spec() -> ConnectSpec {
        ConnectSpec::quick(
            &crate::panels::session_tree::QuickConnect {
                protocol: crate::panels::session_tree::QuickProtocol::Ssh,
                username: None,
                host: "127.0.0.1".into(),
                port: 22,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &transitus_core::settings::ProxyMode::System,
        )
        .expect("spec")
    }

    #[tokio::test]
    async fn a_connect_started_by_automation_reads_a_locked_vault_without_asking_to_unlock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (connector, _lock) = locked_vault_connector(dir.path());

        assert!(
            connector.without_unlock_prompts(&quick_spec()).is_none(),
            "a user's connect keeps the prompt"
        );
        let quiet = connector
            .without_unlock_prompts(&quick_spec().unattended())
            .expect("automation drops the prompt");
        assert!(quiet.env.auth.unlock.is_none());
        assert!(quiet.env.auth.vault.is_filled(), "the vault is still read");

        // With the prompt in place this read would wait for a dialog nobody answers.
        let credentials = quiet.env.auth.credentials(None).expect("vault credentials");
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            credentials.resolve(CredentialRef::random()),
        )
        .await
        .expect("the read did not wait for an unlock");
        assert!(matches!(read, Err(CredentialError::Locked)));
    }

    // ---- The assigned credential decides the method ----

    /// An unlocked vault in `dir` holding `kinds`, and the ids of the entries in that order.
    fn vault_with(dir: &Path, kinds: Vec<EntryKind>) -> (Arc<Mutex<Vault>>, Vec<CredentialRef>) {
        let kek = transitus_vault::MasterPasswordKek::for_tests(
            transitus_core::logging::Secret::new("pw".to_owned()),
        )
        .expect("kek");
        let mut vault = Vault::create(dir, &kek).expect("create vault");
        let ids = kinds
            .into_iter()
            .map(|kind| {
                let entry = transitus_vault::VaultEntry::new(kind);
                vault.put_entry(&entry).expect("put entry");
                entry.id
            })
            .collect();
        (Arc::new(Mutex::new(vault)), ids)
    }

    fn stored_key(key: &transitus_ssh::russh::keys::PrivateKey) -> EntryKind {
        let text = key
            .to_openssh(transitus_ssh::russh::keys::ssh_key::LineEnding::LF)
            .expect("encode key");
        EntryKind::SshKey {
            private_key: transitus_core::logging::Secret::new(text.as_bytes().to_vec()),
            passphrase: None,
        }
    }

    fn stored_password(password: &str) -> EntryKind {
        EntryKind::Password(transitus_core::logging::Secret::new(password.to_owned()))
    }

    fn random_key() -> transitus_ssh::russh::keys::PrivateKey {
        transitus_ssh::russh::keys::PrivateKey::random(
            &mut rand::rng(),
            transitus_ssh::russh::keys::ssh_key::Algorithm::Ed25519,
        )
        .expect("generate key")
    }

    async fn decided_kinds(registry: &AuthRegistry) -> Vec<AuthMethodKind> {
        registry
            .decided_plan()
            .await
            .iter()
            .map(|method| method.kind())
            .collect()
    }

    fn kinds_of(registry: &AuthRegistry) -> Vec<AuthMethodKind> {
        registry.plan().iter().map(|method| method.kind()).collect()
    }

    #[tokio::test]
    async fn a_key_credential_puts_publickey_first_whatever_the_session_says() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_ref = EntryKind::KeyFileRef(dir.path().join("id_ed25519"));
        let (vault, ids) = vault_with(dir.path(), vec![stored_key(&random_key()), file_ref]);
        let mut factory = factory(AuthSources::prompts_only());
        factory.vault = VaultSlot::filled(vault);
        for credential in ids {
            for method in [
                SshAuthMethod::Password,
                SshAuthMethod::KeyboardInteractive,
                SshAuthMethod::Agent,
            ] {
                let registry = factory.registry(&method, Some(credential), false, None);
                assert_eq!(
                    decided_kinds(&registry).await[..2],
                    [AuthMethodKind::None, AuthMethodKind::PublicKey],
                    "{method:?}"
                );
                assert_eq!(
                    registry.signers().len(),
                    1,
                    "the vault key signer is the only signer without agent or key files"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_password_credential_reaches_the_stored_password_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, ids) = vault_with(dir.path(), vec![stored_password("pw")]);
        let mut factory = factory(AuthSources::prompts_only());
        factory.vault = VaultSlot::filled(vault);

        let registry = factory.registry(&SshAuthMethod::PublicKey, Some(ids[0]), false, None);
        assert_eq!(
            decided_kinds(&registry).await,
            [
                AuthMethodKind::None,
                // The stored password, then the prompt.
                AuthMethodKind::Password,
                AuthMethodKind::Password,
                // The stored password answering the server's question, then the prompt.
                AuthMethodKind::KeyboardInteractive,
                AuthMethodKind::KeyboardInteractive,
                AuthMethodKind::PublicKey,
            ]
        );
    }

    #[tokio::test]
    async fn a_vault_created_after_the_connector_was_built_supplies_the_stored_password() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lock = crate::session_lock::SessionLock::new(None);
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.auth.vault = lock.vault_slot();
        connector.env.auth.unlock = Some(lock.unlock_hub());
        let built = connector.env.auth.clone();
        assert!(
            built.credentials(None).is_none(),
            "no vault: nothing to read and no unlock to ask for"
        );

        let (vault, ids) = vault_with(dir.path(), vec![stored_password("pw")]);
        assert!(connector.env.auth.vault.fill(vault));

        let credentials = built.credentials(None).expect("the new vault");
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            credentials.resolve(ids[0]),
        )
        .await
        .expect("the unlocked vault is read without an unlock");
        let Ok(EntryKind::Password(password)) = read else {
            panic!("the stored password");
        };
        assert_eq!(password.expose_secret(), "pw");
        let registry = built.registry(&SshAuthMethod::PublicKey, Some(ids[0]), false, None);
        assert_eq!(
            decided_kinds(&registry).await[..2],
            [AuthMethodKind::None, AuthMethodKind::Password],
            "the credential decides the method"
        );
    }

    #[tokio::test]
    async fn a_credential_that_cannot_be_read_leaves_the_sessions_method_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, _) = vault_with(dir.path(), Vec::new());
        let mut factory = factory(AuthSources::prompts_only());
        factory.vault = VaultSlot::filled(vault);

        let deleted = CredentialRef::random();
        let registry = factory.registry(
            &SshAuthMethod::KeyboardInteractive,
            Some(deleted),
            false,
            None,
        );
        let decided = decided_kinds(&registry).await;
        assert_eq!(decided, kinds_of(&registry));
        assert_eq!(
            decided[..2],
            [AuthMethodKind::None, AuthMethodKind::KeyboardInteractive]
        );
    }

    #[tokio::test]
    async fn without_a_credential_the_sessions_method_decides_as_before() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, _) = vault_with(dir.path(), Vec::new());
        let mut factory = factory(AuthSources::prompts_only());
        factory.vault = VaultSlot::filled(vault);

        let expected = [
            (
                SshAuthMethod::Password,
                [
                    AuthMethodKind::None,
                    AuthMethodKind::Password,
                    AuthMethodKind::KeyboardInteractive,
                ],
            ),
            (
                SshAuthMethod::KeyboardInteractive,
                [
                    AuthMethodKind::None,
                    AuthMethodKind::KeyboardInteractive,
                    AuthMethodKind::Password,
                ],
            ),
            (
                SshAuthMethod::PublicKey,
                [
                    AuthMethodKind::None,
                    AuthMethodKind::KeyboardInteractive,
                    AuthMethodKind::Password,
                ],
            ),
        ];
        for (method, kinds) in expected {
            let registry = factory.registry(&method, None, false, None);
            assert_eq!(decided_kinds(&registry).await, kinds, "{method:?}");
            assert_eq!(kinds_of(&registry), kinds, "{method:?}");
            assert!(registry.signers().is_empty(), "{method:?}");
        }
    }

    /// What each signer offers in registration order; the agent is the machine's, so it is
    /// only named.
    async fn signer_order(
        registry: &AuthRegistry,
    ) -> Vec<(String, Vec<transitus_ssh::russh::keys::PublicKey>)> {
        use transitus_ssh::signer::SignerContext;
        let prompter = CountingPrompter::default();
        let context = SignerContext {
            host: "host",
            port: 22,
            username: "user",
            prompter: &prompter,
        };
        let mut order = Vec::new();
        for signer in registry.signers() {
            let keys = match signer.name() {
                "agent" => Vec::new(),
                _ => signer
                    .identities(&context)
                    .await
                    .unwrap_or_else(|err| panic!("{err}"))
                    .into_iter()
                    .map(|identity| identity.public_key)
                    .collect(),
            };
            order.push((signer.name().to_owned(), keys));
        }
        order
    }

    fn write_default_key(dir: &Path, key: &transitus_ssh::russh::keys::PrivateKey) {
        let text = key
            .to_openssh(transitus_ssh::russh::keys::ssh_key::LineEnding::LF)
            .expect("encode key");
        std::fs::write(dir.join("id_ed25519"), text.as_bytes()).expect("write key file");
    }

    #[tokio::test]
    async fn the_credentials_key_is_offered_before_the_agents_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (credential_key, file_key) = (random_key(), random_key());
        write_default_key(dir.path(), &file_key);
        let (vault, ids) = vault_with(dir.path(), vec![stored_key(&credential_key)]);
        let mut factory = factory(AuthSources {
            agent: true,
            key_dir: Some(dir.path().to_owned()),
            ..AuthSources::prompts_only()
        });
        factory.vault = VaultSlot::filled(vault);

        let registry = factory.registry(&SshAuthMethod::Agent, Some(ids[0]), false, None);
        assert_eq!(
            signer_order(&registry).await,
            [
                ("key".to_owned(), vec![credential_key.public_key().clone()]),
                ("agent".to_owned(), Vec::new()),
                ("key".to_owned(), vec![file_key.public_key().clone()]),
            ]
        );
    }

    #[tokio::test]
    async fn without_a_credential_the_agents_keys_come_before_the_key_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_key = random_key();
        write_default_key(dir.path(), &file_key);
        let (vault, _) = vault_with(dir.path(), Vec::new());
        let mut factory = factory(AuthSources {
            agent: true,
            key_dir: Some(dir.path().to_owned()),
            ..AuthSources::prompts_only()
        });
        factory.vault = VaultSlot::filled(vault);

        let registry = factory.registry(&SshAuthMethod::PublicKey, None, false, None);
        assert_eq!(
            signer_order(&registry).await,
            [
                ("agent".to_owned(), Vec::new()),
                ("key".to_owned(), vec![file_key.public_key().clone()]),
            ]
        );
    }

    #[tokio::test]
    async fn a_jump_hops_own_credential_decides_the_hops_method() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, ids) = vault_with(dir.path(), vec![stored_key(&random_key())]);
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.auth.vault = VaultSlot::filled(vault);
        let mut hop = saved_hop(SshSessionOptions::default());
        assert_eq!(
            hop.ssh_config()
                .map(|ssh| ssh.connection_settings().auth_method),
            Some(SshAuthMethod::Password)
        );
        hop.credential = Some(ids[0]);

        let setup = hop_setup(&connector, &hop)
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            decided_kinds(&setup.registry).await[..2],
            [AuthMethodKind::None, AuthMethodKind::PublicKey]
        );
    }

    /// Answers nothing and counts the questions.
    #[derive(Default)]
    struct CountingPrompter(std::sync::atomic::AtomicUsize);

    impl AuthPrompter for CountingPrompter {
        fn prompt<'a>(
            &'a self,
            _request: &'a transitus_ssh::prompt::PromptRequest,
        ) -> BoxFuture<'a, transitus_ssh::prompt::PromptResponse> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { transitus_ssh::prompt::PromptResponse::Unavailable })
        }
    }

    /// Dials `target` on `server` through a connector over `vault`; the prompter must stay
    /// silent.
    async fn dial_without_prompts(
        server_key: &transitus_ssh::russh::keys::PublicKey,
        vault: Arc<Mutex<Vault>>,
        target: &SshTarget,
    ) -> transitus_ssh::auth::AuthSuccess {
        let prompter = Arc::new(CountingPrompter::default());
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.verifier = Arc::new(PinnedHostKeys::new([server_key.clone()]));
        connector.env.prompter = prompter.clone();
        connector.env.auth.vault = VaultSlot::filled(vault);
        let dialer = connector
            .ssh_dialer(target, None, ProfileProtocol::Ssh)
            .unwrap_or_else(|err| panic!("{err}"));
        let client = super::super::test_support::bounded(dialer.dial())
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(prompter.0.load(Ordering::SeqCst), 0, "nothing was asked");
        client.authenticated().cloned().expect("authenticated")
    }

    #[tokio::test]
    async fn a_file_dial_whose_sign_in_fails_is_not_tried_again() {
        let server = super::super::test_support::SshServer::start().await;
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.verifier = Arc::new(PinnedHostKeys::new([server.host_key.clone()]));
        connector.env.prompter = Arc::new(CountingPrompter::default());
        let target = SshTarget {
            port: server.addr.port(),
            ..direct_target(false)
        };
        let dialer = connector
            .ssh_dialer(&target, None, ProfileProtocol::Sftp)
            .unwrap_or_else(|err| panic!("{err}"));

        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let Err(err) = super::super::test_support::bounded(
            dialer.dial_reporting(move |attempt| log.lock().unwrap().push(attempt)),
        )
        .await
        else {
            panic!("signed in without a password");
        };

        assert_eq!(seen.lock().unwrap().len(), 1, "{err:?}");
        assert!(!err.text.contains("attempts"), "{err:?}");
    }

    #[tokio::test]
    async fn a_password_session_with_a_key_credential_signs_in_with_the_key() {
        let key = random_key();
        let server =
            super::super::test_support::SshServer::start_accepting_key(key.public_key().clone())
                .await;
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, ids) = vault_with(dir.path(), vec![stored_key(&key)]);
        let target = SshTarget {
            port: server.addr.port(),
            auth_method: SshAuthMethod::Password,
            credential: Some(ids[0]),
            ..direct_target(false)
        };

        let success = dial_without_prompts(&server.host_key, vault, &target).await;
        assert_eq!(success.method, AuthMethodKind::PublicKey);
    }

    #[tokio::test]
    async fn a_public_key_session_with_a_password_credential_tries_the_password_first() {
        let server = super::super::test_support::SshServer::start().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, ids) = vault_with(
            dir.path(),
            vec![stored_password(super::super::test_support::SSH_PASSWORD)],
        );
        let target = SshTarget {
            port: server.addr.port(),
            auth_method: SshAuthMethod::PublicKey,
            credential: Some(ids[0]),
            ..direct_target(false)
        };

        let success = dial_without_prompts(&server.host_key, vault, &target).await;
        let tried: Vec<AuthMethodKind> = success.attempts.iter().map(|a| a.method).collect();
        assert_eq!(tried, [AuthMethodKind::None, AuthMethodKind::Password]);
    }

    // ---- Credentials inherited from a protocol profile ----

    /// A credential inherited from the default profile "Servers", used: the host key is checked
    /// first.
    fn inherited() -> crate::credential_origin::InheritedUse {
        crate::credential_origin::InheritedCredentialPolicy::decide(
            crate::credential_origin::Transport::Ssh,
            Some(crate::credential_origin::InheritedLogin {
                from: transitus_core::profiles::protocol::FieldSource::DefaultProfile {
                    id: transitus_core::model::ProtocolProfileId::random(),
                    name: "Servers".into(),
                },
                credential: true,
                user_name: false,
                cleartext_allowed_by: None,
            }),
        )
        .expect("inherited")
    }

    /// The sign-ins `server` saw so far.
    fn auths(server: &super::super::test_support::SshServer) -> usize {
        server
            .log()
            .iter()
            .filter(|entry| entry.starts_with("auth:"))
            .count()
    }

    /// Dials `target` on `server` through a connector whose host key questions go to a hub;
    /// answers the one question with `answer` and returns its sign-in line and whether the dial
    /// signed in.
    async fn dial_answering(
        server: &super::super::test_support::SshServer,
        vault: Arc<Mutex<Vault>>,
        target: &SshTarget,
        answer: transitus_ssh::hostkey::HostKeyPromptResponse,
    ) -> (Option<String>, bool) {
        let known = tempfile::tempdir().expect("known hosts");
        let store = Arc::new(transitus_ssh::known_hosts::KnownHostsStore::new(
            transitus_ssh::known_hosts::KnownHostsStore::default_path(known.path()),
        ));
        let (hub, mut rx) = PromptHub::new();
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.verifier = Arc::new(transitus_ssh::hostkey::KnownHostsVerifier::new(
            store,
            Arc::new(hub.clone()),
        ));
        connector.env.prompter = Arc::new(hub);
        connector.env.auth.vault = VaultSlot::filled(vault);
        let dialer = connector
            .ssh_dialer(target, None, ProfileProtocol::Ssh)
            .unwrap_or_else(|err| panic!("{err}"));
        let signed_in_before = auths(server);
        let dialing = tokio::spawn(dialer.dial());
        let event = super::super::test_support::bounded(rx.recv())
            .await
            .expect("a host key question");
        let super::super::prompt::HubEvent::HostKey { sign_in, reply, .. } = event else {
            panic!("not a host key question: {event:?}");
        };
        assert_eq!(
            auths(server),
            signed_in_before,
            "nothing is sent while the question is open"
        );
        reply.send(answer);
        let dialed = super::super::test_support::bounded(dialing)
            .await
            .expect("dial task");
        (sign_in, dialed.is_ok())
    }

    /// The sign-in line of the host key question about `host` that the verifier of `target` asks.
    async fn sign_in_of_question_about(
        target: &SshTarget,
        host: &str,
        port: u16,
    ) -> Option<String> {
        use transitus_ssh::hostkey::{HostKeyPromptResponse, KnownHostsVerifier};
        use transitus_ssh::russh::keys::PrivateKey;
        use transitus_ssh::russh::keys::ssh_key::Algorithm;
        use transitus_ssh::verifier::HostKeyContext;

        let known = tempfile::tempdir().expect("known hosts");
        let store = Arc::new(transitus_ssh::known_hosts::KnownHostsStore::new(
            transitus_ssh::known_hosts::KnownHostsStore::default_path(known.path()),
        ));
        let (hub, mut rx) = PromptHub::new();
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.verifier = Arc::new(KnownHostsVerifier::new(store, Arc::new(hub)));
        let verifier = connector
            .shared("alice", ProfileSet::default(), None, HOP_ATTEMPT)
            .noting(target)
            .verifier;
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
        let key =
            transitus_ssh::russh::keys::PublicKeyOrCertificate::from(key.public_key().clone());
        let context = HostKeyContext {
            host: host.to_owned(),
            port,
        };
        // Like russh, poll the check on a task the caller's task-locals do not reach.
        let verifying = tokio::spawn(async move { verifier.verify_noted(&context, &key).await.0 });
        let event = super::super::test_support::bounded(rx.recv())
            .await
            .expect("a host key question");
        let super::super::prompt::HubEvent::HostKey { sign_in, reply, .. } = event else {
            panic!("not a host key question: {event:?}");
        };
        reply.send(HostKeyPromptResponse::Reject);
        super::super::test_support::bounded(verifying)
            .await
            .expect("verify");
        sign_in
    }

    #[tokio::test]
    async fn a_jump_hosts_question_names_the_login_it_inherits_and_the_others_name_none() {
        let target = SshTarget {
            host: "dest.lan".into(),
            port: 22,
            inherited_login: None,
            hop_logins: vec![crate::session::spec::HopLogin {
                host: "jump.lan".into(),
                port: 2222,
                login: inherited(),
            }],
            ..direct_target(false)
        };

        let hop = sign_in_of_question_about(&target, "jump.lan", 2222).await;
        assert!(
            hop.as_deref().is_some_and(|note| note.contains("Servers")),
            "{hop:?}"
        );
        assert_eq!(
            sign_in_of_question_about(&target, "dest.lan", 22).await,
            None,
            "the destination inherits nothing"
        );
        assert_eq!(
            sign_in_of_question_about(&target, "other.lan", 2222).await,
            None
        );
    }

    #[tokio::test]
    async fn an_inherited_credential_waits_for_the_host_key_and_the_question_names_it() {
        use transitus_ssh::hostkey::HostKeyPromptResponse;

        let server = super::super::test_support::SshServer::start().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, ids) = vault_with(
            dir.path(),
            vec![stored_password(super::super::test_support::SSH_PASSWORD)],
        );
        let target = SshTarget {
            port: server.addr.port(),
            credential: Some(ids[0]),
            inherited_login: Some(inherited()),
            ..direct_target(false)
        };
        let note = crate::strings::inherited_sign_in_note(true, "Default (Servers)");

        let (sign_in, signed_in) = dial_answering(
            &server,
            vault.clone(),
            &target,
            HostKeyPromptResponse::Reject,
        )
        .await;
        assert_eq!(sign_in.as_deref(), Some(note.as_str()));
        assert!(!signed_in);
        assert_eq!(
            auths(&server),
            0,
            "a rejected host key sends no user name, password or signature"
        );

        let (_, signed_in) = dial_answering(
            &server,
            vault.clone(),
            &target,
            HostKeyPromptResponse::AcceptOnce,
        )
        .await;
        assert!(signed_in, "accepting changes nothing about the sign-in");
        assert!(server.log().contains(&"auth:alice".to_owned()));

        let session_set = SshTarget {
            inherited_login: None,
            ..target
        };
        let (sign_in, _) =
            dial_answering(&server, vault, &session_set, HostKeyPromptResponse::Reject).await;
        assert_eq!(sign_in, None, "a session-set credential is not named");
    }

    // ---- Proxy hop credentials ----

    type RequestLog = Arc<Mutex<Vec<String>>>;

    /// A TCP echo server and an HTTP CONNECT proxy that wants `Proxy-Authorization: <expected>`;
    /// both listeners live as long as the value, and the proxy logs each CONNECT.
    struct ProxyFixture {
        proxy_port: u16,
        echo_port: u16,
        requests: RequestLog,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    impl ProxyFixture {
        async fn start(expected: &'static str) -> Self {
            use tokio::net::TcpListener;

            let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
            let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
            let (echo_port, proxy_port) = (
                echo.local_addr().expect("echo address").port(),
                proxy.local_addr().expect("proxy address").port(),
            );
            let requests = RequestLog::default();
            let log = requests.clone();
            let echo_task = tokio::spawn(async move {
                while let Ok((mut socket, _)) = echo.accept().await {
                    tokio::spawn(async move {
                        let (mut reader, mut writer) = socket.split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    });
                }
            });
            let proxy_task = tokio::spawn(async move {
                while let Ok((socket, _)) = proxy.accept().await {
                    tokio::spawn(Self::serve(socket, expected, log.clone()));
                }
            });
            Self {
                proxy_port,
                echo_port,
                requests,
                tasks: vec![echo_task, proxy_task],
            }
        }

        async fn serve(mut client: tokio::net::TcpStream, expected: &str, log: RequestLog) {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if head.len() > 8192 || !matches!(client.read(&mut byte).await, Ok(1)) {
                    return;
                }
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let target = text
                .lines()
                .next()
                .and_then(|line| line.strip_prefix("CONNECT "))
                .and_then(|line| line.strip_suffix(" HTTP/1.1"))
                .unwrap_or_default()
                .to_owned();
            let auth = text
                .lines()
                .find_map(|line| line.strip_prefix("Proxy-Authorization: "));
            let allowed = auth == Some(expected);
            log.lock()
                .unwrap()
                .push(format!("CONNECT {target} allowed={allowed}"));
            if !allowed {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                          Proxy-Authenticate: Basic realm=\"fixture\"\r\n\
                          Content-Length: 0\r\n\r\n",
                    )
                    .await;
                let _ = client.read(&mut byte).await;
                return;
            }
            let Ok(mut upstream) = tokio::net::TcpStream::connect(target.as_str()).await else {
                return;
            };
            if client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .is_ok()
            {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn hop(&self) -> ProxyHop {
            ProxyHop::new(ProxyProtocol::HttpConnect, "127.0.0.1", self.proxy_port)
        }

        fn chain(&self, hop: ProxyHop) -> ProxyChain {
            ProxyChain::new(vec![JumpHop::Proxy(hop)], "127.0.0.1", self.echo_port).expect("chain")
        }
    }

    impl Drop for ProxyFixture {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    /// `bob:s3cret` as the Basic credentials the fixture proxy expects.
    const BOB_BASIC: &str = "Basic Ym9iOnMzY3JldA==";

    fn proxy_env(vault: Option<Arc<Mutex<Vault>>>) -> AppChainEnv {
        let mut connector = connector(false, AlgorithmPolicy::default());
        connector.env.auth.vault = vault.into();
        AppChainEnv(connector.shared(
            "alice",
            connector.profiles(None, ProfileProtocol::Ssh),
            None,
            HOP_ATTEMPT,
        ))
    }

    #[tokio::test]
    async fn a_proxy_hop_with_a_vault_credential_connects_through_the_authenticating_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fixture = ProxyFixture::start(BOB_BASIC).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, ids) = vault_with(dir.path(), vec![stored_password("s3cret")]);
        let env = proxy_env(Some(vault));
        let hop = fixture.hop().with_credential("bob", ids[0]);

        let credentials = env
            .proxy_credentials(&hop)
            .await
            .expect("credentials")
            .expect("the hop has a credential");
        assert_eq!(credentials.username(), "bob");

        let connector = ChainConnector::new(Arc::new(env));
        let mut tunnel = super::super::test_support::bounded(connector.open(&fixture.chain(hop)))
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        tunnel.write_all(b"ping").await.expect("write");
        let mut echoed = [0u8; 4];
        super::super::test_support::bounded(tunnel.read_exact(&mut echoed))
            .await
            .expect("read");
        assert_eq!(&echoed, b"ping");
        assert_eq!(
            fixture.requests(),
            [format!(
                "CONNECT 127.0.0.1:{} allowed=true",
                fixture.echo_port
            )]
        );
    }

    #[tokio::test]
    async fn a_proxy_credential_that_is_a_key_is_refused_as_the_wrong_kind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, ids) = vault_with(dir.path(), vec![stored_key(&random_key())]);
        let hop = ProxyHop::new(ProxyProtocol::HttpConnect, "127.0.0.1", 3128)
            .with_credential("bob", ids[0]);

        let err = proxy_env(Some(vault))
            .proxy_credentials(&hop)
            .await
            .expect_err("a key is not a proxy password");
        assert!(matches!(err, CredentialError::WrongKind { .. }), "{err}");
    }

    #[tokio::test]
    async fn a_proxy_credential_without_a_user_name_fails_before_any_request() {
        let fixture = ProxyFixture::start(BOB_BASIC).await;
        let dir = tempfile::tempdir().expect("tempdir");
        let (vault, ids) = vault_with(dir.path(), vec![stored_password("s3cret")]);
        let env = proxy_env(Some(vault));
        let mut hop = fixture.hop();
        hop.credential = Some(ids[0]);

        let err = env
            .proxy_credentials(&hop)
            .await
            .expect_err("no user name to authenticate as");
        assert!(err.to_string().contains("user name"), "{err}");

        let connector = ChainConnector::new(Arc::new(env));
        super::super::test_support::bounded(connector.open(&fixture.chain(hop)))
            .await
            .expect_err("the hop cannot authenticate");
        assert!(fixture.requests().is_empty(), "nothing was sent");
    }

    #[tokio::test]
    async fn a_proxy_credential_without_a_vault_fails_with_a_clear_error() {
        let hop = ProxyHop::new(ProxyProtocol::HttpConnect, "127.0.0.1", 3128)
            .with_credential("bob", CredentialRef::random());

        let err = proxy_env(None)
            .proxy_credentials(&hop)
            .await
            .expect_err("no vault");
        assert!(err.to_string().contains("no credential vault"), "{err}");
    }

    #[tokio::test]
    async fn a_proxy_hop_without_a_credential_resolves_to_none() {
        let hop = ProxyHop::new(ProxyProtocol::Socks4, "127.0.0.1", 1080);
        assert!(
            proxy_env(None)
                .proxy_credentials(&hop)
                .await
                .expect("no credential is not an error")
                .is_none()
        );
    }
    // ---- Configuration errors and the keepalive miss limit ----

    fn shared_under(rules: AlgorithmRules) -> SshShared {
        let connector = connector(false, AlgorithmPolicy::default());
        connector.shared(
            "alice",
            ProfileSet {
                rules,
                ..ProfileSet::default()
            },
            None,
            HOP_ATTEMPT,
        )
    }

    fn config_error(
        rules: AlgorithmRules,
        profile: Option<SshConfigProfileId>,
        custom: Option<&InlineAlgorithms>,
        knock: &KnockSequence,
    ) -> ConfigError {
        shared_under(rules)
            .config("host.lan", 22, profile, custom, knock)
            .expect_err("the configuration is refused")
    }

    fn only_allowing_modern() -> AlgorithmRules {
        AlgorithmRules {
            profiles: AlgorithmPolicy {
                forbid_legacy: false,
                allowed_profiles: Some(vec![transitus_ssh::profile::MODERN_PROFILE_ID]),
            },
            ..AlgorithmRules::default()
        }
    }

    #[test]
    fn an_invalid_knock_is_a_config_error_without_a_restriction() {
        let invalid = KnockSequence(vec![transitus_core::model::KnockStep {
            port: 0,
            protocol: transitus_core::model::KnockProtocol::Tcp,
            delay_ms: 0,
        }]);

        let error = config_error(AlgorithmRules::default(), None, None, &invalid);

        assert!(matches!(error, ConfigError::Knock(_)), "{error:?}");
        assert!(error.to_string().starts_with("The port knock is not valid"));
        assert_eq!(error.restriction(), None);
        assert!(matches!(error.into_transport(), TransportError::Connect(_)));
    }

    #[test]
    fn an_unknown_algorithm_profile_is_a_config_error_without_a_restriction() {
        let error = config_error(
            AlgorithmRules::default(),
            Some(SshConfigProfileId::random()),
            None,
            &KnockSequence::default(),
        );

        assert!(
            matches!(error, ConfigError::Select(SelectError::UnknownProfile(_))),
            "{error:?}"
        );
        assert_eq!(error.restriction(), None);
        assert!(matches!(error.into_transport(), TransportError::Connect(_)));
    }

    #[test]
    fn a_profile_the_admin_does_not_allow_is_refused_by_the_admin_policy() {
        let rules = only_allowing_modern();
        let legacy = Some(transitus_ssh::profile::LEGACY_NETWORK_GEAR_PROFILE_ID);

        let error = config_error(rules, legacy, None, &KnockSequence::default());

        assert!(
            matches!(error, ConfigError::Select(SelectError::NotAllowed { .. })),
            "{error:?}"
        );
        let by =
            Restriction::admin(transitus_proto::restriction::RestrictedSetting::AlgorithmProfiles);
        assert_eq!(error.restriction(), Some(by));
        match error.into_transport() {
            TransportError::Restricted { kind, by: got, .. } => {
                assert_eq!((kind, got), (ErrorKind::Connect, by));
            }
            other => panic!("expected a restricted error, got {other:?}"),
        }
    }

    #[test]
    fn legacy_algorithms_the_admin_forbids_are_refused_by_the_admin_policy() {
        let rules = AlgorithmRules {
            profiles: AlgorithmPolicy {
                forbid_legacy: true,
                allowed_profiles: None,
            },
            ..AlgorithmRules::default()
        };
        let legacy = custom(&AlgorithmProfile::legacy_network_gear());

        let error = config_error(rules, None, Some(&legacy), &KnockSequence::default());

        assert!(
            matches!(
                error,
                ConfigError::Select(SelectError::LegacyForbidden { .. })
            ),
            "{error:?}"
        );
        assert!(error.restriction().is_some());
    }

    #[test]
    fn a_custom_algorithm_set_that_does_not_validate_is_a_config_error_without_a_restriction() {
        let mut broken = custom(&AlgorithmProfile::modern());
        broken.ciphers = vec!["rot13".into()];

        let error = config_error(
            AlgorithmRules::default(),
            None,
            Some(&broken),
            &KnockSequence::default(),
        );

        assert!(matches!(error, ConfigError::Invalid(_)), "{error:?}");
        assert!(error.to_string().contains("rot13"));
        assert_eq!(error.restriction(), None);
    }

    #[test]
    fn a_host_key_policy_that_leaves_no_host_key_is_a_config_error_naming_the_setting() {
        let mut legacy_only = custom(&AlgorithmProfile::modern());
        legacy_only.host_key_algorithms = vec!["ssh-rsa".into()];
        legacy_only.allow_legacy = true;
        let rules = AlgorithmRules::default();
        let by = rules.host_keys.legacy_restriction();

        let error = config_error(rules, None, Some(&legacy_only), &KnockSequence::default());

        assert!(matches!(error, ConfigError::HostKeys { .. }), "{error:?}");
        assert_eq!(error.restriction(), Some(by));
        assert!(matches!(
            error.into_transport(),
            TransportError::Restricted { .. }
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_algorithm_profile_fails_the_connection_naming_the_setting() {
        let connector = connector(
            false,
            AlgorithmPolicy {
                forbid_legacy: false,
                allowed_profiles: Some(Vec::new()),
            },
        );
        let spec = quick_spec().with_username("alice");

        let launch = connector
            .launch(TabId::test(1), &spec, 80, 24)
            .expect("a refusing setting is reported by the connection");

        super::super::test_support::wait_until(|| {
            matches!(
                launch.sources.lifecycle.state(),
                TransportState::Failed(ErrorKind::Connect)
            )
        })
        .await;
        let error = launch.errors.take().expect("the error is kept");
        assert_eq!(
            error.restriction,
            Some(Restriction::admin(
                transitus_proto::restriction::RestrictedSetting::AlgorithmProfiles
            ))
        );
    }

    fn miss_limit_profile(own: Option<u32>) -> KeepaliveProfile {
        KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "probe".into(),
            protocol_keepalive: Some(Duration::from_secs(30)),
            protocol_keepalive_count_max: own,
            tcp_keepalive: None,
            custom: None,
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        }
    }

    fn terminal_limit(own: Option<u32>, settings: u32) -> Option<u32> {
        ProfileSet {
            keepalive: Some(miss_limit_profile(own)),
            rules: AlgorithmRules {
                keepalive_miss_limit: settings,
                ..AlgorithmRules::default()
            },
            ..ProfileSet::default()
        }
        .ending_on_misses()
        .keepalive
        .and_then(|profile| profile.protocol_keepalive_count_max)
    }

    #[test]
    fn a_keepalive_profiles_miss_limit_wins_over_the_settings_value() {
        assert_eq!(terminal_limit(Some(5), 3), Some(5), "the profile wins");
        assert_eq!(terminal_limit(Some(0), 3), Some(0), "0 never ends, over 3");
        assert_eq!(
            terminal_limit(None, 3),
            Some(3),
            "no limit follows Settings"
        );
        assert_eq!(terminal_limit(None, 0), Some(0), "Settings 0 never ends");
        assert_eq!(
            AlgorithmRules::default().keepalive_miss_limit,
            3,
            "the limit is 3 until someone sets another"
        );
    }
}
