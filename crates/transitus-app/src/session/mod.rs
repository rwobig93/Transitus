//! Terminal sessions: SSH, Telnet and serial connections behind terminal tabs.
//!
//! # Layout of the code
//!
//! - [`spec`] resolves what to connect (a saved session or a quick connect, with its proxy
//!   chain) and the key a tab carries;
//! - [`transports`] starts the connection for a spec (the [`Connector`] seam);
//! - [`pump`] moves bytes between the connection and the terminal with bounded queues;
//! - [`connect`] is the Connecting/Connected/Reconnecting/Disconnected state machine;
//! - [`status_bar`] is the per-session bar with its standing security warnings;
//! - [`prompt`] turns auth, host key and username questions into modal dialogs;
//! - `open` connects a tab (spec, username, terminal, connection start) and `update` handles
//!   its messages, both as part of [`Sessions`];
//! - this file is the registry, [`Sessions`]: one [`Entry`] per session tab, the glue to the
//!   windows (`WindowModes`) and the iced tasks. Everything but the tasks and `view` is plain
//!   and unit tested.
//!
//! # Lifecycle of a session tab
//!
//! Connect (tree, quick connect, restored layout) -> the tab opens with a fresh terminal whose
//! input sink and reply channel feed the session's [`InputQueue`] -> the connector starts the
//! transport under a `ConnectionLifecycle` -> the pump's events come back as
//! [`Message::Pump`] and their output is fed to the terminal on the UI thread, one bounded
//! parser call per message ([`backlog`], [`Message::Drain`]) -> `TerminalResized` resizes
//! the remote side -> the tab closes (any path: `TabClosed`) and the entry is dropped, which
//! cancels the pump and closes the transport, its hops and its tasks. A disconnect keeps the
//! tab and its scrollback; reconnect starts a new connection into the same terminal.
//!
//! # For other items
//!
//! - multi-session send, automation: [`Sessions::tabs`], [`Sessions::state`],
//!   [`Sessions::is_connected`] and [`Sessions::send`] (the same bounded input path as typing;
//!   escape gating is untouched because input goes to the host, not the parser);
//!   [`Sessions::connect_spec`], [`Sessions::disconnect`], [`Sessions::reconnect`].
//! - SFTP, SCP: [`Sessions::ssh_client`] is the live client of an SSH tab (held
//!   weakly; `None` while disconnected). Open channels on it; the session owns its lifetime.
//!   [`sftp`] opens the SFTP panel of a connected SSH tab on request (bar button).
//! - Serial break/DTR/RTS: [`Sessions::serial_control`].
//! - File sessions (SFTP, SCP, FTP): a spec with `files` set goes through the same resolution
//!   (username, vault unlock, prompt) and comes back as a [`FileOpen`]
//!   ([`Sessions::take_file_opens`]) instead of a terminal tab; `files` opens its tab, dials
//!   SSH with [`Sessions::file_dialer`] (FTP asks its questions through
//!   [`Sessions::prompt_hub`] and reads the vault from [`Sessions::vault_access`]) and reads
//!   it again on a reconnect with [`Sessions::spec_again`].

// The query and control API serves the SFTP panel, SCP support, the send panel and the automation API, which land after this item.
#![allow(
    dead_code,
    reason = "host API for the SFTP panel, SCP support, the send panel and the automation API"
)]

mod backlog;
mod colors;
pub mod command;
pub mod connect;
mod default_choices;
pub mod failure_cause;
pub mod forward_policy;
pub mod forwards;
mod highlight;
mod key_mappings;
mod open;
pub mod prompt;
pub mod pump;
pub mod sftp;
pub mod spec;
pub mod status_bar;
#[cfg(test)]
pub mod test_support;
pub mod transports;
mod update;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use iced::{Element, Task, window};
use tokio::sync::{broadcast, mpsc, watch};
use transitus_core::model::{PortForwardSpec, SessionId, SessionLogging, X11Mode};
use transitus_core::settings::{EffectiveSettings, MouseSettings, SshHostKeySettings, Tightened};
use transitus_local::ShellExit;
use transitus_serial::SerialControl;
use transitus_ssh::client::SshClient;
use transitus_ssh::events::{SshEvent, SshWarning};
use transitus_ssh::fido::FileCounterStore;
use transitus_ssh::hostkey::{HostKeyPolicy, HostKeyPolicyOverlay, KnownHostsVerifier};
use transitus_ssh::known_hosts::{KnownHostsStore, OpenSshKnownHosts};
use transitus_ssh::profile::{AlgorithmPolicy, legacy_in_use};
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT;
use transitus_term::security_gate::SharedEscapePolicy;
use transitus_term::session_log::{
    LogRetention, LogToken, SessionLogPolicy, SessionLogger, SweepReport,
};
use transitus_vault::Vault;

use self::backlog::OutputBacklog;
use self::connect::{ConnectionState, SessionConnection};
use self::forwards::{
    ActiveForwardInfo, ForwardControl, ForwardDriver, ForwardEvent, ForwardKey, ForwardReply,
};
use self::prompt::{Asker, FrontOwner, HubEvent, PromptHub, PromptQueue, TunnelWarnings};
use self::pump::{InputQueue, Pump, PumpEvent};
use self::spec::{ConnectSpec, Target};
use self::status_bar::{BarAction, SessionDetails, SessionStatus, SftpButton, Warning};
use self::transports::{
    AlgorithmRules, AuthFactory, AuthSources, ClientTap, ConnectEnv, Connector, ErrorSlot,
    LocalShells, SerialPorts, Shared, SshDialer, SystemConnector,
};
use crate::dialogs;
use crate::dialogs::home::DialogOwner;
use crate::session_lock::{UnlockHub, VaultSlot};
use crate::strings;
use crate::window_modes::{self, WindowModes};
use crate::workspace::{ConnState, LiveGuard, LiveTracker, SessionOverlay, TabId};

/// How long a terminal zoom stays still before it is written into its saved session.
const ZOOM_SAVE_DELAY: Duration = Duration::from_secs(1);

/// Every event of the session integration. Routed by `App::update` to [`Sessions::update`].
#[derive(Clone, Debug)]
pub enum Message {
    /// An event of the pump of `tab`'s connection number `generation`.
    Pump {
        tab: TabId,
        generation: u64,
        event: PumpEvent,
    },
    /// Parse the next piece of `tab`'s output backlog (one bounded parser call per message).
    Drain { tab: TabId },
    /// The session log of `tab` stopped on an error, or has room again after it held output back.
    LogChanged { tab: TabId },
    /// The time the disk of `tab`'s session log had to make room is over.
    LogDue { tab: TabId },
    /// The zoom of `tab` stopped changing; `stamp` is the zoom count it was scheduled at.
    ZoomSettled { tab: TabId, stamp: u64 },
    /// What the port forwards of `tab`'s connection number `generation` did.
    Forwards {
        tab: TabId,
        generation: u64,
        event: ForwardEvent,
    },
    /// A prompt from a connection task.
    Hub(HubEvent),
    /// The user answered the prompt dialog.
    Prompt(prompt::Message),
    /// A button of a session's status bar.
    Bar(TabId, BarAction),
    /// A host key override finished (`Ok` carries the text to show).
    OverrideDone {
        host: String,
        port: u16,
        result: Result<String, String>,
    },
    /// The vault unlock asked for before reading the username of `spec`'s credential, or before
    /// learning which credential the session's tags give (`respec`: the saved session is read
    /// again), was answered (unlocked or not: the vault is read again); the connect goes on
    /// without asking again.
    CredentialUnlocked {
        spec: Box<ConnectSpec>,
        tab: Option<TabId>,
        respec: bool,
    },
}

impl Message {
    /// The tab whose terminal output this message carries or parses.
    pub fn traffic_tab(&self) -> Option<TabId> {
        match self {
            Self::Pump {
                tab,
                event: PumpEvent::Output(_) | PumpEvent::Idle,
                ..
            }
            | Self::Drain { tab } => Some(*tab),
            _ => None,
        }
    }
}

/// What the app has to run after a session call.
pub type Effects = window_modes::Effects<Message>;

/// A connection that is up (or coming up).
struct Live {
    pump: Pump,
    errors: ErrorSlot,
    ssh_client: Option<ClientTap>,
    ssh_probe: Option<ResourceProbe>,
    /// How the local shell ended, once it has (local shell sessions).
    shell_exit: Option<watch::Receiver<Option<ShellExit>>>,
    /// Runs the session's port forwards; dropping it stops them.
    forwards: Option<ForwardDriver>,
    /// The exec helper of the SSH connection, made on first use.
    exec: Option<command::ExecSlot>,
}

impl Live {
    /// How the local shell of this connection ended, once it has.
    fn shell_exit(&self) -> Option<ShellExit> {
        *self.shell_exit.as_ref()?.borrow()
    }
}

/// One session tab.
struct Entry {
    spec: ConnectSpec,
    connection: SessionConnection,
    status: SessionStatus,
    input: InputQueue,
    live: Option<Live>,
    /// Numbers the connections of this tab; events of older ones are ignored.
    generation: u64,
    logger: Option<SessionLogger>,
    serial: Option<SerialControl>,
    /// Output received but not yet parsed; kept across reconnects of the tab.
    backlog: OutputBacklog,
    /// A [`Message::Drain`] for this tab is on its way.
    drain_scheduled: bool,
    /// A [`Message::LogDue`] for this tab is on its way.
    log_due_scheduled: bool,
    /// Counts the zooms of the tab; a [`Message::ZoomSettled`] acts only when it carries the latest.
    zoom_stamp: u64,
    /// The shell-mode command a script runs on the tab, fed with its raw output.
    capture: Option<command::CommandCapture>,
    _guard: Option<LiveGuard>,
}

impl Entry {
    /// Ends the current connection (cancels the pump, which closes the transport, and stops
    /// the port forwards).
    fn stop(&mut self) {
        self.live = None;
        self.input.detach();
        self.status.set_forwards(Vec::new());
    }

    /// Notes in the application log that the output still waiting to be parsed is dropped while
    /// the session log held it back, so the transcript lacks it.
    fn note_unlogged(&self) {
        if !self.backlog.is_empty() && self.logger.as_ref().is_some_and(|log| log.hold().is_some())
        {
            tracing::warn!(
                bytes = self.backlog.len(),
                "output dropped before the slow session log could take it"
            );
        }
    }

    /// Whether this connected tab holds what `tightened` now forbids; `effective` is the
    /// settings after the change.
    fn uses(&self, tightened: Tightened, effective: &EffectiveSettings) -> bool {
        let Target::Ssh(ssh) = &self.spec.target else {
            return false;
        };
        if !self.connection.state().is_connected() {
            return false;
        }
        match tightened {
            Tightened::SshPortForwarding => !self.status.forwards().is_empty(),
            Tightened::SshNonLoopbackBinds => self.status.warnings().iter().any(|warning| {
                matches!(warning, Warning::Ssh(SshWarning::NonLoopbackForwardBind(_)))
            }),
            Tightened::SshAgentForwarding => ssh.options.agent_forwarding,
            Tightened::SshX11Forwarding => ssh.options.x11.mode != X11Mode::Off,
            Tightened::SshLegacyAlgorithms => self
                .status
                .negotiated()
                .is_some_and(|negotiated| !legacy_in_use(negotiated).is_empty()),
            Tightened::SshProfileNotAllowed => ssh.algorithm_profile.is_some_and(|id| {
                effective
                    .ssh_algorithm_policy
                    .allowed_profiles
                    .as_ref()
                    .is_some_and(|allowed| !allowed.contains(&id))
            }),
            _ => false,
        }
    }
}

/// Session logging as the settings say, computed at connect time.
#[derive(Clone, Debug)]
struct LogSettings {
    enabled: bool,
    policy: SessionLogPolicy,
    directory: Option<PathBuf>,
    /// The custom file name format; `None` for the default.
    name_format: Option<String>,
}

impl LogSettings {
    /// Whether the file name format shows the folder, which is then read for the spec.
    fn needs_folder(&self) -> bool {
        self.name_format
            .as_deref()
            .is_some_and(|format| LogToken::Folder.is_used_in(format))
    }

    /// Whether a session with the logging `choice` writes a transcript; an admin lock beats it.
    fn wanted(&self, choice: SessionLogging) -> bool {
        if self.policy.is_forced_off() {
            return false;
        }
        match choice {
            SessionLogging::On => true,
            SessionLogging::Off => false,
            SessionLogging::Inherit => self.enabled,
        }
    }
}

/// How a connect goes on once [`Sessions::resolve_username`] looked for its username.
#[derive(Debug)]
enum Resolution {
    /// Every username the connect needs is known.
    Ready(ConnectSpec),
    /// The credential's username is behind the locked vault: ask to unlock it first.
    AskUnlock(ConnectSpec, UnlockHub),
    /// Ask the user to sign in, the username field filled with the name (when there is one) a
    /// session without a credential remembers from earlier this run.
    Prompt(ConnectSpec, Option<String>),
}

/// An SFTP or SCP session whose username is known, for the file-manager tabs (`files`) to open:
/// in `tab` (a restored placeholder or its own tab reconnecting) or in a new tab.
#[derive(Debug)]
pub struct FileOpen {
    pub spec: ConnectSpec,
    pub tab: Option<TabId>,
}

/// Opens proxy chaining chain connectors whose SSH hops log in as the given username and ask their
/// prompts for the given tab (else for the hop's host).
pub type ChainSource =
    Arc<dyn Fn(&str, Option<TabId>) -> Option<transitus_ssh::jump::ChainConnector> + Send + Sync>;

/// The policy-derived values the connector reads when a connection starts.
struct LivePolicy {
    rules: Shared<AlgorithmRules>,
    pkcs11_module: Shared<Option<PathBuf>>,
    knock_forbidden: Shared<bool>,
    /// The OpenSSH known_hosts files the verifier reads next to the policy's own.
    openssh: OpenSshKnownHosts,
}

/// The session registry. See the module docs.
pub struct Sessions {
    escape_policy: SharedEscapePolicy,
    connector: Option<Box<dyn Connector>>,
    /// Builds chain connectors for display protocols without borrowing the registry.
    chains: Option<ChainSource>,
    /// The production verifier, for the changed-key override.
    verifier: Option<Arc<KnownHostsVerifier>>,
    /// The policy cells the connector reads at connect time, for [`Self::refresh_policy`].
    live_policy: Option<LivePolicy>,
    hub_rx: Option<mpsc::UnboundedReceiver<HubEvent>>,
    /// The connection side of [`Self::prompts`], for file sessions that ask outside SSH (FTP).
    prompt_hub: Option<PromptHub>,
    prompts: PromptQueue,
    entries: BTreeMap<TabId, Entry>,
    /// Host key warnings by tab, RDP and VNC tabs included.
    tunnel_warnings: TunnelWarnings,
    /// Usernames entered this run, by session key (the model has no username); a credential's
    /// username beats them.
    usernames: HashMap<String, String>,
    /// Where credential usernames are read and where a locked vault asks to be unlocked.
    vault: VaultSlot,
    unlock: Option<UnlockHub>,
    tracker: Option<LiveTracker>,
    data_dir: Option<PathBuf>,
    log: LogSettings,
    /// File sessions resolved since the app last took them ([`Self::take_file_opens`]).
    file_opens: Vec<FileOpen>,
    /// The OS asks for reduced motion: terminals draw blinking text steadily.
    reduced_motion: bool,
    /// The administrator's cap on the history lines of every terminal; `None` when unmanaged.
    scrollback_cap: Option<u32>,
    /// The zoom limits and step every terminal follows.
    mouse: MouseSettings,
    /// Tabs a script run holds: their connection is left as it is until the run ends.
    held: BTreeSet<TabId>,
    /// Tests: pump receivers kept instead of iced tasks.
    #[cfg(test)]
    collected: Option<Vec<(TabId, u64, mpsc::Receiver<PumpEvent>)>>,
    /// Tests: port forward receivers kept instead of iced tasks.
    #[cfg(test)]
    collected_forwards: Vec<(TabId, u64, mpsc::Receiver<ForwardEvent>)>,
    /// Tests: session log receivers kept instead of iced tasks.
    #[cfg(test)]
    collected_logs: Vec<(TabId, mpsc::UnboundedReceiver<()>)>,
    /// Tests: the disk session logs are written to instead of the real one.
    #[cfg(test)]
    log_disk: Option<transitus_term::session_log::fake::FakeDisk>,
}

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sessions")
            .field("sessions", &self.entries.len())
            .field("prompts", &self.prompts)
            .finish_non_exhaustive()
    }
}

impl Sessions {
    /// A registry that cannot connect yet (until [`open_system`](Self::open_system) or
    /// [`with_connector`](Self::with_connector)); connect requests show a notice.
    pub fn new(escape_policy: SharedEscapePolicy) -> Self {
        Self {
            escape_policy,
            connector: None,
            chains: None,
            verifier: None,
            live_policy: None,
            hub_rx: None,
            prompt_hub: None,
            prompts: PromptQueue::default(),
            entries: BTreeMap::new(),
            tunnel_warnings: TunnelWarnings::default(),
            usernames: HashMap::new(),
            vault: VaultSlot::default(),
            unlock: None,
            tracker: None,
            data_dir: None,
            log: LogSettings {
                enabled: false,
                policy: SessionLogPolicy::unrestricted(),
                directory: None,
                name_format: None,
            },
            file_opens: Vec::new(),
            reduced_motion: false,
            scrollback_cap: None,
            mouse: MouseSettings::default(),
            held: BTreeSet::new(),
            #[cfg(test)]
            collected: None,
            #[cfg(test)]
            collected_forwards: Vec::new(),
            #[cfg(test)]
            collected_logs: Vec::new(),
            #[cfg(test)]
            log_disk: None,
        }
    }

    /// Uses `connector` and reads prompts from `hub`.
    pub fn with_connector(
        mut self,
        connector: Box<dyn Connector>,
        hub: Option<mpsc::UnboundedReceiver<HubEvent>>,
    ) -> Self {
        self.connector = Some(connector);
        self.hub_rx = hub;
        self
    }

    /// Counts sessions and pump tasks with `tracker` (the windows' tracker, so one count covers
    /// tabs and everything behind them).
    pub fn set_tracker(&mut self, tracker: LiveTracker) {
        self.tracker = Some(tracker);
    }

    /// The host key policy the verifier enforces: the defaults, then the user's choices, then the
    /// admin policy, which wins.
    fn host_key_policy(effective: &EffectiveSettings) -> HostKeyPolicy {
        let overlay = |layer: SshHostKeySettings| HostKeyPolicyOverlay {
            tofu: layer.tofu,
            strict_kex_required: layer.strict_kex_required,
            allow_legacy_hostkey_algos: layer.allow_legacy_hostkey_algos,
        };
        HostKeyPolicy::resolve(
            &overlay(effective.ssh_host_key_user),
            &overlay(effective.ssh_host_key_admin),
        )
    }

    fn algorithm_rules(effective: &EffectiveSettings) -> AlgorithmRules {
        AlgorithmRules {
            profiles: AlgorithmPolicy::from(&effective.ssh_algorithm_policy),
            host_keys: Self::host_key_policy(effective),
            keepalive_miss_limit: effective.keepalive_miss_limit,
        }
    }

    /// Connects for real: the known_hosts store in `data_dir` with one verifier for every
    /// connection and hop, one FIDO counter store, the vault and where a locked
    /// vault asks to be unlocked.
    pub fn open_system(
        &mut self,
        data_dir: &Path,
        effective: &EffectiveSettings,
        vault: VaultSlot,
        unlock: Option<UnlockHub>,
    ) {
        let (hub, rx) = PromptHub::new();
        self.prompt_hub = Some(hub.clone());
        let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
            data_dir,
        )));
        // The admin policy that forbids accepting a changed host key.
        let forbid_changed = effective.forbid_changed_identity_update;
        let host_key_policy = Self::host_key_policy(effective);
        let verifier = KnownHostsVerifier::new(store, Arc::new(hub.clone()))
            .with_policy(host_key_policy)
            .with_forbid_changed_key_override(forbid_changed)
            .with_require_ca_certificate(effective.ssh_ca_hosts_require_certificate);
        self.prompts.set_forbid_changed_update(forbid_changed);
        self.prompts
            .set_key_history(prompt::KeyFileHistory::open(data_dir));
        let openssh = OpenSshKnownHosts::system();
        verifier.set_read_only(openssh.sources(&effective.ssh_known_hosts_files));
        let verifier = Arc::new(verifier);
        let rules = Shared::new(Self::algorithm_rules(effective));
        let pkcs11_module = Shared::new(effective.pkcs11_module_path.clone());
        let knock_forbidden = Shared::new(!effective.ssh_port_knocking);
        self.vault.clone_from(&vault);
        self.unlock.clone_from(&unlock);
        self.prompts.set_vault(vault.clone());
        let env = ConnectEnv {
            data_dir: Some(data_dir.to_owned()),
            verifier: verifier.clone(),
            prompter: Arc::new(hub),
            auth: AuthFactory {
                sources: AuthSources::system(),
                vault,
                unlock,
                counters: Arc::new(FileCounterStore::new(data_dir)),
                pkcs11_module: pkcs11_module.clone(),
            },
            serial_ports: SerialPorts::System,
            local_shells: LocalShells::System,
            chain_probe: ResourceProbe::new(),
            rules: rules.clone(),
            knock_forbidden: knock_forbidden.clone(),
            x11_prompt_timeout: TRUSTED_PROMPT_TIMEOUT,
            tunnel_warnings: self.tunnel_warnings.clone(),
        };
        self.chains = Some(Arc::new({
            let env = env.clone();
            move |username: &str, tab| {
                SystemConnector { env: env.clone() }.chain_connector(username, tab)
            }
        }));
        self.connector = Some(Box::new(SystemConnector { env }));
        self.verifier = Some(verifier);
        self.live_policy = Some(LivePolicy {
            rules,
            pkcs11_module,
            knock_forbidden,
            openssh,
        });
        self.hub_rx = Some(rx);
        self.data_dir = Some(data_dir.to_owned());
        self.scrollback_cap = effective.terminal_scrollback_cap;
        drop(Self::sweep_session_logs(
            data_dir,
            effective.session_log_retention_days,
        ));
    }

    /// Applies the policy and host key choices in `effective` to the connections that start from
    /// now on (new tabs and reconnects); open connections keep what they connected with. The host
    /// key policy, the changed-key and host CA rules and the known_hosts files go to the one shared verifier, the
    /// algorithm rules and the PKCS#11 module and the port knocking switch to the cells the connectors read. Returns whether anything changed;
    /// unchanged values are left alone, so saving an unrelated setting rebuilds nothing.
    pub fn refresh_policy(&mut self, effective: &EffectiveSettings) -> bool {
        let (Some(verifier), Some(live)) = (&self.verifier, &self.live_policy) else {
            return false;
        };
        let host_keys = Self::host_key_policy(effective);
        let forbid_changed = effective.forbid_changed_identity_update;
        let mut changed = false;
        if verifier.policy() != host_keys {
            verifier.set_policy(host_keys);
            changed = true;
        }
        if verifier.forbids_changed_key_override() != forbid_changed {
            verifier.set_forbid_changed_key_override(forbid_changed);
            self.prompts.set_forbid_changed_update(forbid_changed);
            changed = true;
        }
        let require_ca = effective.ssh_ca_hosts_require_certificate;
        if verifier.requires_ca_certificate() != require_ca {
            verifier.set_require_ca_certificate(require_ca);
            changed = true;
        }
        changed |= verifier.set_read_only(live.openssh.sources(&effective.ssh_known_hosts_files));
        changed |= live.rules.set(Self::algorithm_rules(effective));
        changed |= live.pkcs11_module.set(effective.pkcs11_module_path.clone());
        changed |= live.knock_forbidden.set(!effective.ssh_port_knocking);
        changed
    }

    /// Warns every connected tab that holds a feature a policy change just forbade, for the
    /// gates in `tightened` (see `PolicyTightening`); `effective` is the settings after the
    /// change. No tab is disconnected: a reconnect resolves the policy again and drops the
    /// warning.
    pub fn policy_tightened(&mut self, tightened: &[Tightened], effective: &EffectiveSettings) {
        for entry in self.entries.values_mut() {
            for &gate in tightened {
                if entry.uses(gate, effective) {
                    entry.status.warn(Warning::PolicyTightened(gate));
                }
            }
        }
    }

    /// Deletes the session logs older than `days` from the session log folder under `data_dir`
    /// on a thread of its own, once at start-up and before any log is opened, so no log in use
    /// is touched. Nothing starts while retention is off.
    fn sweep_session_logs(
        data_dir: &Path,
        days: Option<u16>,
    ) -> Option<std::thread::JoinHandle<SweepReport>> {
        let max_age = LogRetention::age_of_days(days?);
        let dir = data_dir.join(transitus_core::paths::SESSION_LOG_DIR_NAME);
        let spawned = std::thread::Builder::new()
            .name("session-log-retention".into())
            .spawn(move || {
                let report = LogRetention::sweep(&dir, max_age, SystemTime::now());
                tracing::info!(
                    deleted = report.deleted,
                    skipped = report.skipped,
                    "old session logs removed"
                );
                report
            });
        match spawned {
            Ok(handle) => Some(handle),
            Err(err) => {
                tracing::warn!(error = %err, "the session log retention sweep could not start");
                None
            }
        }
    }

    /// The task that delivers prompts from the connection tasks; start it once at boot.
    pub fn prompt_task(&mut self) -> Task<Message> {
        match self.hub_rx.take() {
            Some(rx) => Task::run(receiver_stream(rx), Message::Hub),
            None => Task::none(),
        }
    }

    /// Every session tab, in id order.
    pub fn tabs(&self) -> impl Iterator<Item = TabId> + '_ {
        self.entries.keys().copied()
    }

    /// Replaces the tabs a script run holds; their Reconnect and Disconnect are not offered.
    pub fn set_held(&mut self, held: BTreeSet<TabId>) {
        self.held = held;
    }

    pub fn state(&self, tab: TabId) -> Option<&ConnectionState> {
        self.entries.get(&tab).map(|entry| entry.connection.state())
    }

    /// The tabs a prompt dialog waits on. A prompt that knows its tab (a terminal tab's SSH
    /// connection and jump hosts, a display protocol's tunnel) marks that tab, connected or
    /// not. One that names only a host (file-session dials) goes to every tab still connecting
    /// to that host, directly or through a jump host.
    pub fn tabs_waiting(&self) -> HashSet<TabId> {
        let mut waiting = HashSet::new();
        for asker in self.prompts.askers() {
            match asker {
                Asker::Tab(tab) => {
                    waiting.insert(tab);
                }
                Asker::Host { host, port } => waiting.extend(self.connecting_to(host, port)),
            }
        }
        waiting
    }

    /// The tabs still connecting to `host` (on `port`, when given), directly or through a jump
    /// host, oldest first.
    fn connecting_to<'a>(
        &'a self,
        host: &'a str,
        port: Option<u16>,
    ) -> impl Iterator<Item = TabId> + 'a {
        self.entries
            .iter()
            .filter(move |(_, entry)| {
                matches!(
                    entry.connection.state(),
                    ConnectionState::Connecting | ConnectionState::Reconnecting
                ) && reaches(&entry.spec.target, host, port)
            })
            .map(|(tab, _)| *tab)
    }

    /// Starts, pauses and stops the connect clocks of the tabs at `now`; a tab's is paused
    /// while `paused` says a prompt waits on it.
    pub fn sync_connect_clocks(&mut self, now: Instant, paused: impl Fn(TabId) -> bool) {
        for (tab, entry) in &mut self.entries {
            entry.connection.sync_clock(now, paused(*tab));
        }
    }

    /// What a terminal tab shows over its terminal: the connecting view while connecting, the
    /// failure panel once its session failed or its first connect was cancelled, nothing while
    /// connected or after the user disconnects a live session or a clean end.
    pub fn tab_overlay(&self, tab: TabId) -> Option<SessionOverlay> {
        let connection = &self.entries.get(&tab)?.connection;
        match connection.state() {
            ConnectionState::Connecting | ConnectionState::Reconnecting => {
                Some(SessionOverlay::Connecting {
                    clock: connection.clock().cloned(),
                    reconnecting: *connection.state() == ConnectionState::Reconnecting,
                })
            }
            ConnectionState::Disconnected(reason) if reason.is_failure() => {
                connection.failure().map(SessionOverlay::Failed)
            }
            ConnectionState::Connected | ConnectionState::Disconnected(_) => None,
        }
    }

    /// The file dialog Browse on sign-in prompt `id` opens; `None` once the prompt is gone.
    pub fn key_file_request(
        &self,
        id: prompt::PromptId,
    ) -> Option<crate::import_export::picker::FileRequest> {
        self.prompts.key_file_request(id)
    }

    /// Who the prompt dialog on screen is for: the tab that asked, else for a prompt that names
    /// only a host the oldest tab still connecting to that host. A tab that has since closed
    /// leaves the dialog to the main window (`WindowModes::window_for`).
    pub fn dialog_owner(&self) -> Option<DialogOwner> {
        Some(match self.prompts.front_owner()? {
            FrontOwner::Asked(Asker::Tab(tab)) => DialogOwner::Tab(tab),
            FrontOwner::Asked(Asker::Host { host, port }) => self
                .connecting_to(host, port)
                .next()
                .map_or(DialogOwner::Recent, DialogOwner::Tab),
            FrontOwner::Unbound => DialogOwner::Recent,
        })
    }

    pub fn is_connected(&self, tab: TabId) -> bool {
        self.state(tab).is_some_and(ConnectionState::is_connected)
    }

    pub fn status(&self, tab: TabId) -> Option<&SessionStatus> {
        self.entries.get(&tab).map(|entry| &entry.status)
    }

    /// The handle that changes the port forwards of `tab`'s current connection, for SSH tabs
    /// that are connecting or connected.
    pub fn forward_control(&self, tab: TabId) -> Option<ForwardControl> {
        let live = self.entries.get(&tab)?.live.as_ref()?;
        live.forwards
            .as_ref()
            .map(|driver| driver.control().clone())
    }

    /// The forwards running on `tab`'s connection with their keys, oldest first.
    pub fn forwards(&self, tab: TabId) -> Vec<ActiveForwardInfo> {
        self.forward_control(tab)
            .map(|control| control.snapshot())
            .unwrap_or_default()
    }

    /// Starts `spec` on `tab`'s current connection only; it is not saved to the session and a
    /// reconnect starts the saved forwards again.
    pub fn add_forward(
        &self,
        tab: TabId,
        spec: PortForwardSpec,
    ) -> Result<ForwardReply<ActiveForwardInfo>, String> {
        self.forward_control(tab)
            .ok_or_else(|| strings::SESSION_FORWARD_NOT_CONNECTED.to_owned())?
            .add(spec)
    }

    /// Stops the forward `key` of `tab`'s current connection.
    pub fn remove_forward(&self, tab: TabId, key: ForwardKey) -> Result<ForwardReply<()>, String> {
        self.forward_control(tab)
            .ok_or_else(|| strings::SESSION_FORWARD_NOT_CONNECTED.to_owned())?
            .remove(key)
    }

    /// The spec a tab was connected with.
    pub fn spec(&self, tab: TabId) -> Option<&ConnectSpec> {
        self.entries.get(&tab).map(|entry| &entry.spec)
    }

    /// Makes terminal tab `tab` the tab of saved session `id` named `title` without
    /// reconnecting: its reconnects read the stored session, and the user name typed for it
    /// carries over. Returns whether `tab` is a session tab.
    pub fn rebind(&mut self, tab: TabId, id: SessionId, title: &str) -> bool {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return false;
        };
        let old = entry.spec.key.to_string();
        entry.spec.rebind(id, title);
        if let Some(name) = self.usernames.remove(&old) {
            self.usernames.insert(entry.spec.key.to_string(), name);
        }
        true
    }

    /// Sends `bytes` to the tab's host as if typed. False when not connected or the input
    /// queue is full (never blocks).
    pub fn send(&self, tab: TabId, bytes: &[u8]) -> bool {
        self.entries
            .get(&tab)
            .is_some_and(|entry| entry.live.is_some() && entry.input.push(bytes))
    }

    /// The live SSH client of an SSH tab.
    pub fn ssh_client(&self, tab: TabId) -> Option<Arc<SshClient>> {
        self.entries
            .get(&tab)?
            .live
            .as_ref()?
            .ssh_client
            .as_ref()?
            .get()
    }

    /// Break/DTR/RTS of a serial tab.
    pub fn serial_control(&self, tab: TabId) -> Option<&SerialControl> {
        self.entries.get(&tab)?.serial.as_ref()
    }

    /// SSH resource counters of a tab's current connection (leak tests).
    pub fn ssh_probe(&self, tab: TabId) -> Option<ResourceProbe> {
        self.entries.get(&tab)?.live.as_ref()?.ssh_probe.clone()
    }

    /// The lifecycle task counter of a tab's current connection (leak tests).
    pub fn task_probe(&self, tab: TabId) -> Option<transitus_proto::lifecycle::TaskProbe> {
        Some(self.entries.get(&tab)?.live.as_ref()?.pump.task_probe())
    }

    /// Where saved sessions are read from and session logs written (set by `open_system`).
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// The data directory set by `open_system` (the VNC session layer reads saved VNC sessions from it).
    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    /// A chain connector sharing this registry's host key verifier, prompt dialogs and
    /// credentials, for display protocols tunnelled through jump hosts. `None` until
    /// `open_system`. Its prompts are asked for `tab` when set, else for the hop's host.
    pub fn chain_connector(
        &self,
        username: &str,
        tab: Option<TabId>,
    ) -> Option<transitus_ssh::jump::ChainConnector> {
        self.connector.as_ref()?.chain_connector(username, tab)
    }

    /// [`chain_connector`](Self::chain_connector) with the sender its hops report SSH events to.
    pub fn chain_connector_with_events(
        &self,
        username: &str,
        tab: Option<TabId>,
    ) -> Option<(
        transitus_ssh::jump::ChainConnector,
        broadcast::Sender<SshEvent>,
    )> {
        self.connector
            .as_ref()?
            .chain_connector_with_events(username, tab)
    }

    /// The same chain connectors as [`chain_connector`](Self::chain_connector), for an owner that
    /// outlives a borrow of this registry (RDP tabs re-dial on every reconnect). `None` until
    /// `open_system`.
    pub fn chain_source(&self) -> Option<ChainSource> {
        self.chains.clone()
    }

    /// Where file sessions that ask outside SSH (FTP: passwords, certificates) put their
    /// questions, shown in this registry's dialogs. `None` until `open_system`.
    pub fn prompt_hub(&self) -> Option<PromptHub> {
        self.prompt_hub.clone()
    }

    /// Tests: file sessions ask through `hub` (whose receiver the test reads).
    #[cfg(test)]
    pub fn set_prompt_hub(&mut self, hub: PromptHub) {
        self.prompt_hub = Some(hub);
    }

    /// The vault a file session of `spec` reads its credential from, and where a locked read
    /// asks to unlock it: nowhere for a connect started by automation (`spec.unattended`) or
    /// without a vault.
    pub fn vault_access(
        &self,
        spec: &ConnectSpec,
    ) -> (Option<Arc<Mutex<Vault>>>, Option<UnlockHub>) {
        let vault = self.vault.get();
        let unlock = self
            .unlock
            .clone()
            .filter(|_| !spec.unattended && vault.is_some());
        (vault, unlock)
    }

    /// The rules link entries of the vault are read by, for file sessions.
    pub fn external_sources(&self) -> crate::session_lock::ExternalSources {
        self.vault.sources().clone()
    }

    /// Tests: file sessions read credentials from `vault`, asking `unlock` while it is locked.
    #[cfg(test)]
    pub fn set_vault(&mut self, vault: Arc<Mutex<Vault>>, unlock: Option<UnlockHub>) {
        self.vault = VaultSlot::filled(vault);
        self.prompts.set_vault(self.vault.clone());
        self.unlock = unlock;
    }

    /// The file sessions resolved since the last call; the app opens their tabs (`files`).
    pub fn take_file_opens(&mut self) -> Vec<FileOpen> {
        std::mem::take(&mut self.file_opens)
    }

    /// Dials the SSH connections of a file session (`spec.files`), with this registry's
    /// verifier, prompt dialogs and credentials; every dial is a new connection.
    pub fn file_dialer(&self, spec: &ConnectSpec) -> Result<SshDialer, String> {
        let connector = self
            .connector
            .as_ref()
            .ok_or_else(|| strings::SESSION_NOT_AVAILABLE.to_owned())?;
        connector.dialer(spec)
    }

    /// Whether a host key or authentication prompt that names only a host waits on a
    /// connection to where `spec` goes (its destination or one of its jump hosts). File
    /// sessions dial without a tab, so a prompt asked for a tab is never theirs.
    pub fn waits_on(&self, spec: &ConnectSpec) -> bool {
        self.prompts.askers().any(|asker| match asker {
            Asker::Host { host, port } => reaches(&spec.target, host, port),
            Asker::Tab(_) => false,
        })
    }

    /// Shows `text` in a notice dialog (for things that go wrong beside a session, such as its
    /// SFTP panel; the session stays as it is).
    pub fn notify(&mut self, text: String) {
        self.prompts.notice(text);
    }

    /// How many prompt dialogs and notices wait.
    #[cfg(test)]
    pub fn prompt_count(&self) -> usize {
        self.prompts.len()
    }

    /// Whether a prompt dialog is waiting.
    pub fn has_prompt(&self) -> bool {
        !self.prompts.is_empty()
    }

    /// Lists `saved` at the sign-in prompts, as the vault stands now.
    pub fn refresh_saved(&mut self, saved: &prompt::SavedCredentials) {
        self.prompts.refresh_saved(saved);
    }

    /// Ends the tab's connection and keeps the tab.
    pub fn disconnect(&mut self, tab: TabId) {
        if let Some(entry) = self.entries.get_mut(&tab) {
            entry.connection.cancel_by_user();
            entry.stop();
        }
    }

    /// Forgets the tab's session: the pump and the transport close now. The log writes what it
    /// has on its own thread, which reports a failure in the application log
    /// (`SessionLogger::finish_all` waits for it when the app ends).
    pub fn close(&mut self, tab: TabId) {
        self.tunnel_warnings.forget(tab);
        if let Some(mut entry) = self.entries.remove(&tab) {
            entry.connection.disconnect_by_user();
            entry.stop();
            entry.note_unlogged();
        }
    }

    /// What the host key checks of the connections made for each tab warned about, tunnels of
    /// tabs that are not in this registry included.
    pub fn tunnel_warnings(&self) -> &TunnelWarnings {
        &self.tunnel_warnings
    }

    /// The status bar segment of the active session tab of `window`, if its active tab is one.
    pub fn segment(
        &self,
        windows: &WindowModes,
        window: window::Id,
    ) -> Option<Element<'_, Message>> {
        let tab = windows.workspace(window)?.active_tab()?.id();
        let entry = self.entries.get(&tab)?;
        Some(status_bar::view(&entry.status, entry.connection.state()))
    }

    /// What session tab `tab` says about itself, if it is a session tab (the details window).
    pub fn details(&self, tab: TabId) -> Option<SessionDetails> {
        let entry = self.entries.get(&tab)?;
        Some(SessionDetails::of(&entry.status, entry.connection.state()))
    }

    /// What the SFTP launcher offers for tab `tab` (hidden when it is not an SSH session tab).
    pub fn sftp_button(&self, tab: TabId, panel_open: bool) -> SftpButton {
        self.entries.get(&tab).map_or(SftpButton::Hidden, |entry| {
            SftpButton::for_session(
                entry.status.protocol(),
                entry.connection.state(),
                panel_open,
            )
        })
    }

    /// The actions the status bar of session tab `tab` offers (none when `tab` is not a
    /// session tab); the keyboard shortcuts act only on these. A tab a script run
    /// holds offers no Reconnect or Disconnect.
    pub fn offered_actions(&self, tab: TabId, sftp_open: bool) -> Vec<BarAction> {
        self.entries.get(&tab).map_or_else(Vec::new, |entry| {
            let mut actions = status_bar::offered_actions(
                entry.connection.state(),
                self.sftp_button(tab, sftp_open),
            );
            if self.held.contains(&tab) {
                actions.retain(|action| {
                    !matches!(action, BarAction::Reconnect | BarAction::Disconnect)
                });
            }
            actions
        })
    }

    /// Draws the first pending prompt over `base`; the caller picks the window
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

fn clamp_u16(value: usize) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX).max(1)
}

/// Whether connecting `target` talks to `host` (on `port`, when given) in a way that can ask:
/// SSH or FTP to the destination, or SSH to a jump host.
fn reaches(target: &Target, host: &str, port: Option<u16>) -> bool {
    let (destination, chain) = match target {
        Target::Ssh(ssh) => ((&ssh.host, ssh.port), &ssh.chain),
        Target::Ftp(ftp) => ((&ftp.config.host, ftp.config.dial_port()), &ftp.chain),
        Target::Telnet { .. } | Target::Serial(_) | Target::LocalShell => return false,
    };
    let is = |name: &str, at: u16| name.eq_ignore_ascii_case(host) && port.is_none_or(|p| p == at);
    is(destination.0, destination.1)
        || chain
            .as_ref()
            .is_some_and(|chain| chain.hops().iter().any(|hop| is(hop.host(), hop.port())))
}

impl From<&ConnectionState> for ConnState {
    fn from(state: &ConnectionState) -> Self {
        match state {
            ConnectionState::Connecting | ConnectionState::Reconnecting => Self::Connecting,
            ConnectionState::Connected => Self::Live,
            ConnectionState::Disconnected(_) => Self::Down,
        }
    }
}

/// The OS login name, as a suggestion for the username prompt.
fn default_username() -> String {
    ["USER", "USERNAME"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_default()
}

/// A tokio receiver as a stream (iced tasks run streams).
fn receiver_stream<T: Send + 'static>(
    rx: impl ReceiverLike<T>,
) -> impl iced::futures::Stream<Item = T> + Send + 'static {
    iced::futures::stream::unfold(rx, |mut rx| async move {
        let item = rx.next().await?;
        Some((item, rx))
    })
}

/// The receivers [`receiver_stream`] accepts.
trait ReceiverLike<T>: Send + 'static {
    fn next(&mut self) -> impl std::future::Future<Output = Option<T>> + Send;
}

impl<T: Send + 'static> ReceiverLike<T> for mpsc::Receiver<T> {
    fn next(&mut self) -> impl std::future::Future<Output = Option<T>> + Send {
        self.recv()
    }
}

impl<T: Send + 'static> ReceiverLike<T> for mpsc::UnboundedReceiver<T> {
    fn next(&mut self) -> impl std::future::Future<Output = Option<T>> + Send {
        self.recv()
    }
}

#[cfg(test)]
mod tests;
