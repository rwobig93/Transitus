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
pub mod prompt;
pub mod pump;
pub mod sftp;
pub mod spec;
pub mod status_bar;
#[cfg(test)]
pub mod test_support;
pub mod transports;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use iced::{Element, Task, window};
use tokio::sync::{mpsc, watch};
use transitus_core::model::{
    PortForwardSpec, ProfileProtocol, SessionId, SessionLogging, TerminalGroupSettings,
    TerminalSettings, X11Mode,
};
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};
use transitus_core::settings::{
    EffectiveSettings, LockedFields, MouseSettings, SshHostKeySettings, Tightened,
};
use transitus_core::tab_title::TabTitle;
use transitus_local::ShellExit;
use transitus_serial::SerialControl;
use transitus_ssh::client::SshClient;
use transitus_ssh::events::SshWarning;
use transitus_ssh::fido::FileCounterStore;
use transitus_ssh::hostkey::{
    ChangedHostKey, HostKeyPolicy, HostKeyPolicyOverlay, KnownHostsVerifier,
};
use transitus_ssh::known_hosts::{KnownHostsStore, OpenSshKnownHosts};
use transitus_ssh::profile::{AlgorithmPolicy, legacy_in_use};
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT;
use transitus_term::parser::TermEvent;
use transitus_term::scrollback::ScrollbackConfig;
use transitus_term::security_gate::SharedEscapePolicy;
use transitus_term::session_log::{
    LogRetention, LogToken, SessionLogConfig, SessionLogPolicy, SessionLogger, SessionMetadata,
    SweepReport, resolve_file_name,
};
use transitus_vault::Vault;

use self::backlog::OutputBacklog;
use self::colors::ColorProfiles;
use self::connect::{ConnectionState, SessionConnection};
use self::default_choices::DefaultChoices;
use self::forwards::{
    ActiveForwardInfo, ForwardControl, ForwardDriver, ForwardEvent, ForwardKey, ForwardReply,
};
use self::highlight::HighlightProfiles;
use self::prompt::{Asker, FrontOwner, HubEvent, Outcome, PromptHub, PromptQueue};
use self::pump::{Chunk, InputQueue, Pump, PumpEvent};
use self::spec::{
    ConnectSpec, CredentialUsername, SavedSession, SessionKey, SpecError, TabLook, Target,
};
use self::status_bar::{BarAction, SessionDetails, SessionStatus, SftpButton, Warning};
use self::transports::{
    AlgorithmRules, AuthFactory, AuthSources, ClientTap, ConnectEnv, Connector, ErrorSlot,
    LocalShells, SerialPorts, Shared, SshDialer, SystemConnector,
};
use crate::dialogs;
use crate::dialogs::home::DialogOwner;
use crate::panels::session_tree::QuickConnect;
use crate::session_lock::{UnlockHub, VaultSlot};
use crate::strings;
use crate::widgets::terminal::{Terminal, TerminalConfig, TerminalFont};
use crate::window_modes::{self, WindowModes};
use crate::workspace::{
    self, ConnState, Content, LiveGuard, LiveTracker, SessionOverlay, TabId, TitleRule,
};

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

/// What the app has to run after a session call: the session's own task and a task of the
/// windows (a session opened in its own window in Session-list mode).
#[must_use]
pub struct Effects {
    pub task: Task<Message>,
    pub windows: Task<window_modes::Message>,
}

impl Effects {
    fn none() -> Self {
        Self {
            task: Task::none(),
            windows: Task::none(),
        }
    }

    fn task(task: Task<Message>) -> Self {
        Self {
            task,
            windows: Task::none(),
        }
    }

    fn and(self, other: Self) -> Self {
        Self {
            task: Task::batch([self.task, other.task]),
            windows: Task::batch([self.windows, other.windows]),
        }
    }
}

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
    /// Nothing supplies a username: ask the user.
    Prompt(ConnectSpec),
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
        let openssh = OpenSshKnownHosts::system();
        verifier.set_read_only(openssh.sources(&effective.ssh_known_hosts_files));
        let verifier = Arc::new(verifier);
        let rules = Shared::new(Self::algorithm_rules(effective));
        let pkcs11_module = Shared::new(effective.pkcs11_module_path.clone());
        let knock_forbidden = Shared::new(!effective.ssh_port_knocking);
        self.vault.clone_from(&vault);
        self.unlock.clone_from(&unlock);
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

    // ---- Queries ----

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

    // ---- Connecting ----

    /// Connects saved session `id` in a new tab.
    pub fn connect_saved(
        &mut self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match self.saved_spec(id, effective, locked) {
            Ok(spec) => self.connect_spec(spec, None, effective, locked, windows),
            Err(error) => self.refuse(&error),
        }
    }

    /// Connects saved session `id` for a script or the local API: like [`Self::connect_saved`],
    /// except that the connection never opens the vault unlock dialog.
    pub fn connect_unattended(
        &mut self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match self.saved_spec(id, effective, locked) {
            Ok(spec) => self.connect_spec(spec.unattended(), None, effective, locked, windows),
            Err(error) => self.refuse(&error),
        }
    }

    /// Connects a quick-connect request in a new tab.
    pub fn connect_quick(
        &mut self,
        request: &QuickConnect,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match self.quick_spec(request, effective, locked) {
            Ok(spec) => self.connect_spec(spec, None, effective, locked, windows),
            Err(error) => self.refuse(&error),
        }
    }

    /// The protocol profiles as stored now, which every spec resolves its session over.
    fn protocol_profiles(
        &self,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> ProtocolProfileSet {
        spec::protocol_profiles(self.data_dir.as_deref(), effective, locked)
            .with_tag_credentials(self.vault.tag_credentials())
    }

    /// Whether the saved session of `spec` may sign in with a vault credential one of its tags
    /// applies, which the vault cannot say before its first unlock: the connect asks to unlock
    /// it once first (unless the connect is unattended or nobody can answer).
    fn waits_for_tag_credentials(&self, spec: &ConnectSpec) -> bool {
        let (SessionKey::Saved(id), Some(dir)) = (&spec.key, self.data_dir.as_deref()) else {
            return false;
        };
        // The profiles play no part in the answer, so the built-ins stand in for them.
        SavedSession::read(dir, *id).is_ok_and(|saved| {
            !saved.session.tags.is_empty()
                && ProtocolProfileSet::new(&PolicyBaseline::default())
                    .with_tag_credentials(self.vault.tag_credentials())
                    .waits_for_tag_credentials(&saved.session)
        })
    }

    fn quick_spec(
        &self,
        request: &QuickConnect,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Result<ConnectSpec, SpecError> {
        let profiles = self.protocol_profiles(effective, locked);
        ConnectSpec::quick(request, &profiles, &effective.proxy)
    }

    fn saved_spec(
        &self,
        id: SessionId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Result<ConnectSpec, SpecError> {
        let dir = self.data_dir.as_deref().ok_or(SpecError::NotFound)?;
        let profiles = self.protocol_profiles(effective, locked);
        // The spec resolves the session itself, from the stored units, to learn which of them
        // the session or its profile decides and what of the login is inherited.
        let SavedSession { store, session } = SavedSession::read(dir, id)?;
        let mut spec =
            ConnectSpec::from_session(&session, &profiles, &store, &effective.proxy, locked.proxy)?;
        let resolved = profiles.materialise(&session);
        spec.folder = if self.log_settings(effective, locked).needs_folder() {
            spec::folder_name(dir, &resolved)
        } else {
            spec::folder_for_title(dir, &resolved)
        };
        Ok(spec)
    }

    fn refuse(&mut self, error: &SpecError) -> Effects {
        self.prompts.notice(strings::spec_error(error));
        Effects::none()
    }

    /// Connects `spec` into `tab` (a restored or disconnected tab) or a new tab, finding the
    /// username first when the model has none for it ([`Self::resolve_username`]).
    pub fn connect_spec(
        &mut self,
        spec: ConnectSpec,
        tab: Option<TabId>,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        self.connect_resolving(spec, tab, false, effective, locked, windows)
    }

    /// [`Self::connect_spec`]; `asked_unlock` once the vault unlock for the credential's
    /// username was asked for this connect.
    fn connect_resolving(
        &mut self,
        spec: ConnectSpec,
        tab: Option<TabId>,
        asked_unlock: bool,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        if let Err(error) = spec.allowed_by(effective) {
            return self.refuse(&error);
        }
        self.log = self.log_settings(effective, locked);
        let spec = spec
            .with_forward_policy(forward_policy::forward_policy(effective))
            .with_forwarding_gate(&effective.ssh_forwarding_gate);
        if !asked_unlock
            && !spec.unattended
            && let Some(hub) = self.unlock.clone()
            && self.waits_for_tag_credentials(&spec)
        {
            return Self::ask_unlock(spec, tab, hub, true);
        }
        let spec = match self.resolve_username(spec, asked_unlock) {
            Resolution::Ready(spec) => spec,
            Resolution::AskUnlock(spec, hub) => return Self::ask_unlock(spec, tab, hub, false),
            Resolution::Prompt(spec) => {
                let outcome = self.prompts.ask_username(spec, default_username(), tab);
                return self.focus(outcome);
            }
        };
        if spec.files.is_some() {
            self.file_opens.push(FileOpen { spec, tab });
            return Effects::none();
        }
        match tab {
            Some(tab) if windows.find_tab(tab).is_some() => self.attach(tab, spec, windows),
            _ => self.open(spec, windows),
        }
    }

    /// Asks `hub` to unlock the vault, then connects `spec` again without asking twice;
    /// `respec` builds the spec anew from the store first, since the vault's tags may change
    /// which credential it signs in with.
    fn ask_unlock(spec: ConnectSpec, tab: Option<TabId>, hub: UnlockHub, respec: bool) -> Effects {
        Effects::task(Task::perform(async move { hub.ask().await }, move |_| {
            Message::CredentialUnlocked {
                spec: Box::new(spec),
                tab,
                respec,
            }
        }))
    }

    /// Finds the username `spec` connects with, in the order of the `spec` module docs: the
    /// credential's (asking once to unlock the vault for it, unless `asked_unlock`, the connect
    /// is unattended or nobody can answer), else one typed this run, else the
    /// prompt. A name typed at the prompt is kept for the next connect of the session key; a name
    /// the spec brings (the stored session's) is used once and drops the kept one, so the store
    /// decides.
    fn resolve_username(&mut self, spec: ConnectSpec, asked_unlock: bool) -> Resolution {
        let key = spec.key.to_string();
        if !spec.needs_username() {
            match spec.username() {
                Some(name) if spec.username_typed => {
                    self.usernames.insert(key, name.to_owned());
                }
                _ => {
                    self.usernames.remove(&key);
                }
            }
            return Resolution::Ready(spec);
        }
        match CredentialUsername::read(self.vault.get().as_deref(), spec.credential()) {
            CredentialUsername::Found(name) => return Resolution::Ready(spec.with_username(name)),
            CredentialUsername::Locked if !asked_unlock && !spec.unattended => {
                if let Some(hub) = self.unlock.clone() {
                    return Resolution::AskUnlock(spec, hub);
                }
            }
            CredentialUsername::Locked | CredentialUsername::Absent => {}
        }
        match self.usernames.get(&key) {
            Some(name) => Resolution::Ready(spec.with_typed_username(name.clone())),
            None => Resolution::Prompt(spec),
        }
    }

    fn log_settings(&self, effective: &EffectiveSettings, locked: &LockedFields) -> LogSettings {
        LogSettings {
            // A resolved session always sets its logging unit; this covers one that does not
            // with the admin policy's default only, as the resolver's policy baseline does.
            enabled: locked.session_logging_default && effective.session_logging_default,
            policy: SessionLogPolicy::from_settings(effective, locked),
            directory: self
                .data_dir
                .as_ref()
                .map(|dir| dir.join(transitus_core::paths::SESSION_LOG_DIR_NAME)),
            name_format: effective.session_log_name_format.clone(),
        }
    }

    /// A fresh terminal wired to `input`.
    fn terminal(&self, input: &InputQueue) -> Terminal {
        let mut terminal = Terminal::new(
            TerminalConfig::default(),
            Box::new(self.escape_policy.clone()),
            input.reply(),
        );
        terminal.set_input_sink(input.sink());
        terminal.set_reduced_motion(self.reduced_motion);
        terminal.set_mouse_settings(&self.mouse);
        terminal
    }

    /// A fresh terminal for `spec`, in the colors, with the highlight rules and the input options
    /// of its profiles.
    fn terminal_for(&self, input: &InputQueue, spec: &ConnectSpec) -> Terminal {
        let mut terminal = self.terminal(input);
        terminal.set_input_config(spec.input.clone());
        self.apply_profiles(&mut terminal, &spec.terminal, spec.profile_protocol());
        terminal
    }

    /// Reads the color and highlight profiles `settings` choose and gives them to `terminal`,
    /// with its cursor blink, blinking text switch and scrollback limit.
    fn apply_profiles(
        &self,
        terminal: &mut Terminal,
        settings: &TerminalSettings,
        protocol: ProfileProtocol,
    ) {
        let defaults = self
            .data_dir
            .as_deref()
            .map(|dir| DefaultChoices::of(dir, protocol))
            .unwrap_or_default();
        ColorProfiles::new(self.data_dir.as_deref()).apply(terminal, settings, defaults.color);
        HighlightProfiles::new(self.data_dir.as_deref()).apply(
            terminal,
            settings,
            defaults.highlight,
        );
        Self::apply_terminal_units(terminal, settings, self.scrollback_cap);
        terminal.set_font(TerminalFont::of(settings));
    }

    /// Gives `terminal` the cursor blink, the blinking text switch and the history limit
    /// `settings` resolve to (a unit the settings leave unset is the built-in value), the
    /// history held to the administrator's `cap`. Only a changed value touches the terminal; a
    /// smaller history limit evicts the oldest history at once.
    fn apply_terminal_units(
        terminal: &mut Terminal,
        settings: &TerminalSettings,
        cap: Option<u32>,
    ) {
        let builtin = TerminalGroupSettings::builtin();
        terminal.set_default_cursor_blink(settings.cursor_blink.unwrap_or(builtin.cursor_blink));
        terminal.set_text_blink(settings.text_blink.unwrap_or(builtin.text_blink));
        Self::apply_scrollback(terminal, settings, cap);
    }

    /// Gives `terminal` the history limit `settings` resolve to, held to the administrator's
    /// `cap`.
    fn apply_scrollback(terminal: &mut Terminal, settings: &TerminalSettings, cap: Option<u32>) {
        let units = TerminalGroupSettings {
            scrollback_lines: settings
                .scrollback_lines
                .unwrap_or(TerminalGroupSettings::builtin().scrollback_lines),
            ..TerminalGroupSettings::builtin()
        };
        let limit = units.scrollback_limit();
        let limit = cap.map_or(limit, |cap| limit.min(cap));
        terminal.set_scrollback(ScrollbackConfig::for_lines(limit as usize));
    }

    /// Holds every terminal, open or later, to the administrator's `cap` on history lines
    /// (`None` lifts it). Open terminals follow at once: a cap below the history a tab holds
    /// evicts its oldest lines, and a lifted cap gives the tab its own limit back for new
    /// output, the evicted lines staying gone.
    pub fn set_scrollback_cap(&mut self, cap: Option<u32>, windows: &mut WindowModes) {
        if self.scrollback_cap == cap {
            return;
        }
        self.scrollback_cap = cap;
        for (tab, entry) in &self.entries {
            if let Some(terminal) = windows.terminal_mut(*tab) {
                Self::apply_scrollback(terminal, &entry.spec.terminal, cap);
            }
        }
    }

    /// Gives every open terminal and every later one the zoom limits and step of `mouse`.
    pub fn set_mouse_settings(&mut self, mouse: &MouseSettings, windows: &mut WindowModes) {
        if self.mouse == *mouse {
            return;
        }
        self.mouse = mouse.clone();
        for tab in self.entries.keys() {
            if let Some(terminal) = windows.terminal_mut(*tab) {
                terminal.set_mouse_settings(mouse);
            }
        }
    }

    /// The OS asks for reduced motion (or no longer does): every open terminal and every later one
    /// draws blinking text steadily while it does. The cursor blink is not touched.
    pub fn set_reduced_motion(&mut self, reduced: bool, windows: &mut WindowModes) {
        self.reduced_motion = reduced;
        for tab in self.entries.keys() {
            if let Some(terminal) = windows.terminal_mut(*tab) {
                terminal.set_reduced_motion(reduced);
            }
        }
    }

    /// Gives every open terminal what its profiles hold now (a color, highlight or protocol
    /// profile was saved, deleted or made the default): the colors and highlight rules of the
    /// profiles its session resolves to, its own input options and its tab title. A saved
    /// session is read again from the store, a quick connect resolves over its protocol's
    /// default profile; a tab whose saved session is gone keeps what it has. Input options and
    /// title are touched only when they changed. Nothing reconnects (connection units apply on
    /// the next connect) and tabs that are not terminals are skipped.
    pub fn reapply_profiles(
        &mut self,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) {
        let profiles = self.protocol_profiles(effective, locked);
        let tabs: Vec<TabId> = self.entries.keys().copied().collect();
        for tab in tabs {
            let Some(entry) = self.entries.get_mut(&tab) else {
                continue;
            };
            let spec = &mut entry.spec;
            let look = spec
                .key
                .look(self.data_dir.as_deref(), &profiles)
                .unwrap_or_else(|| TabLook {
                    terminal: spec.terminal.clone(),
                    input: spec.input.clone(),
                });
            let input_changed = spec.input != look.input;
            let title_changed = spec.terminal.tab_title != look.terminal.tab_title;
            spec.input.clone_from(&look.input);
            spec.terminal = look.terminal;
            let settings = spec.terminal.clone();
            let protocol = spec.profile_protocol();
            let Some(terminal) = windows.terminal_mut(tab) else {
                continue;
            };
            self.apply_profiles(terminal, &settings, protocol);
            if input_changed {
                terminal.set_input_config(look.input);
            }
            if title_changed {
                self.apply_title_rule(tab, windows);
            }
        }
    }

    /// The paste review's "ask again" answer for terminal `tab`: whether it asks before a
    /// multi-line paste. The tab takes it at once, and it is saved where the tab reads it
    /// ([`SessionKey::paste_question_home`]): the saved session when it sets the unit, else the
    /// protocol profile it inherits from, after which every open terminal takes its options
    /// again. A tab with nowhere to save it (no data folder, a built-in profile) keeps it for its
    /// own life.
    pub fn set_paste_question(
        &mut self,
        tab: TabId,
        ask: bool,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) {
        let Some(entry) = self.entries.get_mut(&tab) else {
            if let Some(terminal) = windows.terminal_mut(tab) {
                let mut input = terminal.input_config();
                input.confirm_multiline_paste = ask;
                terminal.set_input_config(input);
            }
            return;
        };
        entry.spec.input.confirm_multiline_paste = ask;
        let (input, key) = (entry.spec.input.clone(), entry.spec.key.clone());
        if let Some(terminal) = windows.terminal_mut(tab) {
            terminal.set_input_config(input);
        }
        let Some(dir) = self.data_dir.clone() else {
            return;
        };
        let profiles = self.protocol_profiles(effective, locked);
        let saved = match key.paste_question_home(Some(&dir), &profiles) {
            Some(home) => home.set_paste_question(&dir, ask),
            None => return,
        };
        match saved {
            Ok(true) => self.reapply_profiles(effective, locked, windows),
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(error = %err, "the multi-line paste question could not be saved");
            }
        }
    }

    /// A zoom of `tab`: a saved session gets the size once the zoom has been still for
    /// [`ZOOM_SAVE_DELAY`]; a quick connect keeps it on its terminal only.
    fn on_zoomed(&mut self, tab: TabId) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        if !matches!(entry.spec.key, SessionKey::Saved(_)) || self.data_dir.is_none() {
            return Effects::none();
        }
        entry.zoom_stamp += 1;
        let stamp = entry.zoom_stamp;
        Effects::task(Task::perform(
            async { tokio::time::sleep(ZOOM_SAVE_DELAY).await },
            move |()| Message::ZoomSettled { tab, stamp },
        ))
    }

    /// Writes the zoom `tab` has settled on into its saved session, or clears the stored size
    /// when the tab is back at its configured size, then lets the open terminals take it. A
    /// write that fails leaves the tab zoomed.
    fn save_zoom(
        &mut self,
        tab: TabId,
        stamp: u64,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) {
        let (Some(entry), Some(dir)) = (self.entries.get(&tab), self.data_dir.clone()) else {
            return;
        };
        let SessionKey::Saved(id) = entry.spec.key else {
            return;
        };
        if entry.zoom_stamp != stamp {
            return;
        }
        let Some(size) = windows.terminal_mut(tab).map(|terminal| terminal.zoom()) else {
            return;
        };
        match SavedSession::set_font_size(&dir, id, size) {
            Ok(true) => self.reapply_profiles(effective, locked, windows),
            Ok(false) => {}
            Err(error) => tracing::warn!(%error, "the terminal zoom could not be saved"),
        }
    }

    /// Opens a new tab for `spec` and connects it.
    fn open(&mut self, spec: ConnectSpec, windows: &mut WindowModes) -> Effects {
        let input = InputQueue::default();
        let terminal = self.terminal_for(&input, &spec);
        let (placement, window_task) = windows.open_session(
            spec.title.clone(),
            Some(spec.key.to_string()),
            Content::Terminal(Box::new(terminal)),
        );
        let effects = self.register(placement.tab, spec, input, windows);
        Effects {
            windows: Task::batch([window_task, effects.windows]),
            ..effects
        }
    }

    /// Connects `spec` into the existing tab `tab`, replacing its terminal (a restored tab
    /// holds a terminal with no session wiring).
    fn attach(&mut self, tab: TabId, spec: ConnectSpec, windows: &mut WindowModes) -> Effects {
        let input = InputQueue::default();
        let terminal = self.terminal_for(&input, &spec);
        match windows.terminal_mut(tab) {
            Some(slot) => {
                let zoom = slot.zoom();
                *slot = terminal;
                slot.set_zoom(zoom);
            }
            None => return Effects::none(),
        }
        self.register(tab, spec, input, windows)
    }

    fn register(
        &mut self,
        tab: TabId,
        spec: ConnectSpec,
        input: InputQueue,
        windows: &mut WindowModes,
    ) -> Effects {
        let mut status = SessionStatus::new(spec.protocol(), spec.endpoint());
        status.set_route(spec.route());
        let logger = self.start_log(&spec, &mut status);
        if let (Some(logger), Some(terminal)) = (&logger, windows.terminal_mut(tab)) {
            terminal.parser_mut().set_text_sink(logger.text_sink());
        }
        let entry = Entry {
            connection: SessionConnection::new().with_timeout(spec.connect_timeout()),
            spec,
            status,
            input,
            live: None,
            generation: 0,
            logger,
            serial: None,
            backlog: OutputBacklog::default(),
            drain_scheduled: false,
            zoom_stamp: 0,
            capture: None,
            _guard: self.tracker.as_ref().map(LiveTracker::guard),
        };
        // A tab reused for a new spec drops its old session first.
        self.entries.insert(tab, entry);
        self.apply_title_rule(tab, windows);
        self.start(tab, windows)
    }

    /// Gives the tab the text its session and profiles choose, as of this connect.
    fn apply_title_rule(&self, tab: TabId, windows: &mut WindowModes) {
        if let Some(entry) = self.entries.get(&tab) {
            let rule = TitleRule::new(
                &entry.spec.terminal.tab_title,
                &TabTitle::default(),
                entry.spec.title_context(),
            );
            windows.set_tab_title_rule(tab, rule);
        }
    }

    fn start_log(&self, spec: &ConnectSpec, status: &mut SessionStatus) -> Option<SessionLogger> {
        if !self.log.wanted(spec.terminal.logging) {
            return None;
        }
        let directory = self.log.directory.clone()?;
        let mut config = SessionLogConfig {
            enabled: true,
            directory,
            ..SessionLogConfig::default()
        };
        let context = spec.title_context();
        let meta = SessionMetadata {
            session: spec.title.clone(),
            host: spec
                .host_port()
                .map_or_else(|| spec.endpoint(), |(host, _)| host.to_owned()),
            protocol: context.protocol.to_owned(),
            folder: context.folder.unwrap_or_default(),
            user: context.user.unwrap_or_default(),
            port: context.port,
            utc_offset_seconds: chrono::Local::now().offset().local_minus_utc(),
        };
        if let Some(format) = &self.log.name_format {
            match resolve_file_name(format, &meta, SystemTime::now()) {
                Ok(_) => config.filename_template.clone_from(format),
                Err(err) => {
                    tracing::warn!(error = %err, "the session log file name format is unusable, using the default");
                }
            }
        }
        match SessionLogger::start(&config, &meta, self.log.policy) {
            Ok(logger) => Some(logger),
            Err(err) => {
                status.warn(Warning::SessionLog {
                    error: err.to_string(),
                });
                None
            }
        }
    }

    /// Starts a connection for the tab's spec (first connect or reconnect).
    fn start(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let (cols, rows) = windows
            .terminal_mut(tab)
            .map(|terminal| {
                let (rows, cols) = terminal.grid_size();
                (clamp_u16(cols), clamp_u16(rows))
            })
            .unwrap_or((80, 24));
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        entry.stop();
        entry.status.clear_policy_tightened();
        entry.generation += 1;
        let generation = entry.generation;
        let Some(connector) = self.connector.as_ref() else {
            entry
                .connection
                .not_started(strings::SESSION_NOT_AVAILABLE.to_owned());
            return Effects::none();
        };
        if tokio::runtime::Handle::try_current().is_err() {
            entry
                .connection
                .not_started(strings::SESSION_NO_RUNTIME.to_owned());
            return Effects::none();
        }
        let launch = match connector.launch(tab, &entry.spec, cols, rows) {
            Ok(launch) => launch,
            Err(detail) => {
                entry.connection.not_started(detail);
                return Effects::none();
            }
        };
        if let Some(report) = &launch.legacy {
            entry.status.apply_legacy_report(report);
        }
        for warning in launch.warnings {
            entry.status.warn(warning);
        }
        entry.serial = launch.serial.clone();
        let receiver = entry.input.attach();
        let (pump, events) = Pump::spawn(launch.sources, receiver, self.tracker.as_ref());
        let (driver, forward_events) = launch
            .forwards
            .map(|forwards| forwards.spawn(self.tracker.as_ref().map(LiveTracker::guard)))
            .unzip();
        entry.live = Some(Live {
            pump,
            errors: launch.errors,
            ssh_client: launch.ssh_client,
            ssh_probe: launch.ssh_probe,
            shell_exit: launch.shell_exit,
            forwards: driver,
            exec: None,
        });
        if let Some(logger) = &entry.logger {
            logger.begin_connection();
        }
        #[cfg(test)]
        if let Some(collected) = &mut self.collected {
            collected.push((tab, generation, events));
            self.collected_forwards
                .extend(forward_events.map(|rx| (tab, generation, rx)));
            return Effects::none();
        }
        let pump = Task::run(receiver_stream(events), move |event| Message::Pump {
            tab,
            generation,
            event,
        });
        let forwards = forward_events.map_or_else(Task::none, |events| {
            Task::run(receiver_stream(events), move |event| Message::Forwards {
                tab,
                generation,
                event,
            })
        });
        Effects::task(Task::batch([pump, forwards]))
    }

    /// Tests: keep pump receivers for [`take_ready_pump_events`](Self::take_ready_pump_events)
    /// instead of iced tasks.
    #[cfg(test)]
    pub fn collect_pumps(&mut self) {
        self.collected = Some(Vec::new());
    }

    /// Tests: every pump event that is ready now, as messages; drops finished receivers.
    #[cfg(test)]
    pub fn take_ready_pump_events(&mut self) -> Vec<Message> {
        let mut messages = Vec::new();
        if let Some(collected) = &mut self.collected {
            collected.retain_mut(|(tab, generation, rx)| {
                loop {
                    match rx.try_recv() {
                        Ok(event) => messages.push(Message::Pump {
                            tab: *tab,
                            generation: *generation,
                            event,
                        }),
                        Err(mpsc::error::TryRecvError::Empty) => break true,
                        Err(mpsc::error::TryRecvError::Disconnected) => break false,
                    }
                }
            });
        }
        self.collected_forwards.retain_mut(|(tab, generation, rx)| {
            loop {
                match rx.try_recv() {
                    Ok(event) => messages.push(Message::Forwards {
                        tab: *tab,
                        generation: *generation,
                        event,
                    }),
                    Err(mpsc::error::TryRecvError::Empty) => break true,
                    Err(mpsc::error::TryRecvError::Disconnected) => break false,
                }
            }
        });
        // Stands in for the `Message::Drain` tasks, which the test harness does not run.
        messages.extend(
            self.entries
                .iter()
                .filter(|(_, entry)| !entry.backlog.is_empty())
                .map(|(tab, _)| Message::Drain { tab: *tab }),
        );
        messages
    }

    /// Starts a new connection for a disconnected (or live) tab. A tab of a saved session reads
    /// the session again first, so edits made since the tab opened apply; a quick tab keeps its
    /// spec, and so does a tab whose session was deleted, with a notice.
    pub fn reconnect(
        &mut self,
        tab: TabId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        if self.read_saved_again(tab, effective, locked) {
            self.restart(tab, windows)
        } else {
            Effects::none()
        }
    }

    /// Starts a new connection for the tab with the spec it has, in the colors and with the
    /// highlight rules its profiles hold now.
    fn restart(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        self.apply_title_rule(tab, windows);
        if let Some(entry) = self.entries.get(&tab)
            && let Some(terminal) = windows.terminal_mut(tab)
        {
            self.apply_profiles(
                terminal,
                &entry.spec.terminal,
                entry.spec.profile_protocol(),
            );
        }
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        entry.connection.reconnect();
        self.start(tab, windows)
    }

    /// Gives the tab of a saved session the spec the store holds now. False when the session
    /// cannot be connected any more, after a notice says why; true when the tab connects, with
    /// the new spec or, for a quick tab or a deleted session, the one it has.
    fn read_saved_again(
        &mut self,
        tab: TabId,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> bool {
        let Some(current) = self.entries.get(&tab).map(|entry| entry.spec.clone()) else {
            return false;
        };
        let Some(spec) = self.spec_again(&current, effective, locked) else {
            return false;
        };
        if let Err(error) = spec.allowed_by(effective) {
            self.prompts.notice(strings::spec_error(&error));
            return false;
        }
        if let Some(entry) = self.entries.get_mut(&tab) {
            if entry.status.endpoint() != spec.endpoint()
                || entry.status.route() != spec.route().as_deref()
            {
                entry.status = SessionStatus::new(spec.protocol(), spec.endpoint());
                entry.status.set_route(spec.route());
            }
            entry.spec = spec;
        }
        true
    }

    /// The spec a reconnect of a tab that connected with `current` uses: a saved session as the
    /// store holds it now, `current` itself for a deleted session (after a notice), and for a
    /// quick tab `current` with the terminal settings the protocol's default profile gives now.
    /// It never asks for a username again: the name `current` connected with stands in for the
    /// prompt. `None` when the session cannot be connected any more, after a notice says why.
    pub fn spec_again(
        &mut self,
        current: &ConnectSpec,
        effective: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<ConnectSpec> {
        let SessionKey::Saved(id) = current.key else {
            let mut spec = current.clone();
            let profiles = self.protocol_profiles(effective, locked);
            if let Some(terminal) = current.key.terminal(None, &profiles) {
                spec.terminal = terminal;
            }
            return Some(spec);
        };
        let spec = match self.saved_spec(id, effective, locked) {
            Ok(spec) => spec,
            Err(SpecError::NotFound) => {
                // Without a data directory there is no store to have lost the session from.
                if self.data_dir.is_some() {
                    self.prompts
                        .notice(strings::TAB_MENU_SESSION_GONE.to_owned());
                }
                return Some(current.clone());
            }
            Err(error) => {
                self.prompts.notice(strings::spec_error(&error));
                return None;
            }
        };
        // A terminal tab whose session became a file session cannot open a shell to it; its
        // file-manager tab opens from the session list.
        if current.files.is_none() && spec.files.is_some() {
            self.prompts
                .notice(strings::TAB_MENU_SESSION_NOW_FILES.to_owned());
            return None;
        }
        let mut spec = spec
            .with_forward_policy(forward_policy::forward_policy(effective))
            .with_forwarding_gate(&effective.ssh_forwarding_gate);
        spec.unattended = current.unattended;
        Some(
            match (self.resolve_username(spec, true), current.username()) {
                (Resolution::Ready(spec), _) => spec,
                (Resolution::AskUnlock(spec, _) | Resolution::Prompt(spec), Some(name)) => {
                    spec.with_username(name)
                }
                (Resolution::AskUnlock(..) | Resolution::Prompt(_), None) => current.clone(),
            },
        )
    }

    /// Ends the tab's connection and keeps the tab.
    pub fn disconnect(&mut self, tab: TabId) {
        if let Some(entry) = self.entries.get_mut(&tab) {
            entry.connection.cancel_by_user();
            entry.stop();
        }
    }

    /// Forgets the tab's session: the pump, the transport and the log close now.
    pub fn close(&mut self, tab: TabId) {
        if let Some(mut entry) = self.entries.remove(&tab) {
            entry.connection.disconnect_by_user();
            entry.stop();
            if let Some(logger) = entry.logger.take()
                && let Err(err) = logger.close()
            {
                tracing::warn!(error = %err, "session log could not be closed cleanly");
            }
        }
    }

    // ---- Updates ----

    pub fn update(
        &mut self,
        message: Message,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match message {
            Message::Pump {
                tab,
                generation,
                event,
            } => self.on_pump(tab, generation, event, windows),
            Message::Drain { tab } => self.drain_output(tab, windows),
            Message::ZoomSettled { tab, stamp } => {
                self.save_zoom(tab, stamp, effective, locked, windows);
                Effects::none()
            }
            Message::Forwards {
                tab,
                generation,
                event,
            } => {
                self.on_forwards(tab, generation, event);
                Effects::none()
            }
            Message::Hub(event) => {
                let outcome = self.prompts.on_hub(event);
                self.focus(outcome)
            }
            Message::Prompt(message) => match self.prompts.update(message) {
                Outcome::Connect { spec, tab } => {
                    self.connect_spec(*spec, tab, effective, locked, windows)
                }
                Outcome::Override { change, typed } => self.run_override(*change, typed),
                outcome => self.focus(outcome),
            },
            Message::Bar(tab, BarAction::Reconnect | BarAction::Disconnect)
                if self.held.contains(&tab) =>
            {
                Effects::none()
            }
            Message::Bar(tab, BarAction::Reconnect) => {
                self.reconnect(tab, effective, locked, windows)
            }
            Message::Bar(tab, BarAction::Disconnect) => {
                self.disconnect(tab);
                Effects::none()
            }
            // The panel and the details window live in the app, which handles both before they
            // reach the registry (see `sftp`).
            Message::Bar(_, BarAction::Sftp | BarAction::Details) => Effects::none(),
            Message::CredentialUnlocked { spec, tab, respec } => {
                let spec = match (respec, &spec.key) {
                    (true, SessionKey::Saved(id)) => {
                        match self.saved_spec(*id, effective, locked) {
                            Ok(fresh) => fresh,
                            Err(error) => return self.refuse(&error),
                        }
                    }
                    _ => *spec,
                };
                self.connect_resolving(spec, tab, true, effective, locked, windows)
            }
            Message::OverrideDone { host, port, result } => {
                let ok = result.is_ok();
                self.prompts.override_finished(&host, port, result);
                if ok {
                    self.reconnect_host(&host, port, effective, locked, windows)
                } else {
                    Effects::none()
                }
            }
        }
    }

    fn focus(&self, outcome: Outcome) -> Effects {
        match outcome {
            Outcome::Focus => {
                Effects::task(iced::widget::operation::focus(prompt::PROMPT_INPUT_ID))
            }
            _ => Effects::none(),
        }
    }

    /// Runs the verifier's override off the UI thread.
    fn run_override(&mut self, change: ChangedHostKey, typed: String) -> Effects {
        let (host, port) = (change.host().to_owned(), change.port());
        let Some(verifier) = self.verifier.clone() else {
            self.prompts.override_finished(
                &host,
                port,
                Err(strings::SESSION_NOT_AVAILABLE.to_owned()),
            );
            return Effects::none();
        };
        Effects::task(Task::perform(
            async move {
                verifier
                    .override_changed_key(&change, &typed)
                    .await
                    .map(|outcome| {
                        let elsewhere: Vec<String> = outcome
                            .still_trusted_elsewhere
                            .iter()
                            .map(ToString::to_string)
                            .collect();
                        strings::hostkey_override_done(&elsewhere)
                    })
                    .map_err(|err| err.to_string())
            },
            move |result| Message::OverrideDone { host, port, result },
        ))
    }

    /// Reconnects the disconnected tabs of `host:port` (after a key override), each with the
    /// session as the store holds it now.
    fn reconnect_host(
        &mut self,
        host: &str,
        port: u16,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        let tabs: Vec<TabId> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.connection.state().is_disconnected()
                    && entry.spec.host_port() == Some((host, port))
            })
            .map(|(tab, _)| *tab)
            .collect();
        tabs.into_iter().fold(Effects::none(), |effects, tab| {
            if self.read_saved_again(tab, effective, locked) {
                effects.and(self.restart(tab, windows))
            } else {
                effects
            }
        })
    }

    fn on_pump(
        &mut self,
        tab: TabId,
        generation: u64,
        event: PumpEvent,
        windows: &mut WindowModes,
    ) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        if entry.generation != generation || entry.live.is_none() {
            return Effects::none();
        }
        match event {
            PumpEvent::Output(Chunk(bytes)) => {
                if let Some(logger) = &entry.logger {
                    logger.log_raw(&bytes);
                }
                if let Some(capture) = &mut entry.capture {
                    capture.feed(&bytes);
                }
                entry.backlog.push(bytes, generation);
                if !entry.drain_scheduled {
                    return self.drain_output(tab, windows);
                }
            }
            PumpEvent::Idle => {
                if let Some(logger) = &entry.logger {
                    let _ = logger.flush();
                    if let Some(err) = logger.take_error() {
                        entry.status.warn(Warning::SessionLog {
                            error: err.to_string(),
                        });
                    }
                }
            }
            PumpEvent::Transport(event) => {
                if let Some(live) = &entry.live {
                    entry.connection.set_connect_error(live.errors.take());
                }
                if entry.connection.on_event(&event) {
                    if let Some(exit) = entry.live.as_ref().and_then(Live::shell_exit) {
                        entry.connection.set_shell_exit(exit);
                    }
                    tracing::info!(
                        ?tab,
                        protocol = ?entry.spec.protocol(),
                        state = %strings::connection_state_label(entry.connection.state()),
                        "session state changed"
                    );
                }
                if entry.connection.state().is_disconnected() {
                    entry.stop();
                }
            }
            PumpEvent::Ssh(event) => {
                use transitus_ssh::events::SshEvent;
                match &event {
                    SshEvent::SessionEnded { end } => {
                        entry.connection.set_session_ended(end);
                    }
                    // A jump host signing in leaves the destination's attempt counting.
                    SshEvent::SigningIn { host, port, limit }
                        if entry.spec.host_port() == Some((host.as_str(), *port)) =>
                    {
                        entry.connection.signing_in(*limit);
                    }
                    _ => {}
                }
                entry.status.on_ssh_event(&event);
            }
            PumpEvent::RemoteEcho(echo) => entry.status.set_remote_echo(echo),
            PumpEvent::Ended => {
                if let Some(live) = &entry.live {
                    entry.connection.set_connect_error(live.errors.take());
                }
                if entry.connection.pump_ended() {
                    tracing::info!(
                        ?tab,
                        state = %strings::connection_state_label(entry.connection.state()),
                        "session ended"
                    );
                }
                entry.stop();
            }
        }
        Effects::none()
    }

    /// Shows what the port forwards of the tab's current connection did.
    fn on_forwards(&mut self, tab: TabId, generation: u64, event: ForwardEvent) {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return;
        };
        if entry.generation != generation || entry.live.is_none() {
            return;
        }
        match event {
            ForwardEvent::Active(forwards) => entry.status.set_forwards(forwards),
            ForwardEvent::Added(_) | ForwardEvent::Removed(_) => {
                let running = entry
                    .live
                    .as_ref()
                    .and_then(|live| live.forwards.as_ref())
                    .map(|driver| driver.control().snapshot())
                    .unwrap_or_default();
                entry
                    .status
                    .set_forwards(running.into_iter().map(|info| info.kind).collect());
            }
            ForwardEvent::Failed { forward, error } => {
                entry.status.warn(Warning::Forward { forward, error });
            }
        }
    }

    /// Parses the next piece of `tab`'s backlog with one bounded parser call, returns the pump's
    /// credit for each chunk that finished, and asks for another [`Message::Drain`] while output
    /// is left. One call per message keeps each UI update within about a frame, so a host that
    /// sends costly sequences slows its own tab instead of freezing every window.
    fn drain_output(&mut self, tab: TabId, windows: &mut WindowModes) -> Effects {
        let Some(entry) = self.entries.get_mut(&tab) else {
            return Effects::none();
        };
        entry.drain_scheduled = false;
        let mut bell = false;
        let mut fed = false;
        let mut title = None;
        let finished = match windows.terminal_mut(tab) {
            Some(terminal) => {
                let finished = entry.backlog.step(|bytes| {
                    fed = true;
                    terminal.feed_step(bytes)
                });
                let mut title_changed = false;
                for event in terminal.drain_events() {
                    match event {
                        TermEvent::Bell => bell = true,
                        TermEvent::TitleChanged => title_changed = true,
                        _ => {}
                    }
                }
                if title_changed {
                    title = Some(terminal.parser().title().to_owned());
                }
                finished.into_iter().collect()
            }
            None => entry.backlog.clear(),
        };
        if (fed || bell || title.is_some())
            && let Some(workspace) = windows
                .find_tab(tab)
                .and_then(|window| windows.workspace_mut(window))
        {
            if bell {
                workspace.ring_bell(tab);
            } else if fed {
                workspace.mark_changed(tab);
            }
            if title.is_some() {
                workspace.set_tab_host_title(tab, title);
            }
        }
        for generation in finished {
            if generation == entry.generation
                && let Some(live) = &entry.live
            {
                live.pump.consumed();
            }
        }
        if entry.backlog.is_empty() {
            return Effects::none();
        }
        entry.drain_scheduled = true;
        Effects::task(Task::done(Message::Drain { tab }))
    }

    /// Tests: bytes of `tab`'s output not parsed yet.
    #[cfg(test)]
    pub fn pending_output(&self, tab: TabId) -> usize {
        self.entries
            .get(&tab)
            .map_or(0, |entry| entry.backlog.len())
    }

    /// Tests: the number of `tab`'s current connection.
    #[cfg(test)]
    pub fn generation(&self, tab: TabId) -> Option<u64> {
        self.entries.get(&tab).map(|entry| entry.generation)
    }

    /// Acts on what the windows' workspaces report (drained in `App::after_windows_changed`).
    pub fn on_workspace_event(
        &mut self,
        window: window::Id,
        event: workspace::Event,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        match event {
            workspace::Event::TerminalResized { tab, rows, cols } => {
                if let Some(live) = self.entries.get(&tab).and_then(|entry| entry.live.as_ref()) {
                    live.pump.resize(clamp_u16(cols), clamp_u16(rows));
                }
                Effects::none()
            }
            workspace::Event::TerminalZoomed { tab, .. } => self.on_zoomed(tab),
            workspace::Event::TabClosed { tab, .. } => {
                self.close(tab);
                Effects::none()
            }
            workspace::Event::LayoutRestored => self.restore(window, effective, locked, windows),
            workspace::Event::TabDraggedOut { .. } => Effects::none(),
            // Remote displays belong to `rdp_session`.
            workspace::Event::RemoteDisplay { .. } | workspace::Event::KeyboardGained { .. } => {
                Effects::none()
            }
            // A tile's connect prompt and a tab's menu go through the app, like the session
            // tree's requests.
            workspace::Event::ConnectRequested(_)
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

    /// Connects the restored tabs of `window` that carry a session key.
    fn restore(
        &mut self,
        window: window::Id,
        effective: &EffectiveSettings,
        locked: &LockedFields,
        windows: &mut WindowModes,
    ) -> Effects {
        let tabs: Vec<(TabId, String)> = windows
            .workspace(window)
            .map(|workspace| {
                workspace
                    .tabs()
                    .filter_map(|tab| Some((tab.id(), tab.session()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let mut effects = Effects::none();
        for (tab, key) in tabs {
            let spec = match key.parse::<SessionKey>() {
                Ok(SessionKey::Saved(id)) => self.saved_spec(id, effective, locked),
                Ok(SessionKey::Quick(quick)) => self.quick_spec(&quick, effective, locked),
                Err(()) => continue,
            };
            effects = effects.and(match spec {
                Ok(spec) => self.connect_spec(spec, Some(tab), effective, locked, windows),
                Err(error) => self.refuse(&error),
            });
        }
        effects
    }

    // ---- View ----

    /// The status bar segment of the active session tab of `window`, if its active tab is one.
    pub fn segment(
        &self,
        windows: &WindowModes,
        window: window::Id,
    ) -> Option<Element<'_, Message>> {
        let tab = windows.workspace(window)?.active_tab()?.id();
        let entry = self.entries.get(&tab)?;
        Some(status_bar::view(
            &entry.status,
            entry.connection.state(),
            move |action| Message::Bar(tab, action),
        ))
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
