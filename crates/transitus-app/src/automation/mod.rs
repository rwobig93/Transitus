//! Scripting in the GUI: the automation [`Host`](transitus_script::api::Host) the API
//! runs against, script runs from the library panel and from button bars, and their logs.
//!
//! # Layout of the code
//!
//! - [`host`] is [`GuiHost`], the GUI's implementation of the `Host`. It is built once in
//!   [`Automation::open`] and shared as `Arc<dyn Host>` ([`Automation::host`]), so the local API's
//!   JSON-RPC server can serve the same host as script runs;
//! - [`panel`] is the scripts panel: the library folder's scripts, the built-in ones below them
//!   (`builtin:<path>`, from the package's read-only folder) and the runs and their logs;
//! - [`prompt`] is the modal dialogs of the scripts' `ui.*` questions;
//! - [`command`] is `tabs.run_command`: exec on an SSH tab's own channel, or typed into the
//!   tab and captured from its output (shell mode), with a secret typed only when asked;
//! - [`parameters`] decides what a run does with the parameters its script declares: run at
//!   once, ask in a form (a prompt dialog of [`prompt`]) or refuse;
//! - [`caps`] reads the capabilities a library script declares, for its row in the panel;
//! - [`local_api`] serves the same [`Api`] as the local JSON-RPC server and owns the
//!   app-wide [`Authenticator`](transitus_script::rpc::Authenticator);
//! - [`python`] runs `.py` library scripts out of process through that local API, and
//!   only while it serves;
//! - this file owns the [`ScriptHost`], starts runs on threads of their own and routes what
//!   comes back - host calls, log lines, finished runs - through one channel into
//!   [`Message::Event`].
//!
//! # Lifecycle of a run
//!
//! Run button (panel) or a script button of a bar ([`LibraryHooks`]) -> [`Automation::launch`]
//! settles the script's parameters (a form first when it needs values) and spawns a thread
//! that calls `ScriptHost::run` -> each API call the script makes arrives here
//! as a [`HostCall`] and is answered on the UI thread -> print lines and the outcome arrive as
//! [`RunEvent`]s for the panel. Cancel fires the run's cancel token; the run stops at its next
//! interrupt check or blocking call without touching the GUI.
//!
//! # Security
//!
//! Scripts get only what their manifest grants (`transitus_script::host`), or for a script
//! without one, a hash-pinned grant in `script-grants.toml` in the config folder. A run is
//! bound to the tab that was active when it started, or for a button of a bar the tab the
//! button was pressed in (the tab binding, `TabAccess`): its tab
//! calls reach only that tab unless the manifest holds `tabs:any`, and with no tab open it
//! reaches none. Script output goes to the panel only, never to the application log, and
//! secrets reach a script as opaque values that print as `<secret>`. A run's log is capped in
//! lines and line length. `tabs.run_command` never logs the command, its output or a typed
//! secret, and types a secret into a tab only once its question shows (see [`command`]).

pub mod caps;
pub mod choices;
pub mod command;
pub mod drops;
pub mod history;
pub mod holds;
pub mod host;
pub mod local_api;
pub mod panel;
pub mod parameters;
pub mod profile_changes;
pub mod prompt;
pub mod python;
pub mod run_board;
pub mod script_windows;
pub mod tab_needs;
pub mod triggers;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Local};
use iced::Task;
use tokio::sync::mpsc;
use transitus_cli::ScriptExport;
use transitus_core::button_bar::{HookArgs, HookError, HookTab, ScriptHookId, ScriptHooks};
use transitus_core::model::{
    FolderId, ProtocolProfileId, RunScope, ScriptIdentity, ScriptSettings, SessionId, TriggerKind,
};
use transitus_core::profiles::PolicyBaseline;
use transitus_core::settings::{EffectiveSettings, LockedFields, ResultWindowSetting};
use transitus_script::api::{
    self as api, Api, ApiError, CallOrigin, CancelToken, ErrorKind, Host, RunKey,
};
use transitus_script::host::{
    BuiltinLibrary, BuiltinRunGate, EngineRegistry, LibraryScript, LogSink, LogStream,
    ResultWindow, RunOrigin, RunRequest, ScriptConsents, ScriptGrants, ScriptHost,
    ScriptIdentities, ScriptLibrary,
};
use transitus_script::python::PythonRunner;

use self::choices::UserChoices;
use self::drops::ScriptImport;
use self::holds::{Hold, TabHolds};
pub use self::host::{GrantError, GuiHost, HostCall, Live, UiCall};
use self::local_api::LocalApi;
use self::panel::{RunId, ScriptsPanel};
use self::parameters::{
    Answered, Asking, Binder, Decision, Declared, Launch, ParamCache, ScriptParams,
};
use self::prompt::ScriptPrompts;
use self::python::{ExeDir, GuiPython, ServedApi};
use self::script_windows::bulk::BulkStore;
use self::script_windows::draft::{ScopeStore, SettingsStore};
use self::script_windows::schedule::{LastRun, ScheduleContext};
use self::script_windows::secrets::{HostVault, SecretVault};
use self::tab_needs::{ScriptTabNeeds, TabNeeds, TabNeedsCache};
use self::triggers::TriggerKey;
use self::triggers::planner::Now as TriggerNow;
use self::triggers::state::Outcome as TriggerOutcome;
use self::triggers::{
    Admission, BoundTrigger, DueRun, EXIT_LIMIT, ExitProgress, ExitWait, ScriptPresence,
    SkipReason, TriggerEvent, TriggerGate, TriggerHub, TriggerLaunch, TriggerRuns, TriggerScripts,
    TriggeredFailure, VaultNeeds,
};
use crate::dialogs::home::DialogOwner;
use crate::panels::Panels;
use crate::panels::button_bar_panel::{self, ButtonBarPanel};
use crate::panels::send_sink::SendTabs;
use crate::panels::session_tree::SessionTree;
use crate::rdp_session::RdpSessions;
use crate::session::Sessions;
use crate::session::spec::SessionKey;
use crate::session_lock::{STORE_BACKUPS, UnlockHub, VaultSlot};
use crate::strings::{self, ScriptRunState};
use crate::widgets::progress_ring;
use crate::widgets::script_hold::ScriptHold;
use crate::window_modes::WindowModes;

/// Lines of one run the panel receives; later ones are dropped with one note.
/// The folder of the data directory that holds the run state of the triggers.
const TRIGGER_STATE_DIR: &str = "automation";

const MAX_RUN_LINES: usize = 5_000;
/// Characters of one log line the panel receives.
const MAX_LINE_CHARS: usize = 2_000;

/// What reaches the UI thread from host callers and run threads.
#[derive(Clone, Debug)]
pub enum Event {
    Host(HostCall),
    /// A button bar asked to run library script `name` with the button's arguments: asking
    /// for the values first (`true`), bound to the tab the button was pressed in.
    Hook(String, HookArgs, bool, Option<HookTab>),
    Run(RunId, RunEvent),
    /// Runs reported progress or a result; take them from the [`run_board::RunBoard`].
    RunUpdates,
    /// A script's `import.apply` changed the settings file or wrote profiles open tabs resolve;
    /// the app reads the settings again and reapplies the profiles, as after the Import window.
    ImportApplied {
        settings: bool,
        profiles: bool,
    },
}

#[derive(Clone, Debug)]
pub enum RunEvent {
    Line(LogStream, String),
    /// The run ended; a failure's error is the run's last log line.
    Finished {
        succeeded: bool,
    },
}

#[derive(Clone, Debug)]
pub enum Message {
    Event(Event),
    Panel(panel::Message),
    /// The rest of a button an API call started, after a delay in its string.
    Bars(button_bar_panel::Message),
    /// The dialog of a script's `ui.*` question.
    Prompt(prompt::Message),
    /// A parameter form was answered or cancelled.
    Parameters(parameters::Answered),
    /// The files dropped on the window settled; copy them into the library.
    ImportDrops,
    /// A script or local API client wrote a profile; the app re-resolves the open tabs' profiles.
    ProfilesChanged,
    /// The script secrets bound to a triggered run's parameters were read.
    TriggerBound(Box<BoundTrigger>),
    /// The vault fields a run reads its defaults from were read.
    VaultRead(Box<VaultRead>),
}

/// A run whose parameters read vault fields, once they were read: the parameters with them
/// applied, or why the vault could not be read.
#[derive(Clone, Debug)]
pub struct VaultRead {
    launch: Launch,
    read: Result<Declared, String>,
}

/// A `sessions.connect` waiting for the app to open the tab.
pub struct PendingConnect {
    session: SessionId,
    before: BTreeSet<u64>,
    reply: host::Answer<transitus_script::api::TabInfo>,
}

impl PendingConnect {
    pub fn session(&self) -> SessionId {
        self.session
    }
}

/// What an update asks the app to do.
#[must_use]
pub struct Outcome {
    pub task: Task<Message>,
    /// Open this saved session as the session tree does, then call [`Automation::connected`].
    pub connect: Option<PendingConnect>,
    /// A run pressed in the Scripts panel was attempted, whatever came of it.
    pub attempted_from_panel: bool,
    /// A run ended whose result window opens by itself: open it without taking focus.
    pub open_run: Option<RunId>,
    /// A triggered run ended in failure: tell the user, quietly.
    pub triggered_failure: Option<TriggeredFailure>,
}

impl Outcome {
    fn of(task: Task<Message>) -> Self {
        Self {
            task,
            connect: None,
            attempted_from_panel: false,
            open_run: None,
            triggered_failure: None,
        }
    }

    fn attempted(mut self, attempted: bool) -> Self {
        self.attempted_from_panel = attempted;
        self
    }
}

/// What settling a [`Launch`] came to.
struct Launched {
    task: Task<Message>,
    /// The run was decided, which a form still asking for values has not been.
    attempted: bool,
}

impl Launched {
    fn attempted(task: Task<Message>) -> Self {
        Self {
            task,
            attempted: true,
        }
    }

    fn waiting(task: Task<Message>) -> Self {
        Self {
            task,
            attempted: false,
        }
    }
}

/// The scripting state of the app. See the module docs.
pub struct Automation {
    events: mpsc::UnboundedSender<Event>,
    events_rx: Option<mpsc::UnboundedReceiver<Event>>,
    host: Option<Arc<GuiHost>>,
    /// The one API the scripts and the local JSON-RPC server share.
    api: Option<Arc<Api>>,
    scripts: Option<Arc<ScriptHost>>,
    local_api: LocalApi,
    /// What `.py` runs reach: the local API while it serves.
    served: ServedApi,
    library: Option<ScriptLibrary>,
    /// The read-only built-in scripts of the package, named `builtin:<path>`.
    builtin: BuiltinLibrary,
    /// The user's grants for library scripts without a manifest.
    grants: Option<ScriptGrants>,
    /// What the user chose for each script (defaults, ask mode, result window), read when a
    /// run starts.
    settings: Option<ScriptSettings>,
    data_dir: Option<PathBuf>,
    next_run: u64,
    /// The runs that take updates, by the key their API calls carry.
    run_keys: HashMap<RunKey, RunId>,
    /// The tabs the runs started here hold.
    holds: TabHolds,
    /// The dropped files waiting for the rest of their drop before they are copied.
    dropped: Vec<PathBuf>,
    /// The dialogs of the scripts' `ui.*` questions.
    prompts: ScriptPrompts,
    /// The administrator's cap on terminal history lines, which the API's effective view
    /// reports; read when the API opens.
    scrollback_cap: Option<u32>,
    /// The administrator forbids scripts to use script secrets; given to the API when it opens
    /// and whenever it changes.
    script_secrets_forbidden: bool,
    /// The same policy for the Properties windows, which follow it while they are open.
    secrets_policy: Arc<AtomicBool>,
    /// Where the host asks for the vault's unlock dialog; read when the host is built.
    unlock: Option<UnlockHub>,
    /// The declared parameters read from the library scripts, for the button bar editor.
    script_params: ParamCache,
    /// The tab scopes read from the library scripts, for the button bars to grey out buttons.
    tab_needs: TabNeedsCache,
    /// Counts the times the library was listed; the tab scopes are read from disk once per count.
    library_generation: u64,
    /// The generation the credential manager's offers were last given.
    offers_generation: u64,
    /// The user's choice whether a finished run's result window opens by itself.
    result_window: ResultWindowSetting,
    /// What each running script says about opening its result window.
    opens_result: HashMap<RunId, ResultWindow>,
    /// Whether the built-in scripts are listed. Hiding them only changes the lists: a button
    /// that names one still runs it.
    builtin_enabled: bool,
    /// Whether button bar hooks may run a built-in script; shared with the bars' hooks so a
    /// settings change applies to the next press. The drawer's Run is not gated.
    builtin_runs: Arc<AtomicBool>,
    /// What makes scripts run by themselves: the user's triggers and the runs that came due.
    triggers: TriggerHub,
    /// The connection of each open tab as the triggers last saw it.
    session_watch: triggers::SessionWatch,
    /// The network watcher of this platform, running while a script uses the trigger.
    network: triggers::NetworkChanges,
    /// The administrator forbids scripts to run by themselves; read per due run.
    triggers_forbidden: Arc<AtomicBool>,
    /// The wait for the exit runs, while the app closes.
    exit: Option<ExitWait>,
    /// The runs the triggers started, or are about to.
    trigger_runs: TriggerRuns,
    /// Triggered launches that were refused, until [`Self::take_refused_triggers`] hands them over.
    refused_triggers: Vec<TriggeredFailure>,
    /// The minute (since the epoch) the Scripts drawer last got its next run times; `None` makes
    /// the next pump compute them again.
    next_runs_minute: Option<i64>,
    /// What a due run must pass to start.
    trigger_gate: TriggerGate,
    /// The script each run under way runs, whoever started it.
    running_scripts: HashMap<RunId, ScriptIdentity>,
    /// Every run the triggers made due, as `<script> <trigger>`, for the app's tests.
    #[cfg(test)]
    seen_triggers: Vec<String>,
}

impl Default for Automation {
    fn default() -> Self {
        let (events, rx) = mpsc::unbounded_channel();
        let builtin_runs = Arc::new(AtomicBool::new(true));
        let triggers_forbidden = Arc::new(AtomicBool::new(false));
        let trigger_gate = TriggerGate::new(
            triggers_forbidden.clone(),
            Arc::new(AtomicBool::new(false)),
            builtin_runs.clone(),
        );
        Self {
            events,
            events_rx: Some(rx),
            host: None,
            api: None,
            scripts: None,
            local_api: LocalApi::default(),
            served: ServedApi::default(),
            library: None,
            builtin: BuiltinLibrary::default(),
            grants: None,
            settings: None,
            data_dir: None,
            next_run: 1,
            run_keys: HashMap::new(),
            holds: TabHolds::default(),
            dropped: Vec::new(),
            prompts: ScriptPrompts::default(),
            scrollback_cap: None,
            script_secrets_forbidden: false,
            secrets_policy: Arc::new(AtomicBool::new(false)),
            unlock: None,
            script_params: ParamCache::default(),
            tab_needs: TabNeedsCache::default(),
            library_generation: 0,
            offers_generation: 0,
            result_window: ResultWindowSetting::default(),
            opens_result: HashMap::new(),
            builtin_enabled: true,
            builtin_runs,
            triggers: TriggerHub::default(),
            session_watch: triggers::SessionWatch::default(),
            network: triggers::NetworkChanges::system(),
            triggers_forbidden,
            exit: None,
            trigger_runs: TriggerRuns::default(),
            refused_triggers: Vec::new(),
            next_runs_minute: None,
            trigger_gate,
            running_scripts: HashMap::new(),
            #[cfg(test)]
            seen_triggers: Vec::new(),
        }
    }
}

impl Automation {
    /// Sets the cap on terminal history lines the API reports; call before [`Self::open`].
    pub fn set_scrollback_cap(&mut self, cap: Option<u32>) {
        self.scrollback_cap = cap;
    }

    /// Gives the host the hub an attended run asks to unlock the vault through when a script
    /// secret needs it; call before [`Self::open`].
    pub fn set_unlock_hub(&mut self, hub: UnlockHub) {
        self.unlock = Some(hub);
    }

    /// Refuses (`true`) or allows every script's `secrets.get` and `secrets.set`, as the admin
    /// policy says; applies to the open API at once, and to the API [`Self::open`] opens.
    pub fn set_script_secrets_forbidden(&mut self, forbidden: bool) {
        self.script_secrets_forbidden = forbidden;
        self.secrets_policy.store(forbidden, Ordering::Relaxed);
        if let Some(api) = &self.api {
            api.set_script_secrets_forbidden(forbidden);
        }
    }

    /// Stops (`true`) or allows every trigger, as the admin policy says. Turning it on drops the
    /// runs that came due and wait to start; runs already started go on.
    pub fn set_triggers_forbidden(&mut self, forbidden: bool) {
        let was = self.triggers_forbidden.swap(forbidden, Ordering::Relaxed);
        if forbidden && !was {
            self.triggers.drop_waiting();
        }
    }

    /// Pauses (`true`) or resumes every trigger, as the user's setting says (or the admin policy,
    /// which wins). Pausing drops the runs that came due and wait to start and the ones held for
    /// an unlock; runs already started go on. Events that came while paused are not made up on
    /// resume.
    pub fn set_triggers_paused(&mut self, paused: bool) {
        let was = self.trigger_gate.set_paused(paused);
        if paused && !was {
            self.triggers.drop_waiting();
        }
    }

    /// Whether the triggers are paused by the user's setting.
    pub fn triggers_paused(&self) -> bool {
        self.trigger_gate.is_paused()
    }

    /// Reads the saved triggers again, as a Properties window saved some.
    pub fn triggers_changed(&mut self) {
        self.triggers.reload();
        self.next_runs_minute = None;
    }

    /// When the triggers of `identity` start it next, in local time, as seen from `now`; `None`
    /// when none has a time or the triggers do not run now (policy or pause).
    pub fn next_run(
        &self,
        identity: &ScriptIdentity,
        now: DateTime<Local>,
    ) -> Option<DateTime<Local>> {
        if self.triggers_forbidden.load(Ordering::Relaxed) || self.triggers_paused() {
            return None;
        }
        let loaded = self.settings.as_ref()?.load();
        self.triggers
            .next_run(identity, loaded.triggers(identity).specs(), now)
    }

    /// Gives the Scripts drawer the next run time of every script with a trigger, once per
    /// minute or when a change cleared the last pass.
    fn refresh_next_runs(&mut self, panel: &mut ScriptsPanel) {
        let now = Local::now();
        let minute = now.timestamp().div_euclid(60);
        if self.next_runs_minute == Some(minute) {
            return;
        }
        self.next_runs_minute = Some(minute);
        let next = self
            .settings
            .as_ref()
            .map(|settings| {
                settings
                    .load()
                    .all_triggered()
                    .filter_map(|(identity, _)| {
                        let at = self.next_run(identity, now)?;
                        Some((identity.as_str().to_owned(), SystemTime::from(at)))
                    })
                    .collect()
            })
            .unwrap_or_default();
        panel.set_next_runs(next);
    }

    /// Every trigger the planner works from, for the app's tests.
    #[cfg(test)]
    pub fn planned_triggers(&self) -> std::collections::BTreeSet<triggers::TriggerKey> {
        self.triggers.planned()
    }

    /// What a script's Properties window shows of the triggers: the switches that decide
    /// whether they run and when each last did.
    pub fn schedule_context(&self, identity: Option<&ScriptIdentity>) -> ScheduleContext {
        self.schedule_context_at(identity, Local::now())
    }

    /// [`Self::schedule_context`] as of `now`.
    fn schedule_context_at(
        &self,
        identity: Option<&ScriptIdentity>,
        now: DateTime<Local>,
    ) -> ScheduleContext {
        let last = identity
            .zip(self.settings.as_ref())
            .map(|(identity, settings)| {
                settings
                    .load()
                    .triggers(identity)
                    .specs()
                    .iter()
                    .filter_map(|spec| {
                        let key = triggers::TriggerKey::new(identity.clone(), spec.kind.id());
                        let record = self.triggers.record(&key)?;
                        Some((
                            spec.kind,
                            LastRun {
                                at: record.started_at,
                                outcome: record.outcome.clone(),
                            },
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        ScheduleContext {
            forbidden: self.triggers_forbidden.load(Ordering::Relaxed),
            paused: self.triggers_paused(),
            builtin_runs: self.builtin_runs.load(Ordering::Relaxed),
            last,
            next: identity
                .and_then(|identity| self.next_run(identity, now))
                .map(SystemTime::from),
            ..ScheduleContext::default()
        }
    }

    /// Builds the host, the API over the stores in `data_dir` and the script host over the
    /// library folder `library_root` with the grants file of `config_dir`, gives the button bars
    /// their script hooks and lists the library; returns the task that delivers [`Event`]s, to
    /// start once.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        &mut self,
        data_dir: &Path,
        config_dir: &Path,
        library_root: &Path,
        locked: LockedFields,
        baseline: PolicyBaseline,
        vault: VaultSlot,
        panels: &mut Panels<crate::app::Message>,
    ) -> Task<Message> {
        let builtin = ExeDir::builtin_library();
        let host = Arc::new(
            GuiHost::new(self.events.clone(), vault)
                .with_holds(self.holds.clone())
                .with_unlock(self.unlock.clone())
                .with_export(ScriptExport::new(data_dir, config_dir, STORE_BACKUPS))
                .with_import(transitus_cli::ScriptImport::new(
                    data_dir,
                    config_dir,
                    STORE_BACKUPS,
                    builtin.clone(),
                )),
        );
        let library = ScriptLibrary::new(library_root.to_owned());
        let identities = Self::identities_of(&library, &builtin);
        let grants = ScriptGrants::in_config_dir(config_dir, library_root);
        if let Err(err) = library.ensure() {
            tracing::warn!(error = %err, "the script library folder could not be created");
        }
        let shared: Arc<dyn Host> = host.clone();
        let mut profile_writes = Task::none();
        match Api::open(data_dir, locked, shared) {
            Ok(api) => {
                let api = Arc::new(
                    api.with_baseline(baseline)
                        .with_scrollback_cap(self.scrollback_cap)
                        .with_script_secrets_forbidden(self.script_secrets_forbidden),
                );
                let mut registry = EngineRegistry::builtin();
                let python = GuiPython::installed(self.served.clone());
                registry.register_external(PythonRunner::EXTENSION, Arc::new(python));
                let scripts = Arc::new(
                    ScriptHost::new(api.clone(), registry)
                        .with_module_root(library.root())
                        .with_grants(grants.clone())
                        .with_identities(identities)
                        .with_consents(ScriptConsents::in_config_dir(config_dir)),
                );
                profile_writes =
                    Task::run(profile_changes::stream(api.events().subscribe()), |()| {
                        Message::ProfilesChanged
                    });
                self.api = Some(api);
                if let Some(bars) = panels.host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id()) {
                    bars.set_hooks(Box::new(LibraryHooks {
                        library: library.clone(),
                        builtin: builtin.clone(),
                        scripts: scripts.clone(),
                        events: self.events.clone(),
                        gate: self.builtin_runs.clone(),
                    }));
                }
                self.scripts = Some(scripts);
            }
            Err(err) => {
                tracing::warn!(error = %err, "the automation API could not be opened");
            }
        }
        self.host = Some(host);
        self.library = Some(library);
        self.builtin = builtin;
        self.grants = Some(grants);
        self.settings = Some(ScriptSettings::in_config_dir(config_dir));
        self.data_dir = Some(data_dir.to_owned());
        if let Some(needs) = self.vault_needs() {
            self.triggers.open(
                ScriptSettings::in_config_dir(config_dir),
                &data_dir.join(TRIGGER_STATE_DIR),
            );
            self.triggers
                .set_needs_vault(move |identity| needs.of(identity));
        }
        let listed = panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .map_or_else(Task::none, |panel| self.refresh(panel));
        let events = match self.events_rx.take() {
            Some(rx) => Task::run(receiver_stream(rx), Message::Event),
            None => Task::none(),
        };
        Task::batch([listed, events, profile_writes])
    }

    /// Feeds `event` to the triggers. Dropped while the script engine is not available.
    pub fn trigger_event(&mut self, event: TriggerEvent) {
        self.triggers.event(event, TriggerNow::system());
    }

    /// Feeds the session triggers the connections and disconnections of the open tabs since the
    /// last call. `place_of` gives the folder a saved session is in and its protocol profile; it
    /// is asked only for a session that changed.
    pub fn watch_sessions(
        &mut self,
        sessions: &mut Sessions,
        rdp: &mut RdpSessions,
        windows: &mut WindowModes,
        place_of: impl Fn(SessionId) -> (Option<FolderId>, Option<ProtocolProfileId>),
    ) {
        let links = self.live(sessions, rdp, windows).session_links();
        self.feed_session_links(&links, place_of);
    }

    fn feed_session_links(
        &mut self,
        links: &[triggers::TabLink],
        place_of: impl Fn(SessionId) -> (Option<FolderId>, Option<ProtocolProfileId>),
    ) {
        for change in self.session_watch.observe(links) {
            let reference = |session| {
                let (folder, profile) = place_of(session);
                triggers::SessionRef {
                    session,
                    folder,
                    profile,
                }
            };
            self.trigger_event(match change {
                triggers::SessionChange::Connected(session) => {
                    TriggerEvent::SessionConnected(reference(session))
                }
                triggers::SessionChange::Disconnected(session) => {
                    TriggerEvent::SessionDisconnected(reference(session))
                }
            });
        }
    }

    /// Starts or stops the network watcher as the triggers need it and feeds a settled change to
    /// the triggers. The watcher stays off while the triggers are forbidden or paused.
    fn poll_network(&mut self, now: Instant) {
        let wanted = !self.triggers_forbidden.load(Ordering::Relaxed)
            && !self.triggers_paused()
            && self.triggers.wants_network_changes();
        if self.network.poll(wanted, now) {
            self.trigger_event(TriggerEvent::NetworkChanged);
        }
    }

    /// Replaces the network watcher, for the app's tests.
    #[cfg(test)]
    pub fn use_network_watcher(&mut self, watcher: Box<dyn triggers::NetworkWatcher>) {
        self.network = triggers::NetworkChanges::new(watcher);
    }

    /// Feeds `event` to the triggers as of `now`, for the app's tests that move the clock.
    #[cfg(test)]
    pub fn trigger_event_at(&mut self, event: TriggerEvent, now: TriggerNow) {
        self.triggers.event(event, now);
    }

    /// The runs the triggers made due since the last call.
    fn take_due_triggers(&mut self) -> Vec<DueRun> {
        let due = self.triggers.take_due();
        #[cfg(test)]
        self.seen_triggers.extend(
            due.iter()
                .map(|run| format!("{} {}", run.identity, run.trigger)),
        );
        due
    }

    /// The runs the triggers made due since the last call, as `<script> <trigger>`.
    #[cfg(test)]
    pub fn take_seen_triggers(&mut self) -> Vec<String> {
        std::mem::take(&mut self.seen_triggers)
    }

    /// Queues the runs the triggers made due that the gate admits and starts the ones whose
    /// turn it is. The task delivers the script secrets bound to a run's parameters once they
    /// are read; the run starts then.
    pub fn pump_triggers(&mut self, panels: &mut Panels<crate::app::Message>) -> Task<Message> {
        self.pump_triggers_at(Instant::now(), panels)
    }

    fn pump_triggers_at(
        &mut self,
        now: Instant,
        panels: &mut Panels<crate::app::Message>,
    ) -> Task<Message> {
        self.poll_network(now);
        if self.exit.is_some() {
            return self.pump_exit(panels);
        }
        for due in self.take_due_triggers() {
            match self.admit_trigger(&due) {
                Admission::Start => self.triggers.enqueue(due, now),
                Admission::Skip(reason) => {
                    self.settle_trigger(due, &TriggerLaunch::Skipped(reason))
                }
            }
        }
        let Some(panel) = panels.host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()) else {
            return Task::none();
        };
        self.refresh_next_runs(panel);
        let mut tasks = Vec::new();
        while let Some(due) = self
            .triggers
            .next_to_start(now, self.trigger_runs.in_flight())
        {
            // Asked again: the policy, a pause or a run by hand may have come while it waited.
            if let Admission::Skip(reason) = self.admit_trigger(&due) {
                self.settle_trigger(due, &TriggerLaunch::Skipped(reason));
                continue;
            }
            let (launch, task) = self.launch_triggered(due, panel);
            if matches!(launch, TriggerLaunch::Started(_) | TriggerLaunch::Binding) {
                self.triggers.started_one(now);
            }
            tasks.push(task);
        }
        Task::batch(tasks)
    }

    /// Starts the runs of the exit trigger: they begin at once, bound to no tab and unattended
    /// like any triggered run, so a question or a locked vault fails the run instead of holding
    /// the app. Returns whether the app has to wait for them; call [`Self::exit_progress`] after
    /// every pump until it says the wait is over.
    pub fn begin_exit(&mut self, now: Instant, at: TriggerNow) -> bool {
        let usable = self.exit.is_none()
            && self.triggers.is_open()
            && !self.triggers_forbidden.load(Ordering::Relaxed)
            && !self.triggers_paused();
        if !usable {
            return false;
        }
        self.triggers.event(TriggerEvent::AppExiting, at);
        for due in self.take_due_triggers() {
            match self.admit_trigger(&due) {
                Admission::Start => self.triggers.enqueue(due, now),
                Admission::Skip(reason) => {
                    self.settle_trigger(due, &TriggerLaunch::Skipped(reason))
                }
            }
        }
        if self.exit_outstanding() == 0 {
            return false;
        }
        self.exit = Some(ExitWait::begin(now, EXIT_LIMIT));
        true
    }

    /// Whether the app is waiting for the exit runs.
    pub fn is_exiting(&self) -> bool {
        self.exit.is_some()
    }

    /// The user chose to close without waiting for the exit runs.
    pub fn skip_exit(&mut self) {
        if let Some(wait) = &mut self.exit {
            wait.skip();
        }
    }

    /// How the wait for the exit runs stands at `now`; `None` while it goes on or when there is
    /// none. When it is over the runs still going are cancelled and the wait is forgotten, so
    /// the caller closes the app.
    pub fn exit_progress(
        &mut self,
        now: Instant,
        panels: &mut Panels<crate::app::Message>,
    ) -> Option<ExitProgress> {
        let progress = self.exit.as_ref()?.progress(now, self.exit_outstanding());
        if !progress.is_over() {
            return None;
        }
        self.exit = None;
        self.triggers.drop_waiting();
        if let Some(panel) = panels.host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()) {
            for run in self.trigger_runs.started_of(&TriggerKind::AppExit.id()) {
                panel.update(panel::Message::Cancel(run));
            }
        }
        Some(progress)
    }

    /// The exit runs that wait to start or have not ended.
    fn exit_outstanding(&self) -> usize {
        self.triggers.waiting_exit() + self.trigger_runs.in_flight_of(&TriggerKind::AppExit.id())
    }

    /// Starts the waiting exit runs. Whatever else came due while the app closes is dropped.
    fn pump_exit(&mut self, panels: &mut Panels<crate::app::Message>) -> Task<Message> {
        drop(self.take_due_triggers());
        let Some(panel) = panels.host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id()) else {
            return Task::none();
        };
        let exit = TriggerKind::AppExit.id();
        let mut tasks = Vec::new();
        while let Some(due) = self
            .triggers
            .next_exit_to_start(self.trigger_runs.in_flight_of(&exit))
        {
            if let Admission::Skip(reason) = self.admit_trigger(&due) {
                self.settle_trigger(due, &TriggerLaunch::Skipped(reason));
                continue;
            }
            tasks.push(self.launch_triggered(due, panel).1);
        }
        Task::batch(tasks)
    }

    /// What the gate says about `due` now.
    fn admit_trigger(&self, due: &DueRun) -> Admission {
        let scripts = LiveScripts {
            library: self.library.as_ref(),
            builtin: &self.builtin,
            scripts: self.scripts.as_deref(),
            running: &self.running_scripts,
            trigger_runs: &self.trigger_runs,
        };
        self.trigger_gate.admit(due, &scripts)
    }

    /// Settles the parameters of the due run `due` without asking anyone and starts it
    /// unattended, bound to no tab, in the history of `panel`; or says why it does not start.
    /// Never opens a form, a question or the unlock dialog.
    fn launch_triggered(
        &mut self,
        due: DueRun,
        panel: &mut ScriptsPanel,
    ) -> (TriggerLaunch, Task<Message>) {
        let (launch, task) = self.try_launch_triggered(&due, panel);
        self.settle_trigger(due, &launch);
        (launch, task)
    }

    fn try_launch_triggered(
        &mut self,
        due: &DueRun,
        panel: &mut ScriptsPanel,
    ) -> (TriggerLaunch, Task<Message>) {
        let name = due.identity.as_str();
        let (Some(library), Some(scripts), Some(binder), Some(needs)) = (
            &self.library,
            &self.scripts,
            self.binder(),
            self.vault_needs(),
        ) else {
            return (
                TriggerLaunch::Skipped(SkipReason::EngineUnavailable),
                Task::none(),
            );
        };
        let Ok(path) = self.builtin.resolve_in(library, name) else {
            return (
                TriggerLaunch::Skipped(SkipReason::ScriptMissing),
                Task::none(),
            );
        };
        // Read again now: the script or its bindings may have changed since it came due.
        let verdict =
            TriggerLaunch::vault_verdict(due.cause, needs.of(&due.identity), self.vault_unlocked());
        if let Some(verdict) = verdict {
            return (verdict, Task::none());
        }
        let declared = match self.declared(scripts.registry(), &path, &due.scope) {
            Ok(declared) => declared,
            Err(reason) => {
                return (
                    TriggerLaunch::Refused(strings::scripts_not_started(name, &reason)),
                    Task::none(),
                );
            }
        };
        let run = RunKey::generate();
        let requests = declared.vault_requests(&BTreeMap::new());
        if let (false, Some(host)) = (requests.is_empty(), self.host.clone()) {
            // The vault fields, then the bound secrets, are read off the UI thread.
            let (name, key) = (name.to_owned(), run.clone());
            let read = async move {
                let origin = CallOrigin::new(name.as_str(), false);
                let declared = declared.read_vault(requests, &host, &origin).await?;
                let args = declared.decide_unattended(&BTreeMap::new())?;
                match declared.bind_unattended(&name, key, args.clone(), &binder) {
                    Some(bound) => bound.await,
                    None => Ok(args),
                }
            };
            self.trigger_runs.reading(due.key());
            let due = due.clone();
            let task = Task::future(read).map(move |result| {
                Message::TriggerBound(Box::new(BoundTrigger {
                    due: due.clone(),
                    run: run.clone(),
                    result,
                }))
            });
            return (TriggerLaunch::Binding, task);
        }
        let settled = declared
            .decide_unattended(&BTreeMap::new())
            .map(|args| (declared, args));
        let args = match settled {
            Ok((declared, args)) => {
                match declared.bind_unattended(name, run.clone(), args.clone(), &binder) {
                    Some(read) => {
                        self.trigger_runs.reading(due.key());
                        let due = due.clone();
                        let task = Task::future(read).map(move |result| {
                            Message::TriggerBound(Box::new(BoundTrigger {
                                due: due.clone(),
                                run: run.clone(),
                                result,
                            }))
                        });
                        return (TriggerLaunch::Binding, task);
                    }
                    None => args,
                }
            }
            Err(reason) => {
                return (
                    TriggerLaunch::Refused(strings::scripts_not_started(name, &reason)),
                    Task::none(),
                );
            }
        };
        let origin = RunOrigin {
            run,
            ..RunOrigin::unattended()
        };
        let launch = self.start_triggered(due, args, origin, panel);
        (launch, Task::none())
    }

    /// The bound secrets of a triggered run were read: it starts now, as the key they were
    /// kept under.
    fn trigger_bound(&mut self, bound: BoundTrigger, panel: &mut ScriptsPanel) -> TriggerLaunch {
        let BoundTrigger { due, run, result } = bound;
        self.trigger_runs.read(&due.key());
        let launch = match result {
            Ok(args) => {
                let origin = RunOrigin {
                    run,
                    ..RunOrigin::unattended()
                };
                self.start_triggered(&due, args, origin, panel)
            }
            Err(reason) => {
                self.forget(&run);
                // The vault locked while the secrets were read: the run waits for the unlock.
                TriggerLaunch::vault_verdict(due.cause, true, self.vault_unlocked()).unwrap_or_else(
                    || {
                        TriggerLaunch::Refused(strings::scripts_not_started(
                            due.identity.as_str(),
                            &reason,
                        ))
                    },
                )
            }
        };
        self.settle_trigger(due, &launch);
        launch
    }

    /// Starts the triggered run `due` with `args` as `origin`, which is unattended.
    fn start_triggered(
        &mut self,
        due: &DueRun,
        args: BTreeMap<String, String>,
        origin: RunOrigin,
        panel: &mut ScriptsPanel,
    ) -> TriggerLaunch {
        let name = due.identity.as_str();
        let run = origin.run.clone();
        match self.try_spawn(name, args, origin) {
            Ok((id, cancel)) => {
                panel.started(id, name.to_owned(), cancel);
                panel.set_trigger(id, due.trigger.clone());
                // Nobody asked for this run, so its result window never opens by itself.
                self.opens_result.insert(id, ResultWindow::Never);
                self.triggers.record_start(&due.key());
                self.trigger_runs.started(id, due.key());
                tracing::info!(
                    script = %due.identity,
                    trigger = %due.trigger,
                    run = id.0,
                    "a trigger started a script run"
                );
                TriggerLaunch::Started(id)
            }
            Err(notice) => {
                self.forget(&run);
                TriggerLaunch::Refused(notice)
            }
        }
    }

    /// What follows from what became of `due`: a skip is noted, a run that needs the vault
    /// waits for the next unlock, and a refusal is logged.
    fn settle_trigger(&mut self, due: DueRun, launch: &TriggerLaunch) {
        self.next_runs_minute = None;
        match launch {
            TriggerLaunch::Started(_) | TriggerLaunch::Binding => {}
            // The reason may quote a default value, so it stays out of the log.
            TriggerLaunch::Refused(reason) => {
                tracing::warn!(
                    script = %due.identity,
                    trigger = %due.trigger,
                    "a trigger did not start a script run"
                );
                self.refused_triggers.push(TriggeredFailure {
                    run: None,
                    identity: due.identity.clone(),
                    trigger: due.trigger.clone(),
                    reason: TriggerOutcome::bounded(reason),
                });
            }
            TriggerLaunch::Skipped(reason) if reason.is_recorded() => {
                tracing::info!(
                    script = %due.identity,
                    trigger = %due.trigger,
                    reason = reason.id(),
                    "a trigger skipped a script run"
                );
                self.triggers.record_skip(&due.key(), *reason);
            }
            // These come and go (a daily time still running retries every tick), so they are
            // not worth more than a debug line.
            TriggerLaunch::Skipped(reason) => {
                tracing::debug!(
                    script = %due.identity,
                    trigger = %due.trigger,
                    reason = reason.id(),
                    "a trigger skipped a script run"
                );
                if reason.retries() {
                    self.triggers.retry_later(&due.key());
                }
            }
            TriggerLaunch::NeedsVault => self.triggers.hold(due),
        }
    }

    /// The launches the triggers made that were refused since the last call.
    pub fn take_refused_triggers(&mut self) -> Vec<TriggeredFailure> {
        std::mem::take(&mut self.refused_triggers)
    }

    /// Whether the vault is unlocked now.
    fn vault_unlocked(&self) -> bool {
        self.host.as_ref().is_some_and(|host| host.vault_unlocked())
    }

    /// Which scripts read the vault; `None` before [`Self::open`] or without a script host.
    fn vault_needs(&self) -> Option<VaultNeeds> {
        Some(VaultNeeds::new(
            self.library.clone()?,
            self.builtin.clone(),
            self.scripts.clone()?,
            self.grants.clone(),
            self.user_choices(),
        ))
    }

    /// The GUI's automation host; `None` before [`Automation::open`].
    #[allow(dead_code, reason = "kept for the out-of-process runners")]
    pub fn host(&self) -> Option<Arc<dyn Host>> {
        self.host.clone().map(|host| host as Arc<dyn Host>)
    }

    /// Publishes the store changes the session tree applied (its own edits, editor saves and
    /// other processes' writes) on the API's event stream. A change the API itself made is
    /// recognised and not announced twice.
    pub fn publish_store_change(&self, events: Vec<transitus_script::api::Event>) {
        let (Some(api), Some(data_dir)) = (&self.api, &self.data_dir) else {
            return;
        };
        for event in events {
            api.events().publish_observed(data_dir, event);
        }
    }

    /// The app-wide authenticator of the local API, once the server started at least once;
    /// the Python runner and the CLI issue scoped tokens from it.
    #[allow(
        dead_code,
        reason = "the CLI and the Python runner issue scoped tokens from it"
    )]
    pub fn authenticator(&self) -> Option<Arc<transitus_script::rpc::Authenticator>> {
        self.local_api.authenticator()
    }

    #[cfg(test)]
    pub fn local_api_running(&self) -> bool {
        self.local_api.is_running()
    }

    /// Starts or stops the local API server for the settings and the policy; returns a notice
    /// when it could not start. Must run inside the Tokio runtime.
    pub fn sync_local_api(
        &mut self,
        settings: &EffectiveSettings,
        locked: &LockedFields,
    ) -> Option<String> {
        let notice = self.local_api.sync(self.api.as_ref(), settings, locked);
        self.served.set(self.local_api.served());
        notice
    }

    /// Stops the local API server and waits for its endpoint to be released (app exit).
    pub fn stop_local_api(&mut self) {
        self.local_api.stop_blocking();
        self.served.set(None);
    }

    /// Whether the built-in scripts are listed.
    pub fn builtin_enabled(&self) -> bool {
        self.builtin_enabled
    }

    /// Lists the built-in scripts in the panel and its bar (`true`) or hides them (`false`),
    /// and lets the panel show the switch's state. A change relists at once; nothing is listed
    /// before [`Self::open`], which lists with the state set here.
    pub fn set_builtin_enabled(
        &mut self,
        enabled: bool,
        panel: &mut ScriptsPanel,
    ) -> Task<Message> {
        panel.set_builtin_enabled(enabled);
        if std::mem::replace(&mut self.builtin_enabled, enabled) == enabled
            || self.scripts.is_none()
            || self.library.is_none()
        {
            return Task::none();
        }
        self.refresh(panel)
    }

    /// Allows (`true`) or refuses (`false`) the runs of built-in scripts that button bar hooks
    /// ask for, from the next press on.
    pub fn set_builtin_runs_allowed(&self, allowed: bool) {
        self.builtin_runs.store(allowed, Ordering::Relaxed);
    }

    /// Whether button bar hooks may run built-in scripts.
    pub fn builtin_runs_allowed(&self) -> bool {
        self.builtin_runs.load(Ordering::Relaxed)
    }

    /// The gate for hooks: built-in names pass only while runs are allowed.
    fn builtin_run_gate(&self) -> BuiltinRunGate {
        BuiltinRunGate::new(self.builtin_runs_allowed())
    }

    /// Sets whether the result window of a run that ends opens by itself.
    pub fn set_result_window(&mut self, setting: ResultWindowSetting) {
        self.result_window = setting;
    }

    #[cfg(test)]
    pub fn set_local_api(&mut self, local_api: LocalApi) {
        self.local_api = local_api;
        self.served.set(self.local_api.served());
    }

    pub fn update(
        &mut self,
        message: Message,
        sessions: &mut Sessions,
        rdp: &mut RdpSessions,
        windows: &mut WindowModes,
        panels: &mut Panels<crate::app::Message>,
    ) -> Outcome {
        // A button pressed with no session tab beside it runs as a press of the panel does:
        // bound to the tab active now.
        let launch_tab = match &message {
            Message::Event(Event::Hook(_, _, _, tab)) => tab
                .map(|tab| api::TabId(tab.0))
                .or_else(|| invoking_tab(windows)),
            Message::Panel(panel::Message::Run(_) | panel::Message::RunAsk(_)) => {
                invoking_tab(windows)
            }
            _ => None,
        };
        let launch_scope = tab_scope(windows, panels, launch_tab);
        let panel = panels.host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id());
        match message {
            Message::Event(Event::Host(HostCall::Connect(session, reply))) => {
                let mut live = self.live(sessions, rdp, windows);
                let before = live.tabs().into_iter().map(|tab| tab.id.0).collect();
                return Outcome {
                    connect: Some(PendingConnect {
                        session,
                        before,
                        reply,
                    }),
                    ..Outcome::of(Task::none())
                };
            }
            Message::Event(Event::Host(HostCall::InvokeButton(
                tab,
                bar,
                index,
                answers,
                vault,
                reply,
            ))) => {
                let tab = self
                    .live(sessions, rdp, windows)
                    .open_tab(tab)
                    .ok_or_else(|| ApiError::not_found(format!("no tab {}", tab.0)));
                let invoked = tab.and_then(|tab| {
                    let bars = panels
                        .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
                        .ok_or_else(|| {
                            ApiError::new(ErrorKind::Unavailable, "button bars are not available")
                        })?;
                    bars.invoke(
                        tab,
                        bar,
                        index,
                        Some(&answers),
                        &vault,
                        &SendTabs::new(windows, sessions),
                    )
                    .map_err(ApiError::from)
                });
                return match invoked {
                    Ok(task) => {
                        reply.send(Ok(()));
                        Outcome::of(task.map(Message::Bars))
                    }
                    Err(err) => {
                        reply.send(Err(err));
                        Outcome::of(Task::none())
                    }
                };
            }
            Message::Event(Event::Host(HostCall::Ui(call))) => {
                let UiCall {
                    id,
                    origin,
                    prompt,
                    reply,
                } = *call;
                // A request's tab picks the window; one that is not open leaves it to the
                // window used last.
                let owner = prompt
                    .tab()
                    .and_then(|tab| self.live(sessions, rdp, windows).open_tab(tab))
                    .map_or(DialogOwner::Recent, DialogOwner::Tab);
                let outcome = self.prompts.push(id, origin, owner, prompt, reply);
                return Outcome::of(self.prompt_task(outcome, windows));
            }
            Message::Event(Event::Host(HostCall::UiWithdrawn(id))) => {
                let outcome = self.prompts.withdraw(id);
                return Outcome::of(self.prompt_task(outcome, windows));
            }
            Message::Prompt(message) => {
                let outcome = self.prompts.update(message);
                return Outcome::of(self.prompt_task(outcome, windows));
            }
            Message::Event(Event::Host(HostCall::Hold(key, tabs, reply))) => {
                let script = self.run_keys.get(&key).copied().and_then(|id| {
                    let run = panel.as_deref()?.run(id)?;
                    Some((id, run.name.clone()))
                });
                if let Some((id, script)) = script {
                    for tab in tabs.into_iter().filter(|tab| {
                        holds::can_hold(windows, sessions, *tab)
                            && self.holds.holder(*tab).is_none_or(|hold| hold.run == id)
                    }) {
                        let hold = Hold {
                            run: id,
                            key: key.clone(),
                            script: script.clone(),
                        };
                        self.holds.hold(tab, hold);
                    }
                }
                reply.send(Ok(()));
                return Outcome::of(Task::none());
            }
            Message::Event(Event::Host(call)) => {
                call.answer(&mut self.live(sessions, rdp, windows))
            }
            Message::Bars(message) => {
                if let Some(bars) = panels.host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id()) {
                    return Outcome::of(
                        bars.update(message, &SendTabs::new(windows, sessions))
                            .map(Message::Bars),
                    );
                }
            }
            Message::Event(Event::Hook(name, args, ask, _)) => {
                if let Some(panel) = panel {
                    let asking = if ask {
                        Asking::Prefilled
                    } else {
                        Asking::Never
                    };
                    let launch = Launch::new(name, asking, launch_tab)
                        .with_values(args.to_map())
                        .with_scope(launch_scope);
                    // A hook queued before the setting turned off is stopped here.
                    let launched = match self.builtin_run_gate().check(&launch.name) {
                        Ok(()) => self.launch(launch, windows, sessions, panel),
                        Err(off) => {
                            Err(strings::scripts_not_started(&launch.name, &off.to_string()))
                        }
                    };
                    let task = match launched {
                        Ok(launched) => launched.task,
                        Err(notice) => {
                            // The press happened in the bar, so that is where it is answered.
                            if let Some(bars) =
                                panels.host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
                            {
                                bars.set_notice(notice);
                            }
                            Task::none()
                        }
                    };
                    return Outcome::of(task);
                }
            }
            Message::Event(Event::Run(id, event)) => {
                let finished = matches!(event, RunEvent::Finished { .. });
                let mut ended = EndedRun::of(&event);
                if let Some(panel) = panel {
                    // What the run reported last is kept before it is marked finished.
                    if finished {
                        self.run_updates(panel);
                    }
                    panel.on_run_event(id, event);
                    if finished && let Some(record) = panel.run(id) {
                        ended = EndedRun::of_record(record);
                    }
                }
                if finished {
                    let trigger = self.run_ended(id);
                    let triggered_failure =
                        trigger.and_then(|key| self.triggered_run_ended(id, key, ended));
                    // Decided now, so a changed setting applies to the next end.
                    let opens = self.opens_result.remove(&id).is_some_and(|window| {
                        self.result_window.opens(window == ResultWindow::Auto)
                    });
                    return Outcome {
                        open_run: opens.then_some(id),
                        triggered_failure,
                        ..Outcome::of(Task::none())
                    };
                }
            }
            Message::Event(Event::RunUpdates) => {
                if let Some(panel) = panel {
                    self.run_updates(panel);
                }
            }
            // The app owns the settings and the tabs: it reloads and reapplies them.
            Message::Event(Event::ImportApplied { .. }) => {}
            Message::Panel(panel::Message::Run(name)) => {
                return self.pressed(
                    name,
                    Asking::ByScript,
                    launch_scope,
                    windows,
                    sessions,
                    panel,
                );
            }
            Message::Panel(panel::Message::RunAsk(name)) => {
                return self.pressed(name, Asking::Always, launch_scope, windows, sessions, panel);
            }
            Message::Parameters(answered) => {
                let attempted = self.parameters_answered(answered, windows, sessions, panel);
                return Outcome::of(Task::none()).attempted(attempted);
            }
            Message::Panel(panel::Message::Refresh) => {
                if let Some(panel) = panel {
                    return Outcome::of(self.refresh(panel));
                }
            }
            Message::Panel(panel::Message::CopyBuiltin(name)) => {
                if let Some(panel) = panel {
                    // The copy is listed in the library at once.
                    let copied = self.copy_builtin(&name, panel);
                    return Outcome::of(if copied {
                        self.refresh(panel)
                    } else {
                        Task::none()
                    });
                }
            }
            Message::Panel(panel::Message::Dropped(path)) => {
                if panel.is_some() {
                    let first = self.dropped.is_empty();
                    self.dropped.push(path);
                    if first {
                        return Outcome::of(Task::future(async {
                            tokio::time::sleep(drops::SETTLE).await;
                            Message::ImportDrops
                        }));
                    }
                }
            }
            Message::ImportDrops => {
                let import = self.take_drops();
                if let Some(panel) = panel {
                    return Outcome::of(match import {
                        Some(import) => Task::future(async move {
                            tokio::task::spawn_blocking(move || import.run()).await.ok()
                        })
                        .then(|report| {
                            report.map_or_else(Task::none, |report| {
                                Task::done(Message::Panel(panel::Message::Imported(report)))
                            })
                        }),
                        None => {
                            panel.set_notice(strings::SCRIPTS_UNAVAILABLE.to_owned());
                            Task::none()
                        }
                    });
                }
            }
            Message::Panel(panel::Message::Imported(report)) => {
                if let Some(panel) = panel {
                    panel.update(panel::Message::Imported(report));
                    // The copies are listed at once.
                    return Outcome::of(self.refresh(panel));
                }
            }
            // The app opens these windows (`App::open_script_properties`, `App::open_script_run`).
            Message::Panel(
                panel::Message::Properties(_)
                | panel::Message::OpenRun(_)
                | panel::Message::EditSeveral,
            ) => {}
            Message::Panel(message) => {
                if let Some(panel) = panel {
                    panel.update(message);
                }
            }
            // The app owns the tabs: it reapplies their profiles before this update.
            Message::ProfilesChanged => {}
            Message::TriggerBound(bound) => match panel {
                Some(panel) => {
                    let _ = self.trigger_bound(*bound, panel);
                }
                None => self.forget(&bound.run),
            },
            Message::VaultRead(read) => {
                if let Some(panel) = panel {
                    let (task, attempted) = self.vault_read(*read, windows, sessions, panel);
                    return Outcome::of(task).attempted(attempted);
                }
            }
        }
        Outcome::of(Task::none())
    }

    /// A Run or Run... press of the panel, bound to the tab active now.
    fn pressed(
        &mut self,
        name: String,
        asking: Asking,
        scope: RunScope,
        windows: &WindowModes,
        sessions: &Sessions,
        panel: Option<&mut ScriptsPanel>,
    ) -> Outcome {
        let Some(panel) = panel else {
            return Outcome::of(Task::none());
        };
        let launch = Launch::new(name, asking, invoking_tab(windows))
            .with_scope(scope)
            .in_panel();
        match self.launch(launch, windows, sessions, panel) {
            Ok(launched) => Outcome::of(launched.task).attempted(launched.attempted),
            // A refusal is an attempt too: the notice stays on the panel.
            Err(notice) => {
                panel.set_notice(notice);
                Outcome::of(Task::none()).attempted(true)
            }
        }
    }

    /// Whether a script's dialog is open.
    pub fn has_prompt(&self) -> bool {
        self.prompts.has_prompt()
    }

    /// Who the script dialog on screen is for.
    pub fn dialog_owner(&self) -> Option<DialogOwner> {
        self.prompts.dialog_owner()
    }

    /// Draws the script dialog on screen over `base`; the caller picks the window
    /// ([`Self::dialog_owner`]).
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: iced::Element<'a, M>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> iced::Element<'a, M> {
        self.prompts
            .overlay(base, move |message| wrap(Message::Prompt(message)))
    }

    /// What a new dialog on screen needs: focus on its first control, and a request for the
    /// user's attention when its window is not the one in use.
    fn prompt_task(&self, outcome: prompt::Outcome, windows: &WindowModes) -> Task<Message> {
        let (prompt::Outcome::Focus, Some(owner)) = (outcome, self.prompts.dialog_owner()) else {
            return Task::none();
        };
        let window = windows.window_for(owner);
        let focus = iced::widget::operation::focus(prompt::FOCUS_ID);
        if windows.registry().focused() == Some(window) {
            return focus;
        }
        Task::batch([
            focus,
            iced::window::request_user_attention(
                window,
                Some(iced::window::UserAttention::Informational),
            ),
        ])
    }

    /// Answers a `sessions.connect` after the app opened (or tried to open) the session.
    pub fn connected(
        &self,
        pending: PendingConnect,
        sessions: &mut Sessions,
        rdp: &mut RdpSessions,
        windows: &mut WindowModes,
    ) {
        let opened = self
            .live(sessions, rdp, windows)
            .tabs()
            .into_iter()
            .find(|tab| {
                !pending.before.contains(&tab.id.0) && tab.session == Some(pending.session)
            });
        pending.reply.send(opened.ok_or_else(|| {
            ApiError::new(
                ErrorKind::Unavailable,
                "the session did not open a tab; it may be waiting for input",
            )
        }));
    }

    fn live<'a>(
        &'a self,
        sessions: &'a mut Sessions,
        rdp: &'a mut RdpSessions,
        windows: &'a mut WindowModes,
    ) -> Live<'a> {
        Live {
            sessions,
            rdp,
            windows,
            data_dir: self.data_dir.as_deref(),
            holds: self.holds.clone(),
        }
    }

    /// How the host names the script file it runs, from the library and built-in folders.
    fn identities_of(library: &ScriptLibrary, builtin: &BuiltinLibrary) -> ScriptIdentities {
        let identities = ScriptIdentities::new(library.root());
        match builtin.root() {
            Some(root) => identities.with_builtin_root(root),
            None => identities,
        }
    }

    /// The user's per-script choices, once the settings folder is known; `None` before
    /// [`Self::open`].
    fn user_choices(&self) -> Option<UserChoices> {
        Some(UserChoices::new(
            self.settings.clone()?,
            Self::identities_of(self.library.as_ref()?, &self.builtin),
        ))
    }

    /// The parameters the script file at `path` declares with the user's choices for it
    /// applied, read now: the one place every run decides its values from. A settings file that
    /// cannot be used is logged and the script runs as declared.
    fn declared(
        &self,
        registry: &EngineRegistry,
        path: &Path,
        scope: &RunScope,
    ) -> Result<Declared, String> {
        let declared = Declared::read(registry, path)?;
        let Some(choices) = self.user_choices() else {
            return Ok(declared);
        };
        let loaded = choices.load();
        if let Some(problem) = loaded.problem() {
            tracing::warn!(problem, "the script settings file is ignored");
        }
        let identity = loaded.identify(path);
        let entry = identity
            .as_ref()
            .map(|identity| loaded.entry_for(identity))
            .unwrap_or_default();
        let declared = declared
            .with_settings(&entry, scope)
            .with_identity(identity);
        for stale in declared.stale() {
            tracing::warn!(
                parameter = %stale.name,
                reason = %stale.reason,
                "a saved parameter choice is ignored"
            );
        }
        Ok(declared)
    }

    /// The vault as the Properties windows read it, under the admin policy as it changes; `None`
    /// before [`Self::open`].
    pub fn secret_vault(&self) -> Option<Arc<dyn SecretVault>> {
        let host = self.host.clone()?;
        Some(Arc::new(HostVault::new(host, self.secrets_policy.clone())))
    }

    /// Where a Properties window saves the user's choices for a script; `None` before
    /// [`Self::open`].
    pub fn settings_store(&self) -> Option<Arc<dyn SettingsStore>> {
        let settings = self.settings.clone()?;
        Some(Arc::new(settings))
    }

    /// Where the window that edits several scripts writes; `None` before [`Self::open`].
    pub fn bulk_store(&self) -> Option<Arc<dyn BulkStore>> {
        let settings = self.settings.clone()?;
        Some(Arc::new(settings))
    }

    /// Where the editor of a session or protocol profile saves scoped parameter defaults; `None`
    /// before [`Self::open`].
    pub fn scope_store(&self) -> Option<Arc<dyn ScopeStore>> {
        let settings = self.settings.clone()?;
        Some(Arc::new(settings))
    }

    /// What reads the script secrets bound to a run's parameters; `None` before
    /// [`Self::open`].
    fn binder(&self) -> Option<Binder> {
        let host: Arc<dyn Host> = self.host.clone()?;
        Some(Binder::new(
            host,
            self.api.as_ref()?.secrets().clone(),
            self.script_secrets_forbidden,
        ))
    }

    /// The identities the host derives for the scripts it runs, to name a script file on a
    /// script secret's allowed list; `None` before [`Self::open`].
    pub fn script_identities(&self) -> Option<ScriptIdentities> {
        Some(Self::identities_of(self.library.as_ref()?, &self.builtin))
    }

    /// The names of the scripts a button bar can run, as its script hooks name them: the
    /// library's, then the built-in ones (`builtin:<path>`); `None` while the library or the
    /// script host is missing or the library cannot be listed, so a caller can tell that from a
    /// library with no scripts (`Some` of an empty list).
    pub fn script_names(&self) -> Option<Arc<[String]>> {
        let (Some(library), Some(scripts)) = (&self.library, &self.scripts) else {
            return None;
        };
        match library.list(scripts.registry()) {
            Ok(list) => Some(
                list.into_iter()
                    .chain(self.list_builtin(scripts.registry()))
                    .map(|script| script.name)
                    .collect(),
            ),
            Err(err) => {
                tracing::warn!(error = %err, "the script library could not be listed");
                None
            }
        }
    }

    /// The names of the built-in scripts that [`Self::script_names`] leaves out while they are
    /// turned off. A hook that names one still runs, so a bar is checked against these too.
    pub fn hidden_script_names(&self) -> Arc<[String]> {
        let Some(scripts) = &self.scripts else {
            return Arc::default();
        };
        if self.builtin_enabled {
            return Arc::default();
        }
        self.read_builtin(scripts.registry())
            .into_iter()
            .map(|script| script.name)
            .collect()
    }

    /// The parameters the scripts `names` (from [`Self::script_names`]) declare; a file is read
    /// again only when its modification time changed. Empty while the library or the script
    /// host is missing.
    pub fn script_params(&mut self, names: &[String]) -> Arc<ScriptParams> {
        let (Some(library), Some(scripts)) = (&self.library, &self.scripts) else {
            return Arc::default();
        };
        let files = names.iter().filter_map(|name| {
            let path = self.builtin.resolve_in(library, name).ok()?;
            Some((name.clone(), path))
        });
        Arc::new(self.script_params.scan(scripts.registry(), files))
    }

    /// What the scripts `names` need of their tab; the disk is looked at only after the library
    /// was listed again, and a file is read again only when it or the grants file changed. Empty while the library or the script host is missing.
    pub fn script_tab_needs(&mut self, names: &[String]) -> Arc<TabNeeds> {
        let (Some(library), Some(scripts)) = (&self.library, &self.scripts) else {
            return Arc::default();
        };
        let builtin = &self.builtin;
        Arc::new(self.tab_needs.scan(
            scripts.registry(),
            self.grants.as_ref(),
            self.library_generation,
            names,
            |name| builtin.resolve_in(library, name).ok(),
        ))
    }

    /// Whether the library was listed again since the last call, which is when what is offered
    /// of it needs to be given again.
    pub fn take_library_changed(&mut self) -> bool {
        std::mem::replace(&mut self.offers_generation, self.library_generation)
            != self.library_generation
    }

    /// The built-in scripts, none while they are turned off; a folder that cannot be read counts
    /// as empty.
    fn list_builtin(&self, registry: &EngineRegistry) -> Vec<LibraryScript> {
        if !self.builtin_enabled {
            return Vec::new();
        }
        self.read_builtin(registry)
    }

    /// Every built-in script, whether or not they are listed.
    fn read_builtin(&self, registry: &EngineRegistry) -> Vec<LibraryScript> {
        self.builtin.list(registry).unwrap_or_else(|err| {
            tracing::warn!(error = %err, "the built-in scripts could not be listed");
            Vec::new()
        })
    }

    /// Copies built-in script `name` into the library and says where it went, or why not, in
    /// the panel's notice; whether it was copied.
    fn copy_builtin(&self, name: &str, panel: &mut ScriptsPanel) -> bool {
        let Some(library) = &self.library else {
            panel.set_notice(strings::SCRIPTS_UNAVAILABLE.to_owned());
            return false;
        };
        match self.builtin.copy_into(name, library) {
            Ok(destination) => {
                panel.set_notice(strings::scripts_builtin_copied(&destination));
                true
            }
            Err(err) => {
                panel.set_notice(strings::scripts_builtin_copy_failed(name, &err));
                false
            }
        }
    }

    /// The files dropped so far as one copy job, or nothing when scripting is not available.
    fn take_drops(&mut self) -> Option<ScriptImport> {
        let paths = std::mem::take(&mut self.dropped);
        Some(ScriptImport::new(
            self.library.clone()?,
            self.scripts.clone()?,
            paths,
        ))
    }

    /// Lists the library into the panel at once; the returned task reads the manifests off the
    /// UI thread and delivers them to the panel.
    fn refresh(&mut self, panel: &mut ScriptsPanel) -> Task<Message> {
        self.library_generation += 1;
        let (Some(library), Some(scripts)) = (&self.library, &self.scripts) else {
            panel.set_notice(strings::SCRIPTS_UNAVAILABLE.to_owned());
            return Task::none();
        };
        match library.list(scripts.registry()) {
            Ok(list) => {
                let _ = panel.set_builtin(self.list_builtin(scripts.registry()));
                let read = panel
                    .set_library(library.root(), list)
                    .with_grants(self.grants.clone())
                    .with_choices(self.user_choices());
                if read.is_empty() {
                    return Task::none();
                }
                Task::future(
                    async move { tokio::task::spawn_blocking(move || read.load()).await.ok() },
                )
                .then(|loaded| {
                    loaded.map_or_else(Task::none, |message| Task::done(Message::Panel(message)))
                })
            }
            Err(err) => {
                panel.set_notice(strings::scripts_list_error(&err));
                Task::none()
            }
        }
    }

    /// Settles the parameters of the script of `launch`: it starts now, or a form asks for its
    /// values first (the returned task delivers the answer), or the error says why it does not.
    fn launch(
        &mut self,
        launch: Launch,
        windows: &WindowModes,
        sessions: &Sessions,
        panel: &mut ScriptsPanel,
    ) -> Result<Launched, String> {
        if let Some(holder) = launch.tab.and_then(|tab| self.holds.holder(tab)) {
            return Err(strings::scripts_tab_busy(&holder.script));
        }
        let (Some(library), Some(scripts), Some(host)) = (&self.library, &self.scripts, &self.host)
        else {
            return Err(strings::SCRIPTS_UNAVAILABLE.to_owned());
        };
        let declared = self
            .builtin
            .resolve_in(library, &launch.name)
            .map_err(|err| err.message)
            .and_then(|path| self.declared(scripts.registry(), &path, &launch.scope))
            .map_err(|reason| strings::scripts_not_started(&launch.name, &reason))?;
        let requests = declared.vault_requests(&launch.provided);
        if requests.is_empty() {
            return self.settle(launch, declared, windows, sessions, panel);
        }
        // The vault fields are defaults the form shows, so they are read before deciding.
        let host = host.clone();
        let origin = CallOrigin::new(launch.name.as_str(), true);
        Ok(Launched::waiting(Task::future(async move {
            let read = declared.read_vault(requests, &host, &origin).await;
            Message::VaultRead(Box::new(VaultRead { launch, read }))
        })))
    }

    /// The vault fields of `read.launch` were read: it settles as [`Self::launch`] does, or the
    /// notice says why it does not start. Returns whether a run pressed in the Scripts panel was
    /// attempted.
    fn vault_read(
        &mut self,
        read: VaultRead,
        windows: &WindowModes,
        sessions: &Sessions,
        panel: &mut ScriptsPanel,
    ) -> (Task<Message>, bool) {
        let VaultRead { launch, read } = read;
        let (name, from_panel) = (launch.name.clone(), launch.from_panel);
        let settled = read
            .map_err(|reason| strings::scripts_not_started(&name, &reason))
            .and_then(|declared| self.settle(launch, declared, windows, sessions, panel));
        match settled {
            Ok(launched) => (launched.task, from_panel && launched.attempted),
            Err(notice) => {
                panel.set_notice(notice);
                (Task::none(), from_panel)
            }
        }
    }

    /// The rest of [`Self::launch`] once `declared` holds every default the run starts from:
    /// it starts now, or a form asks for its values first, or the error says why it does not.
    fn settle(
        &mut self,
        launch: Launch,
        declared: Declared,
        windows: &WindowModes,
        sessions: &Sessions,
        panel: &mut ScriptsPanel,
    ) -> Result<Launched, String> {
        // Checked again: a vault read may have taken a while.
        if let Some(holder) = launch.tab.and_then(|tab| self.holds.holder(tab)) {
            return Err(strings::scripts_tab_busy(&holder.script));
        }
        let (Some(host), Some(binder)) = (&self.host, self.binder()) else {
            return Err(strings::SCRIPTS_UNAVAILABLE.to_owned());
        };
        match declared.decide(&launch.provided, launch.asking) {
            Decision::Run(args) => match declared.bind(&launch, args.clone(), &binder) {
                // Started as the key the bound secrets were kept under, once they are read.
                Some(bound) => Ok(Launched::waiting(
                    Task::future(bound).map(Message::Parameters),
                )),
                None => {
                    let origin = RunOrigin::default().with_tab(launch.tab);
                    self.spawn(&launch.name, args, origin, windows, sessions, panel);
                    Ok(Launched::attempted(Task::none()))
                }
            },
            Decision::Refuse(reason) => Err(strings::scripts_not_started(&launch.name, &reason)),
            Decision::Ask(fields) => {
                let form = declared.form(&launch, fields, binder);
                let (tx, rx) = tokio::sync::oneshot::channel();
                let outcome = self.prompts.push(
                    host.next_prompt_id(),
                    form.origin(),
                    DialogOwner::Recent,
                    form.prompt(),
                    crate::vnc::Reply::new(tx),
                );
                Ok(Launched::waiting(Task::batch([
                    self.prompt_task(outcome, windows),
                    Task::future(form.answered(rx)).map(Message::Parameters),
                ])))
            }
        }
    }

    /// A parameter form was answered: the run starts as the key its secrets were kept under.
    /// Returns whether a run pressed in the Scripts panel was attempted, which a dismissed form
    /// was not.
    fn parameters_answered(
        &mut self,
        answered: Answered,
        windows: &WindowModes,
        sessions: &Sessions,
        panel: Option<&mut ScriptsPanel>,
    ) -> bool {
        let Answered {
            script,
            tab,
            from_panel,
            run,
            result,
        } = answered;
        let origin = RunOrigin {
            run,
            ..RunOrigin::default()
        }
        .with_tab(tab);
        match (result, panel) {
            (Ok(Some(args)), Some(panel)) => {
                match tab.and_then(|tab| self.holds.holder(tab)) {
                    Some(holder) => {
                        self.forget(&origin.run);
                        panel.set_notice(strings::scripts_tab_busy(&holder.script));
                    }
                    None => self.spawn(&script, args, origin, windows, sessions, panel),
                }
                from_panel
            }
            (Err(reason), Some(panel)) => {
                self.forget(&origin.run);
                panel.set_notice(strings::scripts_not_started(&script, &reason));
                from_panel
            }
            (_, _) => {
                self.forget(&origin.run);
                false
            }
        }
    }

    /// Drops what was kept for `run` before it started, when it will not start.
    fn forget(&self, run: &api::RunKey) {
        if let Some(api) = &self.api {
            api.secrets().forget_run(run);
        }
    }

    /// Starts library script `name` with `args` on a thread of its own, bound to the tab of
    /// `origin` (to no tab for `None`) unless its manifest holds `tabs:any`. A run that cannot
    /// start leaves the notice and forgets the secrets kept for it.
    fn spawn(
        &mut self,
        name: &str,
        args: BTreeMap<String, String>,
        origin: RunOrigin,
        windows: &WindowModes,
        sessions: &Sessions,
        panel: &mut ScriptsPanel,
    ) {
        let run = origin.run.clone();
        let tab = origin.tab;
        let unbound = origin.tab.is_none();
        // Only a script that acts on its bound tab holds it at start; an unreadable manifest
        // counts as one that does.
        let holds_bound = !matches!(
            self.script_tab_needs(&[name.to_owned()]).of(name),
            Some(ScriptTabNeeds::None | ScriptTabNeeds::Any)
        );
        match self.try_spawn(name, args, origin) {
            Ok((id, cancel)) => {
                panel.started(id, name.to_owned(), cancel);
                let bound = tab.filter(|_| holds_bound);
                if let Some(tab) = bound.filter(|tab| holds::can_hold(windows, sessions, *tab)) {
                    let hold = Hold {
                        run: id,
                        key: run.clone(),
                        script: name.to_owned(),
                    };
                    self.holds.hold(tab, hold);
                }
                if unbound {
                    panel.hint_no_tab();
                }
            }
            Err(notice) => {
                self.forget(&run);
                panel.set_notice(notice);
            }
        }
    }

    fn try_spawn(
        &mut self,
        name: &str,
        args: BTreeMap<String, String>,
        origin: RunOrigin,
    ) -> Result<(RunId, CancelToken), String> {
        let (Some(library), Some(scripts)) = (&self.library, &self.scripts) else {
            return Err(strings::SCRIPTS_UNAVAILABLE.to_owned());
        };
        let path = self
            .builtin
            .resolve_in(library, name)
            .map_err(|err| err.message)?;
        let result_window = self
            .declared(scripts.registry(), &path, &RunScope::default())
            .map(|declared| declared.result_window())
            .unwrap_or_default();
        let identity = Self::identities_of(library, &self.builtin).identify(&path);
        let id = RunId(self.next_run);
        self.next_run += 1;
        let cancel = CancelToken::new();
        let request = RunRequest {
            path,
            args,
            cancel: cancel.clone(),
            log: Arc::new(PanelLog {
                run: id,
                events: self.events.clone(),
                lines: AtomicUsize::new(0),
            }),
            origin,
        };
        let key = request.origin.run.clone();
        let scripts = scripts.clone();
        let events = self.events.clone();
        // Registered before the thread starts, so its first update is not lost.
        if let Some(host) = &self.host {
            host.board().register(&key);
        }
        let spawned = std::thread::Builder::new()
            .name("script-run".into())
            .spawn(move || {
                let mut end = RunEnd {
                    run: id,
                    events,
                    succeeded: false,
                };
                end.succeeded = scripts.run(request).is_ok();
            })
            .map_err(|err| strings::scripts_start_error(&err));
        if let Err(err) = spawned {
            self.unregister_run(&key);
            return Err(err);
        }
        self.run_keys.insert(key, id);
        self.opens_result.insert(id, result_window);
        if let Some(identity) = identity {
            self.running_scripts.insert(id, identity);
        }
        Ok((id, cancel))
    }

    /// Gives the history what the runs reported since it was last asked.
    fn run_updates(&self, panel: &mut ScriptsPanel) {
        let Some(host) = &self.host else {
            return;
        };
        for (key, pending) in host.board().take() {
            let Some(&id) = self.run_keys.get(&key) else {
                continue;
            };
            if let Some(progress) = pending.progress {
                panel.set_progress(id, progress);
            }
            if let Some(result) = pending.result {
                panel.set_result(id, result);
            }
        }
    }

    /// The tabs script runs hold.
    pub fn holds(&self) -> &TabHolds {
        &self.holds
    }

    /// Tab `tab` is gone: the run that held it is cancelled, whichever way the tab closed.
    pub fn tab_closed(&mut self, tab: crate::workspace::TabId, panel: Option<&mut ScriptsPanel>) {
        let Some(hold) = self.holds.release_tab(api::TabId(tab.get())) else {
            return;
        };
        if let Some(panel) = panel {
            panel.update(panel::Message::Cancel(hold.run));
        }
    }

    /// Cancel script on the card over held tab `tab`: its run is asked to stop. The tab stays
    /// held until the run ends.
    pub fn cancel_hold(&self, tab: crate::workspace::TabId, panel: Option<&mut ScriptsPanel>) {
        if let (Some(hold), Some(panel)) = (self.holds.holder(api::TabId(tab.get())), panel) {
            panel.update(panel::Message::Cancel(hold.run));
        }
    }

    /// What each held tab shows of the run that holds it, read from the run's record in
    /// `panel` at the history's clock; a ring that does not turn when `reduced_motion`. Every
    /// held tab has one, whether or not the record is there.
    pub fn hold_views(
        &self,
        reduced_motion: bool,
        panel: Option<&ScriptsPanel>,
    ) -> HashMap<api::TabId, ScriptHold> {
        self.holds
            .held()
            .into_iter()
            .map(|(tab, hold)| {
                let record = panel.and_then(|panel| Some((panel.run(hold.run)?, panel.now())));
                let elapsed = record.map_or(Duration::ZERO, |(run, now)| run.elapsed(now));
                let progress = record.and_then(|(run, _)| run.progress.as_ref());
                let view = ScriptHold {
                    run: hold.run.0,
                    script: hold.script,
                    fraction: progress.and_then(|progress| progress.fraction),
                    message: progress.and_then(|progress| progress.message.clone()),
                    elapsed,
                    frame: progress_ring::frame_at(elapsed, progress_ring::DEFAULT_DOTS),
                    still: reduced_motion,
                    cancelling: record.is_some_and(|(run, _)| run.cancel_requested),
                };
                (tab, view)
            })
            .collect()
    }

    /// Stops taking updates for run `id`, which ended, and lets go of the tab it held; the
    /// trigger that started it, when one did.
    fn run_ended(&mut self, id: RunId) -> Option<TriggerKey> {
        self.holds.release_run(id);
        let trigger = self.trigger_runs.ended(id);
        self.running_scripts.remove(&id);
        let keys: Vec<RunKey> = self
            .run_keys
            .iter()
            .filter(|(_, run)| **run == id)
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.run_keys.remove(&key);
            self.unregister_run(&key);
        }
        trigger
    }

    /// Notes how run `id`, which the trigger `key` started, ended, and returns the failure the
    /// user is told about. A cancelled run is noted as failed but is not told about.
    fn triggered_run_ended(
        &mut self,
        id: RunId,
        key: TriggerKey,
        ended: EndedRun,
    ) -> Option<TriggeredFailure> {
        let outcome = match ended.state {
            ScriptRunState::Failed => TriggerOutcome::failed(
                ended
                    .error
                    .as_deref()
                    .filter(|line| !line.trim().is_empty())
                    .unwrap_or(strings::TRIGGER_RUN_FAILED),
            ),
            ScriptRunState::Cancelled => TriggerOutcome::failed(strings::TRIGGER_RUN_CANCELLED),
            ScriptRunState::Succeeded | ScriptRunState::Running => TriggerOutcome::Succeeded,
        };
        let failure = match (&outcome, ended.state) {
            (TriggerOutcome::Failed { reason }, ScriptRunState::Failed) => Some(TriggeredFailure {
                run: Some(id),
                identity: key.identity.clone(),
                trigger: key.kind.clone(),
                reason: reason.clone(),
            }),
            _ => None,
        };
        self.triggers.record_outcome(&key, outcome);
        failure
    }

    fn unregister_run(&self, key: &RunKey) {
        if let Some(host) = &self.host {
            host.board().unregister(key);
        }
    }
}

/// The tab a run started now is bound to: the active tab of the window used last that shows
/// tabs (a button press or the scripts panel's Run button happens there), or `None` when no
/// tab is open.
fn invoking_tab(windows: &WindowModes) -> Option<api::TabId> {
    windows
        .registry()
        .recent_first()
        .into_iter()
        .filter_map(|window| windows.workspace(window))
        .find_map(|workspace| workspace.active_tab())
        .map(|tab| api::TabId(tab.id().get()))
}

/// The scope of a run bound to `tab`: the saved session the tab shows and that session's
/// protocol profile. Empty without a tab or when the tab shows no saved session.
fn tab_scope(
    windows: &WindowModes,
    panels: &Panels<crate::app::Message>,
    tab: Option<api::TabId>,
) -> RunScope {
    let session = tab.and_then(|tab| {
        let open = windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .find(|open| open.id().get() == tab.0)?;
        match open.session()?.parse().ok()? {
            SessionKey::Saved(id) => Some(id),
            _ => None,
        }
    });
    let Some(session) = session else {
        return RunScope::default();
    };
    RunScope {
        session: Some(session),
        profile: panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .and_then(|tree| tree.protocol_profile_of(session)),
    }
}

/// How a run ended, as far as the trigger state and the failure notice need it.
struct EndedRun {
    state: ScriptRunState,
    /// The last error line of its log.
    error: Option<String>,
}

impl EndedRun {
    /// From the end event alone, for a run the history does not hold.
    fn of(event: &RunEvent) -> Self {
        let state = match event {
            RunEvent::Finished { succeeded: true } => ScriptRunState::Succeeded,
            RunEvent::Finished { succeeded: false } => ScriptRunState::Failed,
            RunEvent::Line(..) => ScriptRunState::Running,
        };
        Self { state, error: None }
    }

    fn of_record(record: &history::RunRecord) -> Self {
        Self {
            state: record.state,
            error: record.error_line().map(str::to_owned),
        }
    }
}

/// Reports the end of a run's thread when dropped, so a run that panics still ends (as failed)
/// and lets go of the tab it holds.
struct RunEnd {
    run: RunId,
    events: mpsc::UnboundedSender<Event>,
    succeeded: bool,
}

impl Drop for RunEnd {
    fn drop(&mut self) {
        let finished = RunEvent::Finished {
            succeeded: self.succeeded,
        };
        let _ = self.events.send(Event::Run(self.run, finished));
    }
}

/// Sends a run's log lines to the panel: printed lines up to a cap, the host's error lines
/// (how the run ended) always.
struct PanelLog {
    run: RunId,
    events: mpsc::UnboundedSender<Event>,
    lines: AtomicUsize,
}

impl LogSink for PanelLog {
    fn line(&self, stream: LogStream, text: &str) {
        let line = match stream {
            LogStream::Error => (stream, text.chars().take(MAX_LINE_CHARS).collect()),
            LogStream::Output => match self.lines.fetch_add(1, Ordering::Relaxed) {
                count if count < MAX_RUN_LINES => {
                    (stream, text.chars().take(MAX_LINE_CHARS).collect())
                }
                count if count == MAX_RUN_LINES => {
                    (LogStream::Error, strings::SCRIPTS_LOG_TRUNCATED.to_owned())
                }
                _ => return,
            },
        };
        let _ = self
            .events
            .send(Event::Run(self.run, RunEvent::Line(line.0, line.1)));
    }
}

/// The scripts as the trigger gate sees them, read when it asks.
struct LiveScripts<'a> {
    library: Option<&'a ScriptLibrary>,
    builtin: &'a BuiltinLibrary,
    scripts: Option<&'a ScriptHost>,
    running: &'a HashMap<RunId, ScriptIdentity>,
    trigger_runs: &'a TriggerRuns,
}

impl TriggerScripts for LiveScripts<'_> {
    fn presence(&self, identity: &ScriptIdentity) -> ScriptPresence {
        let (Some(library), Some(scripts)) = (self.library, self.scripts) else {
            return ScriptPresence::NoEngine;
        };
        match self.builtin.resolve_in(library, identity.as_str()) {
            Err(_) => ScriptPresence::Missing,
            Ok(path) if scripts.registry().resolve(&path).is_err() => ScriptPresence::NoEngine,
            Ok(_) => ScriptPresence::Ready,
        }
    }

    fn is_running(&self, identity: &ScriptIdentity) -> bool {
        self.running.values().any(|running| running == identity)
            || self.trigger_runs.is_reading(identity)
    }
}

/// The button bars' script hooks: a hook names a library script by its path below the
/// library folder, e.g. `network/backup.lua`, or a built-in one as `builtin:<path>`.
struct LibraryHooks {
    library: ScriptLibrary,
    builtin: BuiltinLibrary,
    scripts: Arc<ScriptHost>,
    events: mpsc::UnboundedSender<Event>,
    /// Whether a built-in script may run; read per call.
    gate: Arc<AtomicBool>,
}

impl ScriptHooks for LibraryHooks {
    fn is_registered(&self, hook: &ScriptHookId) -> bool {
        self.builtin
            .resolve_in(&self.library, &hook.0)
            .is_ok_and(|path| self.scripts.registry().resolve(&path).is_ok())
    }

    fn run(
        &self,
        hook: &ScriptHookId,
        args: &HookArgs,
        ask: bool,
        tab: Option<HookTab>,
    ) -> Result<(), HookError> {
        BuiltinRunGate::new(self.gate.load(Ordering::Relaxed))
            .check(&hook.0)
            .map_err(|off| HookError::Failed(off.to_string()))?;
        if !self.is_registered(hook) {
            return Err(HookError::NotRegistered(hook.clone()));
        }
        self.events
            .send(Event::Hook(hook.0.clone(), args.clone(), ask, tab))
            .map_err(|_| HookError::EngineUnavailable)
    }
}

/// A tokio receiver as a stream (iced tasks run streams).
fn receiver_stream(
    rx: mpsc::UnboundedReceiver<Event>,
) -> impl iced::futures::Stream<Item = Event> + Send + 'static {
    iced::futures::stream::unfold(rx, |mut rx| async move {
        let event = rx.recv().await?;
        Some((event, rx))
    })
}

#[cfg(test)]
mod tests;
