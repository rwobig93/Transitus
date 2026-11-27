use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use transitus_core::model::{RunScope, ScriptEntry, ScriptIdentity, ScriptSettings};
use transitus_core::paths::SCRIPTS_DIR_NAME;
use transitus_core::settings::{self, EffectiveSettings, ScriptLibrarySetting};
use transitus_script::api::{
    Api, ApiError, CallOrigin, CancelToken, FormAnswer, Host, RunKey, ScriptError, Session,
    TabAccess, TabId, TabInfo,
};
use transitus_script::host::{
    BoundFailure, BoundSecrets, BuiltinRunGate, Dispatch, EngineRegistry, Limits, RunOrigin,
    RunRequest, Script, ScriptGrants, ScriptHost, ScriptIdentities, VaultRequest, VaultValues,
};
use transitus_script::python::PythonRunner;
use transitus_script::rpc::LocalApiState;
use transitus_vault::Vault;

use crate::args::RunScriptArgs;
use crate::audit::{AuditEvent, VaultAudit};
use crate::builtin::BuiltinScripts;
use crate::consent::{ConsentPrompt, ConsentScope};
use crate::environment::{Environment, Paths};
use crate::exit::{Exit, Failure};
use crate::export::ScriptExport;
use crate::headless::{HeadlessHost, StoreLock, TransientApi, refused};
use crate::import::ScriptImport;
use crate::output::Output;
use crate::parameters::{RunParameters, VaultFieldRead};
use crate::remote::{GuiConnection, RemoteApi, RemoteIssuer};
use crate::sources::HeadlessSources;
use crate::tab_choice::scope_of;
use crate::transfer::STORE_BACKUPS;
use crate::vault_cmd::{EntryReadError, UnattendedVault};

/// What starts a line comment in a Python script.
const PYTHON_COMMENT: &str = "#";

/// The API method that shows a form.
const UI_FORM: &str = "ui.form";

/// Slack the engines' own wall clock gets past `--timeout`, so the CLI's timer stops the run
/// first and the run is reported as timed out, not as a failed script.
const WALL_CLOCK_SLACK: Duration = Duration::from_secs(2);

/// One `run-script`: picks where the script runs, runs it under the timeout and maps how it
/// ended to an [`Exit`]. See the crate docs for the modes.
pub struct ScriptRun<'a> {
    args: &'a RunScriptArgs,
    env: &'a Environment,
    output: Arc<Output>,
    runtime: &'a tokio::runtime::Runtime,
    /// Cancelled from outside (Ctrl-C); the run's own token is a child of it.
    cancel: CancelToken,
    /// Whether standard input is a terminal.
    terminal: bool,
}

/// What a prepared run holds until it ends.
struct Prepared {
    host: ScriptHost,
    mode: String,
    gui: Option<Arc<GuiConnection>>,
    server: Option<TransientApi>,
    /// The vault of a headless run, locked when the run ends.
    vault: Option<Arc<UnattendedVault>>,
    /// What reads the script secrets bound to the parameters of a headless run; a forwarded
    /// run has none.
    binder: Option<HeadlessBinder>,
    /// Where a headless run checks consent; a forwarded run is asked about it by the running
    /// Transitus.
    scope: Option<ConsentScope>,
    _lock: Option<StoreLock>,
}

/// The host and the API of a headless run, which read bound script secrets and keep them for
/// the run, under the admin policy.
struct HeadlessBinder {
    host: Arc<dyn Host>,
    api: Arc<Api>,
    forbidden: bool,
}

impl<'a> ScriptRun<'a> {
    pub fn new(
        args: &'a RunScriptArgs,
        env: &'a Environment,
        output: Arc<Output>,
        runtime: &'a tokio::runtime::Runtime,
        cancel: CancelToken,
    ) -> Self {
        Self {
            args,
            env,
            output,
            runtime,
            cancel,
            terminal: std::io::stdin().is_terminal(),
        }
    }

    /// Runs as if standard input were (not) a terminal.
    #[must_use]
    pub fn with_terminal(mut self, terminal: bool) -> Self {
        self.terminal = terminal;
        self
    }

    pub fn execute(&self) -> Exit {
        let names: Vec<&str> = self.args.args.iter().map(|arg| arg.key.as_str()).collect();
        self.output.mark(&format!(
            "run-script {} (arguments: {})",
            self.args.script_label(),
            if names.is_empty() {
                "none".to_owned()
            } else {
                names.join(", ")
            }
        ));
        let started = Instant::now();
        let exit = self.run().unwrap_or_else(|failure| {
            self.output.note(&failure.message);
            failure.exit
        });
        self.output.mark(&format!(
            "exit {exit} after {:.1} s",
            started.elapsed().as_secs_f64()
        ));
        exit
    }

    fn run(&self) -> Result<Exit, Failure> {
        self.check_builtin_allowed()?;
        let path = self.script_path()?;
        let script = Script::load(&path).map_err(|err| Failure::usage(err.message))?;
        let python = script.extension().as_deref() == Some(PythonRunner::EXTENSION);
        let comment = if python {
            PYTHON_COMMENT
        } else {
            match EngineRegistry::builtin()
                .resolve(script.path())
                .map_err(|err| Failure::usage(err.message))?
            {
                Dispatch::InProcess(engine) => engine.comment_prefix(),
                Dispatch::External(_) => PYTHON_COMMENT,
            }
        };
        let gui = self.find_gui()?;
        let (tab, scope) = match self.bound_tab(gui.as_ref())? {
            Some((tab, scope)) => (Some(tab), scope),
            None => (None, RunScope::default()),
        };
        let (identity, settings) = self.script_settings(script.path());
        let parameters =
            RunParameters::read(&script, comment, self.args.provided(), &settings, &scope)?;
        let bound = parameters.bound();
        let requests = parameters.vault_requests();
        // Values read from the vault may complete them, so the check waits for the read.
        if !self.args.ask && requests.is_empty() {
            parameters.require_values()?;
        }
        if self.args.ask {
            self.check_can_ask(gui.is_some())?;
        }
        let prepared = match gui {
            Some(gui) => self.live(gui),
            None => self.headless(python)?,
        };
        // A failure from here on still locks the vault when `prepared` drops.
        let parameters = if requests.is_empty() {
            parameters
        } else {
            parameters.with_vault(&self.read_vault_fields(&prepared, requests)?)?
        };
        for note in parameters.stale_notes() {
            self.output.note(&note);
        }
        if !self.args.ask {
            parameters.require_values()?;
        }
        self.output.mark(&prepared.mode);
        if let Some(scope) = prepared.scope.as_ref().filter(|_| !python) {
            self.ask_consent(scope, &script, comment)?;
        }
        if let Some(tab) = tab {
            self.output.mark(&format!("bound to tab {}", tab.0));
        }
        let origin = RunOrigin {
            attended: self.args.attended(self.terminal, prepared.gui.is_some()),
            run: RunKey::generate(),
            tab,
        };
        let args = match prepared.gui.as_ref().filter(|_| self.args.ask) {
            Some(gui) => self.ask(gui, &script, parameters, &origin)?,
            None => parameters.args()?,
        };
        let caller = CallOrigin::new(script.name(), origin.attended)
            .with_run(origin.run.clone())
            .with_script(identity);
        let supervised = self
            .bind(&prepared, &bound, &caller, args)
            .map(|args| self.supervise(&prepared.host, path, args, origin));
        let gui_lost = prepared.gui.as_ref().is_some_and(|gui| gui.was_lost());
        if let Some(server) = prepared.server {
            server.stop(self.runtime);
        }
        // Also after a timeout, a cancel or a bound secret that could not be read: the engine
        // has stopped by now, or never started.
        if prepared.vault.as_ref().is_some_and(|vault| vault.lock()) {
            self.output
                .note("vault opened with this account's unattended key");
        }
        let supervised = supervised?;
        let exit = Outcome {
            failed: supervised.result.is_err(),
            declined: supervised
                .result
                .as_ref()
                .is_err_and(|error| error.declined),
            timer_fired: supervised.timer_fired,
            elapsed: supervised.elapsed,
            timeout: self.args.timeout(),
            cancelled: self.cancel.is_cancelled(),
            gui_lost,
        }
        .classify();
        match exit {
            Exit::TimedOut => self.output.note(&format!(
                "the run exceeded --timeout ({} s) and was stopped",
                self.args.timeout
            )),
            Exit::Interrupted => self.output.note("the run was interrupted"),
            _ => {}
        }
        Ok(exit)
    }

    /// What the user chose for the script file at `path` in the settings file of the config folder,
    /// with the identity the host derives for the file, which the choices are looked up by.
    /// Nothing is read when there is no file, and a file that cannot be used warns once and the
    /// script runs as declared. This command never writes the file.
    fn script_settings(&self, path: &Path) -> (Option<ScriptIdentity>, ScriptEntry) {
        let paths = self.env.paths_for(self.args.data_dir.as_deref());
        let settings = ScriptSettings::in_config_dir(&paths.config);
        if !settings.file().is_file() {
            return (None, ScriptEntry::default());
        }
        let warn = |problem: &str| {
            self.output.note(&format!(
                "warning: {} is ignored and the script runs with its declared values: {problem}",
                ScriptSettings::FILE_NAME
            ));
            (None, ScriptEntry::default())
        };
        let loaded = settings.load();
        if let Some(problem) = loaded.problem() {
            return warn(problem);
        }
        let effective = if paths.config.join(settings::SETTINGS_FILE_NAME).is_file() {
            match settings::load_effective(&paths.config) {
                Ok((effective, _, _)) => Some(effective),
                Err(err) => return warn(&format!("the settings cannot be read: {err}")),
            }
        } else {
            None
        };
        let identities = self.identities(library_root(&paths, effective.as_ref()));
        match identities.identify(path) {
            Some(identity) => {
                let entry = loaded.for_script(&identity);
                (Some(identity), entry)
            }
            None => (None, ScriptEntry::default()),
        }
    }

    /// Refuses a `builtin:<name>` run while the user's settings turn built-in script runs off.
    /// The settings file is read here, with or without a running Transitus, and unreadable
    /// settings fail closed.
    fn check_builtin_allowed(&self) -> Result<(), Failure> {
        let Some(name) = self.args.builtin_name() else {
            return Ok(());
        };
        let paths = self.env.paths_for(self.args.data_dir.as_deref());
        let (effective, _, _) = settings::load_effective(&paths.config)
            .map_err(|err| Failure::internal(format!("the settings cannot be read: {err}")))?;
        BuiltinRunGate::new(effective.allow_builtin_script_runs)
            .check(name)
            .map_err(|err| Failure::new(Exit::Refused, err.to_string()))
    }

    /// The script file: the argument itself, or the installed file a `builtin:<name>` names.
    fn script_path(&self) -> Result<PathBuf, Failure> {
        match self.args.builtin_name() {
            Some(name) => BuiltinScripts::new(&self.env.builtin).resolve(name),
            None => Ok(self.args.script.clone()),
        }
    }

    /// `--ask` needs a running Transitus to show the form in and a person to answer it.
    fn check_can_ask(&self, window: bool) -> Result<(), Failure> {
        const ADVICE: &str = "--ask needs a running Transitus window; pass the values with --arg \
                              instead";
        if !window {
            let paths = self.env.paths_for(None);
            let refusal = settings::load_effective(&paths.config)
                .ok()
                .map(|(effective, locked, _)| LocalApiState::resolve(&effective, &locked))
                .filter(|state| !state.is_enabled());
            return Err(match refusal {
                Some(state) => Failure::new(Exit::Refused, format!("{state}; {ADVICE}")),
                None => Failure::connection(ADVICE),
            });
        }
        if !self.args.attended(self.terminal, true) {
            return Err(Failure::usage(
                "--ask needs a terminal to be answered from; pass the values with --arg instead",
            ));
        }
        Ok(())
    }

    /// Shows the parameters the command line did not give as a form in the running Transitus,
    /// as the run itself, and returns the run's `args` with the answers. Nothing is asked when
    /// every parameter has a value; Ctrl-C or `--timeout` withdraws the form.
    fn ask(
        &self,
        gui: &Arc<GuiConnection>,
        script: &Script,
        parameters: RunParameters,
        origin: &RunOrigin,
    ) -> Result<BTreeMap<String, String>, Failure> {
        let Some(form) = parameters.form(&script.name()) else {
            return parameters.args();
        };
        let asker = CallOrigin::new(script.name(), origin.attended)
            .with_run(origin.run.clone())
            .with_tab_access(TabAccess::for_run(false, origin.tab));
        let cancel = self.cancel.child();
        let timed_out = Arc::new(AtomicBool::new(false));
        let timer = self.runtime.spawn({
            let (cancel, timed_out) = (cancel.clone(), timed_out.clone());
            let timeout = self.args.timeout();
            async move {
                tokio::time::sleep(timeout).await;
                timed_out.store(true, Ordering::SeqCst);
                cancel.cancel();
            }
        });
        let answer = gui.ask_blocking(UI_FORM, form, asker, &cancel);
        timer.abort();
        let answer = answer.map_err(|err| {
            AskEnd {
                cancelled: self.cancel.is_cancelled(),
                timed_out: timed_out.load(Ordering::SeqCst),
                gui_lost: gui.was_lost(),
            }
            .failure(&err)
        })?;
        let answer: FormAnswer = serde_json::from_value(answer).map_err(|err| {
            Failure::connection(format!("the parameter form's answer is malformed: {err}"))
        })?;
        parameters.answered(answer)
    }

    /// The vault fields `requests` name, read with this account's unattended key; nothing is
    /// ever prompted for. A vault the run cannot open, and a run forwarded to the running
    /// Transitus (which reads nothing here), fail naming the first parameter. An entry that is
    /// gone or a link whose source cannot be read is reported per entry, so its parameter falls
    /// back to its next default.
    fn read_vault_fields(
        &self,
        prepared: &Prepared,
        requests: Vec<VaultRequest>,
    ) -> Result<VaultValues, Failure> {
        let parameter = requests
            .first()
            .map(|request| request.parameter.clone())
            .unwrap_or_default();
        let Some(vault) = &prepared.vault else {
            return Err(Failure::usage(format!(
                "`{parameter}` takes its default from a vault field, which a run forwarded to the \
                 running Transitus cannot read; run it with --headless or from the Scripts panel"
            )));
        };
        let unreadable = |reason: &dyn std::fmt::Display| {
            Failure::vault(format!(
                "`{parameter}` takes its default from a vault field, but {reason}"
            ))
        };
        let summaries = vault
            .with_unlocked(Vault::list_summaries)
            .map_err(|err| unreadable(&err))?
            .map_err(|err| unreadable(&err))?;
        let read = VaultFieldRead::new(requests);
        let (mut values, links) = read.listed(&summaries);
        for id in links {
            let entry = vault.read_entry(id).map_err(|err| match err {
                EntryReadError::Vault(reason) => reason.to_string(),
                EntryReadError::Entry(err) => err.to_string(),
                EntryReadError::External(reason) => reason,
            });
            VaultFieldRead::fetched(&mut values, id, entry.as_ref().map_err(String::clone));
        }
        Ok(values)
    }

    /// `args` with a handle for each script secret in `bound` whose parameter they leave out,
    /// read as `caller` (the run, with the identity of its file) and kept for the run. Nothing
    /// is ever prompted for: a locked vault, a secret that does not allow the script or does
    /// not exist fails the run before it starts, naming the parameter and the secret. A run
    /// forwarded to a running Transitus cannot keep a value there, so a required binding fails
    /// it and an optional one is left without a value.
    fn bind(
        &self,
        prepared: &Prepared,
        bound: &BoundSecrets,
        caller: &CallOrigin,
        mut args: BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, Failure> {
        let pending = bound.without_values_in(&args);
        if pending.is_empty() {
            return Ok(args);
        }
        let Some(binder) = &prepared.binder else {
            return match pending.first_required() {
                Some((parameter, secret)) => Err(Failure::usage(format!(
                    "`{parameter}` is bound to the script secret `{secret}`, which a run forwarded \
                     to the running Transitus cannot read; run it with --headless or from the \
                     Scripts panel"
                ))),
                None => Ok(args),
            };
        };
        let read = pending.resolve(
            binder.host.as_ref(),
            binder.api.secrets(),
            caller,
            binder.forbidden,
        );
        let handles = self.runtime.block_on(read).map_err(|err| {
            let exit = match err.failure {
                BoundFailure::Forbidden => Exit::Refused,
                BoundFailure::Unavailable { .. } => Exit::VaultUnavailable,
                _ => Exit::Usage,
            };
            Failure::new(exit, err.to_string())
        })?;
        args.extend(handles);
        Ok(args)
    }

    /// The tab `--tab` names among the open tabs of the running Transitus `gui`, looked up once
    /// now, with the scope of its session; `None` without `--tab`. Without a running Transitus
    /// there is no tab to bind to.
    fn bound_tab(
        &self,
        gui: Option<&Arc<GuiConnection>>,
    ) -> Result<Option<(TabId, RunScope)>, Failure> {
        let Some(choice) = &self.args.tab else {
            return Ok(None);
        };
        let gui = gui
            .ok_or_else(|| Failure::usage("--tab needs a running Transitus to find the tab in"))?;
        let tabs: Vec<TabInfo> =
            serde_json::from_value(listed(gui, "tabs.list")?).map_err(|err| malformed(&err))?;
        let sessions: Vec<Session> =
            serde_json::from_value(listed(gui, "sessions.list")?).map_err(|err| malformed(&err))?;
        let tab = choice.resolve(&tabs, &sessions)?;
        Ok(Some((tab, scope_of(tab, &tabs, &sessions))))
    }

    /// The running Transitus to forward to, unless the run is headless.
    fn find_gui(&self) -> Result<Option<Arc<GuiConnection>>, Failure> {
        if self.args.is_headless() {
            return Ok(None);
        }
        match &self.env.endpoint {
            Some(endpoint) => GuiConnection::detect(endpoint, self.runtime),
            None => Ok(None),
        }
    }

    fn live(&self, gui: Arc<GuiConnection>) -> Prepared {
        let runner = PythonRunner::new(
            self.env.python.clone(),
            Arc::new(RemoteIssuer(gui.clone())),
            gui.endpoint().clone(),
        );
        let mut registry = EngineRegistry::builtin();
        registry.register_external(PythonRunner::EXTENSION, Arc::new(runner));
        let paths = self.env.paths_for(self.args.data_dir.as_deref());
        // Opening the settings creates their folder, which a forwarded run otherwise never
        // touches: they are read only when the file is there, for the library folder they name.
        let effective = if paths.config.join(settings::SETTINGS_FILE_NAME).is_file() {
            settings::load_effective(&paths.config)
                .map(|(effective, _, _)| Some(effective))
                .map_err(|err| err.to_string())
        } else {
            Ok(None)
        };
        let mut host = ScriptHost::with_backend(Arc::new(RemoteApi::new(gui.clone())), registry)
            .with_limits(self.limits())
            .with_consents(ConsentScope::consents_in(&paths, &self.args.script_label()));
        match effective {
            Ok(effective) => {
                let library = library_root(&paths, effective.as_ref());
                if paths.config.join(ScriptGrants::FILE_NAME).is_file() {
                    host = host.with_grants(ScriptGrants::in_config_dir(&paths.config, &library));
                }
                host = host.with_identities(self.identities(library));
            }
            // Without the library folder the run has no identity, so it reaches no script
            // secret rather than one meant for another file.
            Err(err) => self.output.note(&format!(
                "the settings cannot be read, so the grants file is not used and the script has \
                 no identity for script secrets: {err}"
            )),
        }
        Prepared {
            host,
            mode: format!("against the running Transitus at {}", gui.endpoint()),
            gui: Some(gui),
            server: None,
            vault: None,
            binder: None,
            scope: None,
            _lock: None,
        }
    }

    fn headless(&self, python: bool) -> Result<Prepared, Failure> {
        let paths = self.env.paths_for(self.args.data_dir.as_deref());
        let (effective, locked, _issues) = settings::load_effective(&paths.config)
            .map_err(|err| Failure::internal(format!("the settings cannot be read: {err}")))?;
        // The run's profile stores list the policy's profiles, as the app's do.
        effective.provided_protocol_profiles.clone().install();
        let state = LocalApiState::resolve(&effective, &locked);
        if python && !state.is_enabled() {
            return Err(refused(state));
        }
        let lock = StoreLock::acquire(&paths.data, self.args.lock_wait())?;
        self.env.policy_warnings(&self.output);
        let vault = Arc::new(
            UnattendedVault::new(paths.vault(), self.env.keys.clone())
                .forbidden_by_policy(self.env.policy.forbids_unattended_unlock())
                .with_audit(
                    VaultAudit::new(&paths.logs, &self.env.account),
                    AuditEvent::Unlock,
                    Some(self.args.script_label()),
                )
                .with_sources(HeadlessSources::load(
                    &paths.config,
                    &paths.data,
                    &self.env.policy.sources(),
                    self.env.sources.as_ref(),
                )),
        );
        // A run on --data-dir has a store of its own, which no running Transitus holds.
        let app = self
            .env
            .endpoint
            .clone()
            .filter(|_| self.args.data_dir.is_none());
        let host: Arc<dyn Host> = Arc::new(
            HeadlessHost::with_vault(vault.clone())
                .with_export(ScriptExport::new(&paths.data, &paths.config, STORE_BACKUPS))
                .with_import(
                    ScriptImport::new(
                        &paths.data,
                        &paths.config,
                        STORE_BACKUPS,
                        self.env.builtin.clone(),
                    ),
                    self.args.allow_import,
                    app,
                ),
        );
        let api = Api::open(&paths.data, locked, host.clone())
            .map_err(|err| Failure::internal(format!("the store cannot be opened: {err}")))?;
        let api = Arc::new(
            api.with_scrollback_cap(effective.terminal_scrollback_cap)
                .with_script_secrets_forbidden(self.env.policy.forbids_script_secrets()),
        );
        let mut registry = EngineRegistry::builtin();
        let server = if python {
            let server = TransientApi::start(api.clone(), state, self.runtime)?;
            let runner = server.runner(self.env.python.clone());
            registry.register_external(PythonRunner::EXTENSION, Arc::new(runner));
            Some(server)
        } else {
            None
        };
        let library = library_root(&paths, Some(&effective));
        let scope = ConsentScope::new(self.env, &paths, library, &self.args.script_label());
        Ok(Prepared {
            host: ScriptHost::new(api.clone(), registry)
                .with_limits(self.limits())
                .with_grants(scope.grants())
                .with_identities(scope.identities())
                .with_consents(scope.consents()),
            mode: format!("headless on {}", paths.data.display()),
            gui: None,
            server,
            vault: Some(vault),
            binder: Some(HeadlessBinder {
                host,
                api,
                forbidden: self.env.policy.forbids_script_secrets(),
            }),
            scope: Some(scope),
            _lock: Some(lock),
        })
    }

    /// Asks the person at the terminal of a headless run for the consent its script lacks and
    /// records a yes. Any other run without consent is refused by the host before the script
    /// starts, with the `script approve` command named.
    fn ask_consent(
        &self,
        scope: &ConsentScope,
        script: &Script,
        comment: &str,
    ) -> Result<(), Failure> {
        if !self.args.attended(self.terminal, true) {
            return Ok(());
        }
        // A script that cannot be examined is reported by the run itself.
        let Ok(subject) = scope.subject(script, comment) else {
            return Ok(());
        };
        let consents = scope.consents();
        if !subject.is_required() || !subject.is_identified() || subject.is_given(&consents) {
            return Ok(());
        }
        if !ConsentPrompt::new(self.env).ask(&subject)? {
            return Err(Failure::new(
                Exit::Refused,
                "the script's grants were not allowed",
            ));
        }
        subject
            .approve(&consents)
            .map_err(|err| Failure::new(Exit::Refused, err.message))
    }

    /// What tells this run's script apart for script secrets: the library folder `library` and
    /// the installed built-in scripts, as the window has them.
    fn identities(&self, library: PathBuf) -> ScriptIdentities {
        ConsentScope::identities_of(self.env, library)
    }

    fn limits(&self) -> Limits {
        Limits {
            wall_clock: self.args.timeout() + WALL_CLOCK_SLACK,
            ..Limits::default()
        }
    }

    /// Runs the script on this thread with a timer that cancels it at `--timeout`.
    fn supervise(
        &self,
        host: &ScriptHost,
        path: PathBuf,
        args: BTreeMap<String, String>,
        origin: RunOrigin,
    ) -> Supervised {
        let cancel = self.cancel.child();
        let timed_out = Arc::new(AtomicBool::new(false));
        let timer = self.runtime.spawn({
            let (cancel, timed_out) = (cancel.clone(), timed_out.clone());
            let timeout = self.args.timeout();
            async move {
                tokio::time::sleep(timeout).await;
                timed_out.store(true, Ordering::SeqCst);
                cancel.cancel();
            }
        });
        let started = Instant::now();
        let result = host.run(RunRequest {
            path,
            args,
            cancel,
            log: self.output.clone(),
            origin,
        });
        let elapsed = started.elapsed();
        timer.abort();
        Supervised {
            result,
            timer_fired: timed_out.load(Ordering::SeqCst),
            elapsed,
        }
    }
}

/// What list method `method` of the running Transitus answers.
fn listed(gui: &Arc<GuiConnection>, method: &'static str) -> Result<Value, Failure> {
    gui.call_blocking(method, Value::Null)
        .map_err(|err| Failure::connection(format!("--tab: {method} failed: {}", err.message)))
}

fn malformed(err: &serde_json::Error) -> Failure {
    Failure::connection(format!(
        "--tab: the running Transitus answered with a malformed list: {err}"
    ))
}

/// The library folder the settings name (as the GUI resolves it), `<data>/scripts` without
/// settings, so a library script run here has the grants and the identity it has in the GUI.
pub(crate) fn library_root(paths: &Paths, effective: Option<&EffectiveSettings>) -> PathBuf {
    let configured = effective.and_then(|effective| effective.script_library_dir.as_deref());
    ScriptLibrarySetting::new(configured).root_or(paths.data.join(SCRIPTS_DIR_NAME))
}

/// How a supervised run ended.
struct Supervised {
    result: Result<(), ScriptError>,
    /// The CLI's own timer fired; a starved timer can miss it while the run still overran.
    timer_fired: bool,
    /// Wall time of the script run itself.
    elapsed: Duration,
}

/// The facts that decide a run's [`Exit`].
struct Outcome {
    failed: bool,
    /// The failure is a built-in script's decline.
    declined: bool,
    timer_fired: bool,
    elapsed: Duration,
    timeout: Duration,
    /// Cancelled from outside (Ctrl-C).
    cancelled: bool,
    gui_lost: bool,
}

impl Outcome {
    /// An outside cancel wins; then the timer or the elapsed time past `--timeout` (the engine's
    /// own wall clock can end a run before a starved timer fires); then a lost connection.
    fn classify(&self) -> Exit {
        if !self.failed {
            Exit::Success
        } else if self.cancelled {
            Exit::Interrupted
        } else if self.timer_fired || self.elapsed >= self.timeout {
            Exit::TimedOut
        } else if self.gui_lost {
            Exit::Connection
        } else if self.declined {
            Exit::Declined
        } else {
            Exit::ScriptFailed
        }
    }
}

/// Why the parameter form call ended without an answer.
struct AskEnd {
    /// Cancelled from outside (Ctrl-C).
    cancelled: bool,
    /// The form was left unanswered for `--timeout`.
    timed_out: bool,
    gui_lost: bool,
}

impl AskEnd {
    /// An outside cancel wins over the timer, then a lost connection.
    fn failure(&self, err: &ApiError) -> Failure {
        if self.cancelled {
            Failure::new(Exit::Interrupted, "the run was interrupted")
        } else if self.timed_out {
            Failure::new(
                Exit::TimedOut,
                "the parameter form was not answered in time (--timeout)",
            )
        } else if self.gui_lost {
            Failure::connection(err.message.clone())
        } else {
            Failure::new(
                Exit::ScriptFailed,
                format!("the parameter form could not be shown: {}", err.message),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_script::api::ErrorKind;

    const TIMEOUT: Duration = Duration::from_secs(10);

    fn ask_exit(cancelled: bool, timed_out: bool) -> Exit {
        let err = ApiError::new(ErrorKind::Cancelled, "cancelled");
        AskEnd {
            cancelled,
            timed_out,
            gui_lost: false,
        }
        .failure(&err)
        .exit
    }

    #[test]
    fn an_unanswered_form_past_the_timeout_is_timed_out() {
        assert_eq!(ask_exit(false, true), Exit::TimedOut);
    }

    #[test]
    fn ctrl_c_on_the_form_is_interrupted_even_after_the_timer() {
        assert_eq!(ask_exit(true, false), Exit::Interrupted);
        assert_eq!(ask_exit(true, true), Exit::Interrupted);
    }

    fn failed() -> Outcome {
        Outcome {
            failed: true,
            declined: false,
            timer_fired: false,
            elapsed: Duration::from_secs(1),
            timeout: TIMEOUT,
            cancelled: false,
            gui_lost: false,
        }
    }

    #[test]
    fn success_stays_success_even_past_the_timeout() {
        let outcome = Outcome {
            failed: false,
            timer_fired: true,
            elapsed: TIMEOUT * 2,
            ..failed()
        };
        assert_eq!(outcome.classify(), Exit::Success);
    }

    #[test]
    fn error_past_the_timeout_without_the_timer_is_timed_out() {
        let outcome = Outcome {
            elapsed: TIMEOUT,
            ..failed()
        };
        assert_eq!(outcome.classify(), Exit::TimedOut);
    }

    #[test]
    fn error_before_the_timeout_is_a_script_failure() {
        let outcome = Outcome {
            elapsed: TIMEOUT - Duration::from_millis(1),
            ..failed()
        };
        assert_eq!(outcome.classify(), Exit::ScriptFailed);
    }

    #[test]
    fn timer_flag_is_timed_out() {
        let outcome = Outcome {
            timer_fired: true,
            ..failed()
        };
        assert_eq!(outcome.classify(), Exit::TimedOut);
    }

    #[test]
    fn outside_cancel_wins_over_the_elapsed_time() {
        let outcome = Outcome {
            cancelled: true,
            timer_fired: true,
            elapsed: TIMEOUT * 2,
            ..failed()
        };
        assert_eq!(outcome.classify(), Exit::Interrupted);
    }

    #[test]
    fn a_declined_failure_is_declined_but_never_hides_a_timeout() {
        let declined = Outcome {
            declined: true,
            ..failed()
        };
        assert_eq!(declined.classify(), Exit::Declined);
        let timed_out = Outcome {
            timer_fired: true,
            ..declined
        };
        assert_eq!(timed_out.classify(), Exit::TimedOut);
    }

    #[test]
    fn lost_connection_before_the_timeout_is_a_connection_exit() {
        let outcome = Outcome {
            gui_lost: true,
            ..failed()
        };
        assert_eq!(outcome.classify(), Exit::Connection);
    }

    #[test]
    fn timeout_wins_over_a_lost_connection() {
        let outcome = Outcome {
            gui_lost: true,
            elapsed: TIMEOUT,
            ..failed()
        };
        assert_eq!(outcome.classify(), Exit::TimedOut);
    }
}
