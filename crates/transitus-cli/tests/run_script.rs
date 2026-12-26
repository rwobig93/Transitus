//! `run-script` end to end through the library: headless runs against a temporary store, runs
//! forwarded to a real local API server standing in for the GUI, the store lock, the policy
//! gate and every exit code. Python runs need a Python 3.11+ (`TRANSITUS_PYTHON`, else `py -3`
//! on Windows, `python3` or `python`); without one they print a loud SKIPPED line and pass,
//! unless `TRANSITUS_REQUIRE_PYTHON` is set.

use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use clap::Parser;
use serde_json::Value;
use tempfile::TempDir;
use transitus_cli::{
    Command, CommandLine, Console, Environment, Exit, Failure, FixedPolicy, HeadlessHost,
    InstalledBackends, KeySources, Output, Paths, RunScriptArgs, ScriptAction, ScriptApproval,
    ScriptRevocation, ScriptRun, SourcePolicy, StoreLock, SystemConsole,
};
use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{
    ButtonBarId, CredentialRef, DefaultValue, ScriptIdentity, ScriptSecretName, ScriptSettings,
    Session as StoredSession, SessionId, VaultField, VaultRef,
};
use transitus_core::settings::{LockedFields, UserSettings, open_store};
use transitus_core::storage::TypedStore;
use transitus_script::api::{
    Api, ApiError, BroadcastCaller, CallOrigin, CancelToken, ErrorKind, Event, FormRequest,
    FormValue, Host, HostFuture, Request, ScreenText, SendResult, TabId, TabInfo, UiAnswer,
    UiPrompt, WaitMatch, WaitPattern,
};
use transitus_script::host::BuiltinLibrary;
use transitus_script::python::{Interpreter, InterpreterSource, PythonConfig};
use transitus_script::rpc::{
    Authenticator, BearerToken, Endpoint, LocalApiState, OwnerHandoff, RpcHandle, RpcServer,
};
use transitus_vault::{KeyringKek, UnattendedKeyringKek};

mod support;

/// These tests never open a vault, so they never reach a keyring.
struct NoKeys;

impl KeySources for NoKeys {
    fn unattended(&self, _vault_id: uuid::Uuid) -> UnattendedKeyringKek {
        panic!("this test never opens the vault")
    }

    fn interactive_keyring(&self, _vault_id: uuid::Uuid) -> KeyringKek {
        panic!("this test never opens the vault")
    }
}

/// The live side of the stand-in GUI: records what scripts type into tabs.
#[derive(Default)]
struct GuiTabs {
    sent: Mutex<Vec<(u64, String)>>,
    /// The origin of every prompt that reached the stand-in GUI; each is confirmed.
    prompts: Mutex<Vec<CallOrigin>>,
    /// The forms that reached the stand-in GUI.
    forms: Mutex<Vec<FormRequest>>,
    /// How the stand-in answers a form: `None` leaves it open until the caller gives up.
    form_answer: Mutex<Option<UiAnswer>>,
    /// Forms the caller gave up on while they were open.
    withdrawn: Arc<AtomicUsize>,
    /// The tabs `tabs.list` reports.
    open: Mutex<Vec<TabInfo>>,
    /// The script and the name of every script secret read that reached the stand-in GUI;
    /// each is answered with [`GUI_SECRET`].
    secret_reads: Mutex<Vec<(String, String)>>,
}

/// What the stand-in GUI's vault holds under every script secret name.
const GUI_SECRET: &str = "nbt_gui-held-token";

/// Counts a form that stopped being shown without an answer.
struct Withdrawal(Arc<AtomicUsize>);

impl Drop for Withdrawal {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl Host for GuiTabs {
    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        let open = self.open.lock().expect("lock").clone();
        Box::pin(async move { Ok(open) })
    }

    fn connect(&self, _session: SessionId) -> HostFuture<'_, TabInfo> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "not in this test")) })
    }

    fn disconnect(&self, _tab: TabId) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn send(&self, tab: TabId, bytes: Vec<u8>) -> HostFuture<'_, SendResult> {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        self.sent.lock().expect("lock").push((tab.0, text));
        Box::pin(async { Ok(SendResult::default()) })
    }

    fn read_screen(&self, _tab: TabId) -> HostFuture<'_, ScreenText> {
        Box::pin(async { Err(ApiError::not_found("no tab")) })
    }

    fn read_scrollback(&self, _tab: TabId, _lines: u32) -> HostFuture<'_, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn wait_for(&self, _tab: TabId, _pattern: WaitPattern) -> HostFuture<'_, WaitMatch> {
        Box::pin(std::future::pending())
    }

    fn broadcast(
        &self,
        _target: SendTarget<TabId>,
        _bytes: Vec<u8>,
        _caller: BroadcastCaller,
    ) -> HostFuture<'_, Vec<TabId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn invoke_button(&self, _tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn vault_usernames(
        &self,
        _ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, std::collections::HashMap<CredentialRef, String>> {
        Box::pin(async { Ok(Default::default()) })
    }

    fn resolve_password(
        &self,
        _origin: CallOrigin,
        _id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Err(ApiError::denied("never over RPC")) })
    }

    fn script_secret(
        &self,
        _origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
    ) -> HostFuture<'_, Secret<String>> {
        self.secret_reads
            .lock()
            .expect("lock")
            .push((script.to_string(), name.to_string()));
        Box::pin(async { Ok(Secret::new(GUI_SECRET.to_owned())) })
    }

    fn ui(&self, origin: CallOrigin, prompt: UiPrompt) -> HostFuture<'_, UiAnswer> {
        self.prompts.lock().expect("lock").push(origin);
        let UiPrompt::Form(form) = prompt else {
            return Box::pin(async { Ok(UiAnswer::Confirm(true)) });
        };
        self.forms.lock().expect("lock").push(form);
        let answer = self.form_answer.lock().expect("lock").clone();
        let withdrawn = self.withdrawn.clone();
        Box::pin(async move {
            match answer {
                Some(answer) => Ok(answer),
                None => {
                    let _open = Withdrawal(withdrawn);
                    std::future::pending().await
                }
            }
        })
    }
}

/// A private endpoint for one test.
fn test_endpoint(dir: &Path) -> Endpoint {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    #[cfg(windows)]
    {
        let _ = dir;
        Endpoint::pipe(format!(
            r"\\.\pipe\transitus-cli-test-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst),
            uuid::Uuid::new_v4().simple()
        ))
    }
    #[cfg(unix)]
    {
        let unique = dir.join(format!("rt{}", NEXT.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir(&unique).expect("runtime dir");
        Endpoint::in_runtime_dir(Some(unique.as_os_str())).expect("endpoint")
    }
}

/// A real local API server over its own store, standing in for a running GUI.
struct Gui {
    api: Arc<Api>,
    tabs: Arc<GuiTabs>,
    owner: String,
    auth: Arc<Authenticator>,
    endpoint: Endpoint,
    handle: Option<RpcHandle>,
    runtime: tokio::runtime::Runtime,
    _dir: TempDir,
}

impl Gui {
    /// A GUI that gives owner rights to this test process, as Transitus does to the CLI
    /// installed with it.
    fn start() -> Self {
        Self::handing_off(OwnerHandoff::Process(std::process::id()))
    }

    fn handing_off(handoff: OwnerHandoff) -> Self {
        let dir = tempfile::tempdir().expect("gui dir");
        let tabs = Arc::new(GuiTabs::default());
        let api = Arc::new(
            Api::open(
                &dir.path().join("data"),
                LockedFields::default(),
                tabs.clone(),
            )
            .expect("gui api"),
        );
        let owner = BearerToken::generate().expect("owner");
        let owner_text = owner.expose().to_owned();
        let endpoint = test_endpoint(dir.path());
        let runtime = transitus_cli::runtime().expect("runtime");
        let auth = Arc::new(Authenticator::new(owner));
        let handle = {
            let _entered = runtime.enter();
            RpcServer::new(api.clone(), auth.clone())
                .with_owner_handoff(handoff)
                .start(LocalApiState::Enabled, &endpoint)
                .expect("server")
        };
        Self {
            api,
            tabs,
            owner: owner_text,
            auth,
            endpoint,
            handle: Some(handle),
            runtime,
            _dir: dir,
        }
    }

    fn call(&self, method: &str, params: Value) -> Value {
        let request = Request::from_json(method, params).expect("request");
        self.runtime
            .block_on(self.api.call(request, &CancelToken::new()))
            .expect("call")
    }
}

impl Drop for Gui {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.runtime.block_on(handle.shutdown());
        }
    }
}

/// A CLI run's machine: its own data directory, scripts folder and log.
struct Lab {
    dir: TempDir,
    endpoint: Option<Endpoint>,
    python: PythonConfig,
    builtin: BuiltinLibrary,
}

impl Lab {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("lab"),
            endpoint: None,
            python: PythonConfig::installed(Path::new("no-such-install")),
            builtin: BuiltinLibrary::default(),
        }
    }

    /// A lab that would find `gui` as the running Transitus.
    fn next_to(gui: &Gui) -> Self {
        Self {
            endpoint: Some(gui.endpoint.clone()),
            ..Self::new()
        }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn log(&self) -> PathBuf {
        self.dir.path().join("run.log")
    }

    fn script(&self, name: &str, source: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, source).expect("script");
        path
    }

    fn environment(&self) -> Environment {
        Environment {
            paths: Paths::portable(&self.data()),
            endpoint: self.endpoint.clone(),
            python: self.python.clone(),
            builtin: self.builtin.clone(),
            keys: Arc::new(NoKeys),
            policy: Arc::new(FixedPolicy {
                forbidden: false,
                script_secrets_forbidden: false,
                sources: SourcePolicy::default(),
            }),
            sources: Arc::new(InstalledBackends),
            console: Box::new(SystemConsole),
            account: "test-account".to_owned(),
        }
    }

    /// Runs `run-script <line...>` from no terminal (as cron does) and returns how it ended and
    /// what the log file holds.
    fn run(&self, line: &[&str]) -> (Exit, String) {
        self.run_from(line, false)
    }

    /// As [`Lab::run`], with standard input a terminal or not.
    fn run_from(&self, line: &[&str], terminal: bool) -> (Exit, String) {
        let args = parse(line);
        let env = self.environment();
        let output = Arc::new(Output::new(Some(&self.log())).expect("log"));
        let runtime = transitus_cli::runtime().expect("runtime");
        let exit = ScriptRun::new(&args, &env, output, &runtime, CancelToken::new())
            .with_terminal(terminal)
            .execute();
        let log = std::fs::read_to_string(self.log()).unwrap_or_default();
        std::fs::remove_file(self.log()).ok();
        (exit, log)
    }

    /// The API over this lab's own store, to check what a headless run left.
    fn store(&self) -> Api {
        Api::open(
            &self.data(),
            LockedFields::default(),
            Arc::new(HeadlessHost::default()),
        )
        .expect("api")
    }
}

fn parse(line: &[&str]) -> RunScriptArgs {
    let full = ["transitus-cli", "run-script"].iter().chain(line);
    match CommandLine::try_parse_from(full)
        .expect("arguments")
        .command
    {
        Command::RunScript(args) => args,
        _ => unreachable!("run-script was given"),
    }
}

fn call(api: &Api, method: &str, params: Value) -> Value {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let request = Request::from_json(method, params).expect("request");
    runtime
        .block_on(api.call(request, &CancelToken::new()))
        .expect("call")
}

fn names(list: &Value) -> Vec<String> {
    let mut names: Vec<String> = list
        .as_array()
        .expect("array")
        .iter()
        .map(|item| item["name"].as_str().expect("name").to_owned())
        .collect();
    names.sort();
    names
}

fn example(path: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(path)
        .to_string_lossy()
        .into_owned()
}

fn output_lines(log: &str) -> Vec<&str> {
    log.lines().filter(|line| !line.starts_with('[')).collect()
}

#[test]
fn headless_lua_and_javascript_runs_change_the_store_in_the_gui_format() {
    let lab = Lab::new();
    let data = lab.data().to_string_lossy().into_owned();
    let lua = example("lua/bulk-create-from-csv.lua");
    let js = example("js/update-jump-host.js");

    let (created, log) = lab.run(&[&lua, "--data-dir", &data]);
    assert_eq!(created, Exit::Success, "{log}");
    assert_eq!(
        output_lines(&log),
        [
            "created core-sw1",
            "created core-sw2",
            "created edge-rtr1",
            "done: 3 created in folder Imported"
        ]
    );
    assert!(log.contains("headless on"), "{log}");
    let (applied, log) = lab.run(&[
        &js,
        "--data-dir",
        &data,
        "--arg",
        "jump=core-sw1",
        "--arg",
        "match=edge",
        "--arg",
        "apply=true",
    ]);
    assert_eq!(applied, Exit::Success, "{log}");
    assert_eq!(output_lines(&log), ["updated edge-rtr1", "done: 1 updated"]);
    assert!(log.contains("(arguments: jump, match, apply)"), "{log}");
    assert!(
        !log.contains("jump="),
        "argument values stay out of the log: {log}"
    );

    // The session tree reads the same files the run wrote.
    let store = lab.store();
    let sessions = call(&store, "sessions.list", Value::Null);
    assert_eq!(names(&sessions), ["core-sw1", "core-sw2", "edge-rtr1"]);
    let tree = TypedStore::<StoredSession>::open(&lab.data(), 5).expect("store");
    let edge = sessions
        .as_array()
        .expect("array")
        .iter()
        .find(|s| s["name"] == "edge-rtr1")
        .expect("edge");
    let id: SessionId = serde_json::from_value(edge["id"].clone()).expect("id");
    let stored = tree.load(id).expect("loads like the GUI").into_value();
    assert_eq!(stored.name, "edge-rtr1");
    assert!(stored.protocol.proxy().is_some(), "jump host saved");
}

#[test]
fn a_headless_run_has_no_tabs_and_no_vault() {
    let lab = Lab::new();
    let script = lab.script(
        "live.lua",
        r#"
        -- transitus:capabilities
        -- api = ["tabs:read", "tabs:write", "tabs:any", "vault:list"]
        print(#transitus.tabs.list())
        local ok, err = pcall(transitus.tabs.send_text, { tab = 1, text = "x" })
        print(ok, string.find(tostring(err), "no tab 1 is open", 1, true) ~= nil)
        ok, err = pcall(transitus.vault.list)
        print(ok, string.find(tostring(err), "there is no vault in", 1, true) ~= nil)
        "#,
    );
    support::approve(&lab.data(), None, &script);
    let data = lab.data().to_string_lossy().into_owned();

    let (exit, log) = lab.run(&[&script.to_string_lossy(), "--data-dir", &data]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(output_lines(&log), ["0", "false\ttrue", "false\ttrue"]);
}

#[test]
fn a_headless_run_saves_tagged_sessions_in_a_folder_without_a_vault() {
    let lab = Lab::new();
    let script = lab.script(
        "tagged.lua",
        r#"
        -- transitus:capabilities
        -- api = ["sessions:read", "sessions:write"]
        local session = transitus.sessions.create{
          name = "web", tags = { "lab" }, protocol = { protocol = "Ssh", host = "web.example" },
        }
        session.protocol.host = "web2.example"
        session.tags = { "prod" }
        transitus.sessions.update{ session = session }
        "#,
    );
    let data = lab.data().to_string_lossy().into_owned();

    let (exit, log) = lab.run(&[&script.to_string_lossy(), "--data-dir", &data]);

    assert_eq!(exit, Exit::Success, "{log}");
    let saved = lab.store().store().sessions(None).expect("sessions");
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].tags, ["prod"]);
}

#[test]
fn with_nothing_serving_the_endpoint_the_run_is_headless() {
    let mut lab = Lab::new();
    lab.endpoint = Some(test_endpoint(lab.dir.path()));
    let script = lab.script(
        "folder.lua",
        "-- transitus:capabilities\n-- api = [\"sessions:write\"]\n\
         print(transitus.folders.create{ name = 'Scheduled' }.name)",
    );

    let (exit, log) = lab.run(&[&script.to_string_lossy()]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(
        names(&call(&lab.store(), "folders.list", Value::Null)),
        ["Scheduled"]
    );
}

const FOLDER_SCRIPT: &str = "print(transitus.folders.create{ name = 'Granted' }.name)";

impl Lab {
    /// Writes `FOLDER_SCRIPT` as `granted.lua` in the default library of the lab's data folder
    /// and a grants file entry for it in the lab's config folder.
    fn granted_library_script(&self) -> PathBuf {
        let library = self.data().join("scripts");
        let config = self.data().join("config");
        std::fs::create_dir_all(&library).expect("library");
        std::fs::create_dir_all(&config).expect("config");
        let script = library.join("granted.lua");
        std::fs::write(&script, FOLDER_SCRIPT).expect("script");
        let sha256 = transitus_script::host::Script::new(&script, FOLDER_SCRIPT).sha256();
        std::fs::write(
            config.join("script-grants.toml"),
            format!(
                "[[grant]]\nscript = \"granted.lua\"\nsha256 = \"{sha256}\"\n\
                 api = [\"sessions:write\"]\n"
            ),
        )
        .expect("grants");
        script
    }
}

#[test]
fn a_grant_in_the_config_folder_lets_a_library_script_run_and_not_a_copy_outside() {
    let lab = Lab::new();
    let script = lab.granted_library_script();
    let outside = lab.script("granted.lua", FOLDER_SCRIPT);
    let data = lab.data().to_string_lossy().into_owned();

    let (copy, copy_log) = lab.run(&[&outside.to_string_lossy(), "--data-dir", &data]);
    let (exit, log) = lab.run(&[&script.to_string_lossy(), "--data-dir", &data]);

    assert_ne!(copy, Exit::Success, "{copy_log}");
    assert!(copy_log.contains("sessions:write"), "{copy_log}");
    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(output_lines(&log), ["Granted"]);
    assert_eq!(
        names(&call(&lab.store(), "folders.list", Value::Null)),
        ["Granted"]
    );
}

#[test]
fn against_a_running_gui_every_call_goes_to_its_api_and_shows_up_at_once() {
    let gui = Gui::start();
    let mut events = gui.api.events().subscribe();
    let lab = Lab::next_to(&gui);
    let script = lab.script(
        "live.lua",
        r#"
        -- transitus:capabilities
        -- api = ["sessions:write", "tabs:write"]
        local folder = transitus.folders.create{ name = "Live" }
        local session = transitus.sessions.create{
            folder = folder.id, name = "from-cli",
            protocol = { protocol = "Ssh", host = "10.0.0.9", port = 22, auth_method = "Password" },
        }
        transitus.tabs.send_text{ tab = 7, text = "show version\r" }
        local ok, err = pcall(transitus.vault.resolve, { id = "6f0b5a2e-0000-4000-8000-000000000001" })
        print(session.name, ok)
        "#,
    );

    gui.open_tab(7, None);

    let (exit, log) = lab.run(&[&script.to_string_lossy(), "--tab", "7"]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert!(log.contains("against the running Transitus"), "{log}");
    assert!(log.contains("bound to tab 7"), "{log}");
    assert_eq!(output_lines(&log), ["from-cli\tfalse"]);
    assert_eq!(names(&gui.call("sessions.list", Value::Null)), ["from-cli"]);
    assert_eq!(
        *gui.tabs.sent.lock().expect("lock"),
        [(7, "show version\r".to_owned())]
    );
    assert!(!lab.data().exists(), "the CLI never touched a store itself");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut created = false;
    while Instant::now() < deadline && !created {
        created = matches!(events.try_recv(), Ok(Event::SessionCreated { .. }));
    }
    assert!(created, "the GUI published the new session");
}

impl Gui {
    /// Opens tab `id` showing saved session `session`, if any.
    fn open_tab(&self, id: u64, session: Option<&Value>) {
        let session = session.map(|saved| saved["id"].clone());
        let tab = serde_json::from_value(serde_json::json!({
            "id": id, "session": session, "title": format!("tab {id}"), "kind": "terminal",
            "state": { "state": "connected" },
        }))
        .expect("tab");
        self.tabs.open.lock().expect("lock").push(tab);
    }

    /// Saves a Telnet session named `name` in the stand-in GUI's store.
    fn saved(&self, name: &str) -> Value {
        self.call(
            "sessions.create",
            serde_json::json!({
                "name": name,
                "protocol": { "protocol": "Telnet", "host": "10.0.0.1", "port": 23,
                              "terminal_type": "xterm" },
            }),
        )
    }

    fn sent_to(&self) -> Vec<u64> {
        let sent = self.tabs.sent.lock().expect("lock");
        sent.iter().map(|(tab, _)| *tab).collect()
    }
}

/// Types into tabs 3 and 9 and reports how each went, then counts the saved sessions.
const SEND_TWO: &str = r#"
// transitus:capabilities
// api = ["sessions:read", "tabs:write"]
for (const tab of [3, 9]) {
    try {
        await transitus.tabs.send_text({ tab, text: "x" });
        console.log(tab, "sent");
    } catch (err) {
        console.log(tab, err.kind);
    }
}
console.log((await transitus.sessions.list()).length);
"#;

#[test]
fn tab_binds_a_forwarded_run_to_a_tab_id_or_a_session_name() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let core = gui.saved("core-sw1");
    gui.open_tab(3, Some(&core));
    gui.open_tab(9, None);
    let script = lab.script("send.js", SEND_TWO);
    let script = script.to_string_lossy();

    let (by_id, id_log) = lab.run(&[&script, "--tab", "3"]);
    let (by_name, name_log) = lab.run(&[&script, "--tab", "core-sw1"]);
    let (unbound, unbound_log) = lab.run(&[&script]);

    assert_eq!(by_id, Exit::Success, "{id_log}");
    assert_eq!(by_name, Exit::Success, "{name_log}");
    assert_eq!(unbound, Exit::Success, "{unbound_log}");
    for log in [&id_log, &name_log] {
        assert_eq!(
            output_lines(log),
            ["3 sent", "9 tab_out_of_scope", "1"],
            "{log}"
        );
    }
    assert_eq!(
        output_lines(&unbound_log),
        ["3 tab_not_bound", "9 tab_not_bound", "1"]
    );
    assert_eq!(gui.sent_to(), [3, 3]);
}

#[test]
fn tab_refuses_to_start_when_it_names_no_open_tab_or_several() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let edge = gui.saved("edge");
    gui.open_tab(3, Some(&edge));
    gui.open_tab(4, Some(&edge));
    let script = lab.script("send.js", SEND_TWO);
    let script = script.to_string_lossy();

    let (ambiguous, ambiguous_log) = lab.run(&[&script, "--tab", "edge"]);
    let (missing, missing_log) = lab.run(&[&script, "--tab", "5"]);
    let (headless, headless_log) = Lab::new().run(&[&script, "--tab", "3"]);

    assert_eq!(ambiguous, Exit::Usage, "{ambiguous_log}");
    assert!(ambiguous_log.contains("tabs 3, 4"), "{ambiguous_log}");
    assert_eq!(missing, Exit::Usage, "{missing_log}");
    assert_eq!(headless, Exit::Usage, "{headless_log}");
    assert!(
        headless_log.contains("--tab needs a running Transitus"),
        "{headless_log}"
    );
    for log in [&ambiguous_log, &missing_log, &headless_log] {
        assert!(
            output_lines(log)
                .iter()
                .all(|line| line.starts_with("transitus-cli:")),
            "the script never started: {log}"
        );
    }
    assert!(gui.sent_to().is_empty());
}

#[test]
fn a_forwarded_run_honours_the_grants_file_too() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.granted_library_script();

    let (exit, log) = lab.run(&[&script.to_string_lossy()]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert!(log.contains("against the running Transitus"), "{log}");
    assert_eq!(names(&gui.call("folders.list", Value::Null)), ["Granted"]);
}

#[test]
fn a_forwarded_run_reads_a_script_secret_as_its_library_script_and_creates_no_settings() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.data().join("scripts").join("network").join("sync.lua");
    std::fs::create_dir_all(script.parent().expect("parent")).expect("library");
    std::fs::write(
        &script,
        format!(
            "-- transitus:capabilities\n-- api = [\"secrets:read\"]\n-- secrets = [\"netbox\"]\n\
             local value = transitus.secrets.get{{ name = 'netbox' }}.value\n\
             print(value == '{GUI_SECRET}', value)\n"
        ),
    )
    .expect("script");

    support::approve(&lab.data(), None, &script);
    let (refused, refused_log) = lab.run(&[&script.to_string_lossy()]);
    gui.auth.allow_owner_script_claims(true);
    let (exit, log) = lab.run(&[&script.to_string_lossy()]);

    assert_ne!(refused, Exit::Success, "{refused_log}");
    assert!(refused_log.contains("act as a script"), "{refused_log}");
    assert_eq!(exit, Exit::Success, "{log}");
    assert!(log.contains("against the running Transitus"), "{log}");
    assert_eq!(output_lines(&log), ["true\t<secret>"], "{log}");
    assert_eq!(
        *gui.tabs.secret_reads.lock().expect("lock"),
        [("network/sync.lua".to_owned(), "netbox".to_owned())]
    );
    assert!(
        !lab.data().join("config").join("settings.toml").exists(),
        "a forwarded run reads no settings it does not have"
    );
}

#[test]
fn a_running_gui_that_hands_owner_rights_to_another_program_is_a_connection_failure() {
    let elsewhere = PathBuf::from("no-such-folder").join("transitus-cli");
    let others = [
        Gui::handing_off(OwnerHandoff::Nobody),
        Gui::handing_off(OwnerHandoff::Process(std::process::id() + 1)),
        Gui::handing_off(OwnerHandoff::Executable(elsewhere)),
    ];

    for gui in &others {
        let lab = Lab::next_to(gui);
        let script = lab.script("noop.lua", "print('never')");
        let script = script.to_string_lossy();

        let (refused, log) = lab.run(&[&script]);
        let (headless, _) = lab.run(&[&script, "--headless"]);

        assert_eq!(refused, Exit::Connection, "{log}");
        assert!(
            log.contains("does not let this program act for you") && log.contains("--headless"),
            "{log}"
        );
        assert_eq!(headless, Exit::Success, "--headless never contacts the GUI");
    }
}

#[test]
fn the_run_timeout_abandons_a_call_the_gui_is_still_waiting_on() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.script(
        "wait.lua",
        "-- transitus:capabilities\n-- api = [\"tabs:read\", \"tabs:any\"]\n\
         transitus.tabs.wait_for{ tab = 1, pattern = 'never', timeout_ms = 600000 }",
    );
    support::approve(&lab.data(), None, &script);
    let started = Instant::now();

    let (exit, log) = lab.run(&[&script.to_string_lossy(), "--timeout", "1"]);
    let after = lab.script(
        "after.lua",
        "-- transitus:capabilities\n-- api = [\"tabs:read\"]\nprint(#transitus.tabs.list())",
    );
    let (next, next_log) = lab.run(&[&after.to_string_lossy()]);

    assert_eq!(exit, Exit::TimedOut, "{log}");
    assert!(started.elapsed() < Duration::from_secs(20));
    assert_eq!(next, Exit::Success, "the GUI still serves: {next_log}");
}

#[test]
fn two_headless_runs_on_one_store_serialize_on_the_store_lock() {
    let lab = Lab::new();
    let signals = lab.dir.path().join("signals");
    std::fs::create_dir(&signals).expect("signals");
    let holder = lab.script(
        "holder.lua",
        r#"-- transitus:capabilities
-- api = ["sessions:write"]
-- filesystem = ["signals"]
transitus.folders.create{ name = "First" }
transitus.fs.write{ path = "signals/started", text = "1" }
local released = false
while not released do
    for _, name in ipairs(transitus.fs.list{ path = "signals" }) do
        if name == "release" then released = true end
    end
end
"#,
    );
    let second = lab.script(
        "second.lua",
        "-- transitus:capabilities\n-- api = [\"sessions:write\"]\n\
         transitus.folders.create{ name = 'Second' }",
    );
    let data = lab.data().to_string_lossy().into_owned();
    let first = std::thread::spawn({
        let (holder, data) = (holder.to_string_lossy().into_owned(), data.clone());
        let args = parse(&[&holder, "--data-dir", &data, "--timeout", "60"]);
        let env = lab.environment();
        move || {
            let runtime = transitus_cli::runtime().expect("runtime");
            let output = Arc::new(Output::console());
            ScriptRun::new(&args, &env, output, &runtime, CancelToken::new()).execute()
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while !signals.join("started").exists() {
        assert!(Instant::now() < deadline, "the first run never started");
        std::thread::sleep(Duration::from_millis(20));
    }

    let (busy, log) = lab.run(&[&second.to_string_lossy(), "--data-dir", &data]);
    std::fs::write(signals.join("release"), "").expect("release");
    let (waited, _) = lab.run(&[
        &second.to_string_lossy(),
        "--data-dir",
        &data,
        "--lock-wait",
        "30",
    ]);

    assert_eq!(busy, Exit::StoreBusy);
    assert!(log.contains("another headless run"), "{log}");
    assert_eq!(first.join().expect("first run"), Exit::Success);
    assert_eq!(waited, Exit::Success);
    assert_eq!(
        names(&call(&lab.store(), "folders.list", Value::Null)),
        ["First", "Second"]
    );
}

#[test]
fn a_held_store_lock_is_waited_for_up_to_lock_wait() {
    let lab = Lab::new();
    let script = lab.script(
        "one.lua",
        "-- transitus:capabilities\n-- api = [\"sessions:write\"]\n\
         transitus.folders.create{ name = 'One' }",
    );
    let data = lab.data().to_string_lossy().into_owned();
    let lock = StoreLock::acquire(&lab.data(), Duration::ZERO).expect("lock");
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(lock);
    });

    let (exit, log) = lab.run(&[
        &script.to_string_lossy(),
        "--data-dir",
        &data,
        "--lock-wait",
        "20",
    ]);
    release.join().expect("release");

    assert_eq!(exit, Exit::Success, "{log}");
}

#[test]
fn a_python_run_is_refused_while_the_local_api_is_off() {
    let lab = Lab::new();
    let store = open_store(&lab.data().join("config")).expect("settings");
    store
        .save(&UserSettings {
            local_api_enabled: false,
            ..UserSettings::default()
        })
        .expect("save");
    let script = lab.script("job.py", "print('never runs')\n");
    let data = lab.data().to_string_lossy().into_owned();

    let (exit, log) = lab.run(&[&script.to_string_lossy(), "--data-dir", &data]);

    assert_eq!(exit, Exit::Refused);
    assert!(log.contains("turned off in the settings"), "{log}");
    assert!(!log.contains("never runs"));
}

#[test]
fn each_failure_has_its_exit_code() {
    let lab = Lab::new();
    let data = lab.data().to_string_lossy().into_owned();
    let failing = lab.script("failing.lua", "error('boom')");
    let spinning_lua = lab.script("spin.lua", "while true do end");
    let spinning_js = lab.script("spin.js", "for (;;) {}");
    let notes = lab.script("notes.txt", "");
    let missing = lab.dir.path().join("missing.lua");
    let run = |script: &Path, extra: &[&str]| {
        let script = script.to_string_lossy().into_owned();
        let mut line = vec![script.as_str(), "--data-dir", &data];
        line.extend_from_slice(extra);
        lab.run(&line)
    };

    let (failed, failed_log) = run(&failing, &[]);
    let (lua_timeout, timeout_log) = run(&spinning_lua, &["--timeout", "1"]);
    let (js_timeout, _) = run(&spinning_js, &["--timeout", "1"]);
    let (unknown, unknown_log) = run(&notes, &[]);
    let (absent, _) = run(&missing, &[]);
    let not_a_folder = lab.script("not-a-folder", "");
    let (broken, broken_log) = lab.run(&[
        &failing.to_string_lossy(),
        "--data-dir",
        &not_a_folder.to_string_lossy(),
    ]);

    assert_eq!(failed, Exit::ScriptFailed);
    assert!(
        failed_log.contains("error: Lua:") && failed_log.contains("boom"),
        "{failed_log}"
    );
    assert!(
        failed_log.contains("exit 1 (script failed)"),
        "{failed_log}"
    );
    // The engines' own wall clock ends a script that the timer did not stop as a plain script
    // failure, so `TimedOut` already proves the timer stopped the spinning script in time.
    assert_eq!(lua_timeout, Exit::TimedOut);
    assert_eq!(js_timeout, Exit::TimedOut);
    assert!(
        timeout_log.contains("exceeded --timeout (1 s)"),
        "{timeout_log}"
    );
    assert_eq!(unknown, Exit::Usage);
    assert!(unknown_log.contains(".txt"), "{unknown_log}");
    assert_eq!(absent, Exit::Usage);
    assert_eq!(broken, Exit::Internal, "{broken_log}");
}

#[test]
fn an_interrupt_ends_the_run_with_its_own_code() {
    let lab = Lab::new();
    let script = lab.script("spin.lua", "while true do end");
    let data = lab.data().to_string_lossy().into_owned();
    let args = parse(&[&script.to_string_lossy(), "--data-dir", &data]);
    let env = lab.environment();
    let runtime = transitus_cli::runtime().expect("runtime");
    let cancel = CancelToken::new();
    let interrupt = cancel.clone();
    let ctrl_c = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        interrupt.cancel();
    });

    let exit = ScriptRun::new(&args, &env, Arc::new(Output::console()), &runtime, cancel).execute();
    ctrl_c.join().expect("interrupt");

    assert_eq!(exit, Exit::Interrupted);
    assert_eq!(exit.code(), 130);
}

fn test_python(test: &str) -> Option<PathBuf> {
    static FOUND: OnceLock<Option<PathBuf>> = OnceLock::new();
    let found = FOUND.get_or_init(find_python).clone();
    if found.is_none() {
        assert!(
            std::env::var_os("TRANSITUS_REQUIRE_PYTHON").is_none(),
            "TRANSITUS_REQUIRE_PYTHON is set but no Python 3.11+ was found (set TRANSITUS_PYTHON)"
        );
        eprintln!(
            "SKIPPED {test}: no Python 3.11+ interpreter found; set TRANSITUS_PYTHON to one \
             (TRANSITUS_REQUIRE_PYTHON=1 makes this a failure)"
        );
    }
    found
}

fn find_python() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("TRANSITUS_PYTHON") {
        let interpreter = Interpreter::probe(Path::new(&path))
            .unwrap_or_else(|err| panic!("TRANSITUS_PYTHON is not usable: {err}"));
        return Some(interpreter.executable().to_owned());
    }
    let mut candidates = Vec::new();
    if cfg!(windows)
        && let Ok(output) = Process::new("py")
            .args(["-3", "-c", "import sys; print(sys.executable)"])
            .output()
        && output.status.success()
    {
        candidates.push(PathBuf::from(
            String::from_utf8_lossy(&output.stdout).trim(),
        ));
    }
    candidates.extend(["python3", "python"].map(PathBuf::from));
    candidates
        .iter()
        .find_map(|candidate| Interpreter::probe(candidate).ok())
        .map(|interpreter| interpreter.executable().to_owned())
}

fn with_python(lab: &mut Lab, interpreter: PathBuf) {
    lab.python = PythonConfig {
        interpreter: InterpreterSource::System(interpreter),
        client_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/python"),
    };
}

const PYTHON_SCRIPT: &str = "# transitus:capabilities\n\
# api = [\"sessions:read\", \"sessions:write\"]\n\
import sys\n\
from transitus import TransitusClient\n\
with TransitusClient.connect() as transitus:\n\
\tfolder = transitus.folders.create(name=sys.argv[1].split('=', 1)[1])\n\
\tprint('created', folder['name'], len(transitus.folders.list()))\n";

#[test]
fn a_headless_python_run_talks_to_a_temporary_private_local_api() {
    let Some(python) = test_python("a_headless_python_run_talks_to_a_temporary_private_local_api")
    else {
        return;
    };
    let mut lab = Lab::new();
    with_python(&mut lab, python);
    let script = lab.script("job.py", PYTHON_SCRIPT);
    let data = lab.data().to_string_lossy().into_owned();

    let (exit, log) = lab.run(&[
        &script.to_string_lossy(),
        "--data-dir",
        &data,
        "--arg",
        "name=FromPython",
    ]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(output_lines(&log), ["created FromPython 1"]);
    assert_eq!(
        names(&call(&lab.store(), "folders.list", Value::Null)),
        ["FromPython"]
    );
}

#[test]
fn a_python_run_against_a_running_gui_uses_a_token_the_gui_issued() {
    let Some(python) =
        test_python("a_python_run_against_a_running_gui_uses_a_token_the_gui_issued")
    else {
        return;
    };
    let gui = Gui::start();
    let mut lab = Lab::next_to(&gui);
    with_python(&mut lab, python);
    let script = lab.script("job.py", PYTHON_SCRIPT);

    let (exit, log) = lab.run(&[&script.to_string_lossy(), "--arg", "name=Live"]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(output_lines(&log), ["created Live 1"]);
    assert_eq!(names(&gui.call("folders.list", Value::Null)), ["Live"]);
    assert!(!lab.data().exists());
    assert!(!log.contains(&gui.owner));
}

const ASK_SCRIPT: &str = "-- transitus:capabilities\n-- api = [\"ui:prompt\"]\n\
                          print(transitus.ui.confirm{ title = 'Go?' }.confirmed)";
const ASK_WITH_DEFAULT: &str = "-- transitus:capabilities\n-- api = [\"ui:prompt\"]\n\
                                print(transitus.ui.confirm{ title = 'Go?', default = false }.confirmed)";

#[test]
fn a_headless_run_is_unattended_even_from_a_terminal() {
    let lab = Lab::new();
    let asking = lab.script("ask.lua", ASK_SCRIPT);
    let defaulted = lab.script("default.lua", ASK_WITH_DEFAULT);
    let data = lab.data().to_string_lossy().into_owned();

    let (failed, log) = lab.run_from(&[&asking.to_string_lossy(), "--data-dir", &data], true);
    let (answered, answered_log) =
        lab.run_from(&[&defaulted.to_string_lossy(), "--data-dir", &data], true);

    assert_eq!(failed, Exit::ScriptFailed, "{log}");
    assert!(log.contains("unattended"), "{log}");
    assert_eq!(answered, Exit::Success, "{answered_log}");
    assert_eq!(output_lines(&answered_log), ["false"]);
}

#[test]
fn only_a_run_from_a_terminal_against_a_running_gui_may_ask_the_user() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.script("ask.lua", ASK_SCRIPT);
    let script = script.to_string_lossy();

    let (cron, cron_log) = lab.run_from(&[&script], false);
    let (flagged, flagged_log) = lab.run_from(&[&script, "--non-interactive"], true);
    let asked_before = gui.tabs.prompts.lock().expect("lock").len();
    let (typed, typed_log) = lab.run_from(&[&script], true);

    assert_eq!(cron, Exit::ScriptFailed, "{cron_log}");
    assert_eq!(flagged, Exit::ScriptFailed, "{flagged_log}");
    assert!(cron_log.contains("unattended"), "{cron_log}");
    assert!(flagged_log.contains("unattended"), "{flagged_log}");
    assert_eq!(asked_before, 0, "an unattended run never reached the GUI");
    assert_eq!(typed, Exit::Success, "{typed_log}");
    assert_eq!(output_lines(&typed_log), ["true"]);
    let prompts = gui.tabs.prompts.lock().expect("lock").clone();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].label(), "ask.lua");
    assert!(prompts[0].attended());
    assert!(prompts[0].run().is_some());
}

const PARAMETER_BLOCK: &str = "{c} transitus:parameters\n\
{c} [[parameter]]\n{c} name = \"retries\"\n{c} type = \"integer\"\n{c} default = 2\n\
{c} [[parameter]]\n{c} name = \"folder\"\n{c} type = \"string\"\n{c} required = true\n";

fn lua_parameters() -> String {
    format!(
        "{}print(transitus.args.retries, transitus.args.folder)\n",
        PARAMETER_BLOCK.replace("{c}", "--")
    )
}

impl Gui {
    fn answer_forms_with(&self, answer: UiAnswer) {
        *self.tabs.form_answer.lock().expect("lock") = Some(answer);
    }

    fn forms(&self) -> Vec<FormRequest> {
        self.tabs.forms.lock().expect("lock").clone()
    }
}

fn typed_folder(name: &str) -> UiAnswer {
    UiAnswer::form([("folder".to_owned(), FormValue::Text(name.to_owned()))].into())
}

#[test]
fn a_value_that_does_not_fit_a_declared_parameter_stops_the_run_before_the_engine() {
    let lab = Lab::new();
    let script = lab.script("params.lua", &lua_parameters());
    let script = script.to_string_lossy();

    let (bad, bad_log) = lab.run(&[&script, "--arg", "folder=Lab", "--arg", "retries=abc"]);
    let (fits, fits_log) = lab.run(&[&script, "--arg", "folder=Lab", "--arg", "retries=3"]);

    assert_eq!(bad, Exit::Usage, "{bad_log}");
    assert!(bad_log.contains("`retries`"), "{bad_log}");
    assert!(
        !bad_log.contains("headless on"),
        "the engine never started: {bad_log}"
    );
    assert_eq!(fits, Exit::Success, "{fits_log}");
    assert_eq!(output_lines(&fits_log), ["3\tLab"]);
}

#[test]
fn a_declared_default_applies_and_an_explicit_argument_beats_it() {
    let lab = Lab::new();
    let script = lab.script("params.lua", &lua_parameters());
    let script = script.to_string_lossy();

    let (defaulted, defaulted_log) = lab.run(&[&script, "--arg", "folder=Lab"]);
    let (explicit, explicit_log) = lab.run(&[&script, "--arg", "folder=Lab", "--arg", "retries=9"]);

    assert_eq!(defaulted, Exit::Success, "{defaulted_log}");
    assert_eq!(output_lines(&defaulted_log), ["2\tLab"]);
    assert_eq!(explicit, Exit::Success, "{explicit_log}");
    assert_eq!(output_lines(&explicit_log), ["9\tLab"]);
}

impl Lab {
    /// Saves a default for `parameter` of the script file at `script` in this lab's settings file.
    fn save_default(&self, script: &Path, parameter: &str, value: DefaultValue) {
        let identity = ScriptIdentity::file(&std::fs::canonicalize(script).expect("script path"))
            .expect("identity");
        ScriptSettings::in_config_dir(&self.environment().paths.config)
            .update(&identity, |entry| {
                entry.parameter_mut(parameter).default = Some(value);
            })
            .expect("settings");
    }
}

#[test]
fn a_saved_default_supplies_a_required_parameter_and_an_explicit_argument_beats_it() {
    let lab = Lab::new();
    let script = lab.script("params.lua", &lua_parameters());
    lab.save_default(&script, "folder", DefaultValue::Text("Saved".into()));
    lab.save_default(&script, "retries", DefaultValue::Integer(5));
    let script = script.to_string_lossy();

    let (saved, saved_log) = lab.run(&[&script]);
    let (explicit, explicit_log) =
        lab.run(&[&script, "--arg", "folder=Given", "--arg", "retries=9"]);

    assert_eq!(saved, Exit::Success, "{saved_log}");
    assert_eq!(output_lines(&saved_log), ["5\tSaved"]);
    assert_eq!(explicit, Exit::Success, "{explicit_log}");
    assert_eq!(output_lines(&explicit_log), ["9\tGiven"]);
}

#[test]
fn a_saved_default_the_script_no_longer_accepts_is_ignored_with_a_note() {
    let lab = Lab::new();
    let script = lab.script("params.lua", &lua_parameters());
    lab.save_default(&script, "retries", DefaultValue::Text("many".into()));
    let script = script.to_string_lossy();

    let (exit, log) = lab.run(&[&script, "--arg", "folder=Lab"]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(output_lines(&log).last().copied(), Some("2\tLab"), "{log}");
    assert!(
        log.contains("`retries`") && log.contains("ignored"),
        "{log}"
    );
}

#[test]
fn a_malformed_settings_file_warns_and_the_script_runs_as_declared() {
    let lab = Lab::new();
    let script = lab.script("params.lua", &lua_parameters());
    let config = lab.environment().paths.config;
    std::fs::create_dir_all(&config).expect("config");
    std::fs::write(
        config.join(ScriptSettings::FILE_NAME),
        "version = 1\n[[script]]\nid = \"x.lua\"\nunknown = 1\n",
    )
    .expect("settings");
    let script = script.to_string_lossy();

    let (missing, missing_log) = lab.run(&[&script]);
    let (fits, fits_log) = lab.run(&[&script, "--arg", "folder=Lab"]);

    assert_eq!(missing, Exit::Usage, "{missing_log}");
    assert!(missing_log.contains("`folder`"), "{missing_log}");
    assert_eq!(fits, Exit::Success, "{fits_log}");
    assert_eq!(output_lines(&fits_log).last().copied(), Some("2\tLab"));
    assert!(
        fits_log.contains(ScriptSettings::FILE_NAME) && fits_log.contains("ignored"),
        "{fits_log}"
    );
}
#[test]
fn a_missing_required_parameter_is_a_usage_error_that_never_prompts() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.script("params.lua", &lua_parameters());
    let script = script.to_string_lossy();

    let (cron, cron_log) = lab.run_from(&[&script], false);
    let (typed, typed_log) = lab.run_from(&[&script], true);
    let (flagged, _) = lab.run_from(&[&script, "--non-interactive"], true);

    for (exit, log) in [(cron, cron_log), (typed, typed_log)] {
        assert_eq!(exit, Exit::Usage, "{log}");
        assert!(
            log.contains("`folder`") && log.contains("--arg folder=value"),
            "{log}"
        );
        assert!(!log.contains("against the running Transitus"), "{log}");
    }
    assert_eq!(flagged, Exit::Usage);
    assert!(gui.forms().is_empty(), "no form without --ask");
}

#[test]
fn ask_shows_the_declared_fields_the_command_line_did_not_give_and_runs_with_the_answers() {
    let gui = Gui::start();
    gui.answer_forms_with(typed_folder("Typed"));
    let lab = Lab::next_to(&gui);
    let script = lab.script("params.lua", &lua_parameters());
    let script = script.to_string_lossy();

    let (asked, asked_log) = lab.run_from(&[&script, "--ask"], true);
    let (partly, partly_log) = lab.run_from(&[&script, "--ask", "--arg", "retries=7"], true);
    let (nothing_left, nothing_log) = lab.run_from(
        &[
            &script,
            "--ask",
            "--arg",
            "retries=1",
            "--arg",
            "folder=Given",
        ],
        true,
    );

    assert_eq!(asked, Exit::Success, "{asked_log}");
    assert_eq!(output_lines(&asked_log), ["2\tTyped"]);
    assert_eq!(partly, Exit::Success, "{partly_log}");
    assert_eq!(output_lines(&partly_log), ["7\tTyped"]);
    assert_eq!(nothing_left, Exit::Success, "{nothing_log}");
    assert_eq!(output_lines(&nothing_log), ["1\tGiven"]);
    let forms = gui.forms();
    assert_eq!(forms.len(), 2, "nothing is asked when every value is given");
    let names = |form: &FormRequest| -> Vec<String> {
        form.fields.iter().map(|field| field.name.clone()).collect()
    };
    assert_eq!(names(&forms[0]), ["retries", "folder"]);
    assert_eq!(names(&forms[1]), ["folder"]);
    assert_eq!(forms[0].title.as_deref(), Some("params.lua"));
    let prompts = gui.tabs.prompts.lock().expect("lock").clone();
    assert_eq!(prompts.len(), 2);
    assert!(prompts.iter().all(|origin| {
        origin.label() == "params.lua" && origin.attended() && origin.run().is_some()
    }));
}

#[test]
fn a_dismissed_parameter_form_ends_the_run_as_interrupted() {
    let gui = Gui::start();
    gui.answer_forms_with(UiAnswer::Dismissed);
    let lab = Lab::next_to(&gui);
    let script = lab.script("params.lua", &lua_parameters());

    let (exit, log) = lab.run_from(&[&script.to_string_lossy(), "--ask"], true);

    assert_eq!(exit, Exit::Interrupted, "{log}");
    assert!(log.contains("the parameter form was cancelled"), "{log}");
    assert!(
        output_lines(&log)
            .iter()
            .all(|line| line.contains("cancelled"))
    );
}

#[test]
fn ask_without_a_running_transitus_says_to_pass_the_values_instead() {
    let lab = Lab::new();
    let script = lab.script("params.lua", &lua_parameters());
    let script = script.to_string_lossy();
    let advice = "--ask needs a running Transitus window; pass the values with --arg instead";

    let (absent, absent_log) = lab.run_from(&[&script, "--ask"], true);
    let store = open_store(&lab.data().join("config")).expect("settings");
    store
        .save(&UserSettings {
            local_api_enabled: false,
            ..UserSettings::default()
        })
        .expect("save");
    let (refused, refused_log) = lab.run_from(&[&script, "--ask"], true);

    assert_eq!(absent, Exit::Connection, "{absent_log}");
    assert!(absent_log.contains(advice), "{absent_log}");
    assert_eq!(refused, Exit::Refused, "{refused_log}");
    assert!(
        refused_log.contains("turned off in the settings"),
        "{refused_log}"
    );
    assert!(refused_log.contains(advice), "{refused_log}");
}

#[test]
fn ask_does_not_prompt_a_run_without_a_terminal() {
    let gui = Gui::start();
    gui.answer_forms_with(typed_folder("Typed"));
    let lab = Lab::next_to(&gui);
    let script = lab.script("params.lua", &lua_parameters());

    let (exit, log) = lab.run_from(&[&script.to_string_lossy(), "--ask"], false);

    assert_eq!(exit, Exit::Usage, "{log}");
    assert!(log.contains("needs a terminal"), "{log}");
    assert!(gui.forms().is_empty(), "the GUI was never asked");
}

#[test]
fn ctrl_c_withdraws_a_parameter_form_that_is_still_open() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.script("params.lua", &lua_parameters());
    let args = parse(&[&script.to_string_lossy(), "--ask"]);
    let env = lab.environment();
    let runtime = transitus_cli::runtime().expect("runtime");
    let cancel = CancelToken::new();
    let ctrl_c = std::thread::spawn({
        let (cancel, tabs) = (cancel.clone(), gui.tabs.clone());
        move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            while tabs.forms.lock().expect("lock").is_empty() {
                assert!(Instant::now() < deadline, "the form never reached the GUI");
                std::thread::sleep(Duration::from_millis(10));
            }
            cancel.cancel();
        }
    });

    let exit = ScriptRun::new(&args, &env, Arc::new(Output::console()), &runtime, cancel)
        .with_terminal(true)
        .execute();
    ctrl_c.join().expect("interrupt");

    assert_eq!(exit, Exit::Interrupted);
    let deadline = Instant::now() + Duration::from_secs(30);
    while gui.tabs.withdrawn.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the GUI kept the form open");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn python_parameters(body: &str) -> String {
    format!(
        "{}# transitus:capabilities\n# api = [\"sessions:read\"]\nimport sys\n{body}\n",
        PARAMETER_BLOCK.replace("{c}", "#")
    )
}

#[test]
fn a_python_script_with_the_same_block_is_checked_the_same_way() {
    let lab = Lab::new();
    let script = lab.script("params.py", &python_parameters("print('never runs')"));
    let script = script.to_string_lossy();

    let (bad, bad_log) = lab.run(&[&script, "--arg", "folder=Lab", "--arg", "retries=abc"]);
    let (missing, missing_log) = lab.run(&[&script]);

    assert_eq!(bad, Exit::Usage, "{bad_log}");
    assert!(bad_log.contains("`retries`"), "{bad_log}");
    assert_eq!(missing, Exit::Usage, "{missing_log}");
    assert!(missing_log.contains("--arg folder=value"), "{missing_log}");
    assert!(!bad_log.contains("never runs") && !missing_log.contains("never runs"));
}

#[test]
fn a_python_script_gets_the_declared_defaults() {
    let Some(python) = test_python("a_python_script_gets_the_declared_defaults") else {
        return;
    };
    let mut lab = Lab::new();
    with_python(&mut lab, python);
    let script = lab.script(
        "params.py",
        &python_parameters("print(' '.join(sorted(sys.argv[1:])))"),
    );
    let data = lab.data().to_string_lossy().into_owned();

    let (exit, log) = lab.run(&[
        &script.to_string_lossy(),
        "--data-dir",
        &data,
        "--arg",
        "folder=Lab",
    ]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(output_lines(&log), ["folder=Lab retries=2"]);
}

impl Lab {
    /// Installs `files` (path below the folder, source) as this lab's `builtin-scripts` folder
    /// and returns the folder.
    fn install_builtin(&mut self, files: &[(&str, &str)]) -> PathBuf {
        let root = self.dir.path().join(BuiltinLibrary::DIR_NAME);
        for (name, source) in files {
            let file = root.join(name);
            std::fs::create_dir_all(file.parent().expect("parent")).expect("folder");
            std::fs::write(file, source).expect("builtin script");
        }
        std::fs::create_dir_all(&root).expect("root");
        self.builtin = BuiltinLibrary::new(root.clone());
        root
    }
}

const HELLO: &str = "print('hello', transitus.args.who)\n";

#[test]
fn a_builtin_name_runs_the_installed_file_with_its_arguments() {
    let mut lab = Lab::new();
    let root = lab.install_builtin(&[("linux/hello.lua", HELLO)]);
    let data = lab.data().to_string_lossy().into_owned();

    let (exit, log) = lab.run(&[
        "builtin:linux/hello.lua",
        "--data-dir",
        &data,
        "--arg",
        "who=x",
    ]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(output_lines(&log), ["hello\tx"]);
    assert!(log.contains("run-script builtin:linux/hello.lua"), "{log}");
    assert!(
        !log.contains(&*root.to_string_lossy()),
        "the install path stays out of the log: {log}"
    );
}

#[test]
fn a_builtin_with_declared_parameters_is_checked_and_defaulted_like_any_script() {
    let mut lab = Lab::new();
    lab.install_builtin(&[
        ("linux/params.lua", &lua_parameters()),
        ("linux/params.py", &python_parameters("print('never runs')")),
    ]);
    let data = lab.data().to_string_lossy().into_owned();

    let (bad, bad_log) = lab.run(&[
        "builtin:linux/params.py",
        "--arg",
        "folder=Lab",
        "--arg",
        "retries=abc",
    ]);
    let (defaulted, defaulted_log) = lab.run(&[
        "builtin:linux/params.lua",
        "--data-dir",
        &data,
        "--arg",
        "folder=Lab",
    ]);

    assert_eq!(bad, Exit::Usage, "{bad_log}");
    assert!(bad_log.contains("`retries`"), "{bad_log}");
    assert!(!bad_log.contains("never runs"), "{bad_log}");
    assert_eq!(defaulted, Exit::Success, "{defaulted_log}");
    assert_eq!(output_lines(&defaulted_log), ["2\tLab"]);
}

#[test]
fn a_builtin_run_binds_to_the_tab_it_is_given_and_to_none_otherwise() {
    let gui = Gui::start();
    let mut lab = Lab::next_to(&gui);
    lab.install_builtin(&[("linux/send.js", SEND_TWO)]);
    let core = gui.saved("core-sw1");
    gui.open_tab(3, Some(&core));
    gui.open_tab(9, None);

    let (bound, bound_log) = lab.run(&["builtin:linux/send.js", "--tab", "core-sw1"]);
    let (unattended, unattended_log) =
        lab.run(&["builtin:linux/send.js", "--tab", "3", "--non-interactive"]);
    let (unbound, unbound_log) = lab.run(&["builtin:linux/send.js"]);

    assert_eq!(bound, Exit::Success, "{bound_log}");
    assert_eq!(unattended, Exit::Success, "{unattended_log}");
    for log in [&bound_log, &unattended_log] {
        assert_eq!(
            output_lines(log),
            ["3 sent", "9 tab_out_of_scope", "1"],
            "{log}"
        );
    }
    assert_eq!(unbound, Exit::Success, "{unbound_log}");
    assert_eq!(
        output_lines(&unbound_log),
        ["3 tab_not_bound", "9 tab_not_bound", "1"]
    );
    assert_eq!(gui.sent_to(), [3, 3]);
}

#[test]
fn a_name_that_leaves_the_folder_is_a_usage_error_and_nothing_runs() {
    let mut lab = Lab::new();
    lab.install_builtin(&[("linux/hello.lua", HELLO)]);
    lab.script("escape.lua", "print('escaped')");
    let outside = lab.dir.path().join("outside.lua");
    std::fs::write(&outside, "print('escaped')").expect("outside");
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        &outside,
        lab.dir.path().join("builtin-scripts/linux/link.lua"),
    )
    .expect("link");
    let data = lab.data().to_string_lossy().into_owned();

    for name in [
        "builtin:../escape.lua",
        "builtin:/etc/passwd",
        #[cfg(unix)]
        "builtin:linux/link.lua",
    ] {
        let (exit, log) = lab.run(&[name, "--data-dir", &data]);

        assert_eq!(exit, Exit::Usage, "{name}: {log}");
        assert!(!log.contains("escaped"), "{name}: {log}");
    }
}

#[test]
fn an_unknown_name_lists_what_is_installed_and_no_folder_says_so() {
    let mut lab = Lab::new();
    let (none, none_log) = lab.run(&["builtin:linux/hello.lua"]);
    lab.install_builtin(&[("linux/hello.lua", HELLO), ("linux/a.py", "")]);

    let (unknown, unknown_log) = lab.run(&["builtin:linux/nope.lua"]);

    assert_eq!(none, Exit::Usage, "{none_log}");
    assert!(
        none_log.contains("no built-in scripts are installed"),
        "{none_log}"
    );
    assert_eq!(unknown, Exit::Usage, "{unknown_log}");
    assert!(
        unknown_log.contains("available: builtin:linux/a.py, builtin:linux/hello.lua"),
        "{unknown_log}"
    );
}

#[test]
fn a_relative_path_that_looks_like_a_name_is_a_file() {
    let mut lab = Lab::new();
    lab.install_builtin(&[("x.lua", HELLO)]);

    let (exit, log) = lab.run(&["./builtin:no-such-file.lua"]);

    assert_eq!(exit, Exit::Usage, "{log}");
    assert!(log.contains("could not be read"), "{log}");
    assert!(!log.contains("built-in"), "{log}");
}

impl Lab {
    /// Saves settings with built-in script runs allowed or not, into this lab's config folder.
    fn allow_builtin_runs(&self, allowed: bool) {
        open_store(&self.data().join("config"))
            .expect("settings")
            .save(&UserSettings {
                allow_builtin_script_runs: allowed,
                ..UserSettings::default()
            })
            .expect("save");
    }
}

const BUILTIN_RUNS_OFF: &str = "built-in scripts are not allowed to run";

#[test]
fn a_builtin_run_is_refused_while_built_in_script_runs_are_off_and_runs_again_when_on() {
    let mut lab = Lab::new();
    lab.install_builtin(&[("linux/hello.lua", HELLO)]);
    let library = lab.script("mine.lua", "print('mine')");
    let data = lab.data().to_string_lossy().into_owned();
    lab.allow_builtin_runs(false);

    let (refused, refused_log) = lab.run(&["builtin:linux/hello.lua", "--data-dir", &data]);
    let (own, own_log) = lab.run(&[&library.to_string_lossy(), "--data-dir", &data]);
    lab.allow_builtin_runs(true);
    let (allowed, allowed_log) = lab.run(&["builtin:linux/hello.lua", "--data-dir", &data]);

    assert_eq!(refused, Exit::Refused, "{refused_log}");
    assert!(refused_log.contains(BUILTIN_RUNS_OFF), "{refused_log}");
    assert_eq!(
        own,
        Exit::Success,
        "a script of the user's is not gated: {own_log}"
    );
    assert_eq!(allowed, Exit::Success, "{allowed_log}");
}

#[test]
fn a_builtin_run_without_a_settings_file_is_allowed() {
    let mut lab = Lab::new();
    lab.install_builtin(&[("linux/hello.lua", HELLO)]);
    let data = lab.data().to_string_lossy().into_owned();

    let (exit, log) = lab.run(&["builtin:linux/hello.lua", "--data-dir", &data]);

    assert_eq!(exit, Exit::Success, "{log}");
}

#[test]
fn a_builtin_run_is_refused_against_a_running_transitus_too_and_it_sees_no_call() {
    let gui = Gui::start();
    let mut lab = Lab::next_to(&gui);
    lab.install_builtin(&[("linux/send.js", SEND_TWO)]);
    let core = gui.saved("core-sw1");
    gui.open_tab(3, Some(&core));
    lab.allow_builtin_runs(false);

    let (exit, log) = lab.run(&["builtin:linux/send.js", "--tab", "core-sw1"]);

    assert_eq!(exit, Exit::Refused, "{log}");
    assert!(log.contains(BUILTIN_RUNS_OFF), "{log}");
    assert!(gui.sent_to().is_empty(), "the script never ran");
}

#[test]
fn unreadable_settings_stop_a_builtin_run_but_not_another_script_against_a_running_transitus() {
    let gui = Gui::start();
    let mut lab = Lab::next_to(&gui);
    lab.install_builtin(&[("linux/hello.lua", HELLO)]);
    let library = lab.script("mine.lua", "print('mine')");
    let config = lab.data().join("config");
    std::fs::create_dir_all(&config).expect("config");
    std::fs::write(config.join("settings.toml"), "this is = = not toml").expect("settings");

    let (builtin, builtin_log) = lab.run(&["builtin:linux/hello.lua"]);
    let (own, own_log) = lab.run(&[&library.to_string_lossy()]);

    assert_eq!(builtin, Exit::Internal, "{builtin_log}");
    assert!(
        builtin_log.contains("the settings cannot be read"),
        "{builtin_log}"
    );
    assert_eq!(own, Exit::Success, "{own_log}");
}

#[test]
fn a_forwarded_run_with_a_bound_secret_stops_before_the_script_and_asks_nothing() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.script(
        "bound.lua",
        "-- transitus:parameters\n-- [[parameter]]\n-- name = \"token\"\n\
         -- type = \"secret\"\n-- required = true\nprint('ran')\n",
    );
    let identity = ScriptIdentity::file(&std::fs::canonicalize(&script).expect("script path"))
        .expect("identity");
    ScriptSettings::in_config_dir(&lab.environment().paths.config)
        .update(&identity, |entry| {
            entry.parameter_mut("token").secret =
                Some(ScriptSecretName::parse("netbox").expect("name"));
        })
        .expect("settings");
    let script = script.to_string_lossy();

    let (exit, log) = lab.run_from(&[&script, "--ask"], true);

    assert_eq!(exit, Exit::Usage, "{log}");
    assert!(
        log.contains("`token` is bound to the script secret `netbox`")
            && log.contains("--headless"),
        "{log}"
    );
    assert!(!output_lines(&log).contains(&"ran"), "{log}");
    assert!(gui.forms().is_empty(), "a bound secret is never asked for");
    assert!(gui.tabs.secret_reads.lock().expect("lock").is_empty());
}

/// A script whose required `folder` reads the host of a vault entry, and its path.
fn vault_bound_script(lab: &Lab) -> String {
    let script = lab.script(
        "vault_bound.lua",
        "-- transitus:parameters\n-- [[parameter]]\n-- name = \"folder\"\n\
         -- type = \"string\"\n-- required = true\nprint('ran')\n",
    );
    let identity = ScriptIdentity::file(&std::fs::canonicalize(&script).expect("script path"))
        .expect("identity");
    ScriptSettings::in_config_dir(&lab.environment().paths.config)
        .update(&identity, |entry| {
            entry.parameter_mut("folder").vault = Some(VaultRef {
                entry: CredentialRef::random(),
                field: VaultField::Host,
            });
        })
        .expect("settings");
    script.to_string_lossy().into_owned()
}

#[test]
fn a_vault_bound_parameter_fails_a_forwarded_run_and_a_headless_run_without_the_vault() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = vault_bound_script(&lab);

    let (forwarded, forwarded_log) = lab.run(&[&script]);
    let (headless, headless_log) = lab.run(&[&script, "--headless"]);

    assert_eq!(forwarded, Exit::Usage, "{forwarded_log}");
    assert!(
        forwarded_log.contains("`folder` takes its default from a vault field")
            && forwarded_log.contains("--headless"),
        "{forwarded_log}"
    );
    assert_eq!(headless, Exit::VaultUnavailable, "{headless_log}");
    assert!(
        headless_log.contains("`folder` takes its default from a vault field"),
        "{headless_log}"
    );
    for log in [&forwarded_log, &headless_log] {
        assert!(!output_lines(log).contains(&"ran"), "{log}");
    }
    assert!(gui.forms().is_empty(), "nothing is asked");
}

#[test]
fn a_value_given_for_a_vault_bound_parameter_leaves_the_vault_unread() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = vault_bound_script(&lab);

    let (exit, log) = lab.run(&[&script, "--arg", "folder=/srv", "--headless"]);

    assert_eq!(exit, Exit::Success, "{log}");
    assert!(output_lines(&log).contains(&"ran"), "{log}");
}

/// A person at the terminal (or none) who gives the answers in order and whose screen is kept.
#[derive(Clone)]
struct Answering {
    terminal: bool,
    answers: Arc<Mutex<std::collections::VecDeque<String>>>,
    said: Arc<Mutex<Vec<String>>>,
}

impl Answering {
    fn new(terminal: bool, answers: &[&str]) -> Self {
        Self {
            terminal,
            answers: Arc::new(Mutex::new(
                answers.iter().map(ToString::to_string).collect(),
            )),
            said: Arc::default(),
        }
    }

    fn said(&self) -> String {
        self.said.lock().expect("lock").join("\n")
    }
}

impl Console for Answering {
    fn is_terminal(&self) -> bool {
        self.terminal
    }

    fn is_superuser(&self) -> bool {
        false
    }

    fn say(&self, line: &str) {
        self.said.lock().expect("lock").push(line.to_owned());
    }

    fn read_line(&self) -> std::io::Result<Secret<String>> {
        self.answers
            .lock()
            .expect("lock")
            .pop_front()
            .map(Secret::new)
            .ok_or_else(|| std::io::Error::other("no answer"))
    }

    fn read_password(&self, _prompt: &str) -> std::io::Result<Secret<String>> {
        Err(std::io::Error::other("no password"))
    }
}

const PING_SCRIPT: &str = "-- transitus:capabilities\n-- exec = [\"ping\"]\nprint('ran')";

impl Lab {
    /// `script approve <script>` as `console` answers it.
    fn approve(&self, script: &Path, console: &Answering) -> Result<Exit, Failure> {
        let data = self.data().to_string_lossy().into_owned();
        let script = script.to_string_lossy();
        let line = [
            "transitus-cli",
            "script",
            "approve",
            &script,
            "--data-dir",
            &data,
        ];
        let Command::Script(args) = CommandLine::try_parse_from(line)
            .expect("arguments")
            .command
        else {
            unreachable!("script was given")
        };
        let ScriptAction::Approve(approve) = args.command else {
            unreachable!("approve was given")
        };
        let mut env = self.environment();
        env.console = Box::new(console.clone());
        ScriptApproval::new(&approve, &env).run()
    }

    /// `script revoke <script>`, with what the console said.
    fn revoke(&self, script: &Path) -> (Result<Exit, Failure>, String) {
        let data = self.data().to_string_lossy().into_owned();
        let script = script.to_string_lossy();
        let line = [
            "transitus-cli",
            "script",
            "revoke",
            &script,
            "--data-dir",
            &data,
        ];
        let Command::Script(args) = CommandLine::try_parse_from(line)
            .expect("arguments")
            .command
        else {
            unreachable!("script was given")
        };
        let ScriptAction::Revoke(revoke) = args.command else {
            unreachable!("revoke was given")
        };
        let console = Answering::new(false, &[]);
        let mut env = self.environment();
        env.console = Box::new(console.clone());
        let result = ScriptRevocation::new(&revoke, &env).run();
        (result, console.said())
    }

    /// As [`Lab::run_from`] on a terminal that `console` answers.
    fn run_asked(&self, line: &[&str], console: &Answering) -> (Exit, String) {
        let args = parse(line);
        let mut env = self.environment();
        env.console = Box::new(console.clone());
        let output = Arc::new(Output::new(Some(&self.log())).expect("log"));
        let runtime = transitus_cli::runtime().expect("runtime");
        let exit = ScriptRun::new(&args, &env, output, &runtime, CancelToken::new())
            .with_terminal(true)
            .execute();
        let log = std::fs::read_to_string(self.log()).unwrap_or_default();
        std::fs::remove_file(self.log()).ok();
        (exit, log)
    }

    /// The arguments that run `script` headless on this lab's data directory.
    fn headless_line(&self, script: &Path) -> Vec<String> {
        vec![
            script.to_string_lossy().into_owned(),
            "--data-dir".to_owned(),
            self.data().to_string_lossy().into_owned(),
        ]
    }
}

fn borrowed(line: &[String]) -> Vec<&str> {
    line.iter().map(String::as_str).collect()
}

#[test]
fn an_unattended_headless_run_without_consent_fails_closed_and_names_the_approve_command() {
    let lab = Lab::new();
    let script = lab.script("ping.lua", PING_SCRIPT);

    let (exit, log) = lab.run(&borrowed(&lab.headless_line(&script)));

    assert_ne!(exit, Exit::Success, "{log}");
    assert!(!log.contains("\nran"), "{log}");
    assert!(
        log.contains(&format!(
            "transitus-cli script approve {}",
            script.display()
        )),
        "{log}"
    );
}

#[test]
fn a_forwarded_unattended_run_without_consent_fails_closed_too() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.script("ping.lua", PING_SCRIPT);

    let (exit, log) = lab.run(&[&script.to_string_lossy()]);

    assert_ne!(exit, Exit::Success, "{log}");
    assert!(log.contains("against the running Transitus"), "{log}");
    assert!(log.contains("transitus-cli script approve"), "{log}");
    assert!(!log.contains("\nran"), "{log}");
    assert!(
        gui.tabs.prompts.lock().expect("lock").is_empty(),
        "nobody attends the run, so the window is not asked"
    );
}

#[test]
fn a_forwarded_run_from_a_terminal_asks_the_window_and_remembers_a_yes() {
    let gui = Gui::start();
    let lab = Lab::next_to(&gui);
    let script = lab.script("ping.lua", PING_SCRIPT);

    let (first, first_log) = lab.run_from(&[&script.to_string_lossy()], true);
    let asked = gui.tabs.prompts.lock().expect("lock").len();
    let (unattended, unattended_log) = lab.run(&[&script.to_string_lossy()]);

    assert_eq!(first, Exit::Success, "{first_log}");
    assert_eq!(asked, 1);
    assert_eq!(unattended, Exit::Success, "{unattended_log}");
    assert_eq!(gui.tabs.prompts.lock().expect("lock").len(), 1);
}

#[test]
fn approving_records_a_consent_a_later_unattended_run_honours_until_the_manifest_changes() {
    let lab = Lab::new();
    let script = lab.script("ping.lua", PING_SCRIPT);
    let line = lab.headless_line(&script);
    let console = Answering::new(true, &["y"]);

    let approved = lab.approve(&script, &console);
    let (exit, log) = lab.run(&borrowed(&line));

    assert_eq!(approved.expect("approved"), Exit::Success);
    assert!(console.said().contains("ping"), "{}", console.said());
    assert_eq!(exit, Exit::Success, "{log}");
    assert_eq!(output_lines(&log), ["ran"]);

    lab.script(
        "ping.lua",
        &PING_SCRIPT.replace("\"ping\"", "\"ping\", \"sh\""),
    );
    let (changed, changed_log) = lab.run(&borrowed(&line));
    assert_ne!(changed, Exit::Success, "{changed_log}");
    assert!(changed_log.contains("script approve"), "{changed_log}");
}

#[test]
fn revoking_takes_back_only_that_scripts_consent_and_a_later_unattended_run_fails() {
    let lab = Lab::new();
    let ping = lab.script("ping.lua", PING_SCRIPT);
    let other = lab.script("other.lua", PING_SCRIPT);
    support::approve(&lab.data(), None, &ping);
    support::approve(&lab.data(), None, &other);

    let (revoked, said) = lab.revoke(&ping);
    let (again, again_said) = lab.revoke(&ping);
    let (exit, log) = lab.run(&borrowed(&lab.headless_line(&ping)));
    let (other_exit, other_log) = lab.run(&borrowed(&lab.headless_line(&other)));

    assert_eq!(revoked.expect("revoked"), Exit::Success);
    assert!(said.contains("revoked"), "{said}");
    assert_eq!(again.expect("nothing to revoke"), Exit::Success);
    assert!(again_said.contains("no consent to revoke"), "{again_said}");
    assert_ne!(exit, Exit::Success, "{log}");
    assert!(log.contains("script approve"), "{log}");
    assert_eq!(other_exit, Exit::Success, "{other_log}");
}

#[test]
fn declining_or_having_no_terminal_records_nothing() {
    let lab = Lab::new();
    let script = lab.script("ping.lua", PING_SCRIPT);

    let declined = lab.approve(&script, &Answering::new(true, &["n"]));
    let silent = lab.approve(&script, &Answering::new(true, &[""]));
    let piped = lab.approve(&script, &Answering::new(false, &["y"]));
    let (exit, log) = lab.run(&borrowed(&lab.headless_line(&script)));

    assert_eq!(declined.expect_err("declined").exit, Exit::Refused);
    assert_eq!(silent.expect_err("no answer").exit, Exit::Refused);
    assert_eq!(piped.expect_err("no terminal").exit, Exit::Usage);
    assert_ne!(exit, Exit::Success, "{log}");
    assert!(
        !lab.data()
            .join("config")
            .join("script-consent.toml")
            .exists()
    );
}

#[test]
fn a_terminal_run_asks_before_a_headless_script_and_a_no_stops_it() {
    let lab = Lab::new();
    let script = lab.script("ping.lua", PING_SCRIPT);
    let line = lab.headless_line(&script);
    let no = Answering::new(true, &["n"]);
    let yes = Answering::new(true, &["yes"]);

    let (declined, declined_log) = lab.run_asked(&borrowed(&line), &no);
    let (allowed, allowed_log) = lab.run_asked(&borrowed(&line), &yes);
    let (again, again_log) = lab.run_asked(&borrowed(&line), &Answering::new(true, &[]));

    assert_eq!(declined, Exit::Refused, "{declined_log}");
    assert!(!declined_log.contains("\nran"), "{declined_log}");
    assert!(no.said().contains("ping"), "{}", no.said());
    assert_eq!(allowed, Exit::Success, "{allowed_log}");
    assert_eq!(again, Exit::Success, "asked once: {again_log}");
}

#[test]
fn a_script_without_risky_grants_needs_no_approval() {
    let lab = Lab::new();
    let script = lab.script("plain.lua", "print('ran')");

    let approved = lab.approve(&script, &Answering::new(true, &[]));
    let (exit, log) = lab.run(&borrowed(&lab.headless_line(&script)));

    assert_eq!(approved.expect("nothing to approve"), Exit::Success);
    assert_eq!(exit, Exit::Success, "{log}");
}
