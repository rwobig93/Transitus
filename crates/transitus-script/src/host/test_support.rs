//! A fake live host and a store in a temp folder, shared by the host and engine tests.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{
    ButtonBarId, CredentialRef, FolderId, ScriptIdentity, ScriptSecretName, SessionId,
};
use transitus_core::settings::LockedFields;

use super::{
    EngineRegistry, Limits, LogSink, MANIFEST_MARKER, MemoryLog, RunOrigin, RunRequest, ScriptHost,
    ScriptIdentities,
};
use crate::api::{
    Api, ApiError, BroadcastCaller, CallOrigin, CancelToken, CommandMode, CommandOutput,
    CompletedBy, ErrorKind, FormFieldType, Host, HostFuture, Request, RunCommandSpec, RunKey,
    ScreenText, ScriptError, SecretValue, SendResult, TabId, TabInfo, UiAnswer, UiPrompt,
    WaitMatch, WaitPattern,
};
use crate::rpc::Scope;

/// The password [`FakeHost`] returns for its one vault entry.
pub const SECRET: &str = "hunter2-s3cret";

/// The user name [`FakeHost`] stores for its listed vault entry.
pub const USERNAME: &str = "svc-admin";

/// What the user "types" into every secret [`FakeHost`] asks for.
pub const TYPED: &str = "c0rrect-h0rse";

/// Records sends and commands; `wait_for` never matches; the vault has two entries.
pub struct FakeHost {
    pub sent: Mutex<Vec<(TabId, Vec<u8>)>>,
    /// The origin of every prompt that reached the host. A secret, and each secret field of a
    /// form, is answered with [`TYPED`]; every other prompt is confirmed.
    pub prompts: Mutex<Vec<CallOrigin>>,
    /// Runs commands (records them and prints `root`); otherwise it cannot, like the default.
    pub runs_commands: bool,
    /// Every command run, with the secret it was given to type, if any.
    pub commands: Mutex<Vec<(RunCommandSpec, Option<String>)>>,
    pub credential: CredentialRef,
    /// A second entry no script manifest lists.
    pub unlisted: CredentialRef,
    /// Every script secret read (`None`) or write (the value) that reached the host, with the
    /// identity of the script and the name. Only [`SCRIPT_SECRET_NAME`] exists; it allows every
    /// script and holds [`SCRIPT_SECRET`].
    pub script_secret_calls: Mutex<Vec<(ScriptIdentity, String, Option<String>)>>,
}

/// The one script secret [`FakeHost`] has.
pub const SCRIPT_SECRET_NAME: &str = "netbox";

/// The value of [`SCRIPT_SECRET_NAME`].
pub const SCRIPT_SECRET: &str = "nbt_s3cret-token";

/// The manifest line listing [`SCRIPT_SECRET_NAME`].
pub const SECRETS_LINE: &str = "secrets = [\"netbox\"]";

impl FakeHost {
    fn script_secret_call(
        &self,
        script: ScriptIdentity,
        name: &ScriptSecretName,
        value: Option<String>,
    ) -> Result<(), ApiError> {
        self.script_secret_calls.lock().expect("lock").push((
            script,
            name.as_str().to_owned(),
            value,
        ));
        if name.as_str() == SCRIPT_SECRET_NAME {
            Ok(())
        } else {
            Err(ApiError::not_found("no such script secret"))
        }
    }
}

impl Host for FakeHost {
    fn script_secret(
        &self,
        _origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
    ) -> HostFuture<'_, Secret<String>> {
        let found = self.script_secret_call(script, &name, None);
        Box::pin(async move { found.map(|()| Secret::new(SCRIPT_SECRET.to_owned())) })
    }

    fn set_script_secret(
        &self,
        _origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
        value: Secret<String>,
    ) -> HostFuture<'_, bool> {
        let written = self.script_secret_call(script, &name, Some(value.expose_secret().clone()));
        Box::pin(async move { written.map(|()| false) })
    }

    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn connect(&self, _session: SessionId) -> HostFuture<'_, TabInfo> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no GUI")) })
    }

    fn disconnect(&self, _tab: TabId) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn send(&self, tab: TabId, bytes: Vec<u8>) -> HostFuture<'_, SendResult> {
        self.sent.lock().expect("lock").push((tab, bytes));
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
        let ids = vec![self.credential, self.unlisted];
        Box::pin(async move { Ok(ids) })
    }

    fn vault_usernames(
        &self,
        ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, HashMap<CredentialRef, String>> {
        let names = ids
            .into_iter()
            .map(|id| {
                let name = if id == self.credential {
                    USERNAME
                } else {
                    "other"
                };
                (id, name.to_owned())
            })
            .collect();
        Box::pin(async move { Ok(names) })
    }

    fn resolve_password(
        &self,
        _origin: CallOrigin,
        _id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Ok(Secret::new(SECRET.to_owned())) })
    }

    fn ui(&self, origin: CallOrigin, prompt: UiPrompt) -> HostFuture<'_, UiAnswer> {
        self.prompts.lock().expect("lock").push(origin);
        let typed = || SecretValue::new(Secret::new(TYPED.to_owned()));
        let answer = match prompt {
            UiPrompt::Secret(_) => UiAnswer::Secret(typed()),
            UiPrompt::Form(request) => UiAnswer::Form {
                values: BTreeMap::new(),
                secrets: request
                    .fields
                    .iter()
                    .filter(|field| field.field_type == FormFieldType::Secret)
                    .map(|field| (field.name.clone(), typed()))
                    .collect(),
            },
            _ => UiAnswer::Confirm(true),
        };
        Box::pin(async { Ok(answer) })
    }

    fn run_command(
        &self,
        _origin: CallOrigin,
        spec: RunCommandSpec,
    ) -> HostFuture<'_, CommandOutput> {
        if !self.runs_commands {
            return Box::pin(async {
                Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "this host cannot run commands on tabs",
                ))
            });
        }
        let typed = spec
            .secret_input()
            .map(|secret| secret.value().expose_secret().to_owned());
        self.commands.lock().expect("lock").push((spec, typed));
        Box::pin(async {
            Ok(CommandOutput {
                mode: CommandMode::Shell,
                stdout: "root\n".into(),
                stderr: String::new(),
                exit_status: None,
                signal: None,
                truncated: false,
                completed_by: CompletedBy::Prompt,
            })
        })
    }
}

pub struct Fixture {
    pub dir: tempfile::TempDir,
    pub host: Arc<FakeHost>,
    pub api: Arc<Api>,
    /// The tab the runs of [`Fixture::request`] are bound to; none by default.
    pub tab: Option<TabId>,
}

impl Fixture {
    pub fn new() -> Self {
        Self::with_host(false)
    }

    /// A fixture whose host runs commands, recording each with the secret it typed.
    pub fn running_commands() -> Self {
        Self::with_host(true)
    }

    fn with_host(runs_commands: bool) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = Arc::new(FakeHost {
            sent: Mutex::new(Vec::new()),
            prompts: Mutex::new(Vec::new()),
            runs_commands,
            commands: Mutex::new(Vec::new()),
            credential: CredentialRef::random(),
            unlisted: CredentialRef::random(),
            script_secret_calls: Mutex::new(Vec::new()),
        });
        let api = Api::open(dir.path(), LockedFields::default(), host.clone()).expect("api");
        Self {
            dir,
            host,
            api: Arc::new(api),
            tab: None,
        }
    }

    /// A host over the fixture's API with the built-in engines whose script library is the
    /// fixture's folder, so a script written there has its file name as its identity.
    pub fn script_host(&self) -> ScriptHost {
        ScriptHost::new(self.api.clone(), EngineRegistry::builtin())
            .with_identities(ScriptIdentities::new(self.dir.path()))
    }

    /// The script secret calls that reached the host, as (identity, name, written value).
    pub fn script_secret_calls(&self) -> Vec<(String, String, Option<String>)> {
        self.host
            .script_secret_calls
            .lock()
            .expect("lock")
            .iter()
            .map(|(script, name, value)| (script.to_string(), name.clone(), value.clone()))
            .collect()
    }

    pub fn request(&self, path: &Path, log: Arc<dyn LogSink>) -> RunRequest {
        RunRequest {
            path: path.to_owned(),
            args: BTreeMap::new(),
            cancel: CancelToken::new(),
            log,
            origin: RunOrigin::default().with_tab(self.tab),
        }
    }

    /// Runs `source` as `script.lua` with the built-in engines.
    pub fn run_lua(
        &self,
        source: &str,
        limits: Limits,
        cancel: CancelToken,
    ) -> (Result<(), ScriptError>, Arc<MemoryLog>) {
        let path = write_script(self.dir.path(), "script.lua", source);
        let log = Arc::new(MemoryLog::default());
        let host = self.script_host().with_limits(limits);
        let mut request = self.request(&path, log.clone());
        request.cancel = cancel;
        request.args.insert("target".into(), "core-sw1".into());
        (host.run(request), log)
    }

    /// Runs `source` as `name` with `args` as run `run`, capturing every tracing event the run
    /// makes on this thread (all of an in-process run's work happens on it).
    pub fn run_traced(
        &self,
        name: &str,
        source: &str,
        run: &RunKey,
        args: &[(&str, &str)],
    ) -> Traced {
        let path = write_script(self.dir.path(), name, source);
        let log = Arc::new(MemoryLog::default());
        let host = self.script_host();
        let mut request = self.request(&path, log.clone());
        request.origin.run = run.clone();
        for (key, value) in args {
            request.args.insert((*key).to_owned(), (*value).to_owned());
        }
        let trace = Arc::new(Mutex::new(Vec::new()));
        let writer = trace.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || TraceWriter(writer.clone()))
            .finish();
        let result = tracing::subscriber::with_default(subscriber, || host.run(request));
        let trace = String::from_utf8_lossy(&trace.lock().expect("lock")).into_owned();
        Traced {
            result,
            log: log.lines().into_iter().map(|(_, line)| line).collect(),
            trace,
        }
    }

    /// The secret each command run so far was given to type.
    pub fn typed_secrets(&self) -> Vec<Option<String>> {
        self.host
            .commands
            .lock()
            .expect("lock")
            .iter()
            .map(|(_, typed)| typed.clone())
            .collect()
    }

    /// What was sent to tabs so far, one string per send.
    pub fn sent_text(&self) -> Vec<String> {
        self.host
            .sent
            .lock()
            .expect("lock")
            .iter()
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .collect()
    }
}

/// A run of [`Fixture::run_traced`]: how it ended, its log lines and its tracing output.
pub struct Traced {
    pub result: Result<(), ScriptError>,
    pub log: Vec<String>,
    pub trace: String,
}

impl Traced {
    /// Fails if the typed secret or anything shaped like a handle shows in the log, the
    /// tracing output or the run's error.
    pub fn assert_nothing_leaked(&self) {
        let error = self
            .result
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_default();
        for text in self.log.iter().chain([&self.trace, &error]) {
            assert!(!text.contains(TYPED), "the secret leaked: {text}");
            assert!(
                !crate::api::SecretHandle::occurs_in(text),
                "a handle leaked: {text}"
            );
        }
    }
}

/// Appends what the tracing subscriber writes to a shared buffer.
struct TraceWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for TraceWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn write_script(dir: &Path, name: &str, source: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, source).expect("write script");
    path
}

/// The manifest block granting `scopes` (and the `extra` TOML lines) in a language whose
/// comments start with `comment`.
pub fn manifest(comment: &str, scopes: &[Scope], extra: &[&str]) -> String {
    let scopes = scopes
        .iter()
        .map(|scope| format!("\"{scope}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut block = format!("{comment} {MANIFEST_MARKER}\n{comment} api = [{scopes}]\n");
    for line in extra {
        block.push_str(&format!("{comment} {line}\n"));
    }
    block
}

/// The file the `export.write` case names, in the folder [`export_grant`] grants.
pub fn export_target() -> String {
    std::env::temp_dir()
        .join("transitus-api-case.txexport")
        .to_str()
        .expect("utf-8 temp folder")
        .to_owned()
}

/// The manifest `filesystem` line granting the folder of [`export_target`].
pub fn export_grant() -> String {
    let folder = std::env::temp_dir();
    format!(
        "filesystem = [{:?}]",
        folder.to_str().expect("utf-8 temp folder")
    )
}

/// The methods that need no scope, so [`api_cases`] has none for them.
pub const FREE_METHODS: [&str; 4] = [
    "api.version",
    "run.info",
    "run.set_progress",
    "run.set_result",
];

/// One call of every API method that needs a scope, with valid params, and the scope it
/// needs; `folder` and `session` name a saved folder and Telnet session. The engine tests check
/// it covers [`Request::METHODS`], so a new method needs a case here.
pub fn api_cases(folder: FolderId, session: SessionId) -> Vec<(&'static str, Value, Scope)> {
    let telnet = json!({
        "protocol": "Telnet", "host": "127.0.0.1", "port": 25, "terminal_type": "xterm",
    });
    let (folder, session) = (folder.0.to_string(), session.0.to_string());
    let bar = ButtonBarId::random().0.to_string();
    let profile = uuid::Uuid::new_v4().to_string();
    let credential = uuid::Uuid::new_v4().to_string();
    let keepalive = json!({
        "kind": "keepalive", "id": profile, "name": "keep", "schema_version": 1,
        "protocol_keepalive": { "secs": 30, "nanos": 0 },
    });
    vec![
        ("sessions.list", Value::Null, Scope::SessionsRead),
        (
            "sessions.get",
            json!({ "id": session }),
            Scope::SessionsRead,
        ),
        (
            "sessions.get_effective",
            json!({ "id": session }),
            Scope::SessionsRead,
        ),
        ("folders.list", Value::Null, Scope::SessionsRead),
        (
            "profiles.list",
            json!({ "kind": "color" }),
            Scope::SessionsRead,
        ),
        ("button_bars.list", Value::Null, Scope::SessionsRead),
        (
            "profiles.get_default",
            json!({ "kind": "keepalive" }),
            Scope::SessionsRead,
        ),
        (
            "profiles.get",
            json!({ "kind": "keepalive", "id": profile }),
            Scope::SessionsRead,
        ),
        (
            "profiles.create",
            json!({ "kind": "keepalive", "profile": keepalive }),
            Scope::ProfilesWrite,
        ),
        (
            "profiles.update",
            json!({ "kind": "keepalive", "id": profile, "profile": keepalive }),
            Scope::ProfilesWrite,
        ),
        (
            "profiles.set_default",
            json!({ "kind": "keepalive", "id": profile }),
            Scope::ProfilesWrite,
        ),
        (
            "profiles.delete",
            json!({ "kind": "keepalive", "id": profile }),
            Scope::ProfilesWrite,
        ),
        (
            "sessions.create",
            json!({ "name": "tcp", "folder": folder, "protocol": telnet }),
            Scope::SessionsWrite,
        ),
        (
            "sessions.update",
            json!({ "session": {
                "id": session, "name": "renamed", "folder": folder, "tags": ["t"],
                "protocol": telnet,
            } }),
            Scope::SessionsWrite,
        ),
        (
            "sessions.move",
            json!({ "id": session, "folder": folder }),
            Scope::SessionsWrite,
        ),
        (
            "folders.create",
            json!({ "name": "new" }),
            Scope::SessionsWrite,
        ),
        (
            "folders.rename",
            json!({ "id": folder, "name": "renamed" }),
            Scope::SessionsWrite,
        ),
        (
            "folders.move",
            json!({ "id": folder }),
            Scope::SessionsWrite,
        ),
        ("tabs.list", Value::Null, Scope::TabsRead),
        ("tabs.read_screen", json!({ "tab": 1 }), Scope::TabsRead),
        (
            "tabs.read_scrollback",
            json!({ "tab": 1, "lines": 10 }),
            Scope::TabsRead,
        ),
        (
            "tabs.read_text",
            json!({ "tab": 1, "max_lines": 10 }),
            Scope::TabsRead,
        ),
        (
            "tabs.run_command",
            json!({ "tab": 1, "command": "uptime", "timeout_ms": 50 }),
            Scope::TabsExec,
        ),
        (
            "tabs.wait_for",
            json!({ "tab": 1, "pattern": "$ ", "timeout_ms": 50 }),
            Scope::TabsRead,
        ),
        (
            "sessions.connect",
            json!({ "id": session }),
            Scope::TabsWrite,
        ),
        ("tabs.disconnect", json!({ "tab": 1 }), Scope::TabsWrite),
        ("tabs.forwards", json!({ "tab": 1 }), Scope::TabsForward),
        (
            "tabs.add_forward",
            json!({
                "tab": 1,
                "forward": { "kind": "local", "remote_host": "db", "remote_port": 5432 },
            }),
            Scope::TabsForward,
        ),
        (
            "tabs.remove_forward",
            json!({ "tab": 1, "id": 1 }),
            Scope::TabsForward,
        ),
        (
            "tabs.send_text",
            json!({ "tab": 1, "text": "x" }),
            Scope::TabsWrite,
        ),
        (
            "tabs.send_keys",
            json!({ "tab": 1, "keys": ["enter"] }),
            Scope::TabsWrite,
        ),
        (
            "broadcast.send",
            json!({ "target": { "kind": "tabs", "tabs": [1] }, "text": "x" }),
            Scope::TabsWrite,
        ),
        (
            "button_bars.invoke",
            json!({ "tab": 1, "bar": bar, "button": 0 }),
            Scope::TabsWrite,
        ),
        ("vault.list", Value::Null, Scope::VaultList),
        (
            "vault.find",
            json!({ "labels": ["netops-ro"] }),
            Scope::VaultList,
        ),
        (
            "vault.set_tags",
            json!({ "id": credential, "tags": ["core"] }),
            Scope::CredentialsWrite,
        ),
        (
            "vault.clear_tags",
            json!({ "id": credential }),
            Scope::CredentialsWrite,
        ),
        (
            "secrets.get",
            json!({ "name": SCRIPT_SECRET_NAME }),
            Scope::SecretsRead,
        ),
        (
            "secrets.set",
            json!({ "name": SCRIPT_SECRET_NAME, "value": "nbt_new" }),
            Scope::SecretsWrite,
        ),
        (
            "export.write",
            json!({
                "path": export_target(),
                "passphrase": "sec_00000000000000000000000000000000",
            }),
            Scope::ExportWrite,
        ),
        (
            "import.apply",
            json!({
                "path": export_target(),
                "passphrase": "sec_00000000000000000000000000000000",
            }),
            Scope::ImportWrite,
        ),
        ("ui.confirm", json!({ "title": "Go?" }), Scope::UiPrompt),
        (
            "ui.select",
            json!({ "options": [{ "value": "a" }] }),
            Scope::UiPrompt,
        ),
        (
            "ui.choose",
            json!({ "buttons": [{ "value": "a" }, { "value": "b" }] }),
            Scope::UiPrompt,
        ),
        (
            "ui.checklist",
            json!({ "options": [{ "value": "a" }] }),
            Scope::UiPrompt,
        ),
        ("ui.input", json!({ "label": "Name" }), Scope::UiPrompt),
        (
            "ui.form",
            json!({ "fields": [{ "name": "a", "type": "string" }] }),
            Scope::UiPrompt,
        ),
        ("ui.secret", json!({ "label": "Password" }), Scope::UiPrompt),
        // Deletes last, so the granted runs reach the session and folder first.
        (
            "sessions.delete",
            json!({ "id": session }),
            Scope::SessionsWrite,
        ),
        (
            "folders.delete",
            json!({ "id": folder }),
            Scope::SessionsWrite,
        ),
    ]
}

/// Fails unless `cases` has one entry for every API method that is not in [`FREE_METHODS`].
pub fn assert_cases_cover_the_api(cases: &[(&'static str, Value, Scope)]) {
    let mut covered: Vec<_> = cases.iter().map(|(method, _, _)| *method).collect();
    covered.extend(FREE_METHODS);
    covered.sort_unstable();
    let mut all: Vec<_> = Request::METHODS.iter().map(|info| info.name).collect();
    all.sort_unstable();
    assert_eq!(covered, all);
}

/// `value` as a Lua expression (an empty array would read back as an object, so the cases
/// have none).
pub fn lua_literal(value: &Value) -> String {
    match value {
        Value::Null => "nil".to_owned(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => format!("{text:?}"),
        Value::Array(items) => {
            let items: Vec<_> = items.iter().map(lua_literal).collect();
            format!("{{ {} }}", items.join(", "))
        }
        Value::Object(fields) => {
            let fields: Vec<_> = fields
                .iter()
                .map(|(key, value)| format!("[{key:?}] = {}", lua_literal(value)))
                .collect();
            format!("{{ {} }}", fields.join(", "))
        }
    }
}

impl Fixture {
    /// Saves a folder and a Telnet session in it through the API (not a script).
    pub fn saved_telnet_session(&self) -> (FolderId, SessionId) {
        let folder = self.call("folders.create", json!({ "name": "lab" }));
        let session = self.call(
            "sessions.create",
            json!({
                "name": "core-sw1", "folder": folder["id"],
                "protocol": { "protocol": "Telnet", "host": "10.0.0.1", "port": 23,
                              "terminal_type": "xterm" },
            }),
        );
        let id = |value: &Value| value["id"].as_str().expect("id").parse().expect("uuid");
        (FolderId(id(&folder)), SessionId(id(&session)))
    }

    /// Calls the API directly, as the owner.
    pub fn call(&self, method: &str, params: Value) -> Value {
        let request = Request::from_json(method, params).expect("request");
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(self.api.call(request, &CancelToken::new()))
            .expect("call")
    }

    /// The saved sessions, as the API lists them.
    pub fn sessions(&self) -> Vec<Value> {
        let listed = self.call("sessions.list", Value::Null);
        listed.as_array().expect("array").clone()
    }

    /// Fails unless the store still holds only the session of [`Fixture::saved_telnet_session`]
    /// as saved, and nothing was sent to a tab.
    pub fn assert_untouched(&self, session: SessionId) {
        let sessions = self.sessions();
        assert_eq!(sessions.len(), 1, "{sessions:?}");
        assert_eq!(sessions[0]["id"], json!(session.0.to_string()));
        assert_eq!(sessions[0]["name"], "core-sw1");
        assert_eq!(sessions[0]["protocol"]["host"], "10.0.0.1");
        assert!(self.sent_text().is_empty(), "{:?}", self.sent_text());
    }
}

/// An RDP session config sharing `drive` as a folder.
pub fn rdp_with_drive(drive: &Path) -> Value {
    json!({
        "protocol": "Rdp", "host": "server.example", "port": 3389, "display": {},
        "channels": { "drive": { "path": drive, "read_only": true } },
    })
}

/// An in-process language as the shared the API gating API gating tests drive it, so Lua and JavaScript
/// are held to the same cases.
pub struct Lang {
    /// What starts a line comment.
    pub comment: &'static str,
    /// The script statement calling `method` with `params` (`null` meaning none).
    pub call: fn(&str, &Value) -> String,
    /// Runs a script in the fixture's folder.
    pub run: fn(&Fixture, &str) -> Result<(), ScriptError>,
}

impl Lang {
    fn manifest(&self, scopes: &[Scope], extra: &[&str]) -> String {
        manifest(self.comment, scopes, extra)
    }

    fn denied(&self, fixture: &Fixture, source: &str) -> ScriptError {
        let err = (self.run)(fixture, source).expect_err(source);
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{source}: {err}");
        err
    }

    /// Every method but [`FREE_METHODS`] is denied with no scope and with every scope
    /// but its own, naming the missing scope, and leaves the store and tabs alone; its own scope
    /// lets it through. Every manifest lists the fake host's script secret, so only the scope
    /// stands between a script secret call and the host.
    pub fn assert_every_method_needs_its_scope(&self) {
        let fixture = Fixture::new();
        let (folder, session) = fixture.saved_telnet_session();
        let cases = api_cases(folder, session);
        assert_cases_cover_the_api(&cases);

        for free in FREE_METHODS {
            (self.run)(&fixture, &(self.call)(free, &Value::Null)).expect("no scope");
        }
        for (method, params, scope) in &cases {
            let call = (self.call)(method, params);
            let others: Vec<_> = Scope::ALL
                .into_iter()
                .filter(|other| other != scope)
                .collect();
            for granted in [&[][..], &others] {
                let source = format!(
                    "{}{call}",
                    self.manifest(granted, &[SECRETS_LINE, &export_grant()])
                );
                let err = self.denied(&fixture, &source);
                assert!(err.message.contains(scope.as_str()), "{source}: {err}");
            }
        }
        fixture.assert_untouched(session);
        assert!(fixture.script_secret_calls().is_empty());

        for (method, params, scope) in &cases {
            let export = export_grant();
            let mut extra = vec![SECRETS_LINE, &export];
            // Adding a tag needs the entry too.
            let entry = format!("vault = [{}]", params["id"]);
            if *method == "vault.set_tags" {
                extra.push(&entry);
            }
            let source = format!(
                "{}{}",
                self.manifest(&[*scope], &extra),
                (self.call)(method, params)
            );
            if let Err(err) = (self.run)(&fixture, &source) {
                assert_ne!(err.kind, ErrorKind::PermissionDenied, "{source}: {err}");
            }
        }
    }

    /// The network bypass: a script with no manifest, or read-only scopes, cannot save a
    /// Telnet session to an endpoint of its choosing, connect a session or type into a tab.
    pub fn assert_a_telnet_session_is_no_tcp_client(&self) {
        let fixture = Fixture::new();
        let (folder, session) = fixture.saved_telnet_session();
        let telnet = json!({
            "protocol": "Telnet", "host": "127.0.0.1", "port": 25, "terminal_type": "xterm",
        });
        let steps = [
            (self.call)(
                "sessions.create",
                &json!({ "name": "smtp", "folder": folder.0.to_string(), "protocol": telnet }),
            ),
            (self.call)("sessions.connect", &json!({ "id": session.0.to_string() })),
            (self.call)("tabs.send_text", &json!({ "tab": 1, "text": "HELO x\r\n" })),
        ];
        let read_only = self.manifest(&[Scope::SessionsRead, Scope::TabsRead], &[]);
        let network = self.manifest(&[], &["network = [\"127.0.0.1:25\"]"]);

        for header in [String::new(), read_only, network] {
            for step in &steps {
                self.denied(&fixture, &format!("{header}{step}"));
            }
        }

        fixture.assert_untouched(session);
    }

    /// A run bound to tab 1 holding every tab scope: each tab method on tab 2 (and a broadcast
    /// to tabs it cannot name) is `TabOutOfScope` before the host sees it, the same calls on tab
    /// 1 reach the host, `tabs.list` works, `tabs:any` reaches tab 2 and an unbound run is
    /// `TabNotBound`.
    pub fn assert_a_bound_run_acts_on_its_tab_only(&self) {
        let mut fixture = Fixture::new();
        fixture.tab = Some(TabId(1));
        let bar = ButtonBarId::random().0.to_string();
        let scopes = [
            Scope::TabsRead,
            Scope::TabsWrite,
            Scope::TabsExec,
            Scope::TabsForward,
        ];
        let calls = |tab: u64| {
            [
                ("tabs.send_text", json!({ "tab": tab, "text": "x" })),
                ("tabs.send_keys", json!({ "tab": tab, "keys": ["enter"] })),
                ("tabs.read_screen", json!({ "tab": tab })),
                ("tabs.read_scrollback", json!({ "tab": tab, "lines": 5 })),
                (
                    "tabs.wait_for",
                    json!({ "tab": tab, "pattern": "$ ", "timeout_ms": 50 }),
                ),
                (
                    "tabs.run_command",
                    json!({ "tab": tab, "command": "uptime", "timeout_ms": 50 }),
                ),
                ("tabs.disconnect", json!({ "tab": tab })),
                ("tabs.forwards", json!({ "tab": tab })),
                (
                    "tabs.add_forward",
                    json!({
                        "tab": tab,
                        "forward": { "kind": "dynamic" },
                    }),
                ),
                ("tabs.remove_forward", json!({ "tab": tab, "id": 1 })),
                (
                    "button_bars.invoke",
                    json!({ "tab": tab, "bar": bar, "button": 0 }),
                ),
                (
                    "broadcast.send",
                    json!({ "target": { "kind": "tabs", "tabs": [tab] }, "text": "x" }),
                ),
            ]
        };
        let script = |scopes: &[Scope], method: &str, params: &Value| {
            format!(
                "{}{}",
                self.manifest(scopes, &[]),
                (self.call)(method, params)
            )
        };
        let current = json!({ "target": { "kind": "current_tab" }, "text": "x" });

        for (method, params) in calls(2).into_iter().chain([("broadcast.send", current)]) {
            let source = script(&scopes, method, &params);
            let err = (self.run)(&fixture, &source).expect_err(method);
            assert_eq!(err.kind, ErrorKind::TabOutOfScope, "{source}: {err}");
            assert!(err.message.contains("tab 1"), "{source}: {err}");
            assert!(err.message.contains("tabs:any"), "{source}: {err}");
        }
        assert!(fixture.sent_text().is_empty());

        for (method, params) in calls(1) {
            let source = script(&scopes, method, &params);
            if let Err(err) = (self.run)(&fixture, &source) {
                assert!(
                    !matches!(err.kind, ErrorKind::TabOutOfScope | ErrorKind::TabNotBound),
                    "{source}: {err}"
                );
            }
        }
        let sent: Vec<TabId> = fixture
            .host
            .sent
            .lock()
            .expect("lock")
            .iter()
            .map(|(tab, _)| *tab)
            .collect();
        assert_eq!(sent, [TabId(1), TabId(1)], "send_text and send_keys");
        (self.run)(&fixture, &script(&scopes, "tabs.list", &Value::Null)).expect("tabs.list");

        let mut any = scopes.to_vec();
        any.push(Scope::TabsAny);
        let other = json!({ "tab": 2, "text": "y" });
        (self.run)(&fixture, &script(&any, "tabs.send_text", &other)).expect("tabs:any");
        fixture.tab = None;
        let err =
            (self.run)(&fixture, &script(&scopes, "tabs.send_text", &other)).expect_err("unbound");
        assert_eq!(err.kind, ErrorKind::TabNotBound, "{err}");
        assert!(err.message.contains("--tab"), "{err}");
        assert_eq!(fixture.sent_text(), ["x", "\r", "y"]);
    }

    /// A grant of the script's whole folder does not reach script files: not the script itself,
    /// not a neighbour, not a module, while a data file beside them is written.
    pub fn assert_a_script_cannot_write_scripts(&self) {
        let fixture = Fixture::new();
        let root = fixture.dir.path().to_owned();
        std::fs::create_dir(root.join("lib")).expect("lib");
        let scripts = ["other.lua", "lib/util.mjs", "tool.py"];
        for name in scripts {
            write_script(&root, name, "original");
        }
        let header = self.manifest(&[], &["filesystem = [\".\"]"]);
        let write = |path: &str| {
            let params = json!({ "path": path, "text": "replaced" });
            format!("{header}{}", (self.call)("fs.write", &params))
        };

        for path in scripts.iter().chain(&["script.lua", "script.js", "new.py"]) {
            let err = self.denied(&fixture, &write(path));
            assert!(err.message.contains("is a script file"), "{err}");
        }
        for name in scripts {
            let text = std::fs::read_to_string(root.join(name)).expect("script");
            assert_eq!(text, "original", "{name}");
        }
        assert!(!root.join("new.py").exists());

        (self.run)(&fixture, &write("report.txt")).expect("a data file");
        let report = std::fs::read_to_string(root.join("report.txt")).expect("report");
        assert_eq!(report, "replaced");
    }

    /// The filesystem bypass: an RDP drive share a script saves must be an absolute folder
    /// inside its filesystem grant, on create and on update, on top of `sessions:write`.
    pub fn assert_a_drive_share_needs_a_filesystem_grant(&self) {
        let fixture = Fixture::new();
        let (folder, session) = fixture.saved_telnet_session();
        let root = fixture.dir.path().to_owned();
        std::fs::create_dir(root.join("share")).expect("share");
        std::fs::create_dir(root.join("secret")).expect("secret");
        let folder = folder.0.to_string();
        let create = |drive: &Path| {
            (self.call)(
                "sessions.create",
                &json!({ "name": "desk", "folder": folder, "protocol": rdp_with_drive(drive) }),
            )
        };
        let update = |drive: &Path| {
            (self.call)(
                "sessions.update",
                &json!({ "session": {
                    "id": session.0.to_string(), "name": "core-sw1", "folder": folder,
                    "tags": ["t"], "protocol": rdp_with_drive(drive),
                } }),
            )
        };
        let share = "filesystem = [\"share\"]";
        let no_scope = self.manifest(&[], &[share]);
        let no_grant = self.manifest(&[Scope::SessionsWrite], &[]);
        let granted = self.manifest(&[Scope::SessionsWrite], &[share]);

        for source in [
            format!("{no_scope}{}", create(&root.join("share"))),
            format!("{no_grant}{}", create(&root.join("share"))),
            format!("{no_grant}{}", create(&root.join("secret"))),
            format!("{granted}{}", create(&root.join("secret"))),
            format!(
                "{granted}{}",
                create(&root.join("share").join("..").join("secret"))
            ),
            format!("{granted}{}", create(&root)),
            format!("{granted}{}", create(Path::new("share"))),
            format!("{granted}{}", update(&root.join("secret"))),
        ] {
            self.denied(&fixture, &source);
        }
        fixture.assert_untouched(session);

        (self.run)(
            &fixture,
            &format!("{granted}{}", create(&root.join("share"))),
        )
        .expect("a granted folder");
        let shared: Vec<_> = fixture
            .sessions()
            .into_iter()
            .filter_map(|saved| {
                saved["protocol"]["channels"]["drive"]["path"]
                    .as_str()
                    .map(PathBuf::from)
            })
            .collect();
        assert_eq!(shared, [root.join("share")]);
    }

    /// A drive share in an RDP profile reaches every session that uses it, so it needs the
    /// grant a session's share needs, on create and on update.
    pub fn assert_a_profile_drive_share_needs_the_same_grant(&self) {
        let fixture = Fixture::new();
        let root = fixture.dir.path().to_owned();
        std::fs::create_dir(root.join("share")).expect("share");
        std::fs::create_dir(root.join("secret")).expect("secret");
        let profile =
            |name: &str, rdp: Value| json!({ "kind": "protocol_rdp", "name": name, "rdp": rdp });
        let drive = |path: &Path| json!({ "drive": { "path": path, "read_only": true } });
        let stored = fixture.call(
            "profiles.create",
            json!({ "kind": "protocol_rdp", "profile": profile("mine", json!({})) }),
        );
        let create = |rdp: Value| {
            (self.call)(
                "profiles.create",
                &json!({ "kind": "protocol_rdp", "profile": profile("made", rdp) }),
            )
        };
        let update = |rdp: Value| {
            let mut changed = stored.clone();
            changed["rdp"] = rdp;
            (self.call)(
                "profiles.update",
                &json!({ "kind": "protocol_rdp", "id": stored["id"], "profile": changed }),
            )
        };
        let no_grant = self.manifest(&[Scope::ProfilesWrite], &[]);
        let granted = self.manifest(&[Scope::ProfilesWrite], &["filesystem = [\"share\"]"]);
        let listed = || fixture.call("profiles.list", json!({ "kind": "protocol_rdp" }));
        let before = listed();

        for source in [
            format!("{no_grant}{}", create(drive(&root.join("share")))),
            format!("{no_grant}{}", update(drive(&root.join("share")))),
            format!("{granted}{}", create(drive(&root.join("secret")))),
            format!("{granted}{}", update(drive(&root.join("secret")))),
            format!("{granted}{}", create(drive(Path::new("share")))),
        ] {
            self.denied(&fixture, &source);
        }
        assert_eq!(listed(), before);

        for step in [
            create(drive(&root.join("share"))),
            update(drive(&root.join("share"))),
        ] {
            (self.run)(&fixture, &format!("{granted}{step}")).expect("a granted folder");
        }
        let plain = json!({ "kind": "protocol_rdp", "profile": profile("plain", json!({})) });
        let plain = (self.call)("profiles.create", &plain);
        (self.run)(&fixture, &format!("{no_grant}{plain}"))
            .expect("a profile without a share needs no filesystem grant");
    }
}
