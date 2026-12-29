use std::path::Path;
use std::sync::Mutex;

use super::*;
use crate::host::test_support::{Fixture, SCRIPT_SECRET, write_script};
use crate::host::{ExternalRunner, LogStream, MemoryLog};

/// Records the scripts handed to it.
#[derive(Default)]
struct RecordingRunner(Mutex<Vec<String>>);

impl ExternalRunner for RecordingRunner {
    fn engine(&self) -> EngineId {
        EngineId::Python
    }

    fn run(&self, run: ExternalRun<'_>) -> Result<(), ScriptError> {
        self.0.lock().expect("lock").push(run.script.name());
        Ok(())
    }
}

/// An in-process engine that only counts its runs.
#[derive(Default)]
struct CountingEngine(std::sync::atomic::AtomicUsize);

impl ScriptEngine for CountingEngine {
    fn id(&self) -> EngineId {
        EngineId::JavaScript
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["js"]
    }

    fn comment_prefix(&self) -> &'static str {
        "//"
    }

    fn run(&self, _context: &RunContext<'_>) -> Result<(), ScriptError> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn the_registry_routes_lua_in_process_and_py_to_the_external_runner_only() {
    let fixture = Fixture::new();
    let runner = Arc::new(RecordingRunner::default());
    let counting = Arc::new(CountingEngine::default());
    let mut registry = EngineRegistry::builtin();
    registry.register(counting.clone());
    registry.register_external("py", runner.clone());
    let host = ScriptHost::new(fixture.api.clone(), registry);
    let lua = write_script(fixture.dir.path(), "hello.lua", "print('from lua')");
    let python = write_script(fixture.dir.path(), "job.PY", "print('from python')");
    let log = Arc::new(MemoryLog::default());

    assert_eq!(
        host.registry().resolve(&lua).expect("lua").engine(),
        EngineId::Lua
    );
    host.run(fixture.request(&lua, log.clone()))
        .expect("lua run");
    host.run(fixture.request(&python, log.clone()))
        .expect("python run");

    assert_eq!(*runner.0.lock().expect("lock"), ["job.PY"]);
    assert_eq!(counting.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(log.lines(), [(LogStream::Output, "from lua".to_owned())]);
    assert_eq!(
        host.registry().extensions(),
        ["js", "lua", "luau", "mjs", "py"]
    );
}

#[test]
fn a_script_imports_from_the_library_when_it_lies_inside_it_and_from_its_folder_otherwise() {
    let fixture = Fixture::new();
    let library = fixture.dir.path().join("library");
    let inside = write_script(&library_folder(&library, "tools"), "a.mjs", "");
    let outside = write_script(fixture.dir.path(), "b.mjs", "");
    let canonical = |path: &Path| std::fs::canonicalize(path).expect("canonical");

    let root = |script: &Path| Script::new(script, "").module_root(Some(library.as_path()));

    assert_eq!(root(&inside), canonical(&library));
    assert_eq!(root(&outside), canonical(fixture.dir.path()));
    assert_eq!(
        Script::new(&inside, "").module_root(None),
        canonical(&library.join("tools"))
    );
}

fn library_folder(library: &Path, name: &str) -> PathBuf {
    let folder = library.join(name);
    std::fs::create_dir_all(&folder).expect("library folder");
    folder
}

#[test]
fn an_unknown_extension_or_missing_file_fails_and_is_logged() {
    let fixture = Fixture::new();
    let host = ScriptHost::new(fixture.api.clone(), EngineRegistry::builtin());
    let text = write_script(fixture.dir.path(), "notes.txt", "");
    let log = Arc::new(MemoryLog::default());

    let unknown = host
        .run(fixture.request(&text, log.clone()))
        .expect_err("no engine");
    let missing = host
        .run(fixture.request(&fixture.dir.path().join("gone.lua"), log.clone()))
        .expect_err("missing");

    assert_eq!(unknown.kind, ErrorKind::InvalidRequest);
    assert_eq!(missing.kind, ErrorKind::NotFound);
    assert_eq!(log.lines().len(), 2);
    assert!(
        log.lines()
            .iter()
            .all(|(stream, _)| *stream == LogStream::Error)
    );
}

/// Answers every call itself, as another process's API would, and records the methods.
#[derive(Default)]
struct ForwardingBackend(Mutex<Vec<&'static str>>, Mutex<Vec<CallOrigin>>);

impl ApiBackend for ForwardingBackend {
    fn call_as<'a>(
        &'a self,
        request: crate::api::Request,
        origin: &'a CallOrigin,
        _cancel: &'a CancelToken,
    ) -> crate::host::BackendFuture<'a, serde_json::Value> {
        self.0.lock().expect("lock").push(request.method());
        self.1.lock().expect("lock").push(origin.clone());
        Box::pin(async { Ok(serde_json::json!({ "major": 9, "minor": 4 })) })
    }

    fn resolve_secret<'a>(
        &'a self,
        _id: transitus_core::model::CredentialRef,
        _grant: &'a dyn crate::api::SecretGrant,
        _origin: &'a CallOrigin,
        _cancel: &'a CancelToken,
    ) -> crate::host::BackendFuture<'a, transitus_core::logging::Secret<String>> {
        Box::pin(async { Err(crate::api::ApiError::new(ErrorKind::Unavailable, "remote")) })
    }
}

#[test]
fn in_process_calls_go_to_the_backend_instead_of_a_local_api() {
    let fixture = Fixture::new();
    let backend = Arc::new(ForwardingBackend::default());
    let host = ScriptHost::with_backend(backend.clone(), EngineRegistry::builtin());
    let lua = write_script(
        fixture.dir.path(),
        "remote.lua",
        "print(transitus.api.version().major)",
    );
    let log = Arc::new(MemoryLog::default());

    host.run(fixture.request(&lua, log.clone()))
        .expect("lua run");

    assert_eq!(*backend.0.lock().expect("lock"), ["api.version"]);
    assert_eq!(log.lines(), [(LogStream::Output, "9".to_owned())]);
}

#[test]
fn a_backend_receives_the_scripts_name_attendance_and_run_key() {
    let fixture = Fixture::new();
    let backend = Arc::new(ForwardingBackend::default());
    let host = ScriptHost::with_backend(backend.clone(), EngineRegistry::builtin());
    let lua = write_script(fixture.dir.path(), "remote.lua", "transitus.api.version()");
    let log = Arc::new(MemoryLog::default());
    let origin = RunOrigin::unattended();
    let mut request = fixture.request(&lua, log);
    request.origin = origin.clone();

    host.run(request).expect("lua run");

    assert_eq!(
        *backend.1.lock().expect("lock"),
        [CallOrigin::new("remote.lua", false)
            .with_run(origin.run)
            .with_tab_access(TabAccess::Unbound)
            .with_local_shells(LocalShellAccess::Refused)
            .with_credential_access(CredentialAccess::limited([], false))]
    );
}

#[test]
fn a_run_is_bound_to_its_tab_unless_its_manifest_holds_tabs_any() {
    let fixture = Fixture::new();
    let backend = Arc::new(ForwardingBackend::default());
    let host = ScriptHost::with_backend(backend.clone(), EngineRegistry::builtin());
    let bound = write_script(fixture.dir.path(), "bound.lua", "transitus.api.version()");
    let any = write_script(
        fixture.dir.path(),
        "any.lua",
        "-- transitus:capabilities
-- api = [\"tabs:any\"]
transitus.api.version()",
    );

    for script in [&bound, &any] {
        let mut request = fixture.request(script, Arc::new(MemoryLog::default()));
        request.origin = RunOrigin::default().with_tab(Some(TabId(4)));
        host.run(request).expect("run");
    }

    let access: Vec<_> = backend
        .1
        .lock()
        .expect("lock")
        .iter()
        .map(CallOrigin::tab_access)
        .collect();
    assert_eq!(access, [TabAccess::Bound(TabId(4)), TabAccess::Any]);
}

#[test]
fn a_runs_origin_allows_the_vault_entries_its_manifest_lists_and_no_other() {
    use crate::api::SecretGrant;
    use transitus_core::model::CredentialRef;

    let fixture = Fixture::new();
    let backend = Arc::new(ForwardingBackend::default());
    let host = ScriptHost::with_backend(backend.clone(), EngineRegistry::builtin());
    let listed = CredentialRef::random();
    let source = format!(
        "-- transitus:capabilities\n-- vault = [\"{}\"]\ntransitus.api.version()",
        listed.0
    );
    let granted = write_script(fixture.dir.path(), "granted.lua", &source);
    let plain = write_script(fixture.dir.path(), "plain.lua", "transitus.api.version()");

    for script in [&granted, &plain] {
        host.run(fixture.request(script, Arc::new(MemoryLog::default())))
            .expect("run");
    }

    let origins = backend.1.lock().expect("lock");
    assert_eq!(origins[0].vault(), &VaultAccess::only([listed]));
    assert!(!origins[0].vault().allows(CredentialRef::random()));
    assert!(!origins[1].vault().allows(listed));
}

#[test]
fn a_default_origin_is_attended_and_every_run_key_is_new() {
    let first = RunOrigin::default();
    let second = RunOrigin::default();

    assert!(first.attended && second.attended);
    assert_ne!(first.run, second.run);
    assert!(!RunOrigin::unattended().attended);
}

const ASK_LUA: &str = "-- transitus:capabilities\n-- api = [\"ui:prompt\"]\n";
const ASK_JS: &str = "// transitus:capabilities\n// api = [\"ui:prompt\"]\n";

fn ask(fixture: &Fixture, name: &str, source: &str, origin: RunOrigin) -> Result<(), ScriptError> {
    let script = write_script(fixture.dir.path(), name, source);
    let mut request = fixture.request(&script, Arc::new(MemoryLog::default()));
    request.origin = origin;
    ScriptHost::new(fixture.api.clone(), EngineRegistry::builtin()).run(request)
}

#[test]
fn an_unattended_run_never_reaches_the_host_in_either_language() {
    let fixture = Fixture::new();
    let lua = |call: &str| format!("{ASK_LUA}{call}");
    let js = |call: &str| format!("{ASK_JS}await {call}");

    for (name, source) in [
        ("a.lua", lua("transitus.ui.confirm{ title = 'Go?' }")),
        ("a.js", js("transitus.ui.confirm({ title: 'Go?' })")),
    ] {
        let err = ask(&fixture, name, &source, RunOrigin::unattended()).expect_err(name);
        assert_eq!(err.kind, ErrorKind::Unavailable, "{name}: {err}");
        assert!(err.message.contains("unattended"), "{name}: {err}");
    }
    for (name, source) in [
        (
            "b.lua",
            lua("transitus.ui.confirm{ title = 'Go?', default = true }"),
        ),
        (
            "b.js",
            js("transitus.ui.confirm({ title: 'Go?', default: true })"),
        ),
    ] {
        ask(&fixture, name, &source, RunOrigin::unattended()).expect(name);
    }

    assert!(fixture.host.prompts.lock().expect("lock").is_empty());
}

#[test]
fn an_attended_run_asks_the_host_as_its_script_and_run() {
    let fixture = Fixture::new();
    let origin = RunOrigin::default();

    ask(
        &fixture,
        "ask.lua",
        &format!("{ASK_LUA}transitus.ui.confirm{{ title = 'Go?' }}"),
        origin.clone(),
    )
    .expect("attended");

    assert_eq!(
        *fixture.host.prompts.lock().expect("lock"),
        [CallOrigin::new("ask.lua", true)
            .with_run(origin.run)
            .with_tab_access(TabAccess::Unbound)
            .with_local_shells(LocalShellAccess::Refused)
            .with_credential_access(CredentialAccess::limited([], false))]
    );
}

/// A forwarded run (the CLI to a running GUI, as the owner) is held to the script's
/// API scopes before anything leaves the process.
#[test]
fn a_forwarded_call_without_its_scope_never_reaches_the_backend() {
    let fixture = Fixture::new();
    let backend = Arc::new(ForwardingBackend::default());
    let host = ScriptHost::with_backend(backend.clone(), EngineRegistry::builtin());
    let denied = write_script(
        fixture.dir.path(),
        "denied.lua",
        "transitus.tabs.send_text{ tab = 1, text = 'x' }",
    );
    let granted = write_script(
        fixture.dir.path(),
        "granted.lua",
        "-- transitus:capabilities\n-- api = [\"tabs:write\"]\n\
             transitus.tabs.send_text{ tab = 1, text = 'x' }",
    );
    let log = Arc::new(MemoryLog::default());

    let err = host
        .run(fixture.request(&denied, log.clone()))
        .expect_err("no scope");
    assert!(backend.0.lock().expect("lock").is_empty());
    host.run(fixture.request(&granted, log.clone()))
        .expect("granted");

    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(err.message.contains("tabs:write"), "{err}");
    assert_eq!(*backend.0.lock().expect("lock"), ["tabs.send_text"]);
}

const LIST_SESSIONS: &str = "print(#transitus.sessions.list())";

/// A library with `net/list.lua` and a grants file in the config folder.
struct Granted {
    fixture: Fixture,
    script: PathBuf,
    grants: ScriptGrants,
}

impl Granted {
    fn new(source: &str) -> Self {
        let fixture = Fixture::new();
        let library = fixture.dir.path().join("library");
        let script = write_script(&library_folder(&library, "net"), "list.lua", source);
        let grants = ScriptGrants::in_config_dir(fixture.dir.path(), &library);
        Self {
            fixture,
            script,
            grants,
        }
    }

    fn grant(&self, source: &str, keys: &str) {
        let sha256 = Script::new(&self.script, source).sha256();
        std::fs::write(
            self.grants.file(),
            format!("[[grant]]\nscript = \"net/list.lua\"\nsha256 = \"{sha256}\"\n{keys}\n"),
        )
        .expect("grants");
    }

    fn edit(&self, source: &str) {
        std::fs::write(&self.script, source).expect("edit");
    }

    fn run(&self) -> (Result<(), ScriptError>, Arc<MemoryLog>) {
        let library = self.fixture.dir.path().join("library");
        let host = ScriptHost::new(self.fixture.api.clone(), EngineRegistry::builtin())
            .with_grants(self.grants.clone())
            .with_identities(ScriptIdentities::new(library));
        let log = Arc::new(MemoryLog::default());
        (
            host.run(self.fixture.request(&self.script, log.clone())),
            log,
        )
    }
}

#[test]
fn a_grant_lets_a_script_without_a_manifest_call_the_api_until_the_script_changes() {
    let lab = Granted::new(LIST_SESSIONS);

    let (ungranted, _) = lab.run();
    lab.grant(LIST_SESSIONS, "api = [\"sessions:read\"]");
    let (granted, log) = lab.run();
    lab.edit(&format!("{LIST_SESSIONS} "));
    let (voided, void_log) = lab.run();

    assert_eq!(
        ungranted.expect_err("no grant").kind,
        ErrorKind::PermissionDenied
    );
    granted.expect("granted");
    assert_eq!(log.lines(), [(LogStream::Output, "0".to_owned())]);
    assert_eq!(voided.expect_err("void").kind, ErrorKind::PermissionDenied);
    assert!(
        void_log.lines()[0].1.contains("is void"),
        "{:?}",
        void_log.lines()
    );
}

#[test]
fn a_manifest_in_the_script_wins_over_a_matching_grant() {
    let source = format!("-- transitus:capabilities\n-- api = [\"tabs:read\"]\n{LIST_SESSIONS}");
    let lab = Granted::new(&source);
    lab.grant(&source, "api = [\"sessions:read\"]");

    let (result, _) = lab.run();

    let err = result.expect_err("the manifest lacks the scope");
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(err.message.contains("sessions:read"), "{err}");
}

#[test]
fn an_invalid_grants_file_grants_nothing_and_says_so() {
    let lab = Granted::new(LIST_SESSIONS);
    lab.grant(LIST_SESSIONS, "api = [\"sessions:read\"]\nnetwrok = []");

    let (result, log) = lab.run();

    assert_eq!(
        result.expect_err("invalid").kind,
        ErrorKind::PermissionDenied
    );
    assert!(log.lines()[0].1.contains("netwrok"), "{:?}", log.lines());
}

/// Records the identity of the scripts handed to it.
#[derive(Default)]
struct IdentityRunner(Mutex<Vec<Option<String>>>);

impl ExternalRunner for IdentityRunner {
    fn engine(&self) -> EngineId {
        EngineId::Python
    }

    fn run(&self, run: ExternalRun<'_>) -> Result<(), ScriptError> {
        let identity = run.identity.map(ToString::to_string);
        self.0.lock().expect("lock").push(identity);
        Ok(())
    }
}

const READ_NETBOX: &str = "-- transitus:capabilities\n-- api = [\"secrets:read\"]\n\
                               -- secrets = [\"netbox\"]\n\
                               print(transitus.secrets.get{ name = 'netbox' }.value)";

#[test]
fn in_process_and_external_runs_of_the_same_library_file_get_the_same_identity() {
    let fixture = Fixture::new();
    let script = write_script(
        &library_folder(fixture.dir.path(), "network"),
        "sync.lua",
        READ_NETBOX,
    );
    let runner = Arc::new(IdentityRunner::default());
    let mut external = EngineRegistry::new();
    external.register_external("lua", runner.clone());
    let log = Arc::new(MemoryLog::default());

    fixture
        .script_host()
        .run(fixture.request(&script, log.clone()))
        .expect("in process");
    ScriptHost::new(fixture.api.clone(), external)
        .with_identities(ScriptIdentities::new(fixture.dir.path()))
        .run(fixture.request(&script, log))
        .expect("external");

    let calls = fixture.script_secret_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "network/sync.lua");
    assert_eq!(
        *runner.0.lock().expect("lock"),
        [Some("network/sync.lua".to_owned())]
    );
}

#[test]
fn a_host_without_identities_gives_runs_none_so_they_reach_no_script_secret() {
    let fixture = Fixture::new();
    let script = write_script(fixture.dir.path(), "sync.lua", READ_NETBOX);
    let python = write_script(fixture.dir.path(), "sync.py", "");
    let runner = Arc::new(IdentityRunner::default());
    let mut external = EngineRegistry::new();
    external.register_external("py", runner.clone());
    let log = Arc::new(MemoryLog::default());

    let err = ScriptHost::new(fixture.api.clone(), EngineRegistry::builtin())
        .run(fixture.request(&script, log.clone()))
        .expect_err("no identity");
    ScriptHost::new(fixture.api.clone(), external)
        .run(fixture.request(&python, log))
        .expect("external");

    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(err.message.contains("only a script run"), "{err}");
    assert!(fixture.script_secret_calls().is_empty());
    assert_eq!(*runner.0.lock().expect("lock"), [None]);
}

#[test]
fn a_secret_the_run_read_is_masked_in_its_output_and_its_error() {
    let fixture = Fixture::new();
    let source = format!(
        "{READ_NETBOX}\nerror('bad token ' .. transitus.secrets.get{{ name = 'netbox' }}.value)"
    );
    let script = write_script(fixture.dir.path(), "sync.lua", &source);
    let log = Arc::new(MemoryLog::default());

    let err = fixture
        .script_host()
        .run(fixture.request(&script, log.clone()))
        .expect_err("the script raises");

    let lines = log.lines();
    assert_eq!(lines[0], (LogStream::Output, "<secret>".to_owned()));
    assert!(err.message.contains("bad token <secret>"), "{err}");
    for (_, line) in &lines {
        assert!(!line.contains(SCRIPT_SECRET), "{line}");
    }
    assert!(!err.to_string().contains(SCRIPT_SECRET), "{err}");
}

/// Answers every `ui.confirm` with its answer and records the questions; prints nothing.
struct Consenting {
    answer: bool,
    asked: Mutex<Vec<crate::api::ConfirmRequest>>,
}

impl Consenting {
    fn new(answer: bool) -> Arc<Self> {
        Arc::new(Self {
            answer,
            asked: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> usize {
        self.asked.lock().expect("lock").len()
    }
}

impl ApiBackend for Consenting {
    fn call_as<'a>(
        &'a self,
        request: crate::api::Request,
        _origin: &'a CallOrigin,
        _cancel: &'a CancelToken,
    ) -> crate::host::BackendFuture<'a, serde_json::Value> {
        if let crate::api::Request::Confirm(question) = request {
            self.asked.lock().expect("lock").push(question);
        }
        let answer = self.answer;
        Box::pin(async move { Ok(serde_json::json!({ "confirmed": answer })) })
    }

    fn resolve_secret<'a>(
        &'a self,
        _id: transitus_core::model::CredentialRef,
        _grant: &'a dyn crate::api::SecretGrant,
        _origin: &'a CallOrigin,
        _cancel: &'a CancelToken,
    ) -> crate::host::BackendFuture<'a, transitus_core::logging::Secret<String>> {
        Box::pin(async { Err(crate::api::ApiError::new(ErrorKind::Unavailable, "none")) })
    }
}

const EXEC_PING: &str = "-- transitus:capabilities\n-- exec = [\"ping\"]\nprint('ran')";

/// Runs `script` with a host holding consents in the fixture's config folder.
fn consented_run(
    fixture: &Fixture,
    backend: Arc<Consenting>,
    script: &Path,
    origin: RunOrigin,
) -> (Result<(), ScriptError>, Arc<MemoryLog>) {
    let host = ScriptHost::with_backend(backend, EngineRegistry::builtin())
        .with_identities(ScriptIdentities::new(fixture.dir.path()))
        .with_consents(ScriptConsents::in_config_dir(
            &fixture.dir.path().join("config"),
        ));
    let log = Arc::new(MemoryLog::default());
    let mut request = fixture.request(script, log.clone());
    request.origin = origin;
    (host.run(request), log)
}

fn ran(log: &MemoryLog) -> bool {
    log.lines()
        .iter()
        .any(|line| *line == (LogStream::Output, "ran".to_owned()))
}

#[test]
fn an_unattended_run_without_consent_for_exec_is_denied_before_it_starts() {
    let fixture = Fixture::new();
    let backend = Consenting::new(true);
    let script = write_script(fixture.dir.path(), "ping.lua", EXEC_PING);

    let (result, log) = consented_run(&fixture, backend.clone(), &script, RunOrigin::unattended());

    let err = result.expect_err("no consent");
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(err.message.contains("exec"), "{err}");
    assert!(err.message.contains("nobody attends"), "{err}");
    assert!(!ran(&log));
    assert_eq!(backend.asked(), 0);
}

#[test]
fn an_attended_run_asks_once_per_manifest_and_a_changed_manifest_asks_again() {
    let fixture = Fixture::new();
    let backend = Consenting::new(true);
    let script = write_script(fixture.dir.path(), "ping.lua", EXEC_PING);
    let run = |origin| consented_run(&fixture, backend.clone(), &script, origin);

    let (first, first_log) = run(RunOrigin::default());
    let (again, _) = run(RunOrigin::default());
    let (unattended, unattended_log) = run(RunOrigin::unattended());

    first.expect("allowed");
    again.expect("still allowed");
    unattended.expect("allowed for triggers too");
    assert!(ran(&first_log) && ran(&unattended_log));
    assert_eq!(backend.asked(), 1);
    let question = backend.asked.lock().expect("lock")[0].clone();
    assert!(
        question
            .message
            .as_deref()
            .is_some_and(|m| m.contains("ping")),
        "{question:?}"
    );
    assert!(question.danger);

    std::fs::write(
        &script,
        EXEC_PING.replace("\"ping\"", "\"ping\", \"powershell\""),
    )
    .expect("edit");
    let (changed, _) = run(RunOrigin::unattended());
    assert_eq!(
        changed.expect_err("the manifest changed").kind,
        ErrorKind::PermissionDenied
    );
    run(RunOrigin::default()).0.expect("allowed again");
    assert_eq!(backend.asked(), 2);
}

#[test]
fn a_refused_consent_denies_the_run_and_is_not_remembered() {
    let fixture = Fixture::new();
    let refusing = Consenting::new(false);
    let script = write_script(fixture.dir.path(), "ping.lua", EXEC_PING);

    let (first, log) = consented_run(&fixture, refusing.clone(), &script, RunOrigin::default());
    let (second, _) = consented_run(&fixture, refusing.clone(), &script, RunOrigin::default());

    for result in [first, second] {
        assert_eq!(
            result.expect_err("refused").kind,
            ErrorKind::PermissionDenied
        );
    }
    assert!(!ran(&log));
    assert_eq!(refusing.asked(), 2);
}

#[test]
fn only_a_manifest_with_risky_grants_needs_consent() {
    let fixture = Fixture::new();
    let backend = Consenting::new(false);
    std::fs::create_dir(fixture.dir.path().join("reports")).expect("reports");
    let safe = write_script(
        fixture.dir.path(),
        "safe.lua",
        "-- transitus:capabilities\n-- api = [\"sessions:read\"]\n\
             -- filesystem = [\"reports\"]\nprint('ran')",
    );
    let whole = write_script(
        &library_folder(fixture.dir.path(), "whole"),
        "fs.lua",
        "-- transitus:capabilities\n-- filesystem = [\".\"]\nprint('ran')",
    );
    let outside = write_script(
        &library_folder(fixture.dir.path(), "outside"),
        "fs.lua",
        "-- transitus:capabilities\n-- filesystem = [\"..\"]\nprint('ran')",
    );

    let (result, log) = consented_run(&fixture, backend.clone(), &safe, RunOrigin::unattended());
    result.expect("nothing to consent to");
    assert!(ran(&log));
    for (script, why) in [
        (&whole, "its whole folder"),
        (&outside, "outside its folder"),
    ] {
        let (refused, log) =
            consented_run(&fixture, backend.clone(), script, RunOrigin::unattended());
        assert_eq!(
            refused.expect_err(why).kind,
            ErrorKind::PermissionDenied,
            "{why}"
        );
        assert!(!ran(&log), "{why}");
    }
    assert_eq!(backend.asked(), 0);
}

#[test]
fn a_forward_only_script_fails_unattended_until_approved() {
    let fixture = Fixture::new();
    let backend = Consenting::new(true);
    let script = write_script(
        fixture.dir.path(),
        "forward.lua",
        "-- transitus:capabilities\n-- api = [\"tabs:forward\"]\nprint('ran')",
    );
    let run = |origin| consented_run(&fixture, backend.clone(), &script, origin);

    let (refused, _) = run(RunOrigin::unattended());
    let (approved, _) = run(RunOrigin::default());
    let (unattended, log) = run(RunOrigin::unattended());

    let refused = refused.expect_err("nobody allowed it");
    assert_eq!(refused.kind, ErrorKind::PermissionDenied);
    assert!(refused.message.contains("tabs:forward"), "{refused}");
    approved.expect("allowed");
    unattended.expect("allowed for triggers too");
    assert!(ran(&log));
    assert_eq!(backend.asked(), 1);
}

#[test]
fn a_run_may_assign_its_vault_list_and_any_entry_only_with_the_scope() {
    let entry = transitus_core::model::CredentialRef::random();
    let access = |source: String| {
        let manifest = Manifest::parse(&source, "--").expect("manifest");
        let capabilities = Capabilities::grant(&manifest, Path::new(".")).expect("granted");
        let script = Script::new(Path::new("sync.lua"), source);
        RunOrigin::default()
            .call_origin(&script, &capabilities, None)
            .credential_access()
            .clone()
    };

    assert_eq!(
        access(format!(
            "-- transitus:capabilities\n-- api = [\"sessions:write\"]\n-- vault = [\"{}\"]",
            entry.0
        )),
        CredentialAccess::limited([entry], false)
    );
    assert_eq!(
        access("-- transitus:capabilities\n-- api = [\"credentials:assign\"]".to_owned()),
        CredentialAccess::limited([], true)
    );
}

#[test]
fn a_risky_grant_without_a_script_identity_is_denied_without_asking() {
    let fixture = Fixture::new();
    let backend = Consenting::new(true);
    let script = write_script(fixture.dir.path(), "ping.lua", EXEC_PING);
    let host = ScriptHost::with_backend(backend.clone(), EngineRegistry::builtin())
        .with_consents(ScriptConsents::in_config_dir(fixture.dir.path()));

    let err = host
        .run(fixture.request(&script, Arc::new(MemoryLog::default())))
        .expect_err("no identity");

    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert_eq!(backend.asked(), 0);
}

#[test]
fn a_grant_may_list_script_secrets_for_a_script_without_a_manifest() {
    let source = "print(transitus.secrets.get{ name = 'netbox' }.value)";
    let lab = Granted::new(source);
    lab.grant(source, "api = [\"secrets:read\"]\nsecrets = [\"netbox\"]");

    let (result, log) = lab.run();

    result.expect("granted");
    assert_eq!(log.lines(), [(LogStream::Output, "<secret>".to_owned())]);
    assert_eq!(lab.fixture.script_secret_calls()[0].0, "net/list.lua");
}

#[test]
fn the_refusal_of_an_unattended_run_names_the_hint_of_the_consents() {
    let fixture = Fixture::new();
    let script = write_script(fixture.dir.path(), "ping.lua", EXEC_PING);
    let host = ScriptHost::with_backend(Consenting::new(true), EngineRegistry::builtin())
        .with_identities(ScriptIdentities::new(fixture.dir.path()))
        .with_consents(
            ScriptConsents::in_config_dir(&fixture.dir.path().join("config"))
                .with_approval_hint("run `transitus-cli script approve ping.lua` to allow them"),
        );
    let log = Arc::new(MemoryLog::default());
    let mut request = fixture.request(&script, log.clone());
    request.origin = RunOrigin::unattended();

    let err = host.run(request).expect_err("no consent");

    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(
        err.message
            .contains("transitus-cli script approve ping.lua"),
        "{err}"
    );
    assert!(!ran(&log));
}

#[test]
fn an_approved_subject_lets_an_unattended_run_start_and_a_changed_manifest_needs_it_again() {
    use crate::host::ConsentSubject;

    let fixture = Fixture::new();
    let script = write_script(fixture.dir.path(), "ping.lua", EXEC_PING);
    let identities = ScriptIdentities::new(fixture.dir.path());
    let consents = ScriptConsents::in_config_dir(&fixture.dir.path().join("config"));
    let subject = |path: &Path| {
        let loaded = crate::host::Script::load(path).expect("script");
        ConsentSubject::of(&loaded, "--", None, Some(&identities)).expect("subject")
    };

    let before = subject(&script);
    assert!(before.is_required());
    assert!(!before.is_given(&consents));
    before.approve(&consents).expect("approve");
    assert!(before.is_given(&consents));
    let (approved, log) = consented_run(
        &fixture,
        Consenting::new(false),
        &script,
        RunOrigin::unattended(),
    );
    approved.expect("approved");
    assert!(ran(&log));

    std::fs::write(
        &script,
        EXEC_PING.replace("\"ping\"", "\"ping\", \"powershell\""),
    )
    .expect("edit");
    assert!(!subject(&script).is_given(&consents));
    let (changed, _) = consented_run(
        &fixture,
        Consenting::new(false),
        &script,
        RunOrigin::unattended(),
    );
    assert_eq!(
        changed.expect_err("changed").kind,
        ErrorKind::PermissionDenied
    );
}

#[test]
fn a_subject_without_risky_grants_needs_no_consent_and_one_without_identity_cannot_be_approved() {
    use crate::host::ConsentSubject;

    let fixture = Fixture::new();
    let safe = write_script(fixture.dir.path(), "safe.lua", "print('ran')");
    let ping = write_script(fixture.dir.path(), "ping.lua", EXEC_PING);
    let consents = ScriptConsents::in_config_dir(&fixture.dir.path().join("config"));
    let loaded = |path: &Path| crate::host::Script::load(path).expect("script");

    let plain = ConsentSubject::of(&loaded(&safe), "--", None, None).expect("subject");
    let anonymous = ConsentSubject::of(&loaded(&ping), "--", None, None).expect("subject");

    assert!(!plain.is_required());
    assert!(anonymous.is_required());
    assert!(!anonymous.is_given(&consents));
    assert_eq!(
        anonymous.approve(&consents).expect_err("no identity").kind,
        ErrorKind::PermissionDenied
    );
}
