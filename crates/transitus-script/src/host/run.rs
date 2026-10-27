use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use super::backend::ApiBackend;
use super::capabilities::{Capabilities, Manifest};
use super::engine_trait::{Calls, RunContext, Script, ScriptEngine, classify};
use super::grants::{GrantLookup, ScriptGrants};
use super::limits::{Budget, Limits};
use super::log::{LogSink, RunLog};
use super::registry::{Dispatch, EngineRegistry, ExternalRun};
use crate::api::{
    Api, CallOrigin, CancelToken, EngineId, ErrorKind, LocalShellAccess, RunKey, ScriptError,
    TabAccess, TabId,
};
use crate::rpc::Scope;

/// Who a run is for: whether a person is there to answer its dialogs, the key that names the
/// run and the tab it was started from. A caller that has to ask the user before the run starts
/// (a form for secret values) sets `run` first and passes the same key on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOrigin {
    pub attended: bool,
    pub run: RunKey,
    /// The tab the run is bound to; `None` binds it to no tab. A run whose manifest holds the
    /// `tabs:any` scope may act on every tab whatever this says.
    pub tab: Option<TabId>,
}

impl RunOrigin {
    /// An unattended run with a new key, bound to no tab: its dialogs are answered from their
    /// defaults or fail.
    pub fn unattended() -> Self {
        Self {
            attended: false,
            ..Self::default()
        }
    }

    /// The same run bound to `tab` (to none for `None`).
    #[must_use]
    pub fn with_tab(mut self, tab: Option<TabId>) -> Self {
        self.tab = tab;
        self
    }

    /// What the API sees of the run of `script` holding `scopes`.
    pub fn call_origin(&self, script: &Script, scopes: &[Scope]) -> CallOrigin {
        let access = TabAccess::for_run(scopes.contains(&Scope::TabsAny), self.tab);
        CallOrigin::new(script.name(), self.attended)
            .with_run(self.run.clone())
            .with_tab_access(access)
            .with_local_shells(LocalShellAccess::for_run(
                scopes.contains(&Scope::TabsLocal),
            ))
    }
}

impl Default for RunOrigin {
    /// An attended run with a new key, bound to no tab.
    fn default() -> Self {
        Self {
            attended: true,
            run: RunKey::generate(),
            tab: None,
        }
    }
}

/// One script to run.
pub struct RunRequest {
    pub path: PathBuf,
    pub args: BTreeMap<String, String>,
    /// Cancelling it stops the run at the engine's next interrupt check or blocking call.
    pub cancel: CancelToken,
    pub log: Arc<dyn LogSink>,
    pub origin: RunOrigin,
}

/// Tells the backend a run ended when dropped, which a panic unwinding the run does too.
struct EndRun<'a> {
    api: &'a dyn ApiBackend,
    run: &'a RunKey,
}

impl Drop for EndRun<'_> {
    fn drop(&mut self) {
        self.api.end_run(self.run);
    }
}

/// Runs scripts against one [`Api`]: picks the engine by extension, grants what the script's
/// manifest lists (or, without one, what the grants file grants it), applies the limits and
/// cancellation, and writes the outcome to the log. The GUI builds one at startup; the CLI
/// (8-4) builds its own, over its own store or forwarding to a running GUI
/// ([`ScriptHost::with_backend`]).
pub struct ScriptHost {
    api: Arc<dyn ApiBackend>,
    registry: EngineRegistry,
    limits: Limits,
    module_root: Option<PathBuf>,
    grants: Option<ScriptGrants>,
}

impl ScriptHost {
    pub fn new(api: Arc<Api>, registry: EngineRegistry) -> Self {
        Self::with_backend(api, registry)
    }

    /// Runs in-process scripts against `backend` instead of an [`Api`] of this process.
    pub fn with_backend(backend: Arc<dyn ApiBackend>, registry: EngineRegistry) -> Self {
        Self {
            api: backend,
            registry,
            limits: Limits::default(),
            module_root: None,
            grants: None,
        }
    }

    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The folder tree a script lying inside it may import modules from (the script library);
    /// any other script may import only from its own folder.
    #[must_use]
    pub fn with_module_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.module_root = Some(root.into());
        self
    }

    /// Grants scripts without a manifest what `grants` lists for them; the file is read at the
    /// start of every such run.
    #[must_use]
    pub fn with_grants(mut self, grants: ScriptGrants) -> Self {
        self.grants = Some(grants);
        self
    }

    pub fn registry(&self) -> &EngineRegistry {
        &self.registry
    }

    /// Runs the script on the calling thread until it ends; call it from a thread of its own
    /// (it blocks, and drives its API calls on a runtime it creates). A failure is also
    /// written to the run's log. A file no engine runs fails with `InvalidRequest` and the
    /// default engine's id (Lua), since none was chosen; check
    /// [`EngineRegistry::resolve`] first to report it differently. However the run ends (also
    /// by a panic), the backend is told ([`ApiBackend::end_run`]), so the secrets typed for
    /// the run are forgotten.
    pub fn run(&self, request: RunRequest) -> Result<(), ScriptError> {
        let _ended = EndRun {
            api: self.api.as_ref(),
            run: &request.origin.run,
        };
        let log = RunLog::new(request.log.clone());
        let result = self.run_logged(&request, &log);
        if let Err(err) = &result {
            log.error(&err.to_string());
        }
        result
    }

    fn run_logged(&self, request: &RunRequest, log: &RunLog) -> Result<(), ScriptError> {
        let dispatch = self
            .registry
            .resolve(&request.path)
            .map_err(|err| ScriptError::from_api(EngineId::Lua, err))?;
        let engine = dispatch.engine();
        let script =
            Script::load(&request.path).map_err(|err| ScriptError::from_api(engine, err))?;
        match dispatch {
            Dispatch::External(runner) => runner.run(ExternalRun {
                script: &script,
                args: &request.args,
                limits: &self.limits,
                cancel: &request.cancel,
                log,
                grant: &self.grant(&script),
                origin: &request.origin,
            }),
            Dispatch::InProcess(engine) => self.run_in_process(engine, &script, request, log),
        }
    }

    fn run_in_process(
        &self,
        engine: &dyn ScriptEngine,
        script: &Script,
        request: &RunRequest,
        log: &RunLog,
    ) -> Result<(), ScriptError> {
        let id = engine.id();
        let manifest = match Manifest::parse_if_present(script.source(), engine.comment_prefix())
            .map_err(|err| ScriptError::from_api(id, err))?
        {
            Some(manifest) => manifest,
            None => {
                let grant = self.grant(script);
                if let Some(note) = grant.note(script) {
                    log.error(&note);
                }
                grant.into_manifest()
            }
        };
        let capabilities = Capabilities::grant(&manifest, script.folder())
            .map_err(|err| ScriptError::from_api(id, err))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|err| ScriptError::new(id, ErrorKind::Unavailable, err.to_string()))?;
        let budget = Budget::start(self.limits, request.cancel.clone());
        let module_root = script.module_root(self.module_root.as_deref());
        let origin = request.origin.call_origin(script, capabilities.scopes());
        let context = RunContext::new(
            script,
            &request.args,
            &capabilities,
            &budget,
            log,
            Calls {
                api: self.api.as_ref(),
                origin: &origin,
            },
            &runtime,
        )
        .with_module_root(&module_root);
        let result = engine.run(&context);
        match (result, budget.stopped()) {
            (Err(err), _) => Err(classify(err, &budget)),
            // A script that caught its stop and returned was still cut short.
            (Ok(()), Some(stop)) => Err(stop.to_error(id)),
            (Ok(()), None) => Ok(()),
        }
    }

    /// What the grants file says about `script`, read now.
    fn grant(&self, script: &Script) -> GrantLookup {
        self.grants
            .as_ref()
            .map_or(GrantLookup::NoEntry, |grants| grants.for_script(script))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;

    use super::*;
    use crate::host::test_support::{Fixture, write_script};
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
                .with_local_shells(LocalShellAccess::Refused)]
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
    fn a_default_origin_is_attended_and_every_run_key_is_new() {
        let first = RunOrigin::default();
        let second = RunOrigin::default();

        assert!(first.attended && second.attended);
        assert_ne!(first.run, second.run);
        assert!(!RunOrigin::unattended().attended);
    }

    const ASK_LUA: &str = "-- transitus:capabilities\n-- api = [\"ui:prompt\"]\n";
    const ASK_JS: &str = "// transitus:capabilities\n// api = [\"ui:prompt\"]\n";

    fn ask(
        fixture: &Fixture,
        name: &str,
        source: &str,
        origin: RunOrigin,
    ) -> Result<(), ScriptError> {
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
                .with_local_shells(LocalShellAccess::Refused)]
        );
    }

    /// 12-2: a forwarded run (the CLI to a running GUI, as the owner) is held to the script's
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
            let host = ScriptHost::new(self.fixture.api.clone(), EngineRegistry::builtin())
                .with_grants(self.grants.clone());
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
        let source =
            format!("-- transitus:capabilities\n-- api = [\"tabs:read\"]\n{LIST_SESSIONS}");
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
}
