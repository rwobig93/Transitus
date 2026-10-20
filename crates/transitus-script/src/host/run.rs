use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use super::backend::ApiBackend;
use super::capabilities::{Capabilities, Manifest};
use super::engine_trait::{RunContext, Script, ScriptEngine, classify};
use super::limits::{Budget, Limits};
use super::log::{LogSink, RunLog};
use super::registry::{Dispatch, EngineRegistry, ExternalRun};
use crate::api::{Api, CancelToken, EngineId, ErrorKind, ScriptError};

/// One script to run.
pub struct RunRequest {
    pub path: PathBuf,
    pub args: BTreeMap<String, String>,
    /// Cancelling it stops the run at the engine's next interrupt check or blocking call.
    pub cancel: CancelToken,
    pub log: Arc<dyn LogSink>,
}

/// Runs scripts against one [`Api`]: picks the engine by extension, grants what the script's
/// manifest lists, applies the limits and cancellation, and writes the outcome to the log.
/// The GUI builds one at startup; the CLI (8-4) builds its own, over its own store or forwarding
/// to a running GUI ([`ScriptHost::with_backend`]).
pub struct ScriptHost {
    api: Arc<dyn ApiBackend>,
    registry: EngineRegistry,
    limits: Limits,
    module_root: Option<PathBuf>,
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

    pub fn registry(&self) -> &EngineRegistry {
        &self.registry
    }

    /// Runs the script on the calling thread until it ends; call it from a thread of its own
    /// (it blocks, and drives its API calls on a runtime it creates). A failure is also
    /// written to the run's log. A file no engine runs fails with `InvalidRequest` and the
    /// default engine's id (Lua), since none was chosen; check
    /// [`EngineRegistry::resolve`] first to report it differently.
    pub fn run(&self, request: RunRequest) -> Result<(), ScriptError> {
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
        let capabilities = Manifest::parse(script.source(), engine.comment_prefix())
            .and_then(|manifest| Capabilities::grant(&manifest, script.folder()))
            .map_err(|err| ScriptError::from_api(id, err))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|err| ScriptError::new(id, ErrorKind::Unavailable, err.to_string()))?;
        let budget = Budget::start(self.limits, request.cancel.clone());
        let module_root = script.module_root(self.module_root.as_deref());
        let context = RunContext::new(
            script,
            &request.args,
            &capabilities,
            &budget,
            log,
            self.api.as_ref(),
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
    struct ForwardingBackend(Mutex<Vec<&'static str>>);

    impl ApiBackend for ForwardingBackend {
        fn call<'a>(
            &'a self,
            request: crate::api::Request,
            _cancel: &'a CancelToken,
        ) -> crate::host::BackendFuture<'a, serde_json::Value> {
            self.0.lock().expect("lock").push(request.method());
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
}
