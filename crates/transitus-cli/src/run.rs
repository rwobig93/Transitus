use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use transitus_core::settings;
use transitus_script::api::{Api, CancelToken, ScriptError};
use transitus_script::host::{EngineRegistry, Limits, RunRequest, Script, ScriptHost};
use transitus_script::python::PythonRunner;
use transitus_script::rpc::LocalApiState;

use crate::args::RunScriptArgs;
use crate::environment::Environment;
use crate::exit::{Exit, Failure};
use crate::headless::{HeadlessHost, StoreLock, TransientApi, refused};
use crate::output::Output;
use crate::remote::{GuiConnection, RemoteApi, RemoteIssuer};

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
}

/// What a prepared run holds until it ends.
struct Prepared {
    host: ScriptHost,
    mode: String,
    gui: Option<Arc<GuiConnection>>,
    server: Option<TransientApi>,
    _lock: Option<StoreLock>,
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
        }
    }

    pub fn execute(&self) -> Exit {
        let names: Vec<&str> = self.args.args.iter().map(|arg| arg.key.as_str()).collect();
        self.output.mark(&format!(
            "run-script {} (arguments: {})",
            self.args.script.display(),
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
        let script = Script::load(&self.args.script).map_err(|err| Failure::usage(err.message))?;
        let python = script.extension().as_deref() == Some(PythonRunner::EXTENSION);
        if !python {
            EngineRegistry::builtin()
                .resolve(script.path())
                .map_err(|err| Failure::usage(err.message))?;
        }
        let prepared = match self.find_gui()? {
            Some(gui) => self.live(gui),
            None => self.headless(python)?,
        };
        self.output.mark(&prepared.mode);
        let (result, timed_out) = self.supervise(&prepared.host);
        let gui_lost = prepared.gui.as_ref().is_some_and(|gui| gui.was_lost());
        if let Some(server) = prepared.server {
            server.stop(self.runtime);
        }
        Ok(match result {
            Ok(()) => Exit::Success,
            Err(_) if timed_out => {
                self.output.note(&format!(
                    "the run exceeded --timeout ({} s) and was stopped",
                    self.args.timeout
                ));
                Exit::TimedOut
            }
            Err(_) if self.cancel.is_cancelled() => {
                self.output.note("the run was interrupted");
                Exit::Interrupted
            }
            Err(_) if gui_lost => Exit::Connection,
            Err(_) => Exit::ScriptFailed,
        })
    }

    /// The running Transitus to forward to, unless the run is headless.
    fn find_gui(&self) -> Result<Option<Arc<GuiConnection>>, Failure> {
        if self.args.is_headless() {
            return Ok(None);
        }
        match &self.env.endpoint {
            Some(endpoint) => {
                GuiConnection::detect(endpoint, self.env.tokens.as_ref(), self.runtime)
            }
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
        let host = ScriptHost::with_backend(Arc::new(RemoteApi(gui.clone())), registry)
            .with_limits(self.limits());
        Prepared {
            host,
            mode: format!("against the running Transitus at {}", gui.endpoint()),
            gui: Some(gui),
            server: None,
            _lock: None,
        }
    }

    fn headless(&self, python: bool) -> Result<Prepared, Failure> {
        let paths = self.env.paths_for(self.args.data_dir.as_deref());
        let (effective, locked, _issues) = settings::load_effective(&paths.config)
            .map_err(|err| Failure::internal(format!("the settings cannot be read: {err}")))?;
        let state = LocalApiState::resolve(&effective, &locked);
        if python && !state.is_enabled() {
            return Err(refused(state));
        }
        let lock = StoreLock::acquire(&paths.data, self.args.lock_wait())?;
        let api = Api::open(&paths.data, locked, Arc::new(HeadlessHost))
            .map_err(|err| Failure::internal(format!("the store cannot be opened: {err}")))?;
        let api = Arc::new(api);
        let mut registry = EngineRegistry::builtin();
        let server = if python {
            let server = TransientApi::start(api.clone(), state, self.runtime)?;
            let runner = server.runner(self.env.python.clone());
            registry.register_external(PythonRunner::EXTENSION, Arc::new(runner));
            Some(server)
        } else {
            None
        };
        Ok(Prepared {
            host: ScriptHost::new(api, registry).with_limits(self.limits()),
            mode: format!("headless on {}", paths.data.display()),
            gui: None,
            server,
            _lock: Some(lock),
        })
    }

    fn limits(&self) -> Limits {
        Limits {
            wall_clock: self.args.timeout() + WALL_CLOCK_SLACK,
            ..Limits::default()
        }
    }

    /// Runs the script on this thread with a timer that cancels it at `--timeout`; returns
    /// the result and whether the timer fired.
    fn supervise(&self, host: &ScriptHost) -> (Result<(), ScriptError>, bool) {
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
        let args: BTreeMap<String, String> = self
            .args
            .args
            .iter()
            .map(|arg| (arg.key.clone(), arg.value.clone()))
            .collect();
        let result = host.run(RunRequest {
            path: self.args.script.clone(),
            args,
            cancel,
            log: self.output.clone(),
        });
        timer.abort();
        (result, timed_out.load(Ordering::SeqCst))
    }
}
