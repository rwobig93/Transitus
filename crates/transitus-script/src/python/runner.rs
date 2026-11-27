use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;
use transitus_core::model::ScriptIdentity;

use super::interpreter::{Interpreter, PythonConfig, unavailable};
use super::manifest::PythonManifest;
use super::output::{Lines, Redactor};
use super::run_args::RunArgs;
use super::run_dir::RunDir;
use super::token::{Grant, TokenIssuer};
use super::{Breach, ProcessTree};
use crate::api::{ApiError, EngineId, ErrorKind, ScriptError};
use crate::host::{Budget, ExternalRun, ExternalRunner, RunLog, Stop};
use crate::rpc::{Endpoint, RunClaims};

/// How often the runner checks the child, the clock and the cancel token.
const POLL: Duration = Duration::from_millis(20);

/// How long output still in the pipes is read once the tree has ended.
const DRAIN: Duration = Duration::from_secs(2);

/// Output lines buffered between the pipe readers and the log.
const LINE_QUEUE: usize = 1024;

const TOKEN_FILE: &str = "token";
const RESULT_FILE: &str = "result.json";

/// Runs inside the isolated interpreter: puts the client package, then the script's folder, on
/// `sys.path`, hands the script the `key=value` words of the `text` arguments as `sys.argv[1:]`,
/// and runs it as `__main__`. An uncaught `transitus.RpcError` is also written to the result file,
/// so the run fails with the server's error kind. Arguments: client dir, run dir, script path.
const BOOTSTRAP: &str = r#"
import json, os, runpy, sys, traceback
client, run_dir, script = sys.argv[1:4]
sys.path[:0] = [client, os.path.dirname(script)]
with open(os.path.join(run_dir, "args.json"), encoding="utf-8") as file:
    sys.argv = [script] + [f"{key}={value}" for key, value in json.load(file)["text"].items()]
del client, file
try:
    runpy.run_path(script, run_name="__main__")
except SystemExit:
    raise
except BaseException as error:
    trace = error.__traceback__
    while trace is not None and trace.tb_frame.f_code.co_filename != script:
        trace = trace.tb_next
    traceback.print_exception(type(error), error, trace)
    errors = sys.modules.get("transitus.errors")
    if errors is not None and isinstance(error, errors.RpcError):
        with open(os.path.join(run_dir, "result.json"), "w", encoding="utf-8") as file:
            json.dump({"kind": error.kind, "message": error.message}, file)
    sys.exit(1)
"#;

/// Runs `.py` scripts out of process (see the [module docs](super)). Build one per Transitus
/// instance with whoever owns the local API: the GUI or a headless CLI server passes its
/// [`crate::rpc::Authenticator`] and endpoint; the CLI against a live GUI passes a
/// [`TokenIssuer`] that calls `rpc.issue_token`. Then
/// `registry.register_external(PythonRunner::EXTENSION, Arc::new(runner))`.
pub struct PythonRunner {
    config: PythonConfig,
    issuer: Arc<dyn TokenIssuer>,
    endpoint: Endpoint,
}

impl PythonRunner {
    /// The extension the runner is registered for.
    pub const EXTENSION: &'static str = "py";
    /// The local API endpoint the child connects to (the client reads it).
    pub const ENDPOINT_ENV: &'static str = "TRANSITUS_API_ENDPOINT";
    /// The path of the owner-only file holding the run's token (the client reads it).
    pub const TOKEN_FILE_ENV: &'static str = "TRANSITUS_API_TOKEN_FILE";
    /// The path of the run's arguments file, plain and typed (the client's `Run.args` reads it).
    pub const ARGS_FILE_ENV: &'static str = "TRANSITUS_RUN_ARGS_FILE";

    pub fn new(config: PythonConfig, issuer: Arc<dyn TokenIssuer>, endpoint: Endpoint) -> Self {
        Self {
            config,
            issuer,
            endpoint,
        }
    }

    pub fn config(&self) -> &PythonConfig {
        &self.config
    }

    fn execute(&self, run: &ExternalRun<'_>) -> Result<(), ScriptError> {
        let manifest =
            match PythonManifest::parse_if_present(run.script.source()).map_err(failure)? {
                Some(manifest) => manifest,
                None => {
                    if let Some(note) = run.grant.note(run.script) {
                        run.log.error(&note);
                    }
                    PythonManifest::from_grant(run.grant).map_err(failure)?
                }
            };
        let scopes = &manifest.scopes;
        let interpreter =
            Interpreter::probe(&self.config.interpreter.executable()).map_err(failure)?;
        let client = self.config.client_package().map_err(failure)?;
        let script = std::path::absolute(run.script.path()).map_err(io_failure)?;
        let budget = Budget::start(*run.limits, run.cancel.clone());
        budget
            .check()
            .map_err(|stop| stop.to_error(EngineId::Python))?;

        let dir = RunDir::create().map_err(io_failure)?;
        let args = RunArgs::new(run.args, run.script.source())
            .to_json()
            .map_err(|err| io_failure(err.into()))?;
        let args_file = dir.write(RunArgs::FILE, &args).map_err(io_failure)?;
        let grant = if scopes.is_empty() {
            None
        } else {
            Some(
                Grant::issue(
                    self.issuer.as_ref(),
                    scopes,
                    run.limits.wall_clock,
                    &Self::claims(run, &manifest),
                )
                .map_err(failure)?,
            )
        };

        let mut command = Command::new(interpreter.executable());
        command
            .args(["-I", "-u", "-X", "utf8", "-c", BOOTSTRAP])
            .arg(client)
            .arg(dir.path())
            .arg(&script)
            .current_dir(script.parent().unwrap_or(Path::new(".")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove(Self::TOKEN_FILE_ENV)
            .env(Self::ENDPOINT_ENV, self.endpoint.path())
            .env(Self::ARGS_FILE_ENV, &args_file);
        if let Some(grant) = &grant {
            let file = dir
                .write(TOKEN_FILE, grant.token().expose().as_bytes())
                .map_err(io_failure)?;
            command.env(Self::TOKEN_FILE_ENV, file);
        }
        let redactor = Redactor::new(grant.as_ref().map(|grant| grant.token().expose()))
            .with_mask(Box::new(|line| run.log.mask(line).into_owned()));
        let (child, tree) = ProcessTree::spawn(&mut command, run.limits).map_err(|err| {
            failure(unavailable(format!(
                "the Python interpreter could not be started: {err}"
            )))
        })?;
        let watched = Watch {
            tree: &tree,
            budget: &budget,
            log: run.log,
            redactor: &redactor,
        }
        .run(child)?;
        // The tree is gone before the token is revoked and the run directory deleted.
        drop(tree);
        watched.outcome(&dir, run.identity)
    }

    /// Who the run's token speaks for: the script's name, the run's origin, the identity the
    /// host derived from the file and the script secret names of `manifest`.
    pub(super) fn claims(run: &ExternalRun<'_>, manifest: &PythonManifest) -> RunClaims {
        RunClaims::new(
            &run.script.name(),
            run.origin.attended,
            run.origin.run.clone(),
        )
        .with_tab(run.origin.tab)
        .with_script(run.identity.cloned())
        .with_secrets(manifest.secrets.clone())
    }
}

impl ExternalRunner for PythonRunner {
    fn engine(&self) -> EngineId {
        EngineId::Python
    }

    fn run(&self, run: ExternalRun<'_>) -> Result<(), ScriptError> {
        self.execute(&run)
    }
}

/// Why the runner ended a run itself.
#[derive(Clone, Copy, Debug)]
enum Ended {
    Stop(Stop),
    CpuTime,
}

impl Ended {
    fn from_breach(breach: Breach, budget: &Budget) -> Self {
        match breach {
            Breach::Memory => Self::Stop(budget.stop(Stop::Memory)),
            Breach::CpuTime => Self::CpuTime,
        }
    }

    fn to_error(self) -> ScriptError {
        match self {
            Self::Stop(stop) => stop.to_error(EngineId::Python),
            Self::CpuTime => cpu_time_error(),
        }
    }
}

enum Event {
    Line { stderr: bool, text: String },
    Closed,
}

/// Follows one child to its end: streams its output to the log, and ends the whole tree at the
/// wall clock, on cancel or when the OS reports a breached limit.
struct Watch<'a> {
    tree: &'a ProcessTree,
    budget: &'a Budget,
    log: &'a RunLog,
    redactor: &'a Redactor<'a>,
}

/// How a child ended.
struct Watched {
    status: ExitStatus,
    ended: Option<Ended>,
    /// The last non-blank stderr line: the exception of a failed script.
    last_error: Option<String>,
}

impl Watch<'_> {
    fn run(&self, mut child: Child) -> Result<Watched, ScriptError> {
        let (sender, events) = mpsc::sync_channel(LINE_QUEUE);
        let mut open = 0;
        let pipes: [(bool, Option<Box<dyn Read + Send>>); 2] = [
            (false, child.stdout.take().map(|out| Box::new(out) as _)),
            (true, child.stderr.take().map(|err| Box::new(err) as _)),
        ];
        for (stderr, pipe) in pipes {
            let Some(pipe) = pipe else { continue };
            if let Err(err) = pump(pipe, stderr, sender.clone()) {
                self.tree.kill();
                let _ = child.wait();
                return Err(io_failure(err));
            }
            open += 1;
        }
        drop(sender);

        let mut watched = Watched {
            status: ExitStatus::default(),
            ended: None,
            last_error: None,
        };
        watched.status = loop {
            if open > 0 {
                match events.recv_timeout(POLL) {
                    Ok(event) => open -= self.handle(event, &mut watched),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => open = 0,
                }
            } else {
                thread::sleep(POLL);
            }
            if watched.ended.is_none() {
                watched.ended = match self.budget.check() {
                    Err(stop) => Some(Ended::Stop(stop)),
                    Ok(()) => self
                        .tree
                        .breach()
                        .map(|breach| Ended::from_breach(breach, self.budget)),
                };
                if watched.ended.is_some() {
                    self.tree.kill();
                }
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(err) => {
                    self.tree.kill();
                    let _ = child.wait();
                    return Err(io_failure(err));
                }
            }
        };
        // Whatever the script left running ends with it.
        self.tree.kill();
        let deadline = Instant::now() + DRAIN;
        while open > 0 {
            match events.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(event) => open -= self.handle(event, &mut watched),
                Err(_) => break,
            }
        }
        if watched.ended.is_none() {
            watched.ended = self
                .tree
                .breach()
                .map(|breach| Ended::from_breach(breach, self.budget));
        }
        Ok(watched)
    }

    /// Logs a line; returns 1 when a pipe closed.
    fn handle(&self, event: Event, watched: &mut Watched) -> usize {
        match event {
            Event::Line { stderr, text } => {
                let text = self.redactor.apply(text);
                if stderr && !text.trim().is_empty() {
                    watched.last_error = Some(text.clone());
                }
                self.log.print(&text);
                0
            }
            Event::Closed => 1,
        }
    }
}

impl Watched {
    /// The run's result, in the shared error shape: the runner's own stop first, then a
    /// JSON-RPC error the script let escape (with the server's kind), then the exit status.
    fn outcome(self, dir: &RunDir, identity: Option<&ScriptIdentity>) -> Result<(), ScriptError> {
        if let Some(ended) = self.ended {
            return Err(ended.to_error());
        }
        if self.status.success() {
            return Ok(());
        }
        if let Some(error) = dir.read(RESULT_FILE).and_then(|text| rpc_error(&text)) {
            return Err(error);
        }
        if declined(&self.status, identity) {
            return Err(ScriptError::declined(
                EngineId::Python,
                "declined - nothing was changed",
            ));
        }
        if super::exit_breach(&self.status) == Some(Breach::CpuTime) {
            return Err(cpu_time_error());
        }
        let last = self.last_error;
        if last
            .as_deref()
            .is_some_and(|line| line.starts_with("MemoryError"))
        {
            return Err(Stop::Memory.to_error(EngineId::Python));
        }
        let mut message = match self.status.code() {
            Some(code) => format!("the script exited with code {code}"),
            None => format!("the script ended abnormally ({})", self.status),
        };
        if let Some(line) = last {
            message = format!("{message}: {line}");
        }
        Err(ScriptError::new(
            EngineId::Python,
            ErrorKind::Script,
            message,
        ))
    }
}

/// The exit code a built-in script ends with after the user declined its plan or confirmation.
const DECLINED_EXIT: i32 = 3;

/// Whether `status` is a built-in script's decline. Any other script may use the code for
/// anything, so it stays a script error.
pub(super) fn declined(status: &ExitStatus, identity: Option<&ScriptIdentity>) -> bool {
    status.code() == Some(DECLINED_EXIT) && identity.is_some_and(ScriptIdentity::is_builtin)
}

/// The error the bootstrap wrote for an uncaught `transitus.RpcError`.
fn rpc_error(text: &str) -> Option<ScriptError> {
    #[derive(Deserialize)]
    struct Fault {
        kind: Option<Value>,
        message: String,
    }

    let fault: Fault = serde_json::from_str(text).ok()?;
    let kind = fault
        .kind
        .and_then(|kind| serde_json::from_value(kind).ok())
        .unwrap_or(ErrorKind::Script);
    Some(ScriptError::new(EngineId::Python, kind, fault.message))
}

/// Reads `pipe` line by line on a thread of its own, so a child that never closes its output
/// cannot hold up the run.
fn pump(
    pipe: Box<dyn Read + Send>,
    stderr: bool,
    sender: SyncSender<Event>,
) -> std::io::Result<()> {
    let name = if stderr {
        "python-stderr"
    } else {
        "python-stdout"
    };
    thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            for text in Lines::new(pipe) {
                if sender.send(Event::Line { stderr, text }).is_err() {
                    return;
                }
            }
            let _ = sender.send(Event::Closed);
        })
        .map(drop)
}

fn cpu_time_error() -> ScriptError {
    ScriptError::new(
        EngineId::Python,
        ErrorKind::ResourceLimit,
        "the script exceeded its CPU time limit",
    )
}

fn failure(err: ApiError) -> ScriptError {
    ScriptError::from_api(EngineId::Python, err)
}

fn io_failure(err: std::io::Error) -> ScriptError {
    failure(unavailable(format!(
        "the Python run could not be set up: {err}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exited(code: i32) -> ExitStatus {
        #[cfg(windows)]
        {
            std::os::windows::process::ExitStatusExt::from_raw(code as u32)
        }
        #[cfg(unix)]
        {
            std::os::unix::process::ExitStatusExt::from_raw(code << 8)
        }
    }

    fn result_of(code: i32, identity: &str) -> Result<(), ScriptError> {
        let dir = RunDir::create().expect("run dir");
        let identity = ScriptIdentity::parse(identity).expect("identity");
        Watched {
            status: exited(code),
            ended: None,
            last_error: None,
        }
        .outcome(&dir, Some(&identity))
    }

    #[test]
    fn a_builtin_script_exiting_3_is_declined() {
        let error = result_of(3, "builtin:linux/disk.py").expect_err("declined");

        assert!(error.declined, "{error}");
    }

    #[test]
    fn a_library_script_exiting_3_is_a_script_error() {
        let error = result_of(3, "network/sync.py").expect_err("failed");

        assert!(!error.declined, "{error}");
        assert_eq!(error.message, "the script exited with code 3");
    }

    #[test]
    fn a_builtin_script_failing_otherwise_is_a_script_error() {
        let error = result_of(1, "builtin:linux/disk.py").expect_err("failed");

        assert!(!error.declined, "{error}");
    }

    #[test]
    fn a_run_without_an_identity_never_counts_as_declined() {
        assert!(!declined(&exited(3), None));
    }
}
