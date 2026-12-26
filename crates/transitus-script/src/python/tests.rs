//! End-to-end runs of real Python scripts using the client against a real `RpcServer` over
//! the fake host. They need a Python 3.11+: `TRANSITUS_PYTHON`, else `py -3` (Windows),
//! `python3` or `python` on `PATH`. Without one they print a loud SKIPPED line and pass, unless
//! `TRANSITUS_REQUIRE_PYTHON` is set, which makes them fail instead.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use super::*;
use crate::api::{ApiError, CancelToken, EngineId, ErrorKind, ScriptError};
use crate::host::test_support::{Fixture, write_script};
use crate::host::{
    EngineRegistry, ExternalRun, GrantLookup, Limits, LogStream, MemoryLog, RunLog, RunOrigin,
    RunRequest, ScriptGrants, ScriptHost, ScriptIdentities,
};
use crate::rpc::{
    Authenticator, BearerToken, Endpoint, LocalApiState, RpcClient, RpcHandle, RpcServer,
    RunClaims, Scope, TokenId,
};

/// The interpreter of the end-to-end tests, or `None` after a loud skip notice.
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
        && let Ok(output) = Command::new("py")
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

/// The client package in this repository.
fn client_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/python")
}

/// Records what it issues and revokes, then defers to the authenticator.
struct Recorder {
    auth: Arc<Authenticator>,
    issued: Mutex<Vec<(TokenId, String, Vec<Scope>)>>,
    claims: Mutex<Vec<RunClaims>>,
    revoked: Mutex<Vec<TokenId>>,
}

impl TokenIssuer for Recorder {
    fn issue(
        &self,
        scopes: &[Scope],
        ttl: Duration,
        claims: &RunClaims,
    ) -> Result<IssuedToken, ApiError> {
        let token = TokenIssuer::issue(self.auth.as_ref(), scopes, ttl, claims)?;
        self.claims.lock().expect("lock").push(claims.clone());
        self.issued.lock().expect("lock").push((
            token.id().clone(),
            token.expose().to_owned(),
            scopes.to_vec(),
        ));
        Ok(token)
    }

    fn revoke(&self, id: &TokenId) -> Result<(), ApiError> {
        self.revoked.lock().expect("lock").push(id.clone());
        TokenIssuer::revoke(self.auth.as_ref(), id)
    }
}

/// A local API server over the fake host, and Python runs against it.
struct Server {
    fixture: Fixture,
    issuer: Arc<Recorder>,
    endpoint: Endpoint,
    handle: Option<RpcHandle>,
    runtime: tokio::runtime::Runtime,
    _socket_dir: tempfile::TempDir,
}

impl Server {
    fn start() -> Self {
        let fixture = Fixture::new();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let auth = Arc::new(Authenticator::new(BearerToken::generate().expect("owner")));
        let socket_dir = tempfile::tempdir().expect("socket dir");
        let endpoint = endpoint_in(socket_dir.path());
        let handle = {
            let _entered = runtime.enter();
            RpcServer::new(fixture.api.clone(), auth.clone())
                .start(LocalApiState::Enabled, &endpoint)
                .expect("start the server")
        };
        Self {
            fixture,
            issuer: Arc::new(Recorder {
                auth,
                issued: Mutex::new(Vec::new()),
                claims: Mutex::new(Vec::new()),
                revoked: Mutex::new(Vec::new()),
            }),
            endpoint,
            handle: Some(handle),
            runtime,
            _socket_dir: socket_dir,
        }
    }

    fn host(&self, interpreter: &Path, limits: Limits) -> ScriptHost {
        let config = PythonConfig {
            interpreter: InterpreterSource::System(interpreter.to_owned()),
            client_dir: client_dir(),
        };
        let runner = PythonRunner::new(config, self.issuer.clone(), self.endpoint.clone());
        let mut registry = EngineRegistry::builtin();
        registry.register_external(PythonRunner::EXTENSION, Arc::new(runner));
        ScriptHost::new(self.fixture.api.clone(), registry)
            .with_limits(limits)
            .with_identities(ScriptIdentities::new(self.fixture.dir.path()))
    }

    /// Runs `source` as `name` with one argument, `target=core-sw1`.
    fn run(
        &self,
        interpreter: &Path,
        name: &str,
        source: &str,
        limits: Limits,
        cancel: CancelToken,
        log: Arc<MemoryLog>,
    ) -> Result<(), ScriptError> {
        let path = write_script(self.fixture.dir.path(), name, source);
        let mut request: RunRequest = self.fixture.request(&path, log);
        request.cancel = cancel;
        request.args.insert("target".into(), "core-sw1".into());
        self.host(interpreter, limits).run(request)
    }

    fn issued(&self) -> Vec<(TokenId, String, Vec<Scope>)> {
        self.issuer.issued.lock().expect("lock").clone()
    }

    fn claims(&self) -> Vec<RunClaims> {
        self.issuer.claims.lock().expect("lock").clone()
    }

    fn revoked(&self) -> Vec<TokenId> {
        self.issuer.revoked.lock().expect("lock").clone()
    }

    /// Whether `token` still authenticates against the server.
    fn token_works(&self, token: &str) -> bool {
        self.runtime
            .block_on(RpcClient::connect(&self.endpoint, token))
            .is_ok()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.runtime.block_on(handle.shutdown());
        }
    }
}

#[cfg(windows)]
fn endpoint_in(dir: &Path) -> Endpoint {
    let unique = dir.file_name().expect("name").to_string_lossy();
    Endpoint::pipe(format!(r"\\.\pipe\transitus-python-test-{unique}"))
}

#[cfg(unix)]
fn endpoint_in(dir: &Path) -> Endpoint {
    Endpoint::in_runtime_dir(Some(dir.as_os_str())).expect("endpoint")
}

fn output(log: &MemoryLog) -> Vec<String> {
    log.lines()
        .into_iter()
        .filter(|(stream, _)| *stream == LogStream::Output)
        .map(|(_, text)| text)
        .collect()
}

fn limits(wall_clock: Duration) -> Limits {
    Limits {
        wall_clock,
        ..Limits::default()
    }
}

/// Waits until the log has a line starting with `prefix` and returns the rest of it.
fn wait_for_line(log: &MemoryLog, prefix: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(rest) = output(log)
            .iter()
            .find_map(|line| line.strip_prefix(prefix))
        {
            return rest.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "no `{prefix}` line: {:?}",
            log.lines()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_read_scoped_script_reads_is_denied_a_write_and_its_token_is_revoked() {
    let Some(python) =
        test_python("a_read_scoped_script_reads_is_denied_a_write_and_its_token_is_revoked")
    else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let source = r#"# transitus:capabilities
# api = ["sessions:read"]
import os, sys
from transitus import TransitusClient
print("token-file", os.environ["TRANSITUS_API_TOKEN_FILE"])
print("args", sys.argv[1:])
with TransitusClient.connect() as client:
    print("scopes", client.scopes)
    print("sessions", len(client.sessions.list()))
    client.folders.create(name="not allowed")
"#;

    // The default limits, so they are known to fit a real client run.
    let error = server
        .run(
            &python,
            "read.py",
            source,
            Limits::default(),
            CancelToken::new(),
            log.clone(),
        )
        .expect_err("the write is denied");

    let lines = output(&log);
    assert_eq!(error.engine, EngineId::Python);
    assert_eq!(
        error.kind,
        ErrorKind::PermissionDenied,
        "{error}: {lines:?}"
    );
    assert!(
        lines.contains(&"scopes ['sessions:read']".to_owned()),
        "{lines:?}"
    );
    assert!(lines.contains(&"sessions 0".to_owned()), "{lines:?}");
    assert!(
        lines.contains(&"args ['target=core-sw1']".to_owned()),
        "{lines:?}"
    );
    let issued = server.issued();
    assert_eq!(issued.len(), 1);
    let (id, token, scopes) = &issued[0];
    assert_eq!(scopes, &[Scope::SessionsRead]);
    let claims = server.claims();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].label, "read.py");
    assert!(claims[0].attended);
    assert_eq!(server.revoked(), std::slice::from_ref(id));
    assert!(
        !server.token_works(token),
        "the token is revoked after the run"
    );
    let token_file = wait_for_line(&log, "token-file ");
    assert!(
        !Path::new(&token_file).exists(),
        "the token file is deleted"
    );
    assert!(
        log.lines()
            .iter()
            .all(|(_, line)| !line.contains(token.as_str()))
    );
}

#[test]
fn the_token_is_in_neither_argv_nor_the_environment_nor_the_log() {
    let Some(python) = test_python("the_token_is_in_neither_argv_nor_the_environment_nor_the_log")
    else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let source = r#"# transitus:capabilities
# api = ["tabs:read"]
import json, os, pathlib, sys, time
token = open(os.environ["TRANSITUS_API_TOKEN_FILE"], encoding="utf-8").read().strip()
print("token-length", len(token))
print("argv-has-token", token in json.dumps(sys.orig_argv))
print("env-has-token", any(token in value for value in os.environ.values()))
print("echo", token)
print("pid", os.getpid())
release = pathlib.Path(sys.argv[0]).with_name("release")
deadline = time.monotonic() + 30
while not release.exists() and time.monotonic() < deadline:
    time.sleep(0.05)
"#;
    let release = server.fixture.dir.path().join("release");

    let result = thread::scope(|scope| {
        let run = scope.spawn(|| {
            server.run(
                &python,
                "inspect.py",
                source,
                limits(Duration::from_secs(60)),
                CancelToken::new(),
                log.clone(),
            )
        });
        let pid: u32 = wait_for_line(&log, "pid ").parse().expect("pid");
        let token = server.issued()[0].1.clone();
        for (what, text) in os_view(pid) {
            assert!(!text.contains(&token), "the token is in the child's {what}");
            assert!(!text.is_empty(), "the child's {what} was not read");
        }
        std::fs::write(&release, "").expect("release");
        run.join().expect("run thread")
    });

    result.expect("the run succeeds");
    let token = server.issued()[0].1.clone();
    let lines = output(&log);
    assert!(
        lines.contains(&format!("token-length {}", token.len())),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"argv-has-token False".to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"env-has-token False".to_owned()),
        "{lines:?}"
    );
    assert!(lines.contains(&"echo [redacted]".to_owned()), "{lines:?}");
    assert!(log.lines().iter().all(|(_, line)| !line.contains(&token)));
}

/// The child's command line and environment as the OS process table shows them to other
/// processes of the user.
#[cfg(target_os = "linux")]
fn os_view(pid: u32) -> Vec<(&'static str, String)> {
    ["cmdline", "environ"]
        .into_iter()
        .map(|file| {
            let bytes = std::fs::read(format!("/proc/{pid}/{file}")).expect("proc");
            (file, String::from_utf8_lossy(&bytes).into_owned())
        })
        .collect()
}

/// The command line from WMI; Windows offers no supported way to read another process's
/// environment, which the script checks from the inside instead.
#[cfg(windows)]
fn os_view(pid: u32) -> Vec<(&'static str, String)> {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"),
        ])
        .output()
        .expect("powershell");
    let command_line = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        command_line.contains("-I"),
        "not the interpreter: {command_line}"
    );
    vec![("command line", command_line)]
}

#[cfg(not(any(target_os = "linux", windows)))]
fn os_view(_pid: u32) -> Vec<(&'static str, String)> {
    Vec::new()
}

#[test]
fn a_script_without_api_scopes_gets_no_token() {
    let Some(python) = test_python("a_script_without_api_scopes_gets_no_token") else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let source = "import os\nprint('token-file', os.environ.get('TRANSITUS_API_TOKEN_FILE'))\n\
                  print('endpoint', os.environ.get('TRANSITUS_API_ENDPOINT'))\n";

    server
        .run(
            &python,
            "plain.py",
            source,
            limits(Duration::from_secs(60)),
            CancelToken::new(),
            log.clone(),
        )
        .expect("run");

    assert!(server.issued().is_empty());
    let lines = output(&log);
    assert!(lines.contains(&"token-file None".to_owned()), "{lines:?}");
    assert!(
        lines.contains(&format!("endpoint {}", server.endpoint.path().display())),
        "{lines:?}"
    );
}

#[test]
fn run_args_holds_the_values_the_runner_was_given_typed_and_as_text() {
    let Some(python) =
        test_python("run_args_holds_the_values_the_runner_was_given_typed_and_as_text")
    else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let source = r#"# transitus:parameters
# [[parameter]]
# name = "retries"
# type = "integer"
# [[parameter]]
# name = "dry_run"
# type = "boolean"
# [[parameter]]
# name = "sections"
# type = "multichoice"
# choices = ["cpu", "disk"]
import json, sys
from transitus import Run
print("typed", json.dumps(dict(Run.args), sort_keys=True))
print("text", json.dumps(dict(Run.args.texts), sort_keys=True))
print("supplied", Run.args.supplied)
print("argv", sys.argv[1:])
"#;
    let path = write_script(server.fixture.dir.path(), "args.py", source);
    let mut request = server.fixture.request(&path, log.clone());
    for (name, value) in [
        ("retries", "3"),
        ("dry_run", "true"),
        ("sections", "cpu,disk"),
        ("target", "core-sw1"),
    ] {
        request.args.insert(name.into(), value.into());
    }

    server
        .host(&python, limits(Duration::from_secs(60)))
        .run(request)
        .expect("run");

    let lines = output(&log);
    let typed = r#"typed {"dry_run": true, "retries": 3, "sections": ["cpu", "disk"], "target": "core-sw1"}"#;
    let text =
        r#"text {"dry_run": "true", "retries": "3", "sections": "cpu,disk", "target": "core-sw1"}"#;
    assert!(lines.contains(&typed.to_owned()), "{lines:?}");
    assert!(lines.contains(&text.to_owned()), "{lines:?}");
    assert!(lines.contains(&"supplied True".to_owned()), "{lines:?}");
    assert!(
        lines.contains(
            &"argv ['dry_run=true', 'retries=3', 'sections=cpu,disk', 'target=core-sw1']"
                .to_owned()
        ),
        "{lines:?}"
    );
}

/// Runs `source` as `granted.py` in a library folder, with a grants file entry for it that
/// lists `keys`.
fn run_granted(
    server: &Server,
    interpreter: &Path,
    source: &str,
    keys: &str,
    log: Arc<MemoryLog>,
) -> Result<(), ScriptError> {
    let library = server.fixture.dir.path().join("library");
    std::fs::create_dir_all(&library).expect("library");
    let path = write_script(&library, "granted.py", source);
    let grants = ScriptGrants::in_config_dir(server.fixture.dir.path(), &library);
    let sha256 = crate::host::Script::new(&path, source).sha256();
    std::fs::write(
        grants.file(),
        format!("[[grant]]\nscript = \"granted.py\"\nsha256 = \"{sha256}\"\n{keys}\n"),
    )
    .expect("grants");
    let host = server
        .host(interpreter, limits(Duration::from_secs(60)))
        .with_grants(grants);
    host.run(server.fixture.request(&path, log))
}

#[test]
fn a_grant_gives_a_python_script_without_a_manifest_its_api_scopes() {
    let Some(python) =
        test_python("a_grant_gives_a_python_script_without_a_manifest_its_api_scopes")
    else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let source = "from transitus import TransitusClient\n\
                  with TransitusClient.connect() as client:\n    print('scopes', client.scopes)\n";

    run_granted(
        &server,
        &python,
        source,
        "api = [\"sessions:read\"]",
        log.clone(),
    )
    .expect("run");

    let lines = output(&log);
    assert!(
        lines.contains(&"scopes ['sessions:read']".to_owned()),
        "{lines:?}"
    );
    let issued = server.issued();
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0].2, [Scope::SessionsRead]);
}

/// Refused before any interpreter is looked for, so it needs no Python.
#[test]
fn a_python_grant_with_in_process_keys_fails_the_run_without_a_token() {
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());

    let error = run_granted(
        &server,
        Path::new("no-such-python"),
        "print('never')\n",
        "api = [\"sessions:read\"]\nfilesystem = [\".\"]",
        log.clone(),
    )
    .expect_err("refused");

    assert_eq!(error.kind, ErrorKind::InvalidRequest, "{error}");
    assert!(error.message.contains("`filesystem`"), "{error}");
    assert!(server.issued().is_empty());
}

/// Starts a grandchild that bumps a counter in file `beat` every 50 ms, then sleeps.
const TREE_SCRIPT: &str = r#"
import pathlib, subprocess, sys, time
beat = pathlib.Path(sys.argv[0]).with_name("beat")
code = "import pathlib, sys, time\nn = 0\nwhile True:\n    n += 1\n    pathlib.Path(sys.argv[1]).write_text(str(n))\n    time.sleep(0.05)\n"
subprocess.Popen([sys.executable, "-I", "-c", code, str(beat)])
while not beat.exists():
    time.sleep(0.02)
print("started")
time.sleep(120)
"#;

/// Fails unless the counter in `beat` stopped moving: the grandchild is gone. A kill between
/// truncating and writing the file leaves it empty, which is as still as any number.
fn assert_tree_ended(beat: &Path) {
    let read = || {
        (0..20)
            .find_map(|_| {
                std::fs::read_to_string(beat).ok().or_else(|| {
                    thread::sleep(Duration::from_millis(10));
                    None
                })
            })
            .expect("the grandchild's counter file is readable")
    };
    let before = read();
    thread::sleep(Duration::from_millis(600));
    assert_eq!(read(), before, "the grandchild is still running");
}

#[test]
fn the_wall_clock_ends_the_whole_process_tree() {
    let Some(python) = test_python("the_wall_clock_ends_the_whole_process_tree") else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let started = Instant::now();

    let error = server
        .run(
            &python,
            "tree.py",
            TREE_SCRIPT,
            limits(Duration::from_secs(8)),
            CancelToken::new(),
            log.clone(),
        )
        .expect_err("timed out");

    assert_eq!(error.kind, ErrorKind::ResourceLimit, "{error}");
    assert!(error.message.contains("time limit"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(output(&log).contains(&"started".to_owned()));
    assert_tree_ended(&server.fixture.dir.path().join("beat"));
}

#[test]
fn a_cancel_ends_the_whole_process_tree() {
    let Some(python) = test_python("a_cancel_ends_the_whole_process_tree") else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let cancel = CancelToken::new();

    let result = thread::scope(|scope| {
        let run = scope.spawn(|| {
            server.run(
                &python,
                "tree.py",
                TREE_SCRIPT,
                limits(Duration::from_secs(120)),
                cancel.clone(),
                log.clone(),
            )
        });
        wait_for_line(&log, "started");
        cancel.cancel();
        run.join().expect("run thread")
    });

    let error = result.expect_err("cancelled");
    assert_eq!(error.kind, ErrorKind::Cancelled, "{error}");
    assert_tree_ended(&server.fixture.dir.path().join("beat"));
}

fn memory_limits() -> Limits {
    Limits {
        memory_bytes: 256 * 1024 * 1024,
        ..limits(Duration::from_secs(60))
    }
}

#[test]
fn an_allocation_past_the_memory_limit_ends_the_run() {
    let Some(python) = test_python("an_allocation_past_the_memory_limit_ends_the_run") else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());

    let error = server
        .run(
            &python,
            "memory.py",
            "data = bytearray(1024 * 1024 * 1024)\nprint('allocated')\n",
            memory_limits(),
            CancelToken::new(),
            log.clone(),
        )
        .expect_err("over the limit");

    assert_eq!(
        error.kind,
        ErrorKind::ResourceLimit,
        "{error}: {:?}",
        log.lines()
    );
    assert!(error.message.contains("memory"), "{error}");
    assert!(!output(&log).contains(&"allocated".to_owned()));
}

/// `RLIMIT_CPU` ends a busy loop long before the wall clock would, and the run reports the CPU
/// time stop.
#[cfg(target_os = "linux")]
#[test]
fn a_busy_loop_is_ended_by_the_cpu_limit() {
    let Some(python) = test_python("a_busy_loop_is_ended_by_the_cpu_limit") else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let limits = Limits {
        cpu_time: Some(Duration::from_secs(1)),
        ..limits(Duration::from_secs(120))
    };
    let started = Instant::now();

    let error = server
        .run(
            &python,
            "busy.py",
            "import os\nprint(f'pid={os.getpid()}')\nwhile True:\n    pass\n",
            limits,
            CancelToken::new(),
            log.clone(),
        )
        .expect_err("over the CPU limit");

    assert_eq!(error.kind, ErrorKind::ResourceLimit, "{error}");
    assert!(error.message.contains("CPU time"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(30), "{error}");
    let pid = wait_for_line(&log, "pid=");
    assert!(
        !Path::new("/proc").join(pid).exists(),
        "the interpreter is still running"
    );
}

/// Whether `tasklist` still lists a process with this pid.
#[cfg(windows)]
fn process_is_running(pid: &str) -> bool {
    let listing = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .output()
        .expect("tasklist");
    String::from_utf8_lossy(&listing.stdout).contains(&format!("\"{pid}\""))
}

/// The Job Object's user-time limit ends a busy loop long before the wall clock would, and the
/// run reports the CPU time stop.
#[cfg(windows)]
#[test]
fn a_busy_loop_is_ended_by_the_job_cpu_limit() {
    let Some(python) = test_python("a_busy_loop_is_ended_by_the_job_cpu_limit") else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let limits = Limits {
        cpu_time: Some(Duration::from_secs(1)),
        ..limits(Duration::from_secs(120))
    };
    let started = Instant::now();

    let error = server
        .run(
            &python,
            "busy.py",
            "import os\nprint(f'pid={os.getpid()}')\nwhile True:\n    pass\n",
            limits,
            CancelToken::new(),
            log.clone(),
        )
        .expect_err("over the CPU limit");

    assert_eq!(error.kind, ErrorKind::ResourceLimit, "{error}");
    assert!(error.message.contains("CPU time"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(30), "{error}");
    let pid = wait_for_line(&log, "pid=");
    let deadline = Instant::now() + Duration::from_secs(10);
    while process_is_running(&pid) {
        assert!(
            Instant::now() < deadline,
            "the interpreter is still running"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// The Job Object reports the breach, so even a script that catches `MemoryError` is ended.
#[cfg(windows)]
#[test]
fn the_job_object_ends_a_script_that_survives_its_memory_error() {
    let Some(python) = test_python("the_job_object_ends_a_script_that_survives_its_memory_error")
    else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let source = "import time\ntry:\n    data = bytearray(1024 * 1024 * 1024)\nexcept MemoryError:\n    \
                  print('survived')\ntime.sleep(60)\nprint('finished')\n";
    let started = Instant::now();

    let error = server
        .run(
            &python,
            "survivor.py",
            source,
            memory_limits(),
            CancelToken::new(),
            log.clone(),
        )
        .expect_err("ended by the job");

    assert_eq!(error.kind, ErrorKind::ResourceLimit, "{error}");
    assert!(error.message.contains("memory"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(!output(&log).contains(&"finished".to_owned()));
}

#[test]
fn exit_codes_and_exceptions_become_script_errors() {
    let Some(python) = test_python("exit_codes_and_exceptions_become_script_errors") else {
        return;
    };
    let server = Server::start();
    let run = |name: &str, source: &str| {
        let log = Arc::new(MemoryLog::default());
        let result = server.run(
            &python,
            name,
            source,
            limits(Duration::from_secs(60)),
            CancelToken::new(),
            log.clone(),
        );
        (result, output(&log))
    };

    let (ok, ok_lines) = run("ok.py", "print('ok')\n");
    let (exit, exit_lines) = run("exit.py", "import sys\nprint('bye')\nsys.exit(3)\n");
    let (raised, raised_lines) = run(
        "raise.py",
        "def fail():\n    raise ValueError('boom')\nfail()\n",
    );
    let (syntax, _) = run("syntax.py", "def (:\n");

    ok.expect("exit 0 succeeds");
    assert_eq!(ok_lines, ["ok"]);
    let exit = exit.expect_err("exit 3");
    assert_eq!(
        (exit.engine, exit.kind),
        (EngineId::Python, ErrorKind::Script)
    );
    assert_eq!(exit.message, "the script exited with code 3");
    assert_eq!(exit_lines, ["bye"]);
    let raised = raised.expect_err("raised");
    assert_eq!(raised.kind, ErrorKind::Script);
    assert_eq!(
        raised.message,
        "the script exited with code 1: ValueError: boom"
    );
    let traceback = raised_lines.join("\n");
    assert!(traceback.contains("raise.py"), "{traceback}");
    assert!(
        !traceback.contains("runpy"),
        "bootstrap frames are hidden: {traceback}"
    );
    let syntax = syntax.expect_err("syntax error");
    assert_eq!(syntax.kind, ErrorKind::Script);
    assert!(syntax.message.contains("SyntaxError"), "{syntax}");
}

/// No real interpreter needed: a stand-in that reports Python 3.10.12.
#[test]
fn python_older_than_3_11_is_refused_before_a_token_is_issued() {
    let server = Server::start();
    let fake = old_python(server.fixture.dir.path());
    let log = Arc::new(MemoryLog::default());
    let source = "# transitus:capabilities\n# api = [\"sessions:read\"]\nprint('ran')\n";

    let error = server
        .run(
            &fake,
            "old.py",
            source,
            Limits::default(),
            CancelToken::new(),
            log.clone(),
        )
        .expect_err("refused");

    assert_eq!(error.kind, ErrorKind::Unavailable, "{error}");
    assert!(error.message.contains("Python 3.10.12"), "{error}");
    assert!(error.message.contains("3.11 or newer"), "{error}");
    assert!(server.issued().is_empty());
    assert!(output(&log).is_empty());
}

#[cfg(windows)]
fn old_python(dir: &Path) -> PathBuf {
    let path = dir.join("python310.cmd");
    std::fs::write(&path, "@echo 3 10 12\r\n").expect("stand-in");
    path
}

#[cfg(unix)]
fn old_python(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("python3.10");
    std::fs::write(&path, "#!/bin/sh\necho 3 10 12\n").expect("stand-in");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

impl Server {
    /// Runs `source` as `name` for `origin` with the default limits.
    fn run_as(
        &self,
        interpreter: &Path,
        name: &str,
        source: &str,
        origin: RunOrigin,
        log: Arc<MemoryLog>,
    ) -> Result<(), ScriptError> {
        let path = write_script(self.fixture.dir.path(), name, source);
        let mut request: RunRequest = self.fixture.request(&path, log);
        request.origin = origin;
        self.host(interpreter, Limits::default()).run(request)
    }
}

const ASK: &str = r#"# transitus:capabilities
# api = ["ui:prompt"]
from transitus import TransitusClient
with TransitusClient.connect() as client:
    print("default", client.ui.confirm(title="Go?", default=True)["confirmed"])
    print("asked", client.ui.confirm(title="Go?")["confirmed"])
"#;

#[test]
fn an_unattended_run_gets_defaults_and_no_dialog_through_its_token() {
    let Some(python) =
        test_python("an_unattended_run_gets_defaults_and_no_dialog_through_its_token")
    else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let origin = RunOrigin::unattended();

    let error = server
        .run_as(&python, "nightly.py", ASK, origin.clone(), log.clone())
        .expect_err("no default for the second question");

    let lines = output(&log);
    assert_eq!(error.kind, ErrorKind::Unavailable, "{error}: {lines:?}");
    assert!(error.message.contains("unattended"), "{error}");
    assert!(lines.contains(&"default True".to_owned()), "{lines:?}");
    assert!(!lines.iter().any(|line| line.starts_with("asked")));
    assert!(server.fixture.host.prompts.lock().expect("lock").is_empty());
    assert_eq!(
        server.claims(),
        [
            RunClaims::new("nightly.py", false, origin.run).with_script(Some(
                transitus_core::model::ScriptIdentity::parse("nightly.py").expect("id")
            ))
        ]
    );
}

#[test]
fn an_attended_run_asks_as_its_script_through_its_token() {
    let Some(python) = test_python("an_attended_run_asks_as_its_script_through_its_token") else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let origin = RunOrigin::default();

    server
        .run_as(&python, "deploy.py", ASK, origin.clone(), log.clone())
        .expect("attended");

    let lines = output(&log);
    assert!(lines.contains(&"asked True".to_owned()), "{lines:?}");
    let asked = crate::api::CallOrigin::new("deploy.py", true)
        .with_run(origin.run)
        .with_tab_access(crate::api::TabAccess::Unbound)
        .with_local_shells(crate::api::LocalShellAccess::Refused)
        .with_credential_access(crate::api::CredentialAccess::Scoped { assign: false })
        .with_script(Some(
            transitus_core::model::ScriptIdentity::parse("deploy.py").expect("id"),
        ));
    assert_eq!(
        *server.fixture.host.prompts.lock().expect("lock"),
        [asked.clone(), asked]
    );
}

/// Tries `send_text` on tabs 1 and 2 and prints how each went.
const SEND: &str = r#"from transitus import TransitusClient
from transitus.errors import RpcError
with TransitusClient.connect() as client:
    for tab in (1, 2):
        try:
            client.tabs.send_text(tab=tab, text="x")
            print(tab, "sent")
        except RpcError as error:
            print(tab, error.kind)
    print("listed", len(client.tabs.list()))
"#;

#[test]
fn a_python_run_reaches_only_the_tab_its_token_is_bound_to() {
    let Some(python) = test_python("a_python_run_reaches_only_the_tab_its_token_is_bound_to")
    else {
        return;
    };
    let server = Server::start();
    let run = |scopes: &str, tab: Option<u64>| {
        let log = Arc::new(MemoryLog::default());
        let source = format!("# transitus:capabilities\n# api = [{scopes}]\n{SEND}");
        let origin = RunOrigin::default().with_tab(tab.map(crate::api::TabId));
        server
            .run_as(&python, "send.py", &source, origin, log.clone())
            .expect("ran");
        output(&log)
    };

    let bound = run(r#""tabs:read", "tabs:write""#, Some(1));
    let unbound = run(r#""tabs:read", "tabs:write""#, None);
    let any = run(r#""tabs:read", "tabs:write", "tabs:any""#, Some(1));

    assert_eq!(bound, ["1 sent", "2 tab_out_of_scope", "listed 0"]);
    assert_eq!(unbound, ["1 tab_not_bound", "2 tab_not_bound", "listed 0"]);
    assert_eq!(any, ["1 sent", "2 sent", "listed 0"]);
    let claims = server.claims();
    assert_eq!(
        claims.iter().map(|claims| claims.tab).collect::<Vec<_>>(),
        [Some(crate::api::TabId(1)), None, Some(crate::api::TabId(1))]
    );
}

#[test]
fn the_token_claims_carry_the_scripts_identity_and_its_script_secret_names() {
    let fixture = Fixture::new();
    let path = write_script(fixture.dir.path(), "sync.py", "");
    let script = crate::host::Script::load(&path).expect("script");
    let identity = transitus_core::model::ScriptIdentity::parse("network/sync.py").expect("id");
    let manifest = PythonManifest::parse(
        "# transitus:capabilities\n# api = [\"secrets:read\"]\n# secrets = [\"netbox\"]\n",
    )
    .expect("manifest");
    let origin = RunOrigin::unattended();
    let log = RunLog::new(Arc::new(MemoryLog::default()));
    let (args, limits, cancel, grant) = (
        std::collections::BTreeMap::new(),
        Limits::default(),
        CancelToken::new(),
        GrantLookup::NoEntry,
    );
    let run = |identity| ExternalRun {
        script: &script,
        args: &args,
        limits: &limits,
        cancel: &cancel,
        log: &log,
        grant: &grant,
        origin: &origin,
        identity,
    };

    let claims = PythonRunner::claims(&run(Some(&identity)), &manifest);
    let bare = PythonRunner::claims(&run(None), &manifest);

    assert_eq!(claims.label, "sync.py");
    assert!(!claims.attended);
    assert_eq!(claims.run, origin.run);
    assert_eq!(claims.script, Some(identity));
    assert_eq!(claims.secrets, manifest.secrets);
    assert_eq!(bare.script, None);
}

#[test]
fn a_python_run_reads_a_listed_script_secret_and_its_output_masks_it() {
    let Some(python) =
        test_python("a_python_run_reads_a_listed_script_secret_and_its_output_masks_it")
    else {
        return;
    };
    let server = Server::start();
    let log = Arc::new(MemoryLog::default());
    let source = r#"# transitus:capabilities
# api = ["secrets:read"]
# secrets = ["netbox"]
import sys
from transitus import TransitusClient
with TransitusClient.connect() as client:
    token = client.secrets.get(name="netbox")["value"]
    print("token", token, len(token))
    print("stderr", token, file=sys.stderr)
"#;

    server
        .run(
            &python,
            "secret.py",
            source,
            Limits::default(),
            CancelToken::new(),
            log.clone(),
        )
        .expect("the run succeeds");

    let length = crate::host::test_support::SCRIPT_SECRET.len();
    let lines = output(&log);
    assert!(
        lines.contains(&format!("token <secret> {length}")),
        "{lines:?}"
    );
    assert!(lines.contains(&"stderr <secret>".to_owned()), "{lines:?}");
    assert!(
        log.lines()
            .iter()
            .all(|(_, line)| !line.contains(crate::host::test_support::SCRIPT_SECRET))
    );
    let claims = server.claims();
    assert_eq!(
        claims[0].script.as_ref().map(ToString::to_string),
        Some("secret.py".to_owned())
    );
    assert_eq!(
        server.fixture.script_secret_calls(),
        [("secret.py".to_owned(), "netbox".to_owned(), None)]
    );
}
