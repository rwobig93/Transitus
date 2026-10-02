//! Performance review harness for the script engines (11-2, thresholds T10a-T10c): startup
//! time and memory of Lua and JavaScript through `ScriptHost::run`, and the Python runner's
//! end-to-end run when a Python 3.11+ is given in `TRANSITUS_PYTHON`. Ignored by default; run
//! in release mode with `scripts/perf-review/run-script.{sh,ps1}`.
//!
//! Peak memory is the highest private-bytes reading of a 500 microsecond sampler thread over
//! the run, so it can miss a shorter spike; the retained figure (after 100 runs and a settle
//! pause) is exact.

#[path = "../../../scripts/perf-review/rust/perf_support.rs"]
mod perf_support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use perf_support::{ProcStats, Samples, report, settle};
use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{ButtonBarId, CredentialRef, SessionId};
use transitus_core::settings::LockedFields;
use transitus_script::api::{
    Api, ApiError, CancelToken, ErrorKind, Host, HostFuture, ScreenText, TabId, TabInfo, WaitMatch,
    WaitPattern,
};
use transitus_script::host::{EngineRegistry, MemoryLog, RunRequest, ScriptHost};
use transitus_script::python::{InterpreterSource, PythonConfig, PythonRunner};
use transitus_script::rpc::{Authenticator, BearerToken, Endpoint, LocalApiState, RpcServer};

/// A host with no GUI: nothing is open and nothing can connect.
struct NoGui;

impl Host for NoGui {
    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn connect(&self, _session: SessionId) -> HostFuture<'_, TabInfo> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no GUI")) })
    }
    fn disconnect(&self, _tab: TabId) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn send(&self, _tab: TabId, _bytes: Vec<u8>) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn read_screen(&self, _tab: TabId) -> HostFuture<'_, ScreenText> {
        Box::pin(async { Err(ApiError::not_found("no tab")) })
    }
    fn read_scrollback(&self, _tab: TabId, _lines: u32) -> HostFuture<'_, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn wait_for(&self, _tab: TabId, _pattern: WaitPattern) -> HostFuture<'_, WaitMatch> {
        Box::pin(async { Err(ApiError::not_found("no tab")) })
    }
    fn broadcast(&self, _target: SendTarget<TabId>, _bytes: Vec<u8>) -> HostFuture<'_, Vec<TabId>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn invoke_button(&self, _tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn resolve_password(&self, _id: CredentialRef) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Err(ApiError::not_found("no vault")) })
    }
}

fn run_once(host: &ScriptHost, path: &Path) -> Duration {
    let log = Arc::new(MemoryLog::default());
    let start = Instant::now();
    host.run(RunRequest {
        path: path.to_owned(),
        args: BTreeMap::new(),
        cancel: CancelToken::new(),
        log,
    })
    .unwrap_or_else(|err| panic!("{}: {err:?}", path.display()));
    start.elapsed()
}

/// Samples private bytes until stopped; the highest reading is the peak.
struct PeakSampler {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    thread: Option<thread::JoinHandle<()>>,
}

impl PeakSampler {
    fn start() -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(0));
        let thread = {
            let (stop, peak) = (stop.clone(), peak.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    peak.fetch_max(ProcStats::now().private_bytes, Ordering::Relaxed);
                    thread::sleep(Duration::from_micros(500));
                }
            })
        };
        Self {
            stop,
            peak,
            thread: Some(thread),
        }
    }

    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("sampler");
        }
        self.peak.load(Ordering::Relaxed)
    }
}

fn mib(bytes: i64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

struct Lab {
    dir: tempfile::TempDir,
    api: Arc<Api>,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let api = Api::open(dir.path(), LockedFields::default(), Arc::new(NoGui)).expect("api");
        Self {
            dir,
            api: Arc::new(api),
        }
    }

    fn script(&self, name: &str, source: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, source).expect("write script");
        path
    }

    fn host(&self) -> ScriptHost {
        ScriptHost::new(self.api.clone(), EngineRegistry::builtin())
    }
}

#[test]
#[ignore = "performance review, run in release via scripts/perf-review"]
fn perf_script_engine_startup_and_memory() {
    const RUNS: usize = 100;
    const PARALLEL: usize = 16;
    let lab = Lab::new();
    let languages = [
        (
            "lua",
            "trivial.lua",
            "print(\"ok\")\n",
            "local s = 0\nfor i = 1, 3000000 do s = s + i end\nprint(s)\n",
        ),
        (
            "javascript",
            "trivial.js",
            "console.log(\"ok\");\n",
            "let s = 0;\nfor (let i = 0; i < 3000000; i++) { s += i; }\nconsole.log(s);\n",
        ),
    ];
    for (language, file, trivial, busy) in languages {
        let trivial = lab.script(file, trivial);
        let busy = lab.script(&format!("busy-{file}"), busy);
        let host = lab.host();
        let before_first = settle(Duration::from_millis(200));
        let first = run_once(&host, &trivial);
        let mut samples = Samples::new();
        let sampler = PeakSampler::start();
        let before = settle(Duration::from_millis(200));
        for _ in 0..RUNS {
            samples.push(run_once(&host, &trivial));
        }
        let peak = sampler.finish();
        let after = settle(Duration::from_millis(500));

        // Sixteen engines alive at once: the busy loop keeps each for tens of milliseconds.
        let baseline = settle(Duration::from_millis(200));
        let sampler = PeakSampler::start();
        let started = Instant::now();
        let handles: Vec<_> = (0..PARALLEL)
            .map(|_| {
                let host = lab.host();
                let busy = busy.clone();
                thread::spawn(move || run_once(&host, &busy))
            })
            .collect();
        let durations: Vec<Duration> = handles
            .into_iter()
            .map(|h| h.join().expect("run"))
            .collect();
        let wall = started.elapsed();
        let parallel_peak = sampler.finish();
        let done = settle(Duration::from_millis(500));

        report(
            &format!("script_{language}"),
            &format!(
                "first_run_ms={:.2} {} retained_after_{RUNS}_runs_mib={:.2} peak_single_run_mib={:.2} parallel={PARALLEL} parallel_wall_ms={:.1} parallel_run_ms_max={:.1} parallel_peak_mib={:.2} parallel_peak_mib_per_engine={:.2} retained_after_parallel_mib={:.2} startup_resident_before_first_mib={:.1}",
                perf_support::ms(first),
                samples.summary(),
                mib(after.private_delta(&before)),
                mib(peak as i64 - before.private_bytes as i64).max(0.0),
                perf_support::ms(wall),
                durations
                    .iter()
                    .map(|d| perf_support::ms(*d))
                    .fold(0.0, f64::max),
                mib(parallel_peak as i64 - baseline.private_bytes as i64),
                mib(parallel_peak as i64 - baseline.private_bytes as i64) / PARALLEL as f64,
                mib(done.private_delta(&baseline)),
                before_first.private_bytes as f64 / (1024.0 * 1024.0),
            ),
        );
    }
}

#[cfg(windows)]
fn endpoint_in(dir: &Path) -> Endpoint {
    let unique = dir.file_name().expect("name").to_string_lossy();
    Endpoint::pipe(format!(r"\\.\pipe\transitus-perf-{unique}"))
}

#[cfg(unix)]
fn endpoint_in(dir: &Path) -> Endpoint {
    Endpoint::in_runtime_dir(Some(dir.as_os_str())).expect("endpoint")
}

#[test]
#[ignore = "performance review, run in release via scripts/perf-review"]
fn perf_python_runner_end_to_end() {
    let Some(interpreter) = std::env::var_os("TRANSITUS_PYTHON").map(PathBuf::from) else {
        println!(
            "PERF script_python_runner os={} measured=0 reason=TRANSITUS_PYTHON_not_set",
            std::env::consts::OS
        );
        return;
    };
    const RUNS: usize = 20;
    let lab = Lab::new();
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
        RpcServer::new(lab.api.clone(), auth.clone())
            .start(LocalApiState::Enabled, &endpoint)
            .expect("start the local API")
    };
    let config = PythonConfig {
        interpreter: InterpreterSource::System(interpreter),
        client_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/python"),
    };
    let runner = PythonRunner::new(config, auth, endpoint);
    let mut registry = EngineRegistry::builtin();
    registry.register_external(PythonRunner::EXTENSION, Arc::new(runner));
    let host = ScriptHost::new(lab.api.clone(), registry);
    let script = lab.script("trivial.py", "print(\"ok\")\n");

    let first = run_once(&host, &script);
    let before = settle(Duration::from_millis(200));
    let mut samples = Samples::new();
    for _ in 0..RUNS {
        samples.push(run_once(&host, &script));
    }
    let after = settle(Duration::from_millis(500));
    report(
        "script_python_runner",
        &format!(
            "measured=1 first_run_ms={:.1} {} host_retained_after_{RUNS}_runs_mib={:.2}",
            perf_support::ms(first),
            samples.summary(),
            mib(after.private_delta(&before)),
        ),
    );
    runtime.block_on(handle.shutdown());
}
