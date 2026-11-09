//! API calls under `Promise.all` run together, up to the event loop's limit. The backend holds
//! each call until enough calls have started, so these tests show concurrency without timing:
//! a serial event loop would never let the first call finish.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::watch;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;

use super::driver::EventLoop;
use crate::api::{ApiError, CallOrigin, CancelToken, ErrorKind, Request, ScriptError, SecretGrant};
use crate::host::test_support::write_script;
use crate::host::{
    ApiBackend, BackendFuture, EngineRegistry, Limits, LogSink, LogStream, RunOrigin, RunRequest,
    ScriptHost,
};

const MANIFEST: &str = "// transitus:capabilities\n// api = [\"tabs:read\", \"ui:prompt\"]\n";

/// Holds every `tabs.read_screen` call until `gate` calls have started (`usize::MAX`: for
/// ever), then answers with the call's tab number; tab `failing` fails at once with
/// `not_found`. Call starts and ends and the script's output go to one timeline.
struct GateBackend {
    gate: usize,
    concurrent: bool,
    failing: Option<u64>,
    /// Cancelled once this many calls are in flight.
    cancel_at: Option<(usize, CancelToken)>,
    started: watch::Sender<usize>,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    timeline: Mutex<Vec<String>>,
}

impl GateBackend {
    fn new(gate: usize) -> Self {
        Self {
            gate,
            concurrent: true,
            failing: None,
            cancel_at: None,
            started: watch::Sender::new(0),
            in_flight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            timeline: Mutex::new(Vec::new()),
        }
    }

    fn serial(mut self) -> Self {
        self.concurrent = false;
        self
    }

    fn failing(mut self, tab: u64) -> Self {
        self.failing = Some(tab);
        self
    }

    fn cancelling_at(mut self, in_flight: usize, cancel: CancelToken) -> Self {
        self.cancel_at = Some((in_flight, cancel));
        self
    }

    /// Runs `source` (after a manifest granting `tabs:read` and `ui:prompt`) as `script.js`
    /// against this backend.
    fn run(
        self: &Arc<Self>,
        source: &str,
        limits: Limits,
        cancel: CancelToken,
    ) -> Result<(), ScriptError> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_script(dir.path(), "script.js", &format!("{MANIFEST}{source}"));
        let host =
            ScriptHost::with_backend(self.clone(), EngineRegistry::builtin()).with_limits(limits);
        host.run(RunRequest {
            path,
            args: BTreeMap::new(),
            cancel,
            log: self.clone(),
            origin: RunOrigin::default(),
        })
    }

    fn record(&self, event: String) {
        self.timeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event);
    }

    fn timeline(&self) -> Vec<String> {
        self.timeline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }
}

/// Counts a call as in flight until its future is dropped, finished or not.
struct Flight<'a>(&'a GateBackend);

impl<'a> Flight<'a> {
    fn enter(backend: &'a GateBackend) -> Self {
        let now = backend.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        backend.peak.fetch_max(now, Ordering::SeqCst);
        if let Some((at, cancel)) = &backend.cancel_at
            && now >= *at
        {
            cancel.cancel();
        }
        Self(backend)
    }
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ApiBackend for GateBackend {
    fn call_as<'a>(
        &'a self,
        request: Request,
        _origin: &'a CallOrigin,
        _cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Value> {
        let tab = serde_json::to_value(&request)
            .ok()
            .and_then(|call| call["params"]["tab"].as_u64());
        let label = tab.map_or_else(|| request.method().to_owned(), |tab| tab.to_string());
        Box::pin(async move {
            let mut started = self.started.subscribe();
            self.started.send_modify(|count| *count += 1);
            self.record(format!("start {label}"));
            let _flight = Flight::enter(self);
            if tab.is_some() && tab == self.failing {
                self.record(format!("end {label}"));
                return Err(ApiError::not_found("no such tab"));
            }
            drop(started.wait_for(|count| *count >= self.gate).await);
            // Lets every other call the event loop holds be polled before this one ends.
            tokio::task::yield_now().await;
            self.record(format!("end {label}"));
            Ok(json!(tab))
        })
    }

    fn resolve_secret<'a>(
        &'a self,
        _id: CredentialRef,
        _grant: &'a dyn SecretGrant,
        _origin: &'a CallOrigin,
        _cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Secret<String>> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no vault")) })
    }

    fn concurrent_calls(&self) -> bool {
        self.concurrent
    }
}

impl LogSink for GateBackend {
    fn line(&self, stream: LogStream, text: &str) {
        if stream == LogStream::Output {
            self.record(format!("print {text}"));
        }
    }
}

/// Long enough never to end a passing test; a serial event loop fails at it.
fn limits() -> Limits {
    Limits {
        wall_clock: Duration::from_secs(20),
        ..Limits::default()
    }
}

fn read(tabs: &[u64]) -> String {
    tabs.iter()
        .map(|tab| format!("transitus.tabs.read_screen({{ tab: {tab} }})"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn events(events: &[&str]) -> Vec<String> {
    events.iter().map(|&event| event.to_owned()).collect()
}

#[test]
fn promise_all_runs_its_calls_together() {
    let backend = Arc::new(GateBackend::new(2));

    let result = backend.run(
        &format!(
            "const all = await Promise.all([{}]);\nconsole.log(all.join(\" \"));",
            read(&[1, 2])
        ),
        limits(),
        CancelToken::new(),
    );

    result.expect("both calls finished");
    let timeline = backend.timeline();
    assert_eq!(
        timeline[..2],
        events(&["start 1", "start 2"]),
        "{timeline:?}"
    );
    assert_eq!(timeline.last().map(String::as_str), Some("print 1 2"));
    assert_eq!(backend.peak(), 2);
}

#[test]
fn calls_awaited_one_by_one_still_run_one_after_the_other() {
    let backend = Arc::new(GateBackend::new(1));

    let result = backend.run(
        "console.log(\"a\");\nconst first = transitus.tabs.read_screen({ tab: 1 });\n\
         console.log(\"b\");\nawait first;\nawait transitus.tabs.read_screen({ tab: 2 });\n\
         console.log(\"c\");",
        limits(),
        CancelToken::new(),
    );

    result.expect("ran");
    assert_eq!(
        backend.timeline(),
        events(&[
            "print a", "start 1", "end 1", "print b", "start 2", "end 2", "print c"
        ])
    );
    assert_eq!(backend.peak(), 1);
}

fn confirm(tabs: &[u64]) -> String {
    tabs.iter()
        .map(|tab| format!("transitus.ui.confirm({{ tab: {tab} }})"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn prompts_under_promise_all_reach_the_host_one_after_the_other_in_order() {
    let backend = Arc::new(GateBackend::new(1));

    let result = backend.run(
        &format!("await Promise.all([{}]);", confirm(&[1, 2])),
        limits(),
        CancelToken::new(),
    );

    result.expect("ran");
    assert_eq!(
        backend.timeline(),
        events(&["start 1", "end 1", "start 2", "end 2"])
    );
    assert_eq!(backend.peak(), 1);
}

#[test]
fn a_prompt_waits_for_the_calls_before_it_and_holds_back_the_calls_after_it() {
    let backend = Arc::new(GateBackend::new(1));

    let result = backend.run(
        &format!(
            "await Promise.all([{}, {}, {}]);",
            read(&[1]),
            confirm(&[2]),
            read(&[3, 4])
        ),
        limits(),
        CancelToken::new(),
    );

    result.expect("ran");
    let timeline = backend.timeline();
    assert_eq!(
        timeline[..4],
        events(&["start 1", "end 1", "start 2", "end 2"]),
        "{timeline:?}"
    );
    assert_eq!(
        timeline[4..6],
        events(&["start 3", "start 4"]),
        "{timeline:?}"
    );
}

#[test]
fn no_more_than_the_limit_of_calls_are_in_flight() {
    let backend = Arc::new(GateBackend::new(EventLoop::MAX_IN_FLIGHT));

    let result = backend.run(
        &format!("await Promise.all([{}]);", read(&[1, 2, 3, 4, 5])),
        limits(),
        CancelToken::new(),
    );

    result.expect("all calls finished");
    let timeline = backend.timeline();
    assert_eq!(
        timeline[..4],
        events(&["start 1", "start 2", "start 3", "start 4"]),
        "{timeline:?}"
    );
    assert!(timeline[4].starts_with("end "), "{timeline:?}");
    assert_eq!(backend.peak(), EventLoop::MAX_IN_FLIGHT);
}

#[test]
fn a_backend_without_concurrent_calls_gets_them_one_at_a_time() {
    let backend = Arc::new(GateBackend::new(1).serial());

    let result = backend.run(
        &format!("await Promise.all([{}]);", read(&[1, 2])),
        limits(),
        CancelToken::new(),
    );

    result.expect("ran");
    assert_eq!(
        backend.timeline(),
        events(&["start 1", "end 1", "start 2", "end 2"])
    );
}

#[test]
fn cancelling_drops_every_call_in_flight() {
    let cancel = CancelToken::new();
    let backend = Arc::new(GateBackend::new(usize::MAX).cancelling_at(3, cancel.clone()));

    let result = backend.run(
        &format!("await Promise.all([{}]);", read(&[1, 2, 3])),
        limits(),
        cancel,
    );

    assert_eq!(result.expect_err("cancelled").kind, ErrorKind::Cancelled);
    assert_eq!(backend.peak(), 3);
    assert_eq!(backend.in_flight(), 0);
    assert!(
        backend
            .timeline()
            .iter()
            .all(|event| !event.starts_with("end")),
        "{:?}",
        backend.timeline()
    );
}

#[test]
fn the_wall_clock_limit_drops_every_call_in_flight() {
    let backend = Arc::new(GateBackend::new(usize::MAX));
    let limits = Limits {
        wall_clock: Duration::from_millis(300),
        ..Limits::default()
    };

    let result = backend.run(
        &format!("await Promise.all([{}]);", read(&[1, 2, 3])),
        limits,
        CancelToken::new(),
    );

    assert_eq!(result.expect_err("stopped").kind, ErrorKind::ResourceLimit);
    assert_eq!(backend.peak(), 3);
    assert_eq!(backend.in_flight(), 0);
}

#[test]
fn a_run_failing_while_calls_are_in_flight_releases_them() {
    let backend = Arc::new(GateBackend::new(usize::MAX).failing(2));

    let result = backend.run(
        &format!("await Promise.all([{}]);", read(&[1, 2])),
        limits(),
        CancelToken::new(),
    );

    assert_eq!(result.expect_err("rejected").kind, ErrorKind::NotFound);
    assert_eq!(backend.in_flight(), 0);
}

#[test]
fn one_failed_call_rejects_promise_all_and_keeps_the_other_results() {
    let backend = Arc::new(GateBackend::new(3).failing(2));
    let source = format!(
        "try {{ await Promise.all([{calls}]); }} catch (err) {{ console.log(err.name, err.kind); }}\n\
         const settled = await Promise.allSettled([{calls}]);\n\
         console.log(settled.map((s) => s.status === \"fulfilled\" ? s.value : s.reason.kind).join(\" \"));",
        calls = read(&[1, 2, 3])
    );

    let result = backend.run(&source, limits(), CancelToken::new());

    result.expect("ran");
    let prints: Vec<_> = backend
        .timeline()
        .into_iter()
        .filter(|event| event.starts_with("print"))
        .collect();
    assert_eq!(
        prints,
        events(&["print ApiError not_found", "print 1 not_found 3"])
    );
}

#[test]
fn a_call_without_its_scope_is_denied_inside_promise_all() {
    let backend = Arc::new(GateBackend::new(1));

    let result = backend.run(
        &format!(
            "await Promise.all([{}, transitus.sessions.list()]);",
            read(&[1])
        ),
        limits(),
        CancelToken::new(),
    );

    assert_eq!(
        result.expect_err("denied").kind,
        ErrorKind::PermissionDenied
    );
    assert!(
        backend
            .timeline()
            .iter()
            .all(|event| !event.contains("sessions")),
        "{:?}",
        backend.timeline()
    );
}
