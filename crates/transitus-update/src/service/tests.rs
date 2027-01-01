//! The service end to end against the in-process release server, with throwaway signing keys, a
//! fake platform (no msiexec, no self_replace on the test binary), a movable clock and a session
//! snapshot the test opens and closes sessions on.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde_json::json;
use transitus_core::settings::{TimeWindow, UpdateMode, Weekday};

use super::*;
use crate::check::{ReleaseSource, UpdateCheckError, UpdateSettings};
use crate::install::{
    InstallError, InstallKind, InstallPlatform, MsiInstallRecord, MsiInstallResult, MsiLaunch,
    MsiRegistration, MsiScope,
};
use crate::installed::VersionHistory;
use crate::manifest::{MANIFEST_ASSET_NAME, SIGNATURE_ASSET_NAME};
use crate::proxy::ProxyPlan;
use crate::schedule::{InstallDecision, SessionActivity, WallClock};
use crate::state::{CheckErrorClass, CheckSummary, Reminder, UpdateState, UpdateStateStore};
use crate::test_server::{MockResponse, MockServer, RecordedRequest};
use crate::test_sign::TestKey;
use crate::verify::TrustedKeys;

const RUNNING: &str = "1.0.0";
const NEW: &str = "1.1.0";
const NEWER: &str = "1.2.0";
/// Upper bound for anything the test waits for; a pass never comes near it.
const WAIT: Duration = Duration::from_secs(20);
/// How long "nothing happens" is watched for.
const QUIET: Duration = Duration::from_millis(400);
const STARTUP: Duration = Duration::from_millis(30);
const DAY: Duration = Duration::from_secs(24 * 3600);

fn v(text: &str) -> Version {
    Version::parse(text).expect("test version")
}

fn exe_name() -> String {
    format!("transitus{}", std::env::consts::EXE_SUFFIX)
}

/// Lets time pass without a sleep call: waits on a channel nobody sends to.
fn pause(duration: Duration) {
    let (_keep, never) = mpsc::channel::<()>();
    let _ = never.recv_timeout(duration);
}

/// Polls `condition` until it holds, failing after [`WAIT`].
fn eventually(what: &str, condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < WAIT, "timed out waiting for {what}");
        pause(Duration::from_millis(10));
    }
}

/// Enabled, no background checks (each test turns them on when it is about them), daily.
fn settings() -> UpdateSettings {
    UpdateSettings {
        enabled: true,
        interval: DAY,
        proxy: ProxyPlan::default(),
        background_checks: false,
    }
}

fn background(interval: Duration) -> UpdateSettings {
    UpdateSettings {
        background_checks: true,
        interval,
        ..settings()
    }
}

fn disabled() -> UpdateSettings {
    UpdateSettings {
        enabled: false,
        background_checks: true,
        ..settings()
    }
}

fn auto(start: (u32, u32), end: (u32, u32)) -> UpdateMode {
    UpdateMode::Auto {
        install_window: TimeWindow::try_new(start.0, start.1, end.0, end.1).expect("window"),
    }
}

fn auto_all_day() -> UpdateMode {
    auto((0, 0), (0, 0))
}

/// The kind of install under test and the package the release offers for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Portable,
    Msi,
    Deb,
}

impl Kind {
    fn os(self) -> &'static str {
        match self {
            Self::Portable | Self::Msi => "windows",
            Self::Deb => "linux",
        }
    }

    /// (asset name, manifest kind, bytes) of the package for `version`.
    fn package(self, version: &str) -> (String, &'static str, Vec<u8>) {
        let name = |ext: &str| format!("transitus-{version}-{}-x86_64.{ext}", self.os());
        match self {
            Self::Portable => (name("zip"), "zip", portable_zip()),
            Self::Msi => (name("msi"), "msi", b"msi package".to_vec()),
            Self::Deb => (name("deb"), "deb", b"deb package".to_vec()),
        }
    }
}

fn portable_zip() -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, bytes) in [(exe_name(), &b"new gui"[..]), ("portable".into(), &b""[..])] {
        writer.start_file(name, options).expect("zip entry");
        writer.write_all(bytes).expect("zip write");
    }
    writer.finish().expect("zip finish").into_inner()
}

struct Published {
    version: String,
    manifest: Vec<u8>,
    signature: String,
    files: BTreeMap<String, Vec<u8>>,
}

/// What the server does right now; the test changes it while the service runs.
#[derive(Default)]
struct ServerState {
    published: Option<Published>,
    /// `/latest` answers 500.
    failing: bool,
    /// Requests of these kinds wait until released.
    hold_latest: bool,
    hold_assets: bool,
}

#[derive(Default)]
struct Control {
    state: Mutex<ServerState>,
    changed: Condvar,
    asset_requests: AtomicUsize,
}

impl Control {
    fn lock(&self) -> MutexGuard<'_, ServerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Blocks a request while `held` says so (bounded, so a failed test cannot hang).
    fn wait_while(&self, held: impl Fn(&ServerState) -> bool) {
        let guard = self.lock();
        let _ = self
            .changed
            .wait_timeout_while(guard, WAIT, |state| held(state))
            .unwrap_or_else(|e| e.into_inner());
    }

    fn respond(&self, request: &RecordedRequest) -> MockResponse {
        let host = request.header("host").unwrap_or("missing-host").to_string();
        let target = request.target.as_str();
        if target.ends_with("/latest") {
            self.wait_while(|state| state.hold_latest);
            let state = self.lock();
            if state.failing {
                return MockResponse::status(500);
            }
            let Some(published) = &state.published else {
                return MockResponse::json(&json!({ "tag_name": format!("v{RUNNING}") }));
            };
            let mut names = vec![
                MANIFEST_ASSET_NAME.to_string(),
                SIGNATURE_ASSET_NAME.to_string(),
            ];
            names.extend(published.files.keys().cloned());
            let links: Vec<_> = names
                .iter()
                .map(|name| json!({"name": name, "url": format!("http://{host}/dl/{name}")}))
                .collect();
            return MockResponse::json(&json!({
                "tag_name": format!("v{}", published.version),
                "assets": {"links": links},
            }));
        }
        let Some(name) = target.strip_prefix("/dl/") else {
            return MockResponse::status(404);
        };
        if name != MANIFEST_ASSET_NAME && name != SIGNATURE_ASSET_NAME {
            self.asset_requests.fetch_add(1, Ordering::SeqCst);
            self.changed.notify_all();
            self.wait_while(|state| state.hold_assets);
        }
        let state = self.lock();
        let Some(published) = &state.published else {
            return MockResponse::status(404);
        };
        if name == MANIFEST_ASSET_NAME {
            MockResponse::bytes(published.manifest.clone())
        } else if name == SIGNATURE_ASSET_NAME {
            MockResponse::bytes(published.signature.clone().into_bytes())
        } else if let Some(bytes) = published.files.get(name) {
            MockResponse::file(request, bytes)
        } else {
            MockResponse::status(404)
        }
    }
}

struct Release {
    control: Arc<Control>,
    server: MockServer,
    kind: Kind,
}

impl Release {
    fn start(kind: Kind) -> Self {
        let control = Arc::new(Control::default());
        let handler = Arc::clone(&control);
        let server = MockServer::start(move |request| handler.respond(request));
        Self {
            control,
            server,
            kind,
        }
    }

    /// Publishes `version` with the package for this install kind, signed with the test key.
    fn publish(&self, version: &str) {
        let (name, kind, bytes) = self.kind.package(version);
        let manifest = json!({
            "schema_version": 1, "name": "transitus", "version": version,
            "tag": format!("v{version}"),
            "assets": [{
                "name": name, "kind": kind, "os": self.kind.os(), "arch": "x86_64",
                "size": bytes.len(),
                "sha256": crate::verify::sha256_hex(&mut &bytes[..]).expect("hash"),
            }],
        })
        .to_string()
        .into_bytes();
        self.control.lock().published = Some(Published {
            version: version.to_string(),
            signature: TestKey::new(1).sign(&manifest),
            manifest,
            files: BTreeMap::from([(name, bytes)]),
        });
    }

    fn set(&self, change: impl FnOnce(&mut ServerState)) {
        change(&mut self.control.lock());
        self.control.changed.notify_all();
    }

    fn requests(&self) -> usize {
        self.server.request_count()
    }

    fn checks(&self) -> usize {
        self.server
            .requests()
            .iter()
            .filter(|request| request.target.ends_with("/latest"))
            .count()
    }

    fn asset_requests(&self) -> usize {
        self.control.asset_requests.load(Ordering::SeqCst)
    }

    fn wait_for_asset_requests(&self, count: usize) {
        eventually("an asset request", || self.asset_requests() >= count);
    }

    fn test_engine(&self) -> TestEngine {
        TestEngine {
            source: ReleaseSource::insecure_for_tests(&format!(
                "{}/api/latest",
                self.server.base_url()
            )),
            keys: TrustedKeys::for_tests(
                &TestKey::new(1).public_key_file(),
                &TestKey::new(2).public_key_file(),
            ),
            os: self.kind.os(),
        }
    }
}

#[derive(Default)]
struct FakePlatform {
    exe: PathBuf,
    msi: Vec<MsiRegistration>,
    deb_installed: bool,
    env: Vec<(&'static str, OsString)>,
    replaced: AtomicUsize,
    launched: AtomicUsize,
}

impl InstallPlatform for FakePlatform {
    fn current_exe(&self) -> io::Result<PathBuf> {
        Ok(self.exe.clone())
    }

    fn env_var(&self, name: &str) -> Option<OsString> {
        self.env
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, value)| value.clone())
    }

    fn msi_registrations(&self) -> Vec<MsiRegistration> {
        self.msi.clone()
    }

    fn msi_default_folder(&self, _scope: MsiScope) -> Option<PathBuf> {
        None
    }

    fn deb_package_installed(&self) -> bool {
        self.deb_installed
    }

    /// Stands in for self_replace: the target is not running, so a copy has the same effect.
    fn replace_running_exe(&self, current_exe: &Path, new_exe: &Path) -> io::Result<()> {
        fs::copy(new_exe, current_exe)?;
        self.replaced.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn launch_msiexec(&self, _launch: &MsiLaunch) -> io::Result<Option<u32>> {
        self.launched.fetch_add(1, Ordering::SeqCst);
        Ok(Some(4242))
    }

    fn available_space(&self, _dir: &Path) -> io::Result<u64> {
        Ok(u64::MAX / 4)
    }
}

/// Real time (or a frozen instant) shifted by an offset the test can move, and a fixed local
/// time of day.
struct TestClock {
    offset: Mutex<Duration>,
    frozen: Mutex<Option<SystemTime>>,
    local: Mutex<WallClock>,
}

impl TestClock {
    fn new() -> Self {
        Self {
            offset: Mutex::new(Duration::ZERO),
            frozen: Mutex::new(None),
            local: Mutex::new(WallClock::at(Weekday::Wednesday, 12, 0).expect("noon")),
        }
    }

    fn advance(&self, by: Duration) {
        *self.offset.lock().unwrap() += by;
    }

    /// Stops real time: `now` is `at` plus the offset until the test says otherwise.
    fn freeze(&self, at: SystemTime) {
        *self.frozen.lock().unwrap() = Some(at);
    }
}

impl ServiceClock for TestClock {
    fn now(&self) -> SystemTime {
        let base = (*self.frozen.lock().unwrap()).unwrap_or_else(SystemTime::now);
        base + *self.offset.lock().unwrap()
    }

    fn local_time(&self) -> WallClock {
        *self.local.lock().unwrap()
    }
}

/// The events one service sent, in order.
struct Events(Receiver<UpdateEvent>);

impl Events {
    fn next_event(&self) -> UpdateEvent {
        self.0.recv_timeout(WAIT).expect("an update event")
    }

    fn next(&self) -> UpdateStatus {
        match self.next_event() {
            UpdateEvent::StateChanged(status) => status,
            other => panic!("expected a status, got {other:?}"),
        }
    }

    /// Statuses up to and including the first one `last` accepts.
    fn until(&self, last: impl Fn(&UpdateStatus) -> bool) -> Vec<UpdateStatus> {
        let mut seen = Vec::new();
        loop {
            match self.0.recv_timeout(WAIT) {
                Ok(UpdateEvent::StateChanged(status)) => {
                    let done = last(&status);
                    seen.push(status);
                    if done {
                        return seen;
                    }
                }
                Ok(other) => panic!("unexpected {other:?} after {seen:?}"),
                Err(_) => panic!("timed out; statuses so far: {seen:?}"),
            }
        }
    }

    /// Everything that arrives within `window`.
    fn quiet(&self, window: Duration) -> Vec<UpdateEvent> {
        let deadline = Instant::now() + window;
        let mut seen = Vec::new();
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.0.recv_timeout(left) {
                Ok(event) => seen.push(event),
                Err(_) => break,
            }
        }
        seen
    }
}

/// The variant names of `statuses`, repeated progress reports folded into one.
fn shape(statuses: &[UpdateStatus]) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = statuses
        .iter()
        .map(|status| match status {
            UpdateStatus::Disabled => "Disabled",
            UpdateStatus::Idle { .. } => "Idle",
            UpdateStatus::Checking => "Checking",
            UpdateStatus::UpToDate => "UpToDate",
            UpdateStatus::Available { .. } => "Available",
            UpdateStatus::Downloading { .. } => "Downloading",
            UpdateStatus::Ready => "Ready",
            UpdateStatus::Applying => "Applying",
            UpdateStatus::RestartRequired { .. } => "RestartRequired",
            UpdateStatus::InstallerLaunched { .. } => "InstallerLaunched",
            UpdateStatus::ManualInstall { .. } => "ManualInstall",
            UpdateStatus::Deferred { .. } => "Deferred",
            UpdateStatus::Failed { .. } => "Failed",
        })
        .collect();
    names.dedup();
    names
}

fn is_available(status: &UpdateStatus) -> bool {
    matches!(status, UpdateStatus::Available { .. })
}

fn restart_required(status: &UpdateStatus) -> bool {
    matches!(status, UpdateStatus::RestartRequired { .. })
}

fn decision_of(status: &UpdateStatus) -> InstallDecision {
    match status {
        UpdateStatus::Available { decision, .. } => *decision,
        other => panic!("expected an available update, got {other:?}"),
    }
}

/// An install of the running version, its download directory, the release server, a clock and
/// the open sessions.
struct Fixture {
    _temp: tempfile::TempDir,
    release: Release,
    platform: Arc<FakePlatform>,
    clock: Arc<TestClock>,
    sessions: ActivitySnapshot,
    downloads: PathBuf,
    /// The OS the install is detected for, when not the release's.
    os: Option<&'static str>,
}

impl Fixture {
    fn new(kind: Kind) -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let platform = match kind {
            Kind::Portable => {
                let app = temp.path().join("app");
                fs::create_dir_all(app.join("data")).expect("dirs");
                fs::write(app.join("portable"), b"").expect("marker");
                fs::write(app.join(exe_name()), b"old gui").expect("exe");
                FakePlatform {
                    exe: app.join(exe_name()),
                    ..FakePlatform::default()
                }
            }
            Kind::Msi => {
                let folder = temp.path().join("Transitus");
                fs::create_dir_all(&folder).expect("dirs");
                fs::write(folder.join(exe_name()), b"old gui").expect("exe");
                FakePlatform {
                    exe: folder.join(exe_name()),
                    msi: vec![MsiRegistration {
                        scope: MsiScope::PerUser,
                        install_location: Some(folder),
                    }],
                    ..FakePlatform::default()
                }
            }
            Kind::Deb => FakePlatform {
                exe: PathBuf::from(crate::install::DEB_EXECUTABLE),
                deb_installed: true,
                ..FakePlatform::default()
            },
        };
        let downloads = temp.path().join("data").join("updates");
        Self {
            _temp: temp,
            release: Release::start(kind),
            platform: Arc::new(platform),
            clock: Arc::new(TestClock::new()),
            sessions: ActivitySnapshot::new(),
            downloads,
            os: None,
        }
    }

    fn start(&self, settings: UpdateSettings, mode: UpdateMode) -> (UpdateService, Events) {
        self.start_as(RUNNING, settings, mode)
    }

    fn start_as(
        &self,
        running: &str,
        settings: UpdateSettings,
        mode: UpdateMode,
    ) -> (UpdateService, Events) {
        let mut engine = self.release.test_engine();
        engine.os = self.os.unwrap_or(engine.os);
        let config = UpdateServiceConfig::new(settings, mode, v(running), &self.downloads)
            .with_platform(Arc::clone(&self.platform) as Arc<dyn InstallPlatform>)
            .with_clock(Arc::clone(&self.clock) as Arc<dyn ServiceClock>)
            .for_tests(STARTUP, engine);
        let (sender, receiver) = mpsc::channel();
        let service = UpdateService::start(config, self.sessions.clone(), move |event| {
            let _ = sender.send(event);
        });
        (service, Events(receiver))
    }

    fn store(&self) -> UpdateStateStore {
        UpdateStateStore::open(&self.downloads).expect("state store")
    }

    fn state(&self) -> UpdateState {
        self.store().load()
    }

    fn write_state(&self, state: UpdateState) {
        self.store()
            .save(&UpdateState {
                written_by: Some(v(RUNNING)),
                ..state
            })
            .expect("save state");
    }

    fn open_sessions(&self, open: impl IntoIterator<Item = Activity>) -> ActivityChange {
        self.sessions.refresh(open)
    }

    fn open_one_session(&self) {
        self.open_sessions([ssh(LinkState::Connected)]);
    }

    fn close_sessions(&self) -> ActivityChange {
        self.sessions.refresh([])
    }

    fn exe(&self) -> Vec<u8> {
        fs::read(&self.platform.exe).expect("exe")
    }

    /// Starts a service, checks by hand and expects the update on offer.
    fn offered(&self, mode: UpdateMode) -> (UpdateService, Events) {
        let (service, events) = self.start(settings(), mode);
        assert!(matches!(events.next(), UpdateStatus::Idle { .. }));
        assert_eq!(service.check_now(), CommandOutcome::Accepted);
        let statuses = events.until(|status| !matches!(status, UpdateStatus::Checking));
        assert_eq!(shape(&statuses), ["Checking", "Available"], "{statuses:?}");
        (service, events)
    }
}

fn ssh(link: LinkState) -> Activity {
    Activity::Session {
        protocol: SessionProtocol::Ssh,
        link,
    }
}

#[test]
fn policy_disabled_makes_no_request_and_clears_planned_installs() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.write_state(UpdateState {
        install_on_next_start: Some(v(NEW)),
        deferred_install: true,
        ..UpdateState::default()
    });

    let (service, events) = fx.start(disabled(), auto_all_day());

    assert_eq!(events.next(), UpdateStatus::Disabled);
    assert_eq!(service.status(), UpdateStatus::Disabled);
    let refused = CommandOutcome::Refused(Refusal::Disabled);
    assert_eq!(service.check_now(), refused);
    assert_eq!(service.install(), refused);
    assert_eq!(service.confirm_install(), refused);
    assert_eq!(service.install_on_next_start(), refused);
    assert_eq!(service.remind_later(DAY), refused);
    assert_eq!(service.skip_version(&v(NEW)), refused);
    assert!(
        events.quiet(QUIET).is_empty(),
        "no schedule runs, although background checks are on"
    );
    assert_eq!(fx.release.requests(), 0);

    service.shutdown();
    let state = fx.state();
    assert!(!state.deferred_install);
    assert_eq!(state.install_on_next_start, None);
}

#[test]
fn disabling_updates_by_policy_mid_download_stops_everything() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.release.set(|state| state.hold_assets = true);
    let (service, events) = fx.offered(UpdateMode::Notify);
    assert_eq!(service.install(), CommandOutcome::Accepted);
    fx.release.wait_for_asset_requests(1);

    assert_eq!(
        service.settings_changed(disabled(), UpdateMode::Notify),
        CommandOutcome::Accepted
    );
    let statuses = events.until(|status| *status == UpdateStatus::Disabled);
    assert_eq!(shape(&statuses), ["Downloading", "Disabled"]);
    assert_eq!(
        service.check_now(),
        CommandOutcome::Refused(Refusal::Disabled)
    );
    assert_eq!(
        service.install(),
        CommandOutcome::Refused(Refusal::Disabled)
    );

    let requests = fx.release.requests();
    fx.release.set(|state| state.hold_assets = false);
    assert!(
        events.quiet(QUIET).is_empty(),
        "the abandoned download reports nothing"
    );
    assert_eq!(
        fx.release.requests(),
        requests,
        "and nothing new is requested"
    );
    assert_eq!(fx.exe(), b"old gui");
    assert_eq!(service.status(), UpdateStatus::Disabled);
    service.shutdown();
}

#[test]
fn a_manual_check_reports_up_to_date_and_persists_the_check() {
    let fx = Fixture::new(Kind::Portable);
    // A frozen clock with a fractional second: the check time is exactly this, and the state
    // file keeps whole seconds, so the saved time is exactly this cut to the second.
    let checked_at = UNIX_EPOCH + Duration::from_millis(1_790_000_000_500);
    fx.clock.freeze(checked_at);
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    assert_eq!(events.next(), UpdateStatus::Idle { last_check: None });

    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    let statuses = events.until(|status| *status == UpdateStatus::UpToDate);
    assert_eq!(shape(&statuses), ["Checking", "UpToDate"]);
    let last = service.last_check().expect("a last check");
    // The server names the release but offers no manifest to verify it with.
    assert_eq!(last.result, Some(CheckSummary::UpToDateUnverified));
    assert_eq!(last.at, checked_at);
    service.shutdown();

    // Shutdown waits for the worker only for a bounded time; wait for the file itself.
    eventually("the check to be saved", || {
        fx.state().last_result == Some(CheckSummary::UpToDateUnverified)
    });
    let state = fx.state();
    let saved = state.last_check_at.expect("saved check time");
    assert_eq!(saved, UNIX_EPOCH + Duration::from_secs(1_790_000_000));

    // The next start shows the persisted check.
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    assert_eq!(
        events.next(),
        UpdateStatus::Idle {
            last_check: Some(saved)
        }
    );
    service.shutdown();
}

#[test]
fn a_manual_check_announces_an_update_with_the_gate_decision() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    events.next();

    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    let statuses = events.until(is_available);
    let UpdateStatus::Available { info, decision } = statuses.last().unwrap() else {
        unreachable!()
    };
    assert_eq!(*decision, InstallDecision::NotifyOnly);
    assert_eq!(info.version, v(NEW));
    assert_eq!(info.running, v(RUNNING));
    assert_eq!(
        info.download_size,
        Some(Kind::Portable.package(NEW).2.len() as u64)
    );
    assert_eq!(
        service.last_check().and_then(|last| last.result),
        Some(CheckSummary::Available { version: v(NEW) })
    );

    // Automatic mode outside its window only announces it too.
    service.settings_changed(settings(), auto((2, 0), (4, 0)));
    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    let statuses = events.until(is_available);
    assert_eq!(
        decision_of(statuses.last().unwrap()),
        InstallDecision::OutsideWindow
    );
    assert_eq!(fx.release.asset_requests(), 0, "nothing was downloaded");
    service.shutdown();
}

#[test]
fn cancelling_a_check_restores_the_previous_status_and_ignores_its_result() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.release.set(|state| state.hold_latest = true);
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    let idle = events.next();

    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    assert_eq!(events.next(), UpdateStatus::Checking);
    eventually("the check request", || fx.release.checks() == 1);
    assert_eq!(service.check_now(), CommandOutcome::Busy);
    assert_eq!(service.cancel(), CommandOutcome::Accepted);
    assert_eq!(events.next(), idle);
    assert_eq!(
        service.cancel(),
        CommandOutcome::Refused(Refusal::NothingToCancel)
    );

    fx.release.set(|state| state.hold_latest = false);
    assert!(
        events.quiet(QUIET).is_empty(),
        "the cancelled result is ignored"
    );
    assert_eq!(service.last_check(), None);

    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    assert_eq!(
        shape(&events.until(is_available)),
        ["Checking", "Available"]
    );
    service.shutdown();
}

#[test]
fn a_manual_check_failure_is_reported_at_once() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.set(|state| state.failing = true);
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    events.next();

    service.check_now();
    let statuses = events.until(|status| matches!(status, UpdateStatus::Failed { .. }));
    assert_eq!(
        statuses.last(),
        Some(&UpdateStatus::Failed {
            error: UpdateFailure::Check(UpdateCheckError::HttpStatus(500)),
            retryable: true,
        })
    );
    assert_eq!(
        service.last_check().and_then(|last| last.result),
        Some(CheckSummary::Failed {
            error: CheckErrorClass::Server
        })
    );

    fx.release.set(|state| state.failing = false);
    service.check_now();
    assert_eq!(
        shape(&events.until(|status| *status == UpdateStatus::UpToDate)),
        ["Checking", "UpToDate"]
    );
    service.shutdown();
}

#[test]
fn background_check_failures_stay_quiet_until_the_third() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.set(|state| state.failing = true);
    let (service, events) = fx.start(background(Duration::from_millis(300)), UpdateMode::Notify);
    events.next();

    let statuses = events.until(|status| matches!(status, UpdateStatus::Failed { .. }));
    assert_eq!(
        shape(&statuses),
        ["Failed"],
        "nothing before the third failure"
    );
    assert_eq!(fx.release.checks(), QUIET_CHECK_FAILURES as usize);
    service.shutdown();
}

#[test]
fn every_launch_checks_once_even_inside_the_interval() {
    let fx = Fixture::new(Kind::Portable);
    let now = fx.clock.now();
    for age in [Duration::from_secs(3600), DAY + Duration::from_secs(3600)] {
        let before = fx.release.checks();
        fx.write_state(UpdateState {
            last_check_at: Some(now - age),
            ..UpdateState::default()
        });
        let (service, events) = fx.start(background(DAY), UpdateMode::Notify);
        events.next();
        assert_eq!(
            shape(&events.until(|status| *status == UpdateStatus::UpToDate)),
            ["UpToDate"],
            "a background check shows no Checking"
        );
        assert!(events.quiet(QUIET).is_empty());
        assert_eq!(
            fx.release.checks(),
            before + 1,
            "exactly one check for a last check {age:?} old"
        );
        service.shutdown();
    }
}

#[test]
fn a_launch_makes_no_check_when_background_checks_or_updates_are_off() {
    let fx = Fixture::new(Kind::Portable);
    fx.write_state(UpdateState {
        last_check_at: Some(fx.clock.now() - DAY - DAY),
        ..UpdateState::default()
    });
    for off in [settings(), disabled()] {
        let (service, events) = fx.start(off, UpdateMode::Notify);
        events.next();
        assert!(events.quiet(QUIET).is_empty());
        service.shutdown();
    }
    assert_eq!(fx.release.requests(), 0);
}

#[test]
fn a_remembered_update_is_announced_at_start_and_replaced_by_the_check() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.write_state(UpdateState {
        last_check_at: Some(fx.clock.now() - Duration::from_secs(3600)),
        last_result: Some(CheckSummary::Available { version: v(NEW) }),
        ..UpdateState::default()
    });

    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    let UpdateStatus::Available { info, decision } = events.next() else {
        panic!("the update found last time is announced before any check");
    };
    assert_eq!(decision, InstallDecision::NotifyOnly);
    assert_eq!(
        (
            info.version,
            info.running,
            info.download_size,
            info.remembered
        ),
        (v(NEW), v(RUNNING), None, true)
    );
    assert_eq!(fx.release.requests(), 0);
    assert_eq!(
        service.install(),
        CommandOutcome::Refused(Refusal::NoUpdate),
        "installing waits for this run's check"
    );

    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    let statuses = events.until(|status| !matches!(status, UpdateStatus::Checking));
    assert_eq!(shape(&statuses), ["Checking", "Available"], "{statuses:?}");
    assert!(matches!(
        statuses.last(),
        Some(UpdateStatus::Available { info, .. }) if info.download_size.is_some() && !info.remembered
    ));
    assert_eq!(service.install(), CommandOutcome::Accepted);
    service.shutdown();
}

#[test]
fn a_remembered_update_is_not_announced_when_the_user_hid_it_or_planned_it() {
    let fx = Fixture::new(Kind::Portable);
    let offer = UpdateState {
        last_result: Some(CheckSummary::Available { version: v(NEW) }),
        ..UpdateState::default()
    };
    for state in [
        UpdateState {
            skipped_version: Some(v(NEW)),
            ..offer.clone()
        },
        UpdateState {
            remind: Some(Reminder {
                version: v(NEW),
                until: fx.clock.now() + DAY,
            }),
            ..offer
        },
    ] {
        fx.write_state(state);
        let (service, events) = fx.start(settings(), UpdateMode::Notify);
        assert!(matches!(events.next(), UpdateStatus::Idle { .. }));
        service.shutdown();
    }
}

#[test]
fn a_remembered_update_the_running_version_has_caught_up_with_is_forgotten() {
    let fx = Fixture::new(Kind::Portable);
    fx.write_state(UpdateState {
        last_check_at: Some(fx.clock.now() - Duration::from_secs(3600)),
        last_result: Some(CheckSummary::Available { version: v(NEW) }),
        ..UpdateState::default()
    });

    let (service, events) = fx.start_as(NEW, settings(), UpdateMode::Notify);
    assert!(matches!(events.next(), UpdateStatus::Idle { .. }));
    let last = service
        .last_check()
        .expect("the time of the last check stays");
    assert_eq!(last.result, None);
    service.shutdown();
    assert_eq!(fx.state().last_result, None, "and the file is corrected");
}

#[test]
fn background_checks_off_schedules_nothing_but_check_now_still_works() {
    let fx = Fixture::new(Kind::Portable);
    let interval = Duration::from_millis(150);
    let off = UpdateSettings {
        interval,
        ..settings()
    };
    let (service, events) = fx.start(off.clone(), UpdateMode::Notify);
    events.next();
    assert!(events.quiet(QUIET).is_empty());
    assert_eq!(fx.release.requests(), 0, "no scheduled check");

    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    events.until(|status| *status == UpdateStatus::UpToDate);
    assert_eq!(fx.release.checks(), 1, "a manual check still runs");

    service.settings_changed(background(interval), UpdateMode::Notify);
    eventually("scheduled checks", || fx.release.checks() >= 3);

    service.settings_changed(off, UpdateMode::Notify);
    pause(Duration::from_millis(100));
    let settled = fx.release.checks();
    pause(QUIET);
    assert_eq!(
        fx.release.checks(),
        settled,
        "the schedule stopped without a restart"
    );
    service.shutdown();
}

#[test]
fn a_corrupt_state_file_starts_from_defaults() {
    let fx = Fixture::new(Kind::Portable);
    fs::create_dir_all(&fx.downloads).unwrap();
    fs::write(
        UpdateStateStore::path_in(&fx.downloads),
        "schema_version = = 1",
    )
    .unwrap();

    let (service, events) = fx.start(background(DAY), UpdateMode::Notify);
    assert_eq!(events.next(), UpdateStatus::Idle { last_check: None });
    // A state file that cannot be read still shows that Transitus ran here before.
    assert_eq!(
        events.next_event(),
        UpdateEvent::VersionChanged {
            from: None,
            to: v(RUNNING),
        }
    );
    events.until(|status| *status == UpdateStatus::UpToDate);
    service.shutdown();

    let state = fx.state();
    assert!(state.last_check_at.is_some(), "rewritten cleanly");
    assert_eq!(state.written_by, Some(v(RUNNING)));
}

#[test]
fn a_user_install_downloads_applies_and_then_checks_only_report() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(UpdateMode::Notify);

    assert_eq!(service.install(), CommandOutcome::Accepted);
    let statuses = events.until(restart_required);
    assert_eq!(
        shape(&statuses),
        ["Downloading", "Ready", "Applying", "RestartRequired"]
    );
    assert_eq!(
        statuses.last(),
        Some(&UpdateStatus::RestartRequired { version: v(NEW) })
    );
    assert_eq!(fx.exe(), b"new gui");

    // A newer release now: recorded, not offered.
    fx.release.publish(NEWER);
    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    let statuses = events.until(restart_required);
    assert_eq!(shape(&statuses), ["Checking", "RestartRequired"]);
    assert_eq!(
        service.last_check().and_then(|last| last.result),
        Some(CheckSummary::Available { version: v(NEWER) })
    );
    let pending = CommandOutcome::Refused(Refusal::RestartPending);
    assert_eq!(service.install(), pending);
    assert_eq!(service.confirm_install(), pending);
    assert_eq!(service.install_on_next_start(), pending);
    assert_eq!(fx.release.asset_requests(), 1);
    service.shutdown();
}

/// A swap-on-restart install leaves the marker the new version counts its starts against.
#[test]
fn an_applied_portable_update_leaves_the_pending_start_marker() {
    use crate::health::{PendingStart, SwapLayout};

    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(UpdateMode::Notify);
    assert_eq!(service.install(), CommandOutcome::Accepted);
    events.until(restart_required);

    let layout = SwapLayout::Portable {
        install_dir: fx.platform.exe.parent().expect("app dir").to_path_buf(),
    };
    let pending = PendingStart::load(&layout.marker_path())
        .expect("readable")
        .expect("written");
    assert_eq!(
        pending,
        PendingStart::new(v(RUNNING), v(NEW), layout.rollback_for(&v(RUNNING)))
    );
    assert!(pending.rollback.join(exe_name()).is_file());
    service.shutdown();
}

#[test]
fn install_without_an_offer_is_refused() {
    let fx = Fixture::new(Kind::Portable);
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    events.next();
    let none = CommandOutcome::Refused(Refusal::NoUpdate);
    assert_eq!(service.install(), none);
    assert_eq!(service.install_on_next_start(), none);
    assert_eq!(service.remind_later(DAY), none);
    assert_eq!(service.skip_version(&v(RUNNING)), none, "not newer");
    assert_eq!(
        service.skip_version(&v("2.0.0-rc.1")),
        none,
        "not a release"
    );
    service.shutdown();
}

#[test]
fn a_user_install_with_active_sessions_needs_confirmation_and_starts_nothing() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(UpdateMode::Notify);
    fx.open_sessions([ssh(LinkState::Connected), Activity::RunningScript]);

    assert_eq!(
        service.install(),
        CommandOutcome::NeedsConfirmation { sessions: 2 }
    );
    assert!(events.quiet(QUIET).is_empty());
    assert_eq!(fx.release.asset_requests(), 0);
    assert!(is_available(&service.status()));

    assert_eq!(service.confirm_install(), CommandOutcome::Accepted);
    events.until(restart_required);
    assert_eq!(fx.exe(), b"new gui");
    service.shutdown();
}

#[test]
fn busy_and_cancel_during_a_download() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.release.set(|state| state.hold_assets = true);
    let (service, events) = fx.offered(UpdateMode::Notify);

    assert_eq!(service.install(), CommandOutcome::Accepted);
    fx.release.wait_for_asset_requests(1);
    assert!(matches!(
        events.next(),
        UpdateStatus::Downloading { done: 0, .. }
    ));
    let busy = CommandOutcome::Busy;
    assert_eq!(service.check_now(), busy);
    assert_eq!(service.install(), busy);
    assert_eq!(service.confirm_install(), busy);
    assert_eq!(service.install_on_next_start(), busy);
    assert_eq!(service.remind_later(DAY), busy);
    assert_eq!(service.skip_version(&v(NEW)), busy);

    assert_eq!(service.cancel(), CommandOutcome::Accepted);
    assert_eq!(
        events.next(),
        UpdateStatus::Failed {
            error: UpdateFailure::Install(InstallError::Cancelled),
            retryable: true,
        }
    );
    assert_eq!(
        service.cancel(),
        CommandOutcome::Refused(Refusal::NothingToCancel)
    );

    // Resume: queued behind the stuck transfer, which ends quietly once it notices the cancel.
    assert_eq!(service.install(), CommandOutcome::Accepted);
    fx.release.set(|state| state.hold_assets = false);
    let statuses = events.until(restart_required);
    assert_eq!(
        shape(&statuses),
        ["Downloading", "Ready", "Applying", "RestartRequired"]
    );
    assert_eq!(fx.release.asset_requests(), 2);
    assert_eq!(fx.exe(), b"new gui");
    service.shutdown();
}

#[test]
fn install_on_next_start_installs_after_a_simulated_restart_even_in_notify_mode() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(UpdateMode::Notify);
    fx.open_one_session();
    assert_eq!(
        service.install(),
        CommandOutcome::NeedsConfirmation { sessions: 1 }
    );

    assert_eq!(service.install_on_next_start(), CommandOutcome::Accepted);
    assert_eq!(
        events.next(),
        UpdateStatus::Deferred {
            version: v(NEW),
            until: DeferredUntil::NextStart
        }
    );
    // Nothing installs while this run lasts, not even when the sessions close.
    fx.close_sessions();
    service.sessions_changed();
    assert!(events.quiet(QUIET).is_empty());
    assert_eq!(fx.release.asset_requests(), 0);
    service.shutdown();
    assert_eq!(fx.state().install_on_next_start, Some(v(NEW)));

    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    let statuses = events.until(restart_required);
    assert_eq!(
        shape(&statuses),
        [
            "Idle",
            "Available",
            "Downloading",
            "Ready",
            "Applying",
            "RestartRequired"
        ]
    );
    assert_eq!(decision_of(&statuses[1]), InstallDecision::InstallNow);
    assert_eq!(fx.exe(), b"new gui");
    service.shutdown();
    assert_eq!(fx.state().install_on_next_start, None, "done");
}

#[test]
fn install_on_next_start_waits_for_sessions_opened_at_start() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.write_state(UpdateState {
        install_on_next_start: Some(v(NEW)),
        ..UpdateState::default()
    });
    fx.open_one_session();

    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    let statuses = events.until(|status| matches!(status, UpdateStatus::Deferred { .. }));
    assert_eq!(
        statuses.last(),
        Some(&UpdateStatus::Deferred {
            version: v(NEW),
            until: DeferredUntil::SessionsClose
        })
    );
    assert_eq!(fx.release.asset_requests(), 0);

    assert!(fx.close_sessions().became_idle());
    assert_eq!(service.sessions_changed(), CommandOutcome::Accepted);
    events.until(restart_required);
    assert_eq!(fx.exe(), b"new gui");
    service.shutdown();
}

#[test]
fn install_on_next_start_of_a_version_no_longer_offered_is_dropped() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEWER);
    fx.write_state(UpdateState {
        install_on_next_start: Some(v(NEW)),
        ..UpdateState::default()
    });

    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    let statuses = events.until(is_available);
    assert_eq!(
        decision_of(statuses.last().unwrap()),
        InstallDecision::NotifyOnly
    );
    assert_eq!(fx.release.asset_requests(), 0);
    service.shutdown();
    assert_eq!(fx.state().install_on_next_start, None);
}

#[test]
fn next_start_installs_are_refused_and_cleared_for_kinds_that_cannot_install_themselves() {
    let fx = Fixture::new(Kind::Deb);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(UpdateMode::Notify);
    assert_eq!(
        service.install_on_next_start(),
        CommandOutcome::Refused(Refusal::NotAutomatic)
    );
    assert!(events.quiet(QUIET).is_empty());
    service.shutdown();

    // A planned install left in the file is cleared at start without a check.
    fx.write_state(UpdateState {
        install_on_next_start: Some(v(NEW)),
        ..UpdateState::default()
    });
    let checks = fx.release.checks();
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    events.next();
    assert!(events.quiet(QUIET).is_empty());
    assert_eq!(fx.release.checks(), checks);
    assert_eq!(fx.release.asset_requests(), 0);
    service.shutdown();
    assert_eq!(fx.state().install_on_next_start, None);
}

#[test]
fn an_msi_update_hands_over_the_installer_and_its_record() {
    let fx = Fixture::new(Kind::Msi);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(UpdateMode::Notify);
    assert_eq!(
        service.install_kind(),
        &InstallKind::Msi {
            scope: MsiScope::PerUser
        }
    );

    service.install();
    let statuses = events.until(|status| matches!(status, UpdateStatus::InstallerLaunched { .. }));
    assert_eq!(
        statuses.last(),
        Some(&UpdateStatus::InstallerLaunched { version: v(NEW) })
    );
    assert_eq!(fx.platform.launched.load(Ordering::SeqCst), 1);
    let handoff = service.take_installer_handoff().expect("the handoff");
    assert_eq!(handoff.record.to, v(NEW));
    assert_eq!(handoff.record.from, v(RUNNING));
    assert_eq!(handoff.record.msiexec_pid, Some(4242));
    assert!(service.take_installer_handoff().is_none(), "taken once");
    assert_eq!(
        service.install(),
        CommandOutcome::Refused(Refusal::RestartPending)
    );
    service.shutdown();
}

#[test]
fn a_deb_update_ends_in_a_manual_install() {
    let fx = Fixture::new(Kind::Deb);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(auto_all_day());
    assert_eq!(
        decision_of(&service.status()),
        InstallDecision::NotifyOnly,
        "a deb never installs by itself"
    );

    service.install();
    let statuses = events.until(|status| matches!(status, UpdateStatus::ManualInstall { .. }));
    let Some(UpdateStatus::ManualInstall { version, package }) = statuses.last() else {
        unreachable!()
    };
    assert_eq!(version, &v(NEW));
    assert_eq!(fs::read(package).unwrap(), b"deb package");
    service.shutdown();
}

#[test]
fn auto_mode_installs_inside_the_window_without_sessions() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.start(settings(), auto_all_day());
    events.next();

    service.check_now();
    let statuses = events.until(restart_required);
    assert_eq!(
        shape(&statuses),
        [
            "Checking",
            "Available",
            "Downloading",
            "Ready",
            "Applying",
            "RestartRequired"
        ]
    );
    assert_eq!(decision_of(&statuses[1]), InstallDecision::InstallNow);
    assert_eq!(fx.exe(), b"new gui");
    service.shutdown();
}

#[test]
fn switching_to_notify_during_an_automatic_download_stops_before_applying() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.release.set(|state| state.hold_assets = true);
    let (service, events) = fx.start(settings(), auto_all_day());
    events.next();
    service.check_now();
    fx.release.wait_for_asset_requests(1);

    assert_eq!(
        service.settings_changed(settings(), UpdateMode::Notify),
        CommandOutcome::Accepted
    );
    fx.release.set(|state| state.hold_assets = false);
    let statuses = events.until(|status| {
        matches!(
            status,
            UpdateStatus::Available {
                decision: InstallDecision::NotifyOnly,
                ..
            }
        )
    });
    assert_eq!(
        shape(&statuses),
        ["Checking", "Available", "Downloading", "Ready", "Available"]
    );
    assert!(events.quiet(QUIET).is_empty());
    assert_eq!(fx.exe(), b"old gui", "not applied");
    service.shutdown();
}

#[test]
fn an_auto_install_deferred_by_sessions_runs_when_they_close() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.open_one_session();
    let (service, events) = fx.start(settings(), auto_all_day());
    events.next();

    service.check_now();
    let statuses = events.until(|status| matches!(status, UpdateStatus::Deferred { .. }));
    assert_eq!(
        statuses.last(),
        Some(&UpdateStatus::Deferred {
            version: v(NEW),
            until: DeferredUntil::SessionsClose
        })
    );
    assert_eq!(service.sessions_changed(), CommandOutcome::Accepted);
    assert!(events.quiet(QUIET).is_empty(), "the session is still open");
    assert_eq!(fx.release.asset_requests(), 0);

    assert!(fx.close_sessions().became_idle());
    service.sessions_changed();
    let statuses = events.until(restart_required);
    assert_eq!(
        shape(&statuses),
        ["Downloading", "Ready", "Applying", "RestartRequired"]
    );
    service.shutdown();
    assert!(!fx.state().deferred_install);
}

#[test]
fn a_deferred_auto_install_survives_a_restart_and_installs_at_startup() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.open_one_session();
    let (service, events) = fx.start(settings(), auto((11, 0), (13, 0)));
    events.next();
    service.check_now();
    events.until(|status| matches!(status, UpdateStatus::Deferred { .. }));
    service.shutdown();
    assert!(fx.state().deferred_install, "D23: persisted");

    // Next start, outside the window: a session is open again, so it stays deferred.
    let outside = auto((2, 0), (4, 0));
    let (service, events) = fx.start(settings(), outside.clone());
    let statuses = events.until(|status| matches!(status, UpdateStatus::Deferred { .. }));
    assert_eq!(shape(&statuses), ["Idle", "Deferred"]);
    service.shutdown();
    assert!(fx.state().deferred_install);
    assert_eq!(fx.release.asset_requests(), 0);

    // And the start after that, with no session: installs although the window is closed.
    fx.close_sessions();
    let (service, events) = fx.start(settings(), outside);
    let statuses = events.until(restart_required);
    assert_eq!(decision_of(&statuses[1]), InstallDecision::InstallNow);
    assert_eq!(fx.exe(), b"new gui");
    service.shutdown();
    assert!(!fx.state().deferred_install);
}

#[test]
fn a_development_build_never_installs_by_itself() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.store()
        .save(&UpdateState {
            written_by: Some(v("0.0.0-dev")),
            install_on_next_start: Some(v(NEW)),
            ..UpdateState::default()
        })
        .unwrap();

    let (service, events) = fx.start_as("0.0.0-dev", settings(), auto_all_day());
    events.next();
    assert!(
        events.quiet(QUIET).is_empty(),
        "no check for the planned install"
    );
    assert_eq!(fx.release.requests(), 0);

    service.check_now();
    let statuses = events.until(is_available);
    let UpdateStatus::Available { info, decision } = statuses.last().unwrap() else {
        unreachable!()
    };
    assert_eq!(info.running, v("0.0.0-dev"));
    assert_eq!(*decision, InstallDecision::NotifyOnly, "even in auto mode");
    assert_eq!(
        service.install_on_next_start(),
        CommandOutcome::Refused(Refusal::NotAutomatic)
    );
    assert_eq!(fx.release.asset_requests(), 0);
    service.shutdown();
    assert_eq!(fx.state().install_on_next_start, None);
}

#[test]
fn a_failed_version_is_offered_but_never_installed_by_itself() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.write_state(UpdateState {
        failed_versions: vec![v(NEW)],
        ..UpdateState::default()
    });
    let (service, _events) = fx.offered(auto_all_day());

    assert_eq!(decision_of(&service.status()), InstallDecision::NotifyOnly);
    assert_eq!(
        service.install_on_next_start(),
        CommandOutcome::Refused(Refusal::NotAutomatic)
    );
    assert_eq!(fx.release.asset_requests(), 0);
    service.shutdown();
}

#[test]
fn shutting_down_keeps_a_failed_version_another_process_recorded() {
    let fx = Fixture::new(Kind::Portable);
    let (service, _events) = fx.start(settings(), UpdateMode::Notify);
    fx.store().record_failed_version(&v(NEW)).expect("record");

    service.shutdown();

    assert_eq!(fx.state().failed_versions, [v(NEW)]);
}

#[test]
fn a_version_another_process_saw_fail_is_not_installed_by_itself() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.start(settings(), auto_all_day());
    assert!(matches!(events.next(), UpdateStatus::Idle { .. }));
    fx.store().record_failed_version(&v(NEW)).expect("record");

    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    let statuses = events.until(is_available);

    assert_eq!(
        decision_of(statuses.last().unwrap()),
        InstallDecision::NotifyOnly
    );
    service.shutdown();
    assert_eq!(fx.release.asset_requests(), 0);
    assert_eq!(fx.state().failed_versions, [v(NEW)]);
}

#[test]
fn a_waiting_install_is_dropped_when_its_version_failed_in_another_process() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.open_one_session();
    let (service, events) = fx.start(settings(), auto_all_day());
    assert!(matches!(events.next(), UpdateStatus::Idle { .. }));
    assert_eq!(service.check_now(), CommandOutcome::Accepted);
    events.until(|status| matches!(status, UpdateStatus::Deferred { .. }));
    fx.store().record_failed_version(&v(NEW)).expect("record");

    fx.close_sessions();
    service.sessions_changed();

    assert_eq!(decision_of(&events.next()), InstallDecision::NotifyOnly);
    assert_eq!(
        service.install_on_next_start(),
        CommandOutcome::Refused(Refusal::NotAutomatic)
    );
    service.shutdown();
    assert_eq!(fx.release.asset_requests(), 0);
    assert!(!fx.state().deferred_install);
}

#[test]
fn a_skipped_version_stays_hidden_until_a_newer_one_appears() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(UpdateMode::Notify);
    assert_eq!(service.skip_version(&v(NEW)), CommandOutcome::Accepted);
    assert!(matches!(events.next(), UpdateStatus::Idle { .. }));

    service.settings_changed(background(Duration::from_millis(100)), UpdateMode::Notify);
    eventually("background checks", || fx.release.checks() >= 3);
    assert!(
        events
            .quiet(QUIET)
            .iter()
            .all(|event| matches!(event, UpdateEvent::StateChanged(UpdateStatus::Idle { .. }))),
        "the skipped version is not announced"
    );

    fx.release.publish(NEWER);
    let statuses = events.until(is_available);
    let UpdateStatus::Available { info, .. } = statuses.last().unwrap() else {
        unreachable!()
    };
    assert_eq!(info.version, v(NEWER));
    service.shutdown();
    assert_eq!(
        fx.state().skipped_version,
        None,
        "a newer version clears the skip"
    );
}

#[test]
fn remind_later_hides_the_version_until_the_reminder_passes() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    let (service, events) = fx.offered(UpdateMode::Notify);
    assert_eq!(
        service.remind_later(Duration::from_secs(3600)),
        CommandOutcome::Accepted
    );
    assert!(matches!(events.next(), UpdateStatus::Idle { .. }));

    // A manual check still shows it, but even auto mode does not install a postponed version.
    service.settings_changed(settings(), auto_all_day());
    service.check_now();
    let statuses = events.until(is_available);
    assert_eq!(
        decision_of(statuses.last().unwrap()),
        InstallDecision::NotifyOnly
    );
    assert_eq!(fx.release.asset_requests(), 0);

    // Background checks keep it hidden until the reminder is due.
    service.remind_later(Duration::from_secs(3600));
    events.until(|status| matches!(status, UpdateStatus::Idle { .. }));
    service.settings_changed(background(Duration::from_millis(100)), UpdateMode::Notify);
    eventually("background checks", || fx.release.checks() >= 4);
    assert!(
        !events.quiet(QUIET).iter().any(|event| matches!(
            event,
            UpdateEvent::StateChanged(UpdateStatus::Available { .. })
        )),
        "hidden while the reminder runs"
    );

    fx.clock.advance(Duration::from_secs(2 * 3600));
    events.until(is_available);
    service.shutdown();
    assert_eq!(fx.state().remind, None);
}

#[test]
fn the_msi_result_of_the_previous_run_is_reported_once_at_start() {
    let fx = Fixture::new(Kind::Msi);
    fs::create_dir_all(&fx.downloads).unwrap();
    let record_path = MsiInstallRecord::path_in(&fx.downloads);
    let record = |to: &str| {
        MsiInstallRecord::starting(
            v("0.9.0"),
            v(to),
            fx.downloads
                .join(format!("transitus-{to}-windows-x86_64.msi.log")),
            MsiScope::PerUser,
            fx.platform.exe.clone(),
        )
    };

    // Started by hand while msiexec may still run: left for a later start.
    record(NEW).save(&record_path).unwrap();
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    events.next();
    assert!(events.quiet(QUIET).is_empty());
    assert!(record_path.exists());
    service.shutdown();

    // The install of the running version succeeded.
    record(RUNNING).save(&record_path).unwrap();
    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    events.next();
    assert_eq!(
        events.next_event(),
        UpdateEvent::MsiInstallResult(MsiInstallResult::Succeeded {
            version: v(RUNNING)
        })
    );
    assert!(!record_path.exists(), "reported once");
    service.shutdown();

    let (service, events) = fx.start(settings(), UpdateMode::Notify);
    events.next();
    assert!(events.quiet(QUIET).is_empty());
    service.shutdown();
}

#[test]
fn shutdown_returns_promptly_and_refuses_later_commands() {
    let fx = Fixture::new(Kind::Portable);
    fx.release.publish(NEW);
    fx.release.set(|state| state.hold_assets = true);
    let (service, _events) = fx.offered(UpdateMode::Notify);
    service.install();
    fx.release.wait_for_asset_requests(1);

    let control = Arc::clone(&fx.release.control);
    let releaser = thread::spawn(move || {
        pause(Duration::from_millis(300));
        control.lock().hold_assets = false;
        control.changed.notify_all();
    });
    let started = Instant::now();
    service.shutdown();
    assert!(
        started.elapsed() < SHUTDOWN_WAIT,
        "the cancelled transfer ends at its next read"
    );
    releaser.join().unwrap();

    let gone = CommandOutcome::Refused(Refusal::ShutDown);
    assert_eq!(service.check_now(), gone);
    assert_eq!(service.sessions_changed(), gone);
    assert_eq!(
        service.settings_changed(settings(), UpdateMode::Notify),
        gone
    );
    assert_eq!(fx.exe(), b"old gui", "the cancelled update was not applied");
}

#[test]
fn each_kind_of_live_session_counts_and_an_idle_tab_does_not() {
    let protocols = [
        SessionProtocol::Ssh,
        SessionProtocol::Telnet,
        SessionProtocol::Serial,
        SessionProtocol::LocalShell,
        SessionProtocol::Rdp,
        SessionProtocol::Vnc,
    ];
    let snapshot = ActivitySnapshot::new();
    for protocol in protocols {
        for link in [LinkState::Connecting, LinkState::Connected] {
            let change = snapshot.refresh([Activity::Session { protocol, link }]);
            assert_eq!(change.after, 1, "{protocol:?} {link:?}");
            assert!(snapshot.any_session_active());
        }
        snapshot.refresh([Activity::Session {
            protocol,
            link: LinkState::Disconnected,
        }]);
        assert!(!snapshot.any_session_active(), "{protocol:?} disconnected");
    }
    for active in [Activity::RunningScript, Activity::TransferInProgress] {
        snapshot.refresh([active]);
        assert_eq!(snapshot.active_sessions(), 1, "{active:?}");
    }
    snapshot.refresh([Activity::IdleTab]);
    assert!(!snapshot.any_session_active(), "an idle tab");

    let change = snapshot.refresh([
        ssh(LinkState::Connected),
        Activity::Session {
            protocol: SessionProtocol::Rdp,
            link: LinkState::Connecting,
        },
        Activity::TransferInProgress,
        Activity::IdleTab,
        ssh(LinkState::Disconnected),
    ]);
    assert_eq!(
        change,
        ActivityChange {
            before: 0,
            after: 3
        }
    );
    assert!(!change.became_idle());
    let clone = snapshot.clone();
    let change = clone.refresh([Activity::IdleTab]);
    assert!(change.became_idle());
    assert_eq!(snapshot.active_sessions(), 0, "clones share the count");
}

/// Starts `running`, returns the version change it reports, and stops.
fn version_change(
    fx: &Fixture,
    running: &str,
    settings: UpdateSettings,
) -> Option<(Option<Version>, Version)> {
    let (service, events) = fx.start_as(running, settings, UpdateMode::Notify);
    // Queued behind the start of the worker, and unlike `shutdown` it drops no event.
    service.shared.send(Job::Shutdown);
    let stopped = service.shared.stopped.lock().expect("worker signal").take();
    assert_ne!(
        stopped.expect("the worker").recv_timeout(WAIT),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    // Events arrive on their own thread, which disconnects only after delivering all of them.
    service.shutdown();
    let mut changes = Vec::new();
    loop {
        match events.0.recv_timeout(WAIT) {
            Ok(UpdateEvent::VersionChanged { from, to }) => changes.push((from, to)),
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("the update events never ended"),
        }
    }
    assert!(changes.len() <= 1, "{changes:?}");
    changes.into_iter().next()
}

fn wrote_state(fx: &Fixture, written_by: Option<&str>) {
    fx.store()
        .save(&UpdateState {
            written_by: written_by.map(v),
            ..UpdateState::default()
        })
        .expect("save state");
}

fn installed(fx: &Fixture) -> Option<Version> {
    VersionHistory::open(&fx.downloads).expect("history").load()
}

fn updated(from: &str, to: &str) -> Option<(Option<Version>, Version)> {
    Some((Some(v(from)), v(to)))
}

#[test]
fn an_update_from_the_state_of_1_7_0_is_reported_once_per_install_type() {
    let exe = exe_name();
    for expected in [
        "msi per user",
        "msi per machine",
        "zip",
        "tarball",
        "appimage",
        "deb",
        "flatpak",
        "unknown",
    ] {
        let mut fx = Fixture::new(Kind::Portable);
        let app = fx._temp.path().join("install");
        let mount = fx._temp.path().join("mount");
        fs::create_dir_all(&app).expect("dirs");
        fs::create_dir_all(&mount).expect("dirs");
        // Installer detection compares real files.
        fs::write(app.join(&exe), b"exe").expect("executable");
        let mut platform = FakePlatform {
            exe: app.join(&exe),
            ..FakePlatform::default()
        };
        let mut os = "linux";
        match expected {
            "msi per user" | "msi per machine" => {
                os = "windows";
                platform.msi = vec![MsiRegistration {
                    scope: if expected == "msi per user" {
                        MsiScope::PerUser
                    } else {
                        MsiScope::PerMachine
                    },
                    install_location: Some(app.clone()),
                }];
            }
            "zip" | "tarball" => {
                if expected == "zip" {
                    os = "windows";
                }
                fs::create_dir_all(app.join("data")).expect("dirs");
                fs::write(app.join("portable"), b"").expect("marker");
            }
            "appimage" => {
                let image = app.join("Transitus.AppImage");
                fs::write(&image, b"image").expect("image");
                platform.exe = mount.join(&exe);
                platform.env = vec![
                    ("APPIMAGE", image.into_os_string()),
                    ("APPDIR", mount.into_os_string()),
                ];
            }
            "deb" => {
                platform.exe = PathBuf::from(crate::install::DEB_EXECUTABLE);
                platform.deb_installed = true;
            }
            "flatpak" => platform.env = vec![("FLATPAK_ID", "tech.wobig.Transitus".into())],
            _ => os = "windows",
        }
        fx.platform = Arc::new(platform);
        fx.os = Some(os);
        wrote_state(&fx, Some("1.7.0"));

        let (service, events) = fx.start_as("1.8.0", settings(), UpdateMode::Notify);
        let kind = service.install_kind().clone();
        let matches = match expected {
            "msi per user" => matches!(
                kind,
                InstallKind::Msi {
                    scope: MsiScope::PerUser
                }
            ),
            "msi per machine" => matches!(
                kind,
                InstallKind::Msi {
                    scope: MsiScope::PerMachine
                }
            ),
            "zip" => kind == InstallKind::PortableZip,
            "tarball" => kind == InstallKind::PortableTarball,
            "appimage" => matches!(kind, InstallKind::AppImage { .. }),
            "deb" => kind == InstallKind::Deb,
            "flatpak" => kind == InstallKind::Flatpak,
            _ => kind == InstallKind::Unknown,
        };
        assert!(matches, "{expected}: detected {kind:?}");
        events.next();
        assert_eq!(
            events.next_event(),
            UpdateEvent::VersionChanged {
                from: Some(v("1.7.0")),
                to: v("1.8.0"),
            },
            "{expected}"
        );
        service.shutdown();
        assert_eq!(version_change(&fx, "1.8.0", settings()), None, "{expected}");
    }
}

#[test]
fn an_msi_record_names_the_previous_version() {
    let fx = Fixture::new(Kind::Msi);
    wrote_state(&fx, Some(RUNNING));
    MsiInstallRecord::starting(
        v("0.9.0"),
        v(RUNNING),
        fx.downloads.join("transitus.msi.log"),
        MsiScope::PerUser,
        fx.platform.exe.clone(),
    )
    .save(&MsiInstallRecord::path_in(&fx.downloads))
    .expect("record");
    assert_eq!(
        version_change(&fx, RUNNING, settings()),
        updated("0.9.0", RUNNING)
    );
    assert_eq!(version_change(&fx, RUNNING, settings()), None);
}

#[test]
fn updates_turned_off_still_report_the_change() {
    let fx = Fixture::new(Kind::Portable);
    wrote_state(&fx, Some("0.9.0"));
    assert_eq!(
        version_change(&fx, RUNNING, disabled()),
        updated("0.9.0", RUNNING)
    );
    assert_eq!(version_change(&fx, RUNNING, disabled()), None);
}

#[test]
fn a_first_install_reports_nothing() {
    let fx = Fixture::new(Kind::Portable);
    assert_eq!(version_change(&fx, RUNNING, settings()), None);
    assert_eq!(installed(&fx), Some(v(RUNNING)));
}

#[test]
fn a_normal_start_reports_nothing() {
    let fx = Fixture::new(Kind::Portable);
    for _ in 0..3 {
        assert_eq!(version_change(&fx, RUNNING, settings()), None);
    }
}

#[test]
fn a_downgrade_reports_nothing_and_the_next_upgrade_names_the_older_version() {
    let fx = Fixture::new(Kind::Portable);
    assert_eq!(version_change(&fx, "1.2.0", settings()), None);
    assert_eq!(version_change(&fx, "1.1.0", settings()), None);
    assert_eq!(
        version_change(&fx, "1.3.0", settings()),
        updated("1.1.0", "1.3.0")
    );
}

#[test]
fn an_older_copy_rewriting_the_state_does_not_repeat_the_notice() {
    let fx = Fixture::new(Kind::Portable);
    wrote_state(&fx, Some("1.7.0"));
    assert_eq!(
        version_change(&fx, "1.8.0", settings()),
        updated("1.7.0", "1.8.0")
    );
    wrote_state(&fx, Some("1.7.0"));
    assert_eq!(version_change(&fx, "1.8.0", settings()), None);
}

#[test]
fn a_state_without_a_version_reports_only_the_new_one() {
    let fx = Fixture::new(Kind::Portable);
    wrote_state(&fx, None);
    assert_eq!(
        version_change(&fx, RUNNING, settings()),
        Some((None, v(RUNNING)))
    );
    assert_eq!(version_change(&fx, RUNNING, settings()), None);
}

#[test]
fn a_development_build_neither_reports_nor_records() {
    let fx = Fixture::new(Kind::Portable);
    wrote_state(&fx, Some("0.9.0"));
    assert_eq!(version_change(&fx, "0.0.0-dev", settings()), None);
    assert_eq!(installed(&fx), None);
}

#[test]
fn a_record_that_cannot_be_saved_reports_nothing() {
    let fx = Fixture::new(Kind::Portable);
    wrote_state(&fx, Some("0.9.0"));
    fs::create_dir_all(fx.downloads.join(crate::installed::INSTALLED_FILE)).expect("in the way");
    assert_eq!(version_change(&fx, RUNNING, settings()), None);
}
