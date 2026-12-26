//! The headless side of an e2e hooks build (feature `e2e-update-hooks`), for the
//! end-to-end update test between two real builds. Never in a release package; see
//! `transitus_update::e2e` for the hooks and the guards that keep them out.
//!
//! - `transitus --e2e-update {check|install|status}` drives the real [`UpdateService`] without a
//!   window: no sessions, update mode notify (so every install is a user install,
//!   `ApplyTrigger::User`), no background checks. It prints exactly one JSON line ([`Report`])
//!   and exits 0 when the action reached its expected end: `check` finished (`up_to_date` or
//!   `available`), `install` applied an update (`restart_required`, `installer_launched` or
//!   `manual_install`), `status` always. Anything else exits 1; a bad command line exits 2.
//!   It runs before the start is counted for a pending update, so it never counts as a
//!   start of the new version.
//! - `--e2e-crash-on-start` anywhere on the command line makes a start exit with
//!   [`CRASH_EXIT`] right after the relaunch helper counted it, before anything could mark it healthy.
//! - Every start logs a warning carrying the hook marker, and the main window title says
//!   [`TITLE_MARK`].

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use semver::Version;
use serde::Serialize;
use transitus_core::paths::AppPaths;
use transitus_core::settings::UpdateMode;
use transitus_update::e2e::HooksBuild;
use transitus_update::health::UpdateHealth;
use transitus_update::install::MsiInstallResult;
use transitus_update::{
    ActivitySnapshot, CheckReport, CommandOutcome, InstallerHandoff, ReleaseSource, TrustedKeys,
    UpdateEvent, UpdateService, UpdateServiceConfig, UpdateStatus, relaunch,
};

use super::check_cli::{ResolvedSettings, args_after};
use super::control::UpdateControl;
use super::download_dir;

/// The flag that selects the headless run; it must be the first argument.
pub const FLAG: &str = "--e2e-update";
/// Makes a start fail (anywhere on the command line, so a relaunch keeps it).
pub const CRASH_FLAG: &str = "--e2e-crash-on-start";
/// The exit code of a crashed start: not 0, which restart supervision reads as the user closing
/// the app.
pub const CRASH_EXIT: u8 = 3;
/// Shown in the main window title of a hooks build.
pub const TITLE_MARK: &str = "TEST BUILD";
const USAGE: &str = "usage: transitus --e2e-update {check|install|status}";
const EXIT_OK: u8 = 0;
const EXIT_UNEXPECTED: u8 = 1;
const EXIT_USAGE: u8 = 2;

/// Logs the hooks-build warning; call it at every start.
pub fn announce() {
    HooksBuild::announce();
}

/// Runs the headless action when the command line asks for it; `None` starts the GUI as usual.
pub fn requested(paths: &AppPaths) -> Option<ExitCode> {
    let args = args_after(std::env::args_os(), FLAG)?;
    let code = match HeadlessRun::parse(&args) {
        Ok(run) => run.execute(paths),
        Err(message) => {
            eprintln!("transitus: {message}\n{USAGE}");
            EXIT_USAGE
        }
    };
    Some(ExitCode::from(code))
}

/// `true` when this start should fail on purpose.
pub fn crash_on_start_requested() -> bool {
    std::env::args_os().skip(1).any(|arg| arg == CRASH_FLAG)
}

/// The main window title of a hooks build.
pub fn window_title(title: &str) -> String {
    format!("{title} - {TITLE_MARK}")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Check,
    Install,
    Status,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Install => "install",
            Self::Status => "status",
        }
    }

    /// Whether the run ended where this action is meant to end.
    fn succeeded(self, end: &Result<UpdateStatus, Stop>) -> bool {
        matches!(
            (self, end),
            (Self::Status, _)
                | (
                    Self::Check,
                    Ok(UpdateStatus::UpToDate | UpdateStatus::Available { .. })
                )
                | (
                    Self::Install,
                    Ok(UpdateStatus::RestartRequired { .. }
                        | UpdateStatus::InstallerLaunched { .. }
                        | UpdateStatus::ManualInstall { .. })
                )
        )
    }
}

/// How long each phase may take.
#[derive(Clone, Copy, Debug)]
struct Timeouts {
    check: Duration,
    install: Duration,
    /// How long `status` collects the start-up reports (the MSI result of the previous run).
    settle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            check: Duration::from_secs(120),
            install: Duration::from_secs(20 * 60),
            settle: Duration::from_secs(2),
        }
    }
}

/// Why a run stopped before an end status.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Stop {
    /// The service did not take a command.
    Refused(CommandOutcome),
    TimedOut,
}

/// A parsed `--e2e-update` command line.
#[derive(Debug, PartialEq, Eq)]
struct HeadlessRun {
    action: Action,
}

impl HeadlessRun {
    fn parse(args: &[OsString]) -> Result<Self, String> {
        let [action] = args else {
            return Err("expected exactly one action".to_owned());
        };
        let action = match action.to_str() {
            Some("check") => Action::Check,
            Some("install") => Action::Install,
            Some("status") => Action::Status,
            _ => return Err(format!("unknown action `{}`", action.to_string_lossy())),
        };
        Ok(Self { action })
    }

    fn execute(&self, paths: &AppPaths) -> u8 {
        let mut report = Report::new(self.action, paths);
        // A misconfigured run says why instead of failing a check against nothing.
        if let Err(err) = ReleaseSource::from_e2e_env().and_then(|_| TrustedKeys::from_e2e_env()) {
            return report.finish_early("config_error", err.to_string());
        }
        let settings = match ResolvedSettings::load(paths) {
            Ok(settings) => settings,
            Err(err) => return report.finish_early("settings_error", err),
        };
        let mut update_settings = settings.update_settings();
        update_settings.background_checks = false;
        let config = UpdateServiceConfig::new(
            update_settings,
            UpdateMode::Notify,
            transitus_core::build_info::release_version(),
            download_dir(paths),
        );
        let (events, receiver) = mpsc::channel();
        let service = UpdateService::start(config, ActivitySnapshot::new(), move |event| {
            let _ = events.send(event);
        });

        let mut driver = Driver::new(&service, receiver, Timeouts::default());
        let end = driver.run(self.action);
        // An MSI install: start the relaunch helper and keep the package open until the
        // process ends, as the GUI does.
        let handoff = service.take_installer_handoff();
        if let Some(InstallerHandoff { record, .. }) = &handoff {
            report.relaunch_helper = Some(
                relaunch::after_installer(record, &download_dir(paths))
                    .map(|helper| helper.display().to_string())
                    .unwrap_or_else(|err| format!("failed: {err}")),
            );
        }
        service.shutdown();

        report.fill(&driver, &end, &service.status());
        report.add_pending_update(paths);
        report.print();
        drop(handoff);
        if self.action.succeeded(&end) {
            EXIT_OK
        } else {
            EXIT_UNEXPECTED
        }
    }
}

/// Sends commands and follows the service's events.
struct Driver<'a> {
    control: &'a dyn UpdateControl,
    events: Receiver<UpdateEvent>,
    timeouts: Timeouts,
    /// The newest version any status named.
    latest: Option<Version>,
    msi_result: Option<MsiInstallResult>,
}

impl<'a> Driver<'a> {
    fn new(
        control: &'a dyn UpdateControl,
        events: Receiver<UpdateEvent>,
        timeouts: Timeouts,
    ) -> Self {
        Self {
            control,
            events,
            timeouts,
            latest: None,
            msi_result: None,
        }
    }

    fn run(&mut self, action: Action) -> Result<UpdateStatus, Stop> {
        match action {
            Action::Check => self.check(),
            Action::Install => self.install(),
            Action::Status => Ok(self.status()),
        }
    }

    /// A manual check: waits for it to start, then for what it ended in.
    fn check(&mut self) -> Result<UpdateStatus, Stop> {
        accepted(self.control.check_now())?;
        self.wait(self.timeouts.check, |status| {
            matches!(status, UpdateStatus::Checking)
        })?;
        self.wait(self.timeouts.check, |status| {
            !matches!(status, UpdateStatus::Checking)
        })
    }

    /// A check, then a user install of what it found.
    fn install(&mut self) -> Result<UpdateStatus, Stop> {
        let checked = self.check()?;
        if !matches!(checked, UpdateStatus::Available { .. }) {
            return Ok(checked);
        }
        match self.control.install() {
            CommandOutcome::NeedsConfirmation { .. } => accepted(self.control.confirm_install())?,
            outcome => accepted(outcome)?,
        }
        self.wait(self.timeouts.install, |status| {
            matches!(
                status,
                UpdateStatus::RestartRequired { .. }
                    | UpdateStatus::InstallerLaunched { .. }
                    | UpdateStatus::ManualInstall { .. }
                    | UpdateStatus::Deferred { .. }
                    | UpdateStatus::Failed { .. }
                    | UpdateStatus::Disabled
            )
        })
    }

    /// The current status after the start-up reports had a moment to arrive.
    fn status(&mut self) -> UpdateStatus {
        let deadline = Instant::now() + self.timeouts.settle;
        while let Ok(event) = self
            .events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            self.record(event);
        }
        self.control.status()
    }

    /// Takes events until one satisfies `done`.
    fn wait(
        &mut self,
        timeout: Duration,
        done: impl Fn(&UpdateStatus) -> bool,
    ) -> Result<UpdateStatus, Stop> {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let event = self.events.recv_timeout(left).map_err(|_| Stop::TimedOut)?;
            if let Some(status) = self.record(event)
                && done(&status)
            {
                return Ok(status);
            }
        }
    }

    fn record(&mut self, event: UpdateEvent) -> Option<UpdateStatus> {
        match event {
            UpdateEvent::StateChanged(status) => {
                if let Some(version) = named_version(&status) {
                    self.latest = Some(version.clone());
                }
                Some(status)
            }
            UpdateEvent::MsiInstallResult(result) => {
                self.msi_result = Some(result);
                None
            }
            // `msi_result` is all the report says about an earlier update.
            UpdateEvent::VersionChanged { .. } => None,
        }
    }
}

fn accepted(outcome: CommandOutcome) -> Result<(), Stop> {
    match outcome {
        CommandOutcome::Accepted => Ok(()),
        other => Err(Stop::Refused(other)),
    }
}

/// The version a status is about, if any.
fn named_version(status: &UpdateStatus) -> Option<&Version> {
    match status {
        UpdateStatus::Available { info, .. } => Some(&info.version),
        UpdateStatus::RestartRequired { version }
        | UpdateStatus::InstallerLaunched { version }
        | UpdateStatus::ManualInstall { version, .. }
        | UpdateStatus::Deferred { version, .. } => Some(version),
        _ => None,
    }
}

fn status_word(status: &UpdateStatus) -> &'static str {
    match status {
        UpdateStatus::Disabled => "disabled",
        UpdateStatus::Idle { .. } => "idle",
        UpdateStatus::Checking => "checking",
        UpdateStatus::UpToDate => "up_to_date",
        UpdateStatus::Available { .. } => "available",
        UpdateStatus::Downloading { .. } => "downloading",
        UpdateStatus::Ready => "ready",
        UpdateStatus::Applying => "applying",
        UpdateStatus::RestartRequired { .. } => "restart_required",
        UpdateStatus::InstallerLaunched { .. } => "installer_launched",
        UpdateStatus::ManualInstall { .. } => "manual_install",
        UpdateStatus::Deferred { .. } => "deferred",
        UpdateStatus::Failed { .. } => "failed",
    }
}

/// The one JSON line a headless run prints.
#[derive(Debug, Serialize)]
struct Report {
    /// The hook marker: proves the output came from a hooks build.
    build: &'static str,
    action: &'static str,
    /// The end status word, or `refused`, `timeout`, `config_error`, `settings_error`.
    outcome: String,
    running_version: String,
    latest_version: Option<String>,
    install_kind: Option<&'static str>,
    error: Option<String>,
    retryable: Option<bool>,
    /// The relaunch helper started after an MSI handoff (its path, or why it failed).
    relaunch_helper: Option<String>,
    msi_result: Option<MsiResultJson>,
    pending_update: Option<PendingJson>,
    paths: PathsJson,
}

#[derive(Debug, Serialize)]
struct PathsJson {
    executable: Option<PathBuf>,
    data_dir: PathBuf,
    download_dir: PathBuf,
    /// The verified package of a `manual_install` (deb).
    package: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct MsiResultJson {
    result: &'static str,
    version: String,
    status: Option<String>,
    log: Option<PathBuf>,
}

/// A portable or AppImage update that has not started healthily yet.
#[derive(Debug, Serialize)]
struct PendingJson {
    from: String,
    to: String,
    attempts: u32,
    rollback: PathBuf,
}

impl Report {
    fn new(action: Action, paths: &AppPaths) -> Self {
        Self {
            build: HooksBuild::marker(),
            action: action.as_str(),
            outcome: String::new(),
            running_version: transitus_core::build_info::release_version().to_string(),
            latest_version: None,
            install_kind: None,
            error: None,
            retryable: None,
            relaunch_helper: None,
            msi_result: None,
            pending_update: None,
            paths: PathsJson {
                executable: std::env::current_exe().ok(),
                data_dir: paths.data_dir().to_path_buf(),
                download_dir: download_dir(paths),
                package: None,
            },
        }
    }

    /// Prints a run that stopped before the service started.
    fn finish_early(mut self, outcome: &str, error: String) -> u8 {
        self.outcome = outcome.to_owned();
        self.error = Some(error);
        self.print();
        EXIT_UNEXPECTED
    }

    fn fill(&mut self, driver: &Driver<'_>, end: &Result<UpdateStatus, Stop>, now: &UpdateStatus) {
        self.install_kind = Some(CheckReport::kind_word(&driver.control.install_kind()));
        self.latest_version = driver.latest.as_ref().map(Version::to_string);
        match end {
            Ok(status) => {
                self.outcome = status_word(status).to_owned();
                if let UpdateStatus::Failed { error, retryable } = status {
                    self.error = Some(error.to_string());
                    self.retryable = Some(*retryable);
                }
                if let UpdateStatus::ManualInstall { package, .. } = status {
                    self.paths.package = Some(package.clone());
                }
            }
            Err(Stop::Refused(outcome)) => {
                self.outcome = "refused".to_owned();
                self.error = Some(format!("{outcome:?} (status {})", status_word(now)));
            }
            Err(Stop::TimedOut) => {
                self.outcome = "timeout".to_owned();
                self.error = Some(format!("no end status (last {})", status_word(now)));
            }
        }
        self.msi_result = driver.msi_result.as_ref().map(|result| match result {
            MsiInstallResult::Succeeded { version } => MsiResultJson {
                result: "succeeded",
                version: version.to_string(),
                status: None,
                log: None,
            },
            MsiInstallResult::Failed {
                version,
                status,
                log,
            } => MsiResultJson {
                result: "failed",
                version: version.to_string(),
                status: Some(format!("{status:?}")),
                log: Some(log.clone()),
            },
        });
    }

    fn add_pending_update(&mut self, paths: &AppPaths) {
        let pending =
            UpdateHealth::detect(paths).and_then(|health| health.pending().ok().flatten());
        self.pending_update = pending.map(|pending| PendingJson {
            from: pending.from.to_string(),
            to: pending.to.to_string(),
            attempts: pending.attempts,
            rollback: pending.rollback,
        });
    }

    fn print(&self) {
        println!(
            "{}",
            serde_json::to_string(self).unwrap_or_else(|error| {
                serde_json::json!({ "error": error.to_string() }).to_string()
            })
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::Sender;

    use transitus_update::{
        InstallDecision, InstallKind, LastCheck, UpdateFailure, UpdateInfo, UpdateSettings,
    };

    use super::*;

    fn line(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    /// Answers commands from a script and reports the statuses the test queues as events.
    struct ScriptedService {
        check: CommandOutcome,
        install: CommandOutcome,
        status: Mutex<UpdateStatus>,
    }

    impl UpdateControl for ScriptedService {
        fn status(&self) -> UpdateStatus {
            self.status.lock().expect("status").clone()
        }
        fn install_kind(&self) -> InstallKind {
            InstallKind::PortableZip
        }
        fn running_version(&self) -> Version {
            Version::new(0, 90, 0)
        }
        fn last_check(&self) -> Option<LastCheck> {
            None
        }
        fn check_now(&self) -> CommandOutcome {
            self.check.clone()
        }
        fn install(&self) -> CommandOutcome {
            self.install.clone()
        }
        fn confirm_install(&self) -> CommandOutcome {
            CommandOutcome::Accepted
        }
        fn install_on_next_start(&self) -> CommandOutcome {
            CommandOutcome::Accepted
        }
        fn cancel(&self) -> CommandOutcome {
            CommandOutcome::Accepted
        }
        fn remind_later(&self, _: Duration) -> CommandOutcome {
            CommandOutcome::Accepted
        }
        fn skip_version(&self, _: &Version) -> CommandOutcome {
            CommandOutcome::Accepted
        }
        fn sessions_changed(&self) -> CommandOutcome {
            CommandOutcome::Accepted
        }
        fn settings_changed(&self, _: UpdateSettings, _: UpdateMode) -> CommandOutcome {
            CommandOutcome::Accepted
        }
        fn take_installer_handoff(&self) -> Option<InstallerHandoff> {
            None
        }
        fn shutdown(&self) {}
    }

    fn service(check: CommandOutcome, install: CommandOutcome) -> ScriptedService {
        ScriptedService {
            check,
            install,
            status: Mutex::new(UpdateStatus::Idle { last_check: None }),
        }
    }

    fn available(version: &str) -> UpdateStatus {
        UpdateStatus::Available {
            info: Box::new(UpdateInfo {
                version: Version::parse(version).expect("version"),
                running: Version::new(0, 90, 0),
                download_size: Some(10),
                release_notes: None,
                release_notes_markdown: None,
                release_page: None,
                remembered: false,
            }),
            decision: InstallDecision::NotifyOnly,
        }
    }

    fn queue(statuses: impl IntoIterator<Item = UpdateStatus>) -> Receiver<UpdateEvent> {
        let (tx, rx): (Sender<UpdateEvent>, _) = mpsc::channel();
        tx.send(UpdateEvent::StateChanged(UpdateStatus::Idle {
            last_check: None,
        }))
        .expect("send");
        for status in statuses {
            tx.send(UpdateEvent::StateChanged(status)).expect("send");
        }
        rx
    }

    fn fast() -> Timeouts {
        Timeouts {
            check: Duration::from_millis(200),
            install: Duration::from_millis(200),
            settle: Duration::from_millis(50),
        }
    }

    #[test]
    fn exactly_one_known_action_is_accepted() {
        assert_eq!(
            HeadlessRun::parse(&line(&["install"])),
            Ok(HeadlessRun {
                action: Action::Install
            })
        );
        assert!(HeadlessRun::parse(&line(&[])).is_err());
        assert!(HeadlessRun::parse(&line(&["check", "status"])).is_err());
        assert!(HeadlessRun::parse(&line(&["rollback"])).is_err());
        assert_eq!(
            args_after(line(&["transitus", FLAG, "status"]), FLAG),
            Some(line(&["status"]))
        );
    }

    #[test]
    fn a_check_ends_with_what_the_check_found() {
        let control = service(CommandOutcome::Accepted, CommandOutcome::Accepted);
        let events = queue([UpdateStatus::Checking, available("0.91.0")]);
        let mut driver = Driver::new(&control, events, fast());

        let end = driver.run(Action::Check);

        assert_eq!(end, Ok(available("0.91.0")));
        assert!(Action::Check.succeeded(&end));
        assert_eq!(driver.latest, Some(Version::new(0, 91, 0)));
    }

    #[test]
    fn an_install_checks_then_installs_until_the_update_is_applied() {
        let control = service(CommandOutcome::Accepted, CommandOutcome::Accepted);
        let applied = UpdateStatus::RestartRequired {
            version: Version::new(0, 91, 0),
        };
        let events = queue([
            UpdateStatus::Checking,
            available("0.91.0"),
            UpdateStatus::Downloading { done: 5, total: 10 },
            UpdateStatus::Ready,
            UpdateStatus::Applying,
            applied.clone(),
        ]);
        let mut driver = Driver::new(&control, events, fast());

        let end = driver.run(Action::Install);

        assert_eq!(end, Ok(applied));
        assert!(Action::Install.succeeded(&end));
    }

    #[test]
    fn a_failed_install_or_nothing_to_install_is_not_a_success() {
        let control = service(CommandOutcome::Accepted, CommandOutcome::Accepted);
        let failed = UpdateStatus::Failed {
            error: UpdateFailure::Install(transitus_update::InstallError::Cancelled),
            retryable: true,
        };
        let events = queue([UpdateStatus::Checking, available("0.91.0"), failed.clone()]);
        let end = Driver::new(&control, events, fast()).run(Action::Install);
        assert_eq!(end, Ok(failed));
        assert!(!Action::Install.succeeded(&end));

        let events = queue([UpdateStatus::Checking, UpdateStatus::UpToDate]);
        let end = Driver::new(&control, events, fast()).run(Action::Install);
        assert_eq!(end, Ok(UpdateStatus::UpToDate));
        assert!(!Action::Install.succeeded(&end));
        assert!(Action::Check.succeeded(&end));
    }

    #[test]
    fn a_refused_command_and_a_silent_service_stop_the_run() {
        let refused = service(
            CommandOutcome::Refused(transitus_update::Refusal::Disabled),
            CommandOutcome::Accepted,
        );
        let end = Driver::new(&refused, queue([]), fast()).run(Action::Check);
        assert_eq!(
            end,
            Err(Stop::Refused(CommandOutcome::Refused(
                transitus_update::Refusal::Disabled
            )))
        );
        assert!(!Action::Check.succeeded(&end));

        let silent = service(CommandOutcome::Accepted, CommandOutcome::Accepted);
        let end = Driver::new(&silent, queue([UpdateStatus::Checking]), fast()).run(Action::Check);
        assert_eq!(end, Err(Stop::TimedOut));
    }

    #[test]
    fn the_report_is_one_json_line_with_the_marker() {
        let exe_dir = crate::test_support::PortableDir::new();
        let paths = exe_dir.paths();
        let control = service(CommandOutcome::Accepted, CommandOutcome::Accepted);
        let mut driver = Driver::new(&control, queue([]), fast());
        let end = driver.run(Action::Status);

        let mut report = Report::new(Action::Status, &paths);
        report.fill(&driver, &end, &control.status());
        let line = serde_json::to_string(&report).expect("json");

        assert!(!line.contains('\n'));
        let json: serde_json::Value = serde_json::from_str(&line).expect("valid");
        assert_eq!(json["build"], transitus_update::e2e::MARKER);
        assert_eq!(json["action"], "status");
        assert_eq!(json["outcome"], "idle");
        assert_eq!(json["install_kind"], "portable");
        assert!(json["paths"]["download_dir"].is_string());
    }
}
