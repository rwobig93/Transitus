use std::sync::Arc;

use super::fakes::{
    ChildScript, CopyPlatform, FROM, FakeSpawner, PortableInstall, Route, TO, relauncher,
    unelevated, v,
};
use super::*;
use crate::install::MsiInstallRecord;
use crate::rollback_prompt::{Answer, ScriptedPrompt};

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// An absolute path that is never touched (the spawner is a fake).
fn absolute(name: &str) -> PathBuf {
    let root = if cfg!(windows) {
        r"C:\Apps\Transitus"
    } else {
        "/opt/transitus"
    };
    PathBuf::from(root).join(name)
}

// ---- arguments ---------------------------------------------------------------------------------

#[test]
fn relaunch_arguments_drop_the_program_name_and_the_internal_flags() {
    assert_eq!(
        without_internal_flags(os(&["transitus", "--session", "a b"])),
        os(&["--session", "a b"])
    );
    assert_eq!(
        without_internal_flags(os(&["transitus", ROLLBACK_FLAG, "--x"])),
        os(&["--x"])
    );
    assert_eq!(
        without_internal_flags(os(&[
            "transitus",
            INSTALLER_HELPER_FLAG,
            "record.json",
            "C:/app/transitus.exe",
            "--y"
        ])),
        os(&["--y"])
    );
    assert!(without_internal_flags(os(&["transitus"])).is_empty());
}

#[test]
fn the_after_gpu_reset_flag_is_not_carried_into_a_relaunch() {
    assert_eq!(
        without_internal_flags(os(&[
            "transitus",
            "--a",
            "--after-gpu-reset=2",
            "--b",
            "--after-gpu-reset"
        ])),
        os(&["--a", "--b"])
    );
    assert_eq!(
        without_internal_flags(os(&["transitus", "--after-gpu-resetx"])),
        os(&["--after-gpu-resetx"]),
        "only the flag itself"
    );
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn line(args: &[&str]) -> String {
    let args: Vec<Vec<u16>> = args.iter().map(|arg| wide(arg)).collect();
    String::from_utf16(&windows_arguments(&args).expect("line")).expect("utf-16")
}

#[test]
fn windows_arguments_are_quoted_so_they_read_back_unchanged() {
    assert_eq!(line(&["plain", "--flag=1"]), "plain --flag=1");
    assert_eq!(line(&["two words"]), "\"two words\"");
    assert_eq!(line(&[""]), "\"\"");
    assert_eq!(line(&["say \"hi\""]), r#""say \"hi\"""#);
    assert_eq!(line(&[r"C:\dir with space\"]), r#""C:\dir with space\\""#);
    assert_eq!(line(&[r#"a\"b c"#]), r#""a\\\"b c""#);
    assert_eq!(
        line(&[r"C:\no\space"]),
        r"C:\no\space",
        "backslashes alone stay"
    );

    let full = windows_command_line(&wide(r"C:\Apps\transitus.exe"), &[wide("--a b")])
        .expect("command line");
    assert_eq!(
        String::from_utf16(&full).expect("utf-16"),
        r#""C:\Apps\transitus.exe" "--a b""#
    );
    assert!(windows_command_line(&wide("C:\\a\"b.exe"), &[]).is_err());
    assert!(windows_arguments(&[vec![b'a' as u16, 0]]).is_err());
}

// ---- the elevation decision --------------------------------------------------------------------

fn spec() -> LaunchSpec {
    LaunchSpec::new(absolute("transitus")).with_args(os(&["--a"]))
}

#[test]
fn an_unelevated_process_starts_the_program_directly() {
    for policy in [WhenElevated::HandToShell, WhenElevated::DoNotRelaunch] {
        let spawner = Arc::new(FakeSpawner::default());
        let launched = relauncher(&spawner, Some(false), policy)
            .spawn_unelevated(&spec())
            .expect("started");
        assert!(matches!(launched, Launched::Process(_)));
        let calls = spawner.calls();
        assert_eq!(spawner.routes(), [Route::Detached]);
        assert_eq!(calls[0].1, spec());
        assert_eq!(calls[0].1.dir, absolute(""), "starts in its own folder");
    }
}

#[test]
fn an_elevated_windows_process_hands_the_start_to_the_shell_and_never_starts_it_itself() {
    let spawner = Arc::new(FakeSpawner::default());
    let launched = relauncher(&spawner, Some(true), WhenElevated::HandToShell)
        .spawn_unelevated(&spec())
        .expect("handed over");
    assert!(matches!(launched, Launched::ThroughShell));
    assert_eq!(spawner.routes(), [Route::Shell]);

    let no_shell = Arc::new(FakeSpawner {
        shell_error: Some(io::ErrorKind::NotFound),
        ..FakeSpawner::default()
    });
    let refused = relauncher(&no_shell, Some(true), WhenElevated::HandToShell)
        .spawn_unelevated(&spec())
        .expect_err("no shell");
    assert!(
        matches!(refused, RelaunchError::ShellUnavailable(_)),
        "{refused:?}"
    );
    assert_eq!(no_shell.routes(), [Route::Shell], "no elevated fallback");
}

#[test]
fn root_on_unix_and_an_unknown_token_start_nothing() {
    let spawner = Arc::new(FakeSpawner::default());
    assert_eq!(
        relauncher(&spawner, Some(true), WhenElevated::DoNotRelaunch)
            .spawn_unelevated(&spec())
            .expect_err("root"),
        RelaunchError::Elevated
    );
    for policy in [WhenElevated::HandToShell, WhenElevated::DoNotRelaunch] {
        let refused = relauncher(&spawner, None, policy)
            .spawn_unelevated(&spec())
            .expect_err("unknown");
        assert!(matches!(refused, RelaunchError::ElevationUnknown(_)));
    }
    let relative = unelevated(&spawner).spawn_unelevated(&LaunchSpec::new("transitus"));
    assert!(matches!(relative, Err(RelaunchError::Spawn(_))));
    assert!(spawner.calls().is_empty());
}

#[test]
fn the_platform_policy_is_the_shell_handoff_only_on_windows() {
    let expected = if cfg!(windows) {
        WhenElevated::HandToShell
    } else {
        WhenElevated::DoNotRelaunch
    };
    assert_eq!(WhenElevated::for_this_platform(), expected);
}

// ---- supervised restart ------------------------------------------------------------------------

fn crash() -> ChildScript {
    ChildScript::exits(ChildExit::Failure(Some(3)))
}

/// A start of the new version that reaches `main`: counts itself in the marker, then crashes.
fn counting_crash(install: &PortableInstall) -> ChildScript {
    let marker = install.layout().marker_path();
    crash().with_effect(move || PortableInstall::count_start(&marker))
}

fn supervise(install: &PortableInstall, spawner: &Arc<FakeSpawner>) -> SupervisedRestart {
    SupervisedRestart::new(install.health(), v(FROM))
        .with_relauncher(unelevated(spawner))
        .with_args(os(&["--a"]))
        .with_timing(Duration::from_secs(5), Duration::from_millis(1))
}

#[test]
fn a_new_version_that_crashes_at_once_is_retried_then_the_question_rolls_back_and_restarts_the_old_one()
 {
    let install = PortableInstall::new();
    let spawner = Arc::new(FakeSpawner::with_children([
        counting_crash(&install),
        counting_crash(&install),
    ]));
    let prompt = ScriptedPrompt::always(Answer::RollBack);

    let outcome = supervise(&install, &spawner).run(&prompt);
    assert!(
        matches!(outcome, RestartOutcome::RolledBack { relaunched: true }),
        "{outcome:?}"
    );
    assert_eq!(prompt.asked(), 1, "asked without a third manual start");
    assert_eq!(prompt.questions()[0].failed_starts, 2);
    assert_eq!(
        spawner.routes(),
        [Route::Detached; 3],
        "new, new, then the old one"
    );
    assert!(
        spawner
            .calls()
            .iter()
            .all(|(_, spec)| spec.program == install.exe())
    );
    assert_eq!(install.read(&crate::install::executable_name()), b"old gui");
    assert_eq!(install.read("lib.txt"), b"old lib");
    assert_eq!(install.read("data/settings.toml"), b"user data");
    assert_eq!(install.marker(), None);
    assert_eq!(install.failed_versions(), vec![v(TO)]);
    assert_eq!(
        *install.platform.replaced.lock().expect("lock"),
        0,
        "the stopped executable is copied back, not swapped as the running one"
    );
}

#[test]
fn a_binary_that_never_reaches_main_still_leads_to_the_question() {
    let install = PortableInstall::new();
    let spawner = Arc::new(FakeSpawner::with_children([crash(), crash(), crash()]));

    // Keep trying: one more start, then the question again; then no dialog at all.
    let prompt_then_none = ScriptedPrompt::answering([Answer::KeepTrying], Answer::Unavailable);
    let before = install.snapshot();
    let outcome = supervise(&install, &spawner).run(&prompt_then_none);
    assert!(matches!(outcome, RestartOutcome::LeftAsIs), "{outcome:?}");
    assert_eq!(prompt_then_none.asked(), 2);
    assert_eq!(prompt_then_none.questions()[0].failed_starts, 2);
    assert_eq!(prompt_then_none.questions()[1].failed_starts, 3);
    assert_eq!(spawner.routes().len(), 3);
    assert_eq!(
        install.snapshot(),
        before,
        "nothing moved without an answer"
    );
    assert_eq!(
        install.marker().expect("kept").declined_at_attempts,
        Some(0),
        "the starts never reached main, so the count is the supervisor's"
    );
}

#[test]
fn a_healthy_new_version_ends_the_supervision_after_one_start() {
    let install = PortableInstall::new();
    let marker = install.layout().marker_path();
    let spawner =
        Arc::new(FakeSpawner::with_children([ChildScript::runs()
            .with_effect(move || {
                fs::remove_file(&marker).expect("healthy mark")
            })]));
    let prompt = ScriptedPrompt::always(Answer::RollBack);

    let outcome = supervise(&install, &spawner).run(&prompt);
    assert!(
        matches!(outcome, RestartOutcome::Started { supervised: true }),
        "{outcome:?}"
    );
    assert_eq!(spawner.routes(), [Route::Detached]);
    assert_eq!(prompt.asked(), 0);
    assert_eq!(install.read(&crate::install::executable_name()), b"new gui");
}

#[test]
fn a_new_version_closed_normally_or_still_starting_is_left_running() {
    let install = PortableInstall::new();
    let closed = Arc::new(FakeSpawner::with_children([ChildScript::exits(
        ChildExit::Success,
    )]));
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let outcome = supervise(&install, &closed).run(&prompt);
    assert!(matches!(
        outcome,
        RestartOutcome::Started { supervised: true }
    ));
    assert_eq!(closed.routes().len(), 1, "a normal close is not retried");

    let slow = Arc::new(FakeSpawner::with_children([ChildScript::runs()]));
    let outcome = SupervisedRestart::new(install.health(), v(FROM))
        .with_relauncher(unelevated(&slow))
        .with_args(Vec::new())
        .with_timing(Duration::from_millis(20), Duration::from_millis(1))
        .run(&prompt);
    assert!(matches!(
        outcome,
        RestartOutcome::Started { supervised: true }
    ));
    assert_eq!(prompt.asked(), 0);
    assert!(
        install.marker().is_some(),
        "the new version counts its own starts"
    );
}

#[test]
fn an_elevated_restart_goes_through_the_shell_unsupervised_or_not_at_all() {
    let install = PortableInstall::new();
    let spawner = Arc::new(FakeSpawner::default());
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let outcome = supervise(&install, &spawner)
        .with_relauncher(relauncher(&spawner, Some(true), WhenElevated::HandToShell))
        .run(&prompt);
    assert!(matches!(
        outcome,
        RestartOutcome::Started { supervised: false }
    ));
    assert_eq!(spawner.routes(), [Route::Shell]);

    let root = Arc::new(FakeSpawner::default());
    let outcome = supervise(&install, &root)
        .with_relauncher(relauncher(&root, Some(true), WhenElevated::DoNotRelaunch))
        .run(&prompt);
    assert!(matches!(
        outcome,
        RestartOutcome::NotStarted(RelaunchError::Elevated)
    ));
    assert!(root.calls().is_empty());
}

#[test]
fn without_a_marker_of_this_version_the_restart_is_unsupervised() {
    let install = PortableInstall::new();
    let spawner = Arc::new(FakeSpawner::with_children([crash()]));
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let outcome = SupervisedRestart::new(install.health(), v("0.9.0"))
        .with_relauncher(unelevated(&spawner))
        .with_args(Vec::new())
        .run(&prompt);
    assert!(matches!(
        outcome,
        RestartOutcome::Started { supervised: false }
    ));
    assert_eq!(spawner.routes().len(), 1);
    assert_eq!(prompt.asked(), 0);
}

// ---- after an MSI install ----------------------------------------------------------------------

struct MsiFixture {
    _temp: tempfile::TempDir,
    downloads: PathBuf,
    installed: PathBuf,
    helper: PathBuf,
    record: MsiInstallRecord,
    platform: Arc<CopyPlatform>,
}

impl MsiFixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let folder = temp.path().join("Programs").join("Transitus");
        fs::create_dir_all(&folder).expect("install folder");
        let installed = folder.join(crate::install::executable_name());
        fs::write(&installed, b"installed gui").expect("exe");
        let downloads = temp.path().join("data").join("updates");
        let helper_dir = downloads.join(HELPER_DIR_NAME).join("1-2");
        fs::create_dir_all(&helper_dir).expect("helper dir");
        let helper = helper_dir.join(crate::install::executable_name());
        fs::write(&helper, b"helper copy").expect("helper");
        let record = MsiInstallRecord {
            from: v(FROM),
            to: v(TO),
            log: downloads.join("transitus-1.1.0-windows-x86_64.msi.log"),
            scope: MsiScope::PerUser,
            started_at: SystemTime::now(),
            installed_exe: installed.clone(),
            msiexec_pid: None,
            package: None,
        };
        record
            .save(&MsiInstallRecord::path_in(&downloads))
            .expect("record");
        let platform = Arc::new(CopyPlatform {
            msi: vec![MsiRegistration {
                scope: MsiScope::PerUser,
                install_location: Some(folder),
            }],
            ..CopyPlatform::default()
        });
        Self {
            _temp: temp,
            downloads,
            installed,
            helper,
            record,
            platform,
        }
    }

    fn finish_install(&self, status: u32) {
        fs::write(
            &self.record.log,
            format!("MSI (c) (74:34): MainEngineThread is returning {status}\r\n=== done ===\r\n"),
        )
        .expect("log");
    }

    fn helper(&self, spawner: &Arc<FakeSpawner>) -> InstallerHelper {
        InstallerHelper::new(MsiInstallRecord::path_in(&self.downloads), &self.installed)
            .with_platform(Arc::clone(&self.platform) as Arc<dyn InstallPlatform>)
            .with_relauncher(unelevated(spawner))
            .with_waiter(Arc::new(NoAccess))
            .with_timing(Duration::from_millis(200), Duration::from_millis(5))
    }
}

/// msiexec cannot be opened (an elevated per-machine install seen from the unelevated helper).
struct NoAccess;

impl InstallerWaiter for NoAccess {
    fn wait_for_exit(&self, _pid: u32, _timeout: Duration) -> Option<bool> {
        None
    }
}

/// msiexec can be waited on and has ended.
struct Ended;

impl InstallerWaiter for Ended {
    fn wait_for_exit(&self, _pid: u32, _timeout: Duration) -> Option<bool> {
        Some(true)
    }
}

#[test]
fn the_helper_waits_for_the_installer_result_then_starts_the_installed_program() {
    let fx = MsiFixture::new();
    for status in [0, 1603, 3010] {
        fx.finish_install(status);
        let spawner = Arc::new(FakeSpawner::default());
        assert_eq!(
            fx.helper(&spawner).run(&fx.helper),
            HelperOutcome::Relaunched
        );
        let calls = spawner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1.program, fx.installed);
        assert!(calls[0].1.args.is_empty());
        assert_eq!(Some(calls[0].1.dir.as_path()), fx.installed.parent());
    }
    assert!(
        MsiInstallRecord::path_in(&fx.downloads).is_file(),
        "the record is left for the relaunched app"
    );
}

#[test]
fn the_helper_waits_on_the_msiexec_process_when_it_can() {
    let fx = MsiFixture::new();
    let mut record = fx.record.clone();
    record.msiexec_pid = Some(4242);
    record
        .save(&MsiInstallRecord::path_in(&fx.downloads))
        .expect("record");
    let spawner = Arc::new(FakeSpawner::default());
    let outcome = fx
        .helper(&spawner)
        .with_waiter(Arc::new(Ended))
        .run(&fx.helper);
    assert_eq!(outcome, HelperOutcome::Relaunched, "no log needed");
}

/// While msiexec "runs", tries to replace its package and log and checks the app was told the
/// helper holds them.
struct WhileInstalling {
    package: PathBuf,
    log: PathBuf,
    marker: PathBuf,
    seen: std::sync::Mutex<Option<(bool, bool, bool)>>,
}

impl InstallerWaiter for WhileInstalling {
    fn wait_for_exit(&self, _pid: u32, _timeout: Duration) -> Option<bool> {
        let package_replaceable = fs::write(&self.package, b"other package").is_ok()
            || fs::remove_file(&self.package).is_ok();
        let log_removable = fs::remove_file(&self.log).is_ok();
        *self.seen.lock().unwrap() =
            Some((package_replaceable, log_removable, self.marker.is_file()));
        Some(true)
    }
}

#[test]
fn the_helper_holds_the_package_and_log_until_msiexec_ends() {
    let fx = MsiFixture::new();
    let package = fx.downloads.join("transitus-1.1.0-windows-x86_64.msi");
    fs::write(&package, b"msi package").expect("package");
    fs::write(&fx.record.log, b"").expect("log");
    let mut record = fx.record.clone();
    record.msiexec_pid = Some(4242);
    record.package = Some(package.clone());
    record
        .save(&MsiInstallRecord::path_in(&fx.downloads))
        .expect("record");
    let marker = fx.helper.with_file_name(crate::install::HELPER_HOLDS_FILE);
    let waiter = Arc::new(WhileInstalling {
        package: package.clone(),
        log: fx.record.log.clone(),
        marker: marker.clone(),
        seen: std::sync::Mutex::new(None),
    });
    let spawner = Arc::new(FakeSpawner::default());

    let outcome = fx
        .helper(&spawner)
        .with_waiter(Arc::clone(&waiter) as Arc<dyn InstallerWaiter>)
        .run(&fx.helper);

    assert_eq!(outcome, HelperOutcome::Relaunched);
    let (package_replaceable, log_removable, told) =
        waiter.seen.lock().unwrap().expect("waited on msiexec");
    assert!(told, "the app was told the files are held");
    if cfg!(windows) {
        assert!(!package_replaceable, "the package stays as it was");
        assert!(!log_removable, "the log cannot be swapped");
        assert_eq!(fs::read(&package).expect("package"), b"msi package");
        fs::remove_file(&package).expect("released once msiexec ended");
        fs::remove_file(&fx.record.log).expect("the log too");
    }
}

#[test]
fn the_helper_gives_up_without_a_relaunch_when_the_installer_never_finishes() {
    let fx = MsiFixture::new();
    let spawner = Arc::new(FakeSpawner::default());
    assert_eq!(fx.helper(&spawner).run(&fx.helper), HelperOutcome::TimedOut);
    assert!(spawner.calls().is_empty());
}

#[test]
fn the_helper_starts_only_the_registered_install_and_only_its_own_record() {
    let fx = MsiFixture::new();
    fx.finish_install(0);
    let spawner = Arc::new(FakeSpawner::default());

    let other_exe = fx.installed.with_file_name("other.exe");
    let outcome = InstallerHelper::new(MsiInstallRecord::path_in(&fx.downloads), &other_exe)
        .with_platform(Arc::clone(&fx.platform) as Arc<dyn InstallPlatform>)
        .with_relauncher(unelevated(&spawner))
        .run(&fx.helper);
    assert!(matches!(outcome, HelperOutcome::Refused(_)), "{outcome:?}");

    let stray = fx.downloads.join("stray.json");
    fs::copy(MsiInstallRecord::path_in(&fx.downloads), &stray).expect("copy");
    let outcome = InstallerHelper::new(&stray, &fx.installed)
        .with_platform(Arc::clone(&fx.platform) as Arc<dyn InstallPlatform>)
        .with_relauncher(unelevated(&spawner))
        .run(&fx.helper);
    assert!(matches!(outcome, HelperOutcome::Refused(_)), "{outcome:?}");

    let outcome = fx.helper(&spawner).run(&fx.installed);
    assert!(
        matches!(outcome, HelperOutcome::Refused(_)),
        "not from a helper directory"
    );

    let unregistered =
        InstallerHelper::new(MsiInstallRecord::path_in(&fx.downloads), &fx.installed)
            .with_platform(Arc::new(CopyPlatform::default()))
            .with_relauncher(unelevated(&spawner))
            .run(&fx.helper);
    assert!(
        matches!(unregistered, HelperOutcome::NotRelaunched(_)),
        "{unregistered:?}"
    );

    fs::remove_file(&fx.installed).expect("moved by a major upgrade");
    let outcome = fx.helper(&spawner).run(&fx.helper);
    assert!(
        matches!(outcome, HelperOutcome::NotRelaunched(_)),
        "{outcome:?}"
    );
    assert!(spawner.calls().is_empty());
}

#[test]
fn the_helper_command_line_is_the_flag_and_exactly_two_values() {
    assert!(InstallerHelper::from_args(os(&["transitus"])).is_none());
    assert!(InstallerHelper::from_args(os(&["transitus", "--other"])).is_none());
    assert!(matches!(
        InstallerHelper::from_args(os(&["transitus", INSTALLER_HELPER_FLAG, "r.json"])),
        Some(Err(_))
    ));
    assert!(matches!(
        InstallerHelper::from_args(os(&["transitus", INSTALLER_HELPER_FLAG, "r", "e", "x"])),
        Some(Err(_))
    ));
    let helper = InstallerHelper::from_args(os(&["transitus", INSTALLER_HELPER_FLAG, "r", "e"]))
        .expect("requested")
        .expect("valid");
    assert_eq!(
        (helper.record_path, helper.installed_exe),
        (PathBuf::from("r"), PathBuf::from("e"))
    );
}

#[test]
fn after_installer_copies_the_program_out_of_the_install_folder_and_starts_the_helper() {
    let fx = MsiFixture::new();
    let stale = fx.downloads.join(HELPER_DIR_NAME).join("old");
    fs::create_dir_all(&stale).expect("stale helper");
    let spawner = Arc::new(FakeSpawner::default());

    let dir = InstallerRelaunch::new(&fx.downloads)
        .with_relauncher(unelevated(&spawner))
        .start(&fx.record, &fx.installed)
        .expect("started");
    assert!(dir.starts_with(fx.downloads.join(HELPER_DIR_NAME)));
    assert!(!stale.exists(), "earlier helper directories are pruned");
    let copy = dir.join(crate::install::executable_name());
    assert_eq!(fs::read(&copy).expect("copy"), b"installed gui");
    let calls = spawner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1.program, copy);
    assert_eq!(
        calls[0].1.dir, fx.downloads,
        "never runs from the folder msiexec replaces"
    );
    assert_eq!(
        calls[0].1.args,
        vec![
            OsString::from(INSTALLER_HELPER_FLAG),
            MsiInstallRecord::path_in(&fx.downloads).into_os_string(),
            fx.installed.clone().into_os_string(),
        ]
    );

    let failing = Arc::new(FakeSpawner {
        detached_error: Some(io::ErrorKind::PermissionDenied),
        ..FakeSpawner::default()
    });
    let err = InstallerRelaunch::new(&fx.downloads)
        .with_relauncher(unelevated(&failing))
        .start(&fx.record, &fx.installed)
        .expect_err("not started");
    assert!(matches!(err, RelaunchError::Spawn(_)));
    assert_eq!(
        fs::read_dir(fx.downloads.join(HELPER_DIR_NAME))
            .expect("dir")
            .count(),
        0,
        "a helper that did not start leaves nothing behind"
    );
}

// ---- the real platform -------------------------------------------------------------------------

#[test]
fn the_elevation_of_this_process_can_be_read() {
    SystemElevation.is_elevated().expect("token query");
}

#[cfg(unix)]
#[test]
fn a_detached_unix_child_runs_in_its_own_session_without_a_shell_handoff() {
    let spawner = SystemSpawner;
    let mut child = spawner
        .spawn_detached(&LaunchSpec::new("/bin/sh").with_args(os(&["-c", "exit 7"])))
        .expect("spawned");
    let started = Instant::now();
    let exit = loop {
        if let Some(exit) = child.try_exit().expect("state") {
            break exit;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "child hangs");
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(exit, ChildExit::Failure(Some(7)));
    assert!(spawner.spawn_through_shell(&spec()).is_err());
}

#[cfg(windows)]
#[test]
fn a_detached_windows_child_reports_its_exit_code() {
    let system =
        PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("System32");
    let mut child = SystemSpawner
        .spawn_detached(&LaunchSpec::new(system.join("cmd.exe")).with_args(os(&["/c", "exit 7"])))
        .expect("spawned");
    let started = Instant::now();
    let exit = loop {
        if let Some(exit) = child.try_exit().expect("state") {
            break exit;
        }
        assert!(started.elapsed() < Duration::from_secs(10), "child hangs");
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(exit, ChildExit::Failure(Some(7)));
}

/// Manual check of the Explorer handoff (opens and closes a console window): run with
/// `cargo test -p transitus-update --lib shell_handoff -- --ignored` on a desktop session, from
/// an elevated and an unelevated prompt; Task Manager (Details, Elevated column) shows the
/// started process unelevated.
#[cfg(windows)]
#[test]
#[ignore = "starts a process on the interactive desktop through Explorer"]
fn shell_handoff_starts_a_program_through_the_desktop_shell() {
    let system =
        PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("System32");
    SystemSpawner
        .spawn_through_shell(
            &LaunchSpec::new(system.join("cmd.exe")).with_args(os(&["/c", "exit"])),
        )
        .expect("handed to Explorer");
}
