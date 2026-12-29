use std::sync::Arc;

use super::*;
use crate::install::executable_name;
use crate::installed::PreviousStart;
use crate::relaunch::WhenElevated;
use crate::relaunch::fakes::{
    CopyPlatform, FROM, FakeSpawner, PortableInstall, Route, TO, relauncher, unelevated, v,
};
use crate::rollback_prompt::{Answer, ScriptedPrompt};

fn args() -> Vec<OsString> {
    vec![OsString::from("--some-user-flag")]
}

/// Runs one start of `running` against `install` and returns its outcome.
fn start(
    install: &PortableInstall,
    running: &str,
    prompt: &ScriptedPrompt,
    spawner: &Arc<FakeSpawner>,
) -> StartupOutcome {
    install
        .health()
        .on_startup(&v(running), prompt, &unelevated(spawner), args())
}

#[test]
fn the_decision_asks_from_the_third_start_since_the_last_answer() {
    let pending = |attempts, declined| PendingStart {
        attempts,
        declined_at_attempts: declined,
        ..PendingStart::new(v(FROM), v(TO), PathBuf::from("rollback"))
    };
    let table = [
        (0, None, StartDecision::Start),
        (1, None, StartDecision::Start),
        (2, None, StartDecision::Start),
        (3, None, StartDecision::Ask),
        // No answer could be had: every later start asks again.
        (4, None, StartDecision::Ask),
        (3, Some(3), StartDecision::Start),
        (5, Some(3), StartDecision::Start),
        (6, Some(3), StartDecision::Ask),
        (9, Some(6), StartDecision::Ask),
    ];
    for (attempts, declined, expected) in table {
        assert_eq!(
            pending(attempts, declined).decision(),
            expected,
            "attempts {attempts}, declined at {declined:?}"
        );
    }
}

#[test]
fn the_marker_round_trips_and_lives_where_the_install_keeps_its_update_files() {
    let install = PortableInstall::new();
    assert_eq!(
        install.layout().marker_path(),
        install.app.join(".transitus-update").join("pending.json")
    );
    assert_eq!(
        install.marker(),
        Some(PendingStart::new(v(FROM), v(TO), install.rollback()))
    );

    let appimage = SwapLayout::AppImage {
        image: PathBuf::from("/opt/Transitus.AppImage"),
    };
    assert_eq!(
        appimage.marker_path(),
        PathBuf::from("/opt/Transitus.AppImage.pending.json")
    );
    assert_eq!(
        appimage.rollback_for(&v(FROM)),
        PathBuf::from("/opt/Transitus.AppImage.previous")
    );
}

#[test]
fn the_service_may_only_record_the_rollback_copy_the_updater_makes() {
    let install = PortableInstall::new();
    let elsewhere = install.temp.path().join("elsewhere");
    let err = install
        .health()
        .record_applied(&v(FROM), &v(TO), &elsewhere)
        .expect_err("refused");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn starts_are_counted_and_the_third_start_asks() {
    let install = PortableInstall::new();
    let prompt = ScriptedPrompt::always(Answer::KeepTrying);
    let spawner = Arc::new(FakeSpawner::default());

    for attempt in 1..=2 {
        assert_eq!(
            start(&install, TO, &prompt, &spawner),
            StartupOutcome::Continue
        );
        assert_eq!(install.marker().expect("marker").attempts, attempt);
    }
    assert_eq!(prompt.asked(), 0, "no question before the third start");

    assert_eq!(
        start(&install, TO, &prompt, &spawner),
        StartupOutcome::Continue
    );
    let questions = prompt.questions();
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].failed_starts, 2, "this start is still running");
    assert_eq!(
        (questions[0].from.clone(), questions[0].to.clone()),
        (v(FROM), v(TO))
    );
    assert_eq!(questions[0].rollback, install.rollback());
    assert!(spawner.calls().is_empty());
}

#[test]
fn keep_trying_moves_nothing_and_asks_again_after_three_more_starts() {
    let install = PortableInstall::new();
    let before = install.snapshot();
    let prompt = ScriptedPrompt::always(Answer::KeepTrying);
    let spawner = Arc::new(FakeSpawner::default());

    for _ in 0..3 {
        start(&install, TO, &prompt, &spawner);
    }
    assert_eq!(prompt.asked(), 1);
    assert_eq!(
        install.marker().expect("marker").declined_at_attempts,
        Some(3)
    );
    for _ in 0..2 {
        start(&install, TO, &prompt, &spawner);
    }
    assert_eq!(prompt.asked(), 1, "starts four and five do not ask");
    start(&install, TO, &prompt, &spawner);
    assert_eq!(prompt.asked(), 2, "the third start after the answer asks");
    assert_eq!(prompt.questions()[1].failed_starts, 5);

    assert_eq!(install.snapshot(), before, "nothing moved");
    assert!(install.failed_versions().is_empty());
    assert!(spawner.calls().is_empty());
}

#[test]
fn roll_back_restores_the_portable_install_byte_for_byte_and_relaunches_it() {
    let install = PortableInstall::new();
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());

    start(&install, TO, &prompt, &spawner);
    start(&install, TO, &prompt, &spawner);
    assert_eq!(
        start(&install, TO, &prompt, &spawner),
        StartupOutcome::Exit(0)
    );

    assert_eq!(install.read(&executable_name()), b"old gui");
    assert_eq!(install.read("lib.txt"), b"old lib");
    assert_eq!(install.read("portable"), b"old marker");
    assert_eq!(
        install.read("data/settings.toml"),
        b"user data",
        "data/ untouched"
    );
    assert_eq!(
        install.read("added.txt"),
        b"only in the new version",
        "entries only the new version has stay"
    );
    let failed = install.failed_dir();
    assert_eq!(
        fs::read(failed.join(executable_name())).expect("kept"),
        b"new gui"
    );
    assert_eq!(fs::read(failed.join("lib.txt")).expect("kept"), b"new lib");
    assert!(
        !install.rollback().exists(),
        "the verified copy is live now"
    );
    assert_eq!(install.marker(), None);
    assert_eq!(install.failed_versions(), vec![v(TO)]);
    assert_eq!(*install.platform.replaced.lock().expect("lock"), 1);

    let calls = spawner.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].0, Route::Detached);
    assert_eq!(calls[0].1.program, install.exe());
    assert_eq!(calls[0].1.args, args());
}

#[test]
fn without_a_dialog_nothing_is_reverted_and_every_later_start_asks_again() {
    let install = PortableInstall::new();
    let before = install.snapshot();
    let prompt = ScriptedPrompt::always(Answer::Unavailable);
    let spawner = Arc::new(FakeSpawner::default());

    for _ in 0..3 {
        assert_eq!(
            start(&install, TO, &prompt, &spawner),
            StartupOutcome::Continue
        );
    }
    assert_eq!(prompt.asked(), 1);
    let marker = install.marker().expect("kept");
    assert_eq!((marker.attempts, marker.declined_at_attempts), (3, None));
    assert_eq!(install.snapshot(), before, "nothing moved");
    assert!(install.failed_versions().is_empty());

    start(&install, TO, &prompt, &spawner);
    assert_eq!(prompt.asked(), 2, "asked again at the next start");
    assert!(spawner.calls().is_empty());
}

#[test]
fn a_marker_for_another_version_is_deleted_without_moving_anything() {
    let install = PortableInstall::new();
    let before = install.snapshot();
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());

    assert_eq!(
        start(&install, "1.2.0", &prompt, &spawner),
        StartupOutcome::Continue
    );
    assert_eq!(install.marker(), None);
    assert_eq!(install.snapshot(), before);
    assert_eq!(prompt.asked(), 0);
}

#[test]
fn a_marker_pointing_outside_the_update_directory_is_refused_and_deleted() {
    let install = PortableInstall::new();
    // A copy elsewhere that would be a perfectly restorable rollback directory.
    let elsewhere = install
        .temp
        .path()
        .join("elsewhere")
        .join(format!("rollback-{FROM}"));
    fs::create_dir_all(&elsewhere).expect("dir");
    for name in [executable_name().as_str(), "portable", "lib.txt"] {
        fs::write(elsewhere.join(name), b"planted").expect("planted");
    }
    let mut planted = PendingStart::new(v(FROM), v(TO), elsewhere.clone());
    planted.attempts = 7;
    planted.save(&install.layout().marker_path()).expect("save");
    let before = install.snapshot();
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());

    assert_eq!(
        start(&install, TO, &prompt, &spawner),
        StartupOutcome::Continue
    );
    assert_eq!(prompt.asked(), 0);
    assert_eq!(install.marker(), None, "deleted");
    assert_eq!(install.snapshot(), before, "nothing moved");
    assert!(elsewhere.join("lib.txt").is_file());
}

#[test]
fn a_corrupt_or_backwards_marker_is_deleted() {
    let install = PortableInstall::new();
    let marker = install.layout().marker_path();
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());
    for content in [
        "not json".to_string(),
        format!(
            "{{\"schema\":1,\"from\":\"{TO}\",\"to\":\"{FROM}\",\"rollback\":\"x\",\"attempts\":9,\"declined_at_attempts\":null}}"
        ),
        "x".repeat(20_000),
    ] {
        fs::write(&marker, content).expect("write");
        assert_eq!(
            start(&install, TO, &prompt, &spawner),
            StartupOutcome::Continue
        );
        assert!(!marker.exists());
    }
    assert_eq!(prompt.asked(), 0);
}

#[test]
fn an_unusable_rollback_copy_is_refused_and_reported_with_the_manual_steps() {
    let install = PortableInstall::new();
    fs::remove_file(install.rollback().join("portable")).expect("break the copy");
    let before = install.snapshot();
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());

    for _ in 0..3 {
        start(&install, TO, &prompt, &spawner);
    }
    assert_eq!(prompt.asked(), 1);
    assert_eq!(install.snapshot(), before, "nothing moved");
    let told = prompt.told();
    assert_eq!(told.len(), 1);
    assert!(told[0].contains("rollback-1.0.0"), "{}", told[0]);
    assert!(told[0].contains("keep data"), "{}", told[0]);
    let marker = install.marker().expect("kept");
    assert_eq!(marker.declined_at_attempts, Some(3), "asks again later");
    assert_eq!(
        install.failed_versions(),
        vec![v(TO)],
        "the answer is the verdict, even when nothing could be restored"
    );
    assert!(spawner.calls().is_empty());
}

#[test]
fn a_failed_executable_swap_undoes_every_move_and_keeps_the_rollback_copy() {
    let install = PortableInstall::with_platform(CopyPlatform {
        replace_error: Some(io::ErrorKind::PermissionDenied),
        ..CopyPlatform::default()
    });
    let before = install.snapshot();
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());

    for _ in 0..3 {
        start(&install, TO, &prompt, &spawner);
    }
    assert_eq!(install.snapshot(), before, "fully undone");
    assert!(!install.swap_record().exists(), "nothing left to undo");
    assert_eq!(install.read("lib.txt"), b"new lib");
    assert_eq!(
        fs::read(install.rollback().join("lib.txt")).expect("kept"),
        b"old lib"
    );
    assert!(!install.failed_dir().exists());
    assert!(install.marker().is_some());
    assert_eq!(prompt.told().len(), 1);
}

#[test]
fn restore_refuses_a_rollback_copy_outside_the_update_directory_or_with_user_data() {
    let install = PortableInstall::new();
    let platform = CopyPlatform::default();
    let outside = install.temp.path().join(format!("rollback-{FROM}"));
    fs::create_dir_all(&outside).expect("dir");
    let refused = restore_portable(
        &platform,
        &install.exe(),
        &outside,
        &v(TO),
        ExeState::Running,
    );
    assert!(
        matches!(refused, Err(RestoreError::Refused(_))),
        "{refused:?}"
    );

    fs::create_dir_all(install.rollback().join("data")).expect("planted data");
    let refused = restore_portable(
        &platform,
        &install.exe(),
        &install.rollback(),
        &v(TO),
        ExeState::Running,
    );
    assert!(
        matches!(refused, Err(RestoreError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(install.read(&executable_name()), b"new gui");
}

/// Goes back to [`FROM`] from the running [`TO`].
fn restore(install: &PortableInstall) -> Result<PathBuf, RestoreError> {
    restore_portable(
        install.platform.as_ref(),
        &install.exe(),
        &install.rollback(),
        &v(TO),
        ExeState::Running,
    )
}

/// [`PortableInstall`] with an entry only the previous version has.
fn install_missing_an_old_entry() -> PortableInstall {
    let install = PortableInstall::new();
    fs::write(install.rollback().join("removed.txt"), b"only in the old").expect("old entry");
    install
}

/// Cuts `rollback` off right before the executable is replaced.
fn cut_off(install: &mut PortableInstall, rollback: impl FnOnce(&PortableInstall)) {
    let working = std::mem::replace(
        &mut install.platform,
        Arc::new(CopyPlatform {
            crash_on_replace: true,
            ..CopyPlatform::default()
        }),
    );
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| rollback(install)));
    assert!(crashed.is_err());
    install.platform = working;
    assert_eq!(install.read("lib.txt"), b"old lib", "files of two versions");
    assert_eq!(install.read(&executable_name()), b"new gui");
    assert!(install.swap_record().is_file());
}

fn crash_the_rollback(install: &mut PortableInstall) {
    cut_off(install, |install| {
        let _ = restore(install);
    });
}

fn assert_rolled_back(install: &PortableInstall) {
    assert_eq!(install.read(&executable_name()), b"old gui");
    assert_eq!(install.read("lib.txt"), b"old lib");
    assert_eq!(install.read("portable"), b"old marker");
    assert_eq!(
        fs::read(install.failed_dir().join("lib.txt")).expect("kept"),
        b"new lib"
    );
    assert!(!install.rollback().exists());
    assert!(!install.swap_record().exists());
}

#[test]
fn a_crashed_rollback_is_undone_at_the_next_start_and_can_be_repeated() {
    let mut install = install_missing_an_old_entry();
    let before = install.snapshot();

    crash_the_rollback(&mut install);
    assert!(
        AppPaths::resolve_from(&install.app).is_ok_and(|paths| paths.is_portable()),
        "the next start is still a portable one"
    );
    install.health().recover_interrupted_swap(&v(TO));

    assert_eq!(install.snapshot(), before, "with a complete rollback copy");
    restore(&install).expect("the second rollback");
    assert_rolled_back(&install);
    assert_eq!(install.read("removed.txt"), b"only in the old");
}

#[test]
fn a_rollback_cut_off_after_the_answer_still_marks_the_version_as_failed() {
    let mut install = PortableInstall::new();

    cut_off(&mut install, |install| {
        let _ = install.health().rollback_command(&v(TO));
    });
    assert_eq!(install.failed_versions(), vec![v(TO)]);

    install.health().recover_interrupted_swap(&v(TO));
    let prompt = ScriptedPrompt::always(Answer::KeepTrying);
    let spawner = Arc::new(FakeSpawner::default());
    for _ in 0..3 {
        start(&install, TO, &prompt, &spawner);
    }
    assert_eq!(prompt.asked(), 1, "the rollback is offered again");
    assert_eq!(install.failed_versions(), vec![v(TO)]);
}

#[test]
fn a_rollback_refused_while_another_process_installs_records_nothing() {
    let install = PortableInstall::new();
    let _lock = ApplyGuard::acquire(&install.layout().apply_dir(&install.downloads)).expect("lock");

    let outcome = install.health().rollback_command(&v(TO));

    assert_eq!(outcome.exit_code(), 3, "{outcome:?}");
    assert!(install.failed_versions().is_empty());
}

/// Records a rollback and does the first `moves` of its three renames.
fn interrupt_rollback(install: &PortableInstall, moves: usize) {
    let names = [
        "lib.txt".into(),
        "removed.txt".into(),
        executable_name().into(),
    ];
    fs::create_dir_all(install.failed_dir()).expect("failed dir");
    SwapRecord::begin_restore(&install.app, &v(TO), &v(FROM), &names).expect("record");
    let (app, rollback) = (&install.app, install.rollback());
    let renames = [
        (app.join("lib.txt"), install.failed_dir().join("lib.txt")),
        (rollback.join("lib.txt"), app.join("lib.txt")),
        (rollback.join("removed.txt"), app.join("removed.txt")),
    ];
    for (from, to) in renames.iter().take(moves) {
        fs::rename(from, to).expect("rename");
    }
}

#[test]
fn a_rollback_cut_off_after_any_rename_is_undone() {
    for moves in 0..=3 {
        let install = install_missing_an_old_entry();
        let before = install.snapshot();
        interrupt_rollback(&install, moves);

        let undone = SwapRecovery::run(&install.app, &v(TO))
            .expect("recovered")
            .expect("a record");

        assert_eq!((undone.not_installed, undone.restore), (v(FROM), true));
        assert_eq!(install.snapshot(), before, "{moves} renames");
    }
}

#[test]
fn undoing_a_rollback_sets_files_made_after_the_crash_aside_for_good() {
    let install = install_missing_an_old_entry();
    fs::write(install.app.join("lib.txt.set-aside"), b"not ours").expect("a used name");
    let before = install.snapshot();
    interrupt_rollback(&install, 1);
    for name in ["lib.txt", "removed.txt"] {
        fs::write(install.app.join(name), b"made after the crash").expect("stray file");
    }

    SwapRecovery::run(&install.app, &v(TO)).expect("recovered");

    let kept = ["lib.txt.set-aside-2", "removed.txt.set-aside"];
    let mut after = install.snapshot();
    after.retain(|(path, _)| !kept.iter().any(|name| path.ends_with(name)));
    assert_eq!(after, before, "with a complete rollback copy");

    restore(&install).expect("the second rollback");
    assert_eq!(prune_failed_copies(&install.app), 1);
    assert_eq!(install.read("lib.txt"), b"old lib");
    assert_eq!(install.read("removed.txt"), b"only in the old");
    assert_eq!(install.read("lib.txt.set-aside"), b"not ours");
    for name in kept {
        assert_eq!(install.read(name), b"made after the crash", "{name}");
    }
}

#[test]
fn a_file_made_after_the_crash_with_the_content_put_back_leaves_no_copy() {
    let install = install_missing_an_old_entry();
    let before = install.snapshot();
    interrupt_rollback(&install, 1);
    fs::write(install.app.join("lib.txt"), b"new lib").expect("the same file again");

    SwapRecovery::run(&install.app, &v(TO)).expect("recovered");

    assert_eq!(install.snapshot(), before);
}

#[test]
fn a_finished_rollback_with_a_leftover_record_keeps_the_previous_files() {
    let mut install = PortableInstall::new();
    crash_the_rollback(&mut install);
    fs::write(install.exe(), b"old gui").expect("the last step");
    let mut finished = install.snapshot();

    assert_eq!(SwapRecovery::run(&install.app, &v(FROM)), Ok(None));

    finished.retain(|(path, _)| !path.ends_with("applying.json"));
    assert_eq!(install.snapshot(), finished);
}

#[test]
fn a_leftover_record_does_not_block_the_rollback_command() {
    let updated = PortableInstall::new();
    let names = ["lib.txt".into(), executable_name().into()];
    SwapRecord::begin(&updated.app, &v(FROM), &v(TO), &names).expect("record");
    let mut crashed = PortableInstall::new();
    crash_the_rollback(&mut crashed);

    for install in [updated, crashed] {
        let outcome = install.health().rollback_command(&v(TO));

        assert_eq!(outcome.exit_code(), 0, "{outcome:?}");
        assert_rolled_back(&install);
    }
}

#[test]
fn a_record_that_cannot_be_settled_refuses_the_rollback() {
    let install = PortableInstall::new();
    let before = install.snapshot();
    fs::create_dir(install.swap_record()).expect("a folder in place of the record");

    let refused = restore(&install);

    assert!(
        matches!(refused, Err(RestoreError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(install.snapshot(), before, "nothing moved");
}

#[test]
fn a_missing_portable_marker_is_back_before_anything_moves() {
    let mut install = PortableInstall::new();
    fs::remove_file(install.app.join("portable")).expect("remove");

    crash_the_rollback(&mut install);
    assert_eq!(install.read("portable"), b"old marker");

    restore(&install).expect("the rollback copy still has its marker");
    assert_rolled_back(&install);
}

#[test]
fn the_rollback_is_flushed_while_its_record_still_exists() {
    let install = PortableInstall::new();
    restore(&install).expect("rolled back");
    assert_eq!(
        *install.platform.recorded_at_flush.lock().expect("lock"),
        [true]
    );
    assert_rolled_back(&install);
}

#[test]
fn copies_of_a_failed_version_stay_while_a_record_exists() {
    let mut install = PortableInstall::new();
    crash_the_rollback(&mut install);

    assert_eq!(prune_failed_copies(&install.app), 0);
    assert!(install.failed_dir().join("lib.txt").is_file());

    fs::remove_file(install.swap_record()).expect("remove");
    assert_eq!(prune_failed_copies(&install.app), 1);
}

#[test]
fn a_record_going_the_wrong_way_moves_nothing() {
    for (from, to, restore) in [(FROM, TO, true), (TO, FROM, false), (TO, TO, true)] {
        let install = PortableInstall::new();
        let before = install.snapshot();
        let record = serde_json::json!({
            "from": from,
            "to": to,
            "entries": [{"name": "lib.txt", "existed": false}],
            "restore": restore,
        });
        fs::write(install.swap_record(), record.to_string()).expect("record");

        assert_eq!(SwapRecovery::run(&install.app, &v(from)), Ok(None));
        assert_eq!(install.snapshot(), before, "{record}");
    }
}

/// Transitus 1.9 writes no `restore`.
#[test]
fn a_record_without_a_kind_is_an_update() {
    let install = PortableInstall::new();
    let record = format!(
        r#"{{"from":"{FROM}","to":"{TO}","entries":[{{"name":"lib.txt","existed":true}}]}}"#
    );
    fs::write(install.swap_record(), record).expect("record");

    let undone = SwapRecovery::run(&install.app, &v(FROM))
        .expect("recovered")
        .expect("a record");

    assert_eq!((undone.not_installed, undone.restore), (v(TO), false));
    assert_eq!(install.read("lib.txt"), b"old lib");
}

struct AppImageInstall {
    _temp: tempfile::TempDir,
    image: PathBuf,
    downloads: PathBuf,
}

impl AppImageInstall {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let image = temp.path().join("Transitus.AppImage");
        fs::write(&image, b"new image").expect("image");
        let install = Self {
            downloads: temp.path().join("updates"),
            image,
            _temp: temp,
        };
        fs::write(install.layout().rollback_for(&v(FROM)), b"old image").expect("previous");
        install
            .health()
            .record_applied(&v(FROM), &v(TO), &install.layout().rollback_for(&v(FROM)))
            .expect("marker");
        install
    }

    fn layout(&self) -> SwapLayout {
        SwapLayout::AppImage {
            image: self.image.clone(),
        }
    }

    fn health(&self) -> UpdateHealth {
        UpdateHealth::new(self.layout(), &self.downloads)
    }
}

#[test]
fn roll_back_puts_the_previous_appimage_back_and_starts_it_without_the_old_runtime_variables() {
    let install = AppImageInstall::new();
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());
    let health = install.health();
    let relaunch = unelevated(&spawner);

    for _ in 0..2 {
        assert_eq!(
            health.on_startup(&v(TO), &prompt, &relaunch, args()),
            StartupOutcome::Continue
        );
    }
    assert_eq!(
        health.on_startup(&v(TO), &prompt, &relaunch, args()),
        StartupOutcome::Exit(0)
    );
    assert_eq!(fs::read(&install.image).expect("image"), b"old image");
    assert!(!install.layout().rollback_for(&v(FROM)).exists());
    assert!(!install.layout().marker_path().exists());
    let calls = spawner.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1.program, install.image);
    assert!(calls[0].1.remove_env.contains(&"APPDIR".to_string()));
    assert!(calls[0].1.remove_env.contains(&"APPIMAGE".to_string()));
}

#[test]
fn a_failed_appimage_restore_still_marks_the_version_as_failed() {
    let install = AppImageInstall::new();
    fs::remove_file(install.layout().rollback_for(&v(FROM))).expect("lose the previous file");

    let outcome = install.health().rollback_command(&v(TO));

    assert_eq!(outcome.exit_code(), 3, "{outcome:?}");
    let state = UpdateStateStore::open(&install.downloads)
        .expect("store")
        .load();
    assert!(state.is_failed(&v(TO)));
}

#[test]
fn an_appimage_marker_not_pointing_at_the_kept_previous_file_is_refused() {
    let install = AppImageInstall::new();
    let other = install.image.with_file_name("Other.AppImage.previous");
    fs::write(&other, b"planted").expect("planted");
    let mut planted = PendingStart::new(v(FROM), v(TO), other);
    planted.attempts = 5;
    planted.save(&install.layout().marker_path()).expect("save");
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());

    install
        .health()
        .on_startup(&v(TO), &prompt, &unelevated(&spawner), args());
    assert_eq!(prompt.asked(), 0);
    assert_eq!(fs::read(&install.image).expect("image"), b"new image");
    assert!(!install.layout().marker_path().exists());
    assert_eq!(
        restore_appimage(&install.image, &install.image.with_file_name("x.previous")),
        Err(RestoreError::Refused(
            "the previous AppImage is not the one this updater kept".into()
        ))
    );
}

#[test]
fn a_healthy_start_deletes_the_marker_and_the_copies_of_failed_versions() {
    let install = PortableInstall::new();
    let stale_failed = install.app.join(".transitus-update").join("failed-0.9.0");
    fs::create_dir_all(&stale_failed).expect("stale");
    fs::write(stale_failed.join("transitus"), b"x").expect("stale file");
    let health = install.health();

    assert!(
        !health.mark_healthy(&v("1.2.0")),
        "not this version's marker"
    );
    assert!(install.marker().is_some());
    assert!(health.mark_healthy(&v(TO)));
    assert_eq!(install.marker(), None);
    assert!(!stale_failed.exists());
    assert!(install.rollback().is_dir(), "the one rollback copy stays");
}

#[test]
fn the_rollback_command_reverts_without_asking_and_reports_its_exit_codes() {
    let install = PortableInstall::new();
    let health = install.health();
    assert_eq!(
        health.rollback_command(&v("1.2.0")),
        RollbackCommandOutcome::NothingPending
    );
    let outcome = health.rollback_command(&v(TO));
    assert_eq!(
        outcome,
        RollbackCommandOutcome::RolledBack {
            from: v(TO),
            to: v(FROM)
        }
    );
    assert_eq!(outcome.exit_code(), 0);
    assert_eq!(install.read(&executable_name()), b"old gui");
    assert_eq!(install.failed_versions(), vec![v(TO)]);
    let nothing = health.rollback_command(&v(TO));
    assert_eq!(nothing, RollbackCommandOutcome::NothingPending);
    assert_eq!(nothing.exit_code(), 2);

    let broken = PortableInstall::new();
    fs::remove_file(broken.rollback().join(executable_name())).expect("break");
    let failed = broken.health().rollback_command(&v(TO));
    assert_eq!(failed.exit_code(), 3);
    let RollbackCommandOutcome::Failed(message) = failed else {
        panic!("{failed:?}");
    };
    assert!(message.contains("Close Transitus"), "{message}");
}

#[test]
fn a_rollback_from_an_elevated_process_without_a_shell_starts_nothing_but_still_exits() {
    let install = PortableInstall::new();
    let prompt = ScriptedPrompt::always(Answer::RollBack);
    let spawner = Arc::new(FakeSpawner::default());
    let root = relauncher(&spawner, Some(true), WhenElevated::DoNotRelaunch);
    let health = install.health();
    for _ in 0..2 {
        health.on_startup(&v(TO), &prompt, &root, args());
    }
    assert_eq!(
        health.on_startup(&v(TO), &prompt, &root, args()),
        StartupOutcome::Exit(0)
    );
    assert_eq!(install.read(&executable_name()), b"old gui");
    assert!(
        spawner.calls().is_empty(),
        "never started with raised rights"
    );
}

#[test]
fn a_rollback_then_a_new_update_is_reported() {
    let install = AppImageInstall::new();
    let history = VersionHistory::open(&install.downloads).expect("history");
    history.save(&v(TO)).expect("as after the update");

    let pending = install
        .health()
        .pending()
        .expect("marker")
        .expect("pending");
    install
        .health()
        .revert(&pending, ExeState::Stopped)
        .expect("rolled back");
    assert_eq!(history.load(), Some(v(FROM)));

    // The rolled back version never started a service, so the state still names the other one.
    let previous = PreviousStart {
        written_by: Some(v(TO)),
        state_existed: true,
    };
    assert_eq!(
        VersionHistory::record_start(Some(&history), &v(TO), None, &previous),
        Some(Some(v(FROM)))
    );
}
