//! `BitwardenSource` against the fake `bw` (`tests/support/fake_bw.rs`).

mod support;

use std::time::{Duration, Instant};

use support::{
    DataDir, Fake, GITHUB, GITHUB_PASSWORD, GITLAB, GITLAB_PASSWORD, NOTE, PASSWORD, SESSION,
    password, script,
};
use transitus_vault::{
    CredentialSource, EntryKind, ExternalKind, SourceError, SourceState, SourceUnlock,
};
use transitus_vault_bitwarden::{DATA_DIR_VAR, Limits, SESSION_VAR, SIGN_IN_REASON};
use uuid::Uuid;

fn uuid(text: &str) -> Uuid {
    Uuid::parse_str(text).expect("uuid")
}

fn unlocked(fake: &Fake, data_dir: DataDir) -> transitus_vault_bitwarden::BitwardenSource {
    let source = fake.source(data_dir);
    source.unlock(password(PASSWORD)).expect("unlock");
    source
}

#[test]
fn unlock_passes_the_password_only_through_a_randomly_named_variable() {
    let fake = Fake::new(script());
    let source = unlocked(&fake, DataDir::Isolated);
    assert_eq!(source.state(), SourceState::Unlocked);

    let unlocks = fake.calls_named("unlock");
    assert_eq!(unlocks.len(), 1);
    let call = &unlocks[0];
    let at = call
        .args
        .iter()
        .position(|arg| arg == "--passwordenv")
        .expect("--passwordenv");
    let variable = call.args[at + 1].clone();
    assert!(variable.starts_with("TRANSITUS_BW_"), "{variable}");
    assert_ne!(variable, "BW_PASSWORD");
    assert_eq!(call.env(&variable), Some(PASSWORD));
    assert!(call.args.iter().any(|arg| arg == "--raw"));
    assert!(call.args.iter().any(|arg| arg == "--nointeraction"));
    for call in fake.calls() {
        assert!(
            call.args.iter().all(|arg| !arg.contains(PASSWORD)),
            "password on argv: {:?}",
            call.args
        );
        if call.name() != "unlock" {
            assert!(call.env.values().all(|value| value != PASSWORD));
        }
    }

    source.lock();
    source.unlock(password(PASSWORD)).expect("unlock again");
    let unlocks = fake.calls_named("unlock");
    let again = &unlocks[1];
    let at = again
        .args
        .iter()
        .position(|arg| arg == "--passwordenv")
        .expect("--passwordenv");
    assert_ne!(
        again.args[at + 1],
        variable,
        "the variable name is not reused"
    );
}

#[test]
fn a_wrong_password_is_bad_unlock_and_stays_locked() {
    let fake = Fake::new(script());
    let source = fake.source(DataDir::Isolated);
    assert_eq!(
        source.unlock(password("wrong")),
        Err(SourceError::BadUnlock)
    );
    assert_eq!(source.state(), SourceState::Locked);
}

#[test]
fn unlock_without_a_password_runs_nothing() {
    let fake = Fake::new(script());
    let source = fake.source(DataDir::Isolated);
    assert_eq!(
        source.unlock(SourceUnlock::Nothing),
        Err(SourceError::BadUnlock)
    );
    assert_eq!(source.unlock(password("")), Err(SourceError::BadUnlock));
    assert!(fake.calls().is_empty());
}

#[test]
fn the_session_key_reaches_children_only_as_bw_session() {
    let fake = Fake::new(script());
    let source = unlocked(&fake, DataDir::Isolated);
    source
        .fetch(uuid(GITHUB), ExternalKind::Password)
        .expect("fetch");
    source.browse("git", 10).expect("browse");
    assert!(source.refresh_state() == SourceState::Unlocked);

    for name in ["get", "list", "status"] {
        let calls = fake.calls_named(name);
        assert!(!calls.is_empty(), "no {name} call");
        for call in calls {
            assert_eq!(call.env(SESSION_VAR), Some(SESSION), "{name}");
        }
    }
    for call in fake.calls() {
        assert!(
            call.args
                .iter()
                .all(|arg| !arg.contains(SESSION) && arg != "--session"),
            "session on argv: {:?}",
            call.args
        );
        if matches!(call.name(), "--version" | "unlock") {
            assert_eq!(call.env(SESSION_VAR), None);
        }
    }
}

#[test]
fn fetch_reads_a_login() {
    let fake = Fake::new(script());
    let source = unlocked(&fake, DataDir::Isolated);
    let secret = source
        .fetch(uuid(GITHUB), ExternalKind::Password)
        .expect("fetch");
    assert_eq!(
        secret
            .username
            .as_ref()
            .map(|name| name.expose_secret().as_str()),
        Some("octo")
    );
    match &secret.kind {
        EntryKind::Password(value) => assert_eq!(value.expose_secret(), GITHUB_PASSWORD),
        other => panic!("not a password: {other:?}"),
    }
    let call = &fake.calls_named("get")[0];
    assert_eq!(call.args[..3], ["get", "item", GITHUB]);

    let without_username = source
        .fetch(uuid(GITLAB), ExternalKind::Password)
        .expect("fetch");
    assert!(without_username.username.is_none());
}

#[test]
fn fetch_maps_missing_items_other_kinds_and_a_locked_source() {
    let fake = Fake::new(script());
    let source = unlocked(&fake, DataDir::Isolated);
    assert_eq!(
        source.fetch(Uuid::new_v4(), ExternalKind::Password).err(),
        Some(SourceError::NotFound)
    );
    assert_eq!(
        source.fetch(uuid(NOTE), ExternalKind::Password).err(),
        Some(SourceError::WrongKind)
    );
    source.lock();
    let before = fake.calls_named("get").len();
    assert_eq!(
        source.fetch(uuid(GITHUB), ExternalKind::Password).err(),
        Some(SourceError::Locked)
    );
    assert_eq!(
        fake.calls_named("get").len(),
        before,
        "no call while locked"
    );
}

#[test]
fn a_session_ended_elsewhere_locks_the_source() {
    let fake = Fake::new(script());
    let source = unlocked(&fake, DataDir::UserDefault);
    let mut changed = script();
    changed["session"] = "another-session".into();
    fake.set_script(&changed);
    assert_eq!(
        source.fetch(uuid(GITHUB), ExternalKind::Password).err(),
        Some(SourceError::Locked)
    );
    assert_eq!(source.state(), SourceState::Locked);
}

#[test]
fn browse_lists_logins_without_their_secrets() {
    let fake = Fake::new(script());
    let source = unlocked(&fake, DataDir::Isolated);
    let items = source.browse("  git ", 10).expect("browse");
    let titles: Vec<&str> = items.iter().map(|item| item.title.as_str()).collect();
    assert_eq!(titles, ["GitHub", "GitLab"], "the secure note is left out");
    assert_eq!(items[0].id, uuid(GITHUB));
    assert_eq!(items[0].username.as_deref(), Some("octo"));
    assert_eq!(items[1].username, None);
    let printed = format!("{items:?}");
    assert!(!printed.contains(GITHUB_PASSWORD) && !printed.contains(GITLAB_PASSWORD));
    let call = &fake.calls_named("list")[0];
    assert_eq!(call.args[..4], ["list", "items", "--search", "git"]);

    assert_eq!(source.browse("git", 1).expect("browse").len(), 1);
}

#[test]
fn browse_refuses_risky_search_text_without_a_call() {
    let fake = Fake::new(script());
    let source = unlocked(&fake, DataDir::Isolated);
    assert_eq!(source.browse("   ", 10), Ok(Vec::new()));
    assert!(matches!(
        source.browse("--session=x", 10),
        Err(SourceError::Unavailable(_))
    ));
    assert!(matches!(
        source.browse("a\nb", 10),
        Err(SourceError::Unavailable(_))
    ));
    assert!(matches!(
        source.browse(&"a".repeat(129), 10),
        Err(SourceError::Unavailable(_))
    ));
    assert!(fake.calls_named("list").is_empty());
}

#[test]
fn the_data_dir_variable_follows_the_mode() {
    let fake = Fake::new(script());
    let isolated = unlocked(&fake, DataDir::Isolated);
    isolated
        .fetch(uuid(GITHUB), ExternalKind::Password)
        .expect("fetch");
    let expected = fake.data_dir.to_string_lossy().into_owned();
    let calls = fake.calls();
    assert!(calls.len() >= 3);
    for call in &calls {
        assert_eq!(
            call.env(DATA_DIR_VAR),
            Some(expected.as_str()),
            "{:?}",
            call.args
        );
    }

    let fake = Fake::new(script());
    let shared = unlocked(&fake, DataDir::UserDefault);
    shared
        .fetch(uuid(GITHUB), ExternalKind::Password)
        .expect("fetch");
    for call in fake.calls() {
        assert_eq!(call.env(DATA_DIR_VAR), None, "{:?}", call.args);
    }
}

#[test]
fn the_login_command_names_the_data_dir() {
    let fake = Fake::new(script());
    let isolated = fake.source(DataDir::Isolated);
    let command = isolated.login_command().expect("login command");
    assert_eq!(command.program, fake.exe);
    assert_eq!(command.args, ["login"]);
    assert_eq!(
        command.env,
        [(DATA_DIR_VAR.to_owned(), fake.data_dir.clone())]
    );
    assert!(command.posix().contains(DATA_DIR_VAR));
    assert!(
        command
            .powershell()
            .starts_with("$env:BITWARDENCLI_APPDATA_DIR = ")
    );

    let shared = fake.source(DataDir::UserDefault);
    assert!(
        shared
            .login_command()
            .expect("login command")
            .env
            .is_empty()
    );
}

#[test]
fn a_timeout_ends_the_processes_the_call_started() {
    let mut slow = script();
    slow["sleep_ms"] = serde_json::json!({ "get": 3000 });
    slow["grandchild_ms"] = serde_json::json!({ "get": 1500 });
    let fake = Fake::new(slow);
    let source = unlocked(&fake, DataDir::Isolated).with_limits(Limits {
        call_timeout: Duration::from_millis(500),
        ..Limits::default()
    });
    let result = source.fetch(uuid(GITHUB), ExternalKind::Password);
    assert_eq!(result.err(), Some(SourceError::Timeout));
    std::thread::sleep(Duration::from_millis(3500));
    assert!(
        !fake.grandchild_finished("get"),
        "the grandchild outlived the timed-out call"
    );
}

#[test]
fn a_call_past_its_timeout_is_killed() {
    let mut slow = script();
    slow["sleep_ms"] = serde_json::json!({ "get": 3000 });
    let fake = Fake::new(slow);
    let source = unlocked(&fake, DataDir::Isolated).with_limits(Limits {
        call_timeout: Duration::from_millis(300),
        ..Limits::default()
    });
    // `with_limits` rebuilds the CLI handle but keeps the unlocked state.
    let started = Instant::now();
    let result = source.fetch(uuid(GITHUB), ExternalKind::Password);
    assert_eq!(result.err(), Some(SourceError::Timeout));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    std::thread::sleep(Duration::from_millis(4000));
    assert!(!fake.finished("get"), "the timed-out child kept running");
}

#[test]
fn stdout_past_the_cap_fails_the_call() {
    let mut flood = script();
    flood["stdout_bytes"] = serde_json::json!({ "list": 2 * 1024 * 1024 });
    let fake = Fake::new(flood);
    let source = unlocked(&fake, DataDir::Isolated);
    assert!(matches!(
        source.browse("git", 10),
        Err(SourceError::Unavailable(reason)) if reason.contains("more output")
    ));
}

#[test]
fn stderr_past_the_cap_is_dropped_and_the_call_succeeds() {
    let mut noisy = script();
    noisy["stderr_bytes"] = serde_json::json!({ "get": 1024 * 1024 });
    let fake = Fake::new(noisy);
    let source = unlocked(&fake, DataDir::Isolated);
    source
        .fetch(uuid(GITHUB), ExternalKind::Password)
        .expect("fetch despite stderr noise");
}

#[test]
fn the_compromised_release_is_refused() {
    let mut bad = script();
    bad["version"] = "2026.4.0".into();
    let fake = Fake::new(bad);
    let source = fake.source(DataDir::Isolated);
    match source.unlock(password(PASSWORD)) {
        Err(SourceError::Unavailable(reason)) => assert!(reason.contains("2026.4.0"), "{reason}"),
        other => panic!("not refused: {other:?}"),
    }
    assert!(fake.calls_named("unlock").is_empty());
    assert!(matches!(source.state(), SourceState::Unavailable(_)));
}

#[test]
fn a_compromised_npm_install_is_refused_without_running_it() {
    let fake = Fake::new(script());
    let package = fake
        .bin_dir()
        .join("node_modules")
        .join("@bitwarden")
        .join("cli");
    std::fs::create_dir_all(&package).expect("package dir");
    std::fs::write(
        package.join("package.json"),
        r#"{"name":"@bitwarden/cli","version":"2026.4.0"}"#,
    )
    .expect("package.json");
    let source = fake.source(DataDir::Isolated);
    assert!(matches!(
        source.unlock(password(PASSWORD)),
        Err(SourceError::Unavailable(reason)) if reason.contains("2026.4.0")
    ));
    assert!(fake.calls().is_empty(), "the CLI was run");
}

#[test]
fn an_account_that_is_not_signed_in_is_unavailable() {
    let mut signed_out = script();
    signed_out["status"] = "unauthenticated".into();
    let fake = Fake::new(signed_out);
    let source = fake.source(DataDir::Isolated);
    assert_eq!(
        source.unlock(password(PASSWORD)),
        Err(SourceError::Unavailable(SIGN_IN_REASON.to_owned()))
    );
    assert_eq!(
        source.state(),
        SourceState::Unavailable(SIGN_IN_REASON.to_owned())
    );
    assert_eq!(
        source.refresh_state(),
        SourceState::Unavailable(SIGN_IN_REASON.to_owned())
    );

    fake.set_script(&script());
    assert_eq!(source.refresh_state(), SourceState::Locked);
    source
        .unlock(password(PASSWORD))
        .expect("unlock after login");
}

#[test]
fn lock_drops_the_session_and_runs_bw_lock_without_waiting() {
    let mut slow_lock = script();
    slow_lock["sleep_ms"] = serde_json::json!({ "lock": 1500 });
    let fake = Fake::new(slow_lock);
    let source = unlocked(&fake, DataDir::Isolated);
    let started = Instant::now();
    source.lock();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(source.state(), SourceState::Locked);
    assert_eq!(
        source.fetch(uuid(GITHUB), ExternalKind::Password).err(),
        Some(SourceError::Locked)
    );
    let call = fake
        .wait_for_call("lock", Duration::from_secs(20))
        .expect("bw lock ran");
    assert_eq!(call.env(SESSION_VAR), None);

    // An unlock right after waits for that `bw lock`, which would end its new session.
    source.unlock(password(PASSWORD)).expect("unlock");
    assert!(fake.finished("lock"));
    source.lock();
    source.lock();
    let deadline = Instant::now() + Duration::from_secs(20);
    while fake.calls_named("lock").len() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        fake.calls_named("lock").len(),
        2,
        "a lock of a locked source runs nothing more"
    );
}

#[test]
fn dropping_an_unlocked_source_runs_bw_lock_before_returning() {
    let mut slow_lock = script();
    slow_lock["sleep_ms"] = serde_json::json!({ "lock": 800 });
    let fake = Fake::new(slow_lock);
    let source = unlocked(&fake, DataDir::Isolated);
    drop(source);
    assert!(
        fake.finished("lock"),
        "the drop returned before bw lock ended"
    );
    assert_eq!(fake.calls_named("lock").len(), 1);
}

#[test]
fn dropping_a_locked_source_runs_nothing() {
    let fake = Fake::new(script());
    drop(fake.source(DataDir::Isolated));
    std::thread::sleep(Duration::from_millis(300));
    assert!(fake.calls().is_empty());
}

#[test]
fn a_timed_out_unlock_is_followed_by_bw_lock() {
    let mut slow_unlock = script();
    slow_unlock["sleep_ms"] = serde_json::json!({ "unlock": 3000 });
    let fake = Fake::new(slow_unlock);
    let source = fake.source(DataDir::Isolated).with_limits(Limits {
        unlock_timeout: Duration::from_millis(300),
        call_timeout: Duration::from_secs(30),
        ..Limits::default()
    });
    assert_eq!(source.unlock(password(PASSWORD)), Err(SourceError::Timeout));
    assert_eq!(source.state(), SourceState::Locked);
    assert!(source.wait_for_locks(Duration::from_secs(20)));
    let call = fake.calls_named("lock");
    assert_eq!(call.len(), 1, "no bw lock after the timed-out unlock");
    assert_eq!(call[0].env(SESSION_VAR), None);
}

#[test]
fn locking_a_source_that_never_unlocked_runs_nothing() {
    let fake = Fake::new(script());
    let source = fake.source(DataDir::Isolated);
    source.lock();
    std::thread::sleep(Duration::from_millis(300));
    assert!(fake.calls().is_empty());
}

#[test]
fn a_missing_or_relative_executable_is_unavailable() {
    let fake = Fake::new(script());
    let missing = fake.source_for(fake.root().join("no-such-bw"), DataDir::Isolated);
    assert!(matches!(
        missing.unlock(password(PASSWORD)),
        Err(SourceError::Unavailable(_))
    ));
    let relative = fake.source_for("bw".into(), DataDir::Isolated);
    assert!(matches!(relative.state(), SourceState::Unavailable(_)));
    assert!(relative.login_command().is_none());
}

/// An npm install on Windows is a `bw.cmd` shim run through `cmd.exe`; search text with
/// shell metacharacters must reach the CLI unchanged.
#[cfg(windows)]
#[test]
fn a_cmd_shim_passes_search_text_through_unchanged() {
    let fake = Fake::new(script());
    let real = fake.bin_dir().join("bw-real.exe");
    std::fs::rename(&fake.exe, &real).expect("rename");
    let shim = fake.bin_dir().join("bw.cmd");
    std::fs::write(&shim, "@\"%~dp0bw-real.exe\" %*\r\n").expect("shim");
    let source = fake.source_for(shim, DataDir::Isolated);
    source
        .unlock(password(PASSWORD))
        .expect("unlock through the shim");
    let term = r#"a&b "c" %PATH% ^|<>"#;
    assert_eq!(source.browse(term, 10), Ok(Vec::new()));
    let call = &fake.calls_named("list")[0];
    assert_eq!(call.args[3], term);
}
