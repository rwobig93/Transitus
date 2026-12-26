//! Session logging: filename templating, policy, rotation, permissions,
//! raw and plain-text content and deterministic teardown.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use transitus_core::settings::{AdminPolicy, UserSettings, resolve_settings};
use transitus_term::gate::DenyAll;
use transitus_term::grid::Grid;
use transitus_term::parser::TermParser;
use transitus_term::reply::NullReply;
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};
use transitus_term::session_log::{
    DEFAULT_FILENAME_TEMPLATE, LogMode, LogRetention, LogToken, SessionLogConfig, SessionLogError,
    SessionLogPolicy, SessionLogger, SessionMetadata, SweepReport, resolve_file_name,
    validate_template,
};

/// 2023-11-14T22:13:20Z
const EPOCH_2023: u64 = 1_700_000_000;

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn meta() -> SessionMetadata {
    SessionMetadata {
        session: "core-sw1".into(),
        host: "10.0.0.1".into(),
        ..SessionMetadata::default()
    }
}

fn config(dir: &Path, mode: LogMode) -> SessionLogConfig {
    SessionLogConfig {
        enabled: true,
        mode,
        directory: dir.to_owned(),
        filename_template: "{session}.log".into(),
        ..SessionLogConfig::default()
    }
}

fn start(config: &SessionLogConfig) -> SessionLogger {
    SessionLogger::start_with_clock(config, &meta(), SessionLogPolicy::unrestricted(), || {
        at(EPOCH_2023)
    })
    .expect("start")
}

fn parser() -> TermParser {
    TermParser::new(
        Grid::new(24, 80),
        Scrollback::new(ScrollbackConfig::default()),
        Box::new(DenyAll),
        Box::new(NullReply),
    )
}

fn read_all(paths: &[PathBuf]) -> Vec<u8> {
    paths
        .iter()
        .flat_map(|p| fs::read(p).expect("read segment"))
        .collect()
}

#[test]
fn filename_template_resolves_session_host_date_time() {
    let name = resolve_file_name(
        "{host}_{session}_{date}_{time}.log",
        &meta(),
        at(EPOCH_2023),
    )
    .expect("resolve");
    assert_eq!(name, "10.0.0.1_core-sw1_2023-11-14_221320.log");
}

#[test]
fn filename_values_are_sanitized_and_bad_templates_rejected() {
    let hostile = SessionMetadata {
        session: "../../etc/pass wd".into(),
        host: ".hidden".into(),
        ..SessionMetadata::default()
    };
    let name = resolve_file_name("{session}-{host}.log", &hostile, at(0)).expect("resolve");
    assert_eq!(name, "etc_pass_wd-hidden.log");
    assert!(!name.contains(['/', '\\']));

    for bad in [
        "{nope}.log",
        "{session",
        "a}b",
        "sub/{session}.log",
        "",
        "..",
        "{session}:x",
    ] {
        assert!(
            matches!(
                resolve_file_name(bad, &meta(), at(0)),
                Err(SessionLogError::InvalidTemplate(_))
            ),
            "template {bad:?} should be rejected"
        );
    }
}

#[test]
fn default_config_is_disabled_and_refuses_to_start() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = SessionLogConfig {
        directory: dir.path().to_owned(),
        ..SessionLogConfig::default()
    };
    assert!(!cfg.enabled);
    let err = SessionLogger::start(&cfg, &meta(), SessionLogPolicy::unrestricted())
        .err()
        .expect("must refuse");
    assert!(matches!(err, SessionLogError::NotEnabled));
    assert_eq!(fs::read_dir(dir.path()).expect("dir").count(), 0);
}

#[test]
fn policy_forced_off_refuses_and_creates_no_file() {
    let root = tempfile::tempdir().expect("tempdir");
    let dir = root.path().join("logs");
    let cfg = config(&dir, LogMode::Raw);

    // User enabled it, admin policy locks it to false.
    let user = UserSettings {
        session_logging_default: true,
        ..UserSettings::default()
    };
    let admin = AdminPolicy {
        session_logging_default: Some(false),
        ..AdminPolicy::default()
    };
    let (effective, locked) = resolve_settings(&admin, Some(&user), &UserSettings::default());
    let policy = SessionLogPolicy::from_settings(&effective, &locked);
    assert!(policy.is_forced_off());

    let err = SessionLogger::start(&cfg, &meta(), policy)
        .err()
        .expect("must refuse");
    assert!(matches!(err, SessionLogError::DisabledByPolicy));
    assert!(!dir.exists(), "no directory or file may be created");
}

#[test]
fn policy_only_forces_off_when_locked_false() {
    let user = UserSettings {
        session_logging_default: false,
        ..UserSettings::default()
    };
    let (effective, locked) = resolve_settings(
        &AdminPolicy::default(),
        Some(&user),
        &UserSettings::default(),
    );
    assert!(!SessionLogPolicy::from_settings(&effective, &locked).is_forced_off());

    let admin_on = AdminPolicy {
        session_logging_default: Some(true),
        ..AdminPolicy::default()
    };
    let (effective, locked) = resolve_settings(&admin_on, Some(&user), &UserSettings::default());
    assert!(!SessionLogPolicy::from_settings(&effective, &locked).is_forced_off());
}

#[test]
fn raw_mode_is_byte_for_byte() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logger = start(&config(dir.path(), LogMode::Raw));
    assert!(logger.text_sink().is_none());
    let input: Vec<u8> = (0..=255u8)
        .chain(*b"\x1b[31mred\x1b[0m\r\n\xff\xfe")
        .collect();
    let (a, b) = input.split_at(97);
    logger.log_raw(a);
    logger.log_raw(b);
    logger.close().expect("close");
    assert_eq!(read_all(&logger.segment_paths()), input);
}

#[test]
fn plain_text_mode_strips_escapes_and_keeps_text() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logger = start(&config(dir.path(), LogMode::PlainText));
    let mut p = parser();
    p.set_text_sink(logger.text_sink());

    let input = b"\x1b[1;31mred\x1b[0m text\r\n\x1b]0;title\x07\x1b[2Jsecond\tline\r\n";
    let mut rest: &[u8] = input;
    while !rest.is_empty() {
        logger.log_raw(rest); // no-op in plain-text mode
        rest = &rest[p.feed(rest)..];
    }
    logger.close().expect("close");

    let logged = String::from_utf8(read_all(&logger.segment_paths())).expect("utf8");
    assert_eq!(logged, "red text\nsecond\tline\n");
}

#[test]
fn timestamps_prefix_each_line_in_both_modes() {
    let dir = tempfile::tempdir().expect("tempdir");
    for (mode, name) in [(LogMode::Raw, "raw.log"), (LogMode::PlainText, "text.log")] {
        let mut cfg = config(dir.path(), mode);
        cfg.timestamps = true;
        cfg.filename_template = name.into();
        let logger = start(&cfg);
        // A line split across writes is stamped once.
        let mut sink = logger.text_sink();
        for chunk in [&b"one\ntw"[..], b"o\n\nthree"] {
            match sink.as_mut() {
                Some(s) => s.text(std::str::from_utf8(chunk).expect("utf8")),
                None => logger.log_raw(chunk),
            }
        }
        logger.close().expect("close");
        let ts = "2023-11-14T22:13:20.000Z ";
        let expected = format!("{ts}one\n{ts}two\n{ts}\n{ts}three");
        assert_eq!(
            String::from_utf8(read_all(&logger.segment_paths())).expect("utf8"),
            expected,
            "{mode:?}"
        );
    }
}

#[test]
fn rotation_at_threshold_loses_no_data() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config(dir.path(), LogMode::Raw);
    cfg.max_segment_bytes = Some(100);
    let logger = start(&cfg);

    let mut expected = Vec::new();
    for i in 0..40u8 {
        let chunk = vec![b'a' + (i % 26); 7 + usize::from(i % 5) * 11];
        logger.log_raw(&chunk);
        expected.extend_from_slice(&chunk);
    }
    // One write bigger than the threshold lands whole in its own segment.
    let big = vec![b'#'; 250];
    logger.log_raw(&big);
    expected.extend_from_slice(&big);
    logger.log_raw(b"tail");
    expected.extend_from_slice(b"tail");
    logger.close().expect("close");

    let paths = logger.segment_paths();
    assert!(paths.len() > 3, "expected several segments: {paths:?}");
    assert_eq!(paths[0].file_name().expect("name"), "core-sw1.log");
    assert_eq!(paths[1].file_name().expect("name"), "core-sw1.1.log");
    assert_eq!(read_all(&paths), expected);
    for p in &paths {
        let len = fs::metadata(p).expect("meta").len();
        assert!(len <= 100 || len == 250, "{p:?} is {len} bytes");
    }
}

#[test]
fn rotation_skips_full_leftover_segments_without_truncating_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join("core-sw1.1.log"), vec![b'x'; 500]).expect("seed");
    let mut cfg = config(dir.path(), LogMode::Raw);
    cfg.max_segment_bytes = Some(100);
    let logger = start(&cfg);
    logger.log_raw(&[b'1'; 80]);
    logger.log_raw(&[b'2'; 80]);
    logger.close().expect("close");

    assert_eq!(
        fs::read(dir.path().join("core-sw1.1.log")).expect("read"),
        vec![b'x'; 500]
    );
    let paths = logger.segment_paths();
    assert_eq!(read_all(&paths[..1]), vec![b'1'; 80]);
    assert_eq!(
        fs::read(paths.last().expect("last")).expect("read"),
        vec![b'2'; 80]
    );
    assert_eq!(
        paths.last().expect("last").file_name().expect("name"),
        "core-sw1.2.log"
    );
}

#[test]
fn timestamped_rotation_splits_on_line_boundaries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = config(dir.path(), LogMode::Raw);
    cfg.timestamps = true;
    cfg.max_segment_bytes = Some(90);
    let logger = start(&cfg);
    logger.log_raw(b"aaaaaaaaaa\nbbbbbbbbbb\ncccccccccc\ndddddddddd\n");
    logger.close().expect("close");

    let paths = logger.segment_paths();
    assert!(paths.len() > 1);
    for p in &paths {
        let text = fs::read_to_string(p).expect("read");
        assert!(text.ends_with('\n'), "{p:?} split mid-line: {text:?}");
        assert!(text.lines().all(|l| l.starts_with("2023-")));
    }
    let all = String::from_utf8(read_all(&paths)).expect("utf8");
    assert_eq!(all.lines().count(), 4);
}

#[cfg(unix)]
#[test]
fn files_are_owner_only_and_new_directory_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().expect("tempdir");
    let dir = root.path().join("nested").join("logs");
    let mut cfg = config(&dir, LogMode::Raw);
    cfg.max_segment_bytes = Some(10);
    let logger = start(&cfg);
    logger.log_raw(b"0123456789");
    logger.log_raw(b"abcdefghij");
    logger.close().expect("close");

    let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    let paths = logger.segment_paths();
    assert_eq!(paths.len(), 2);
    for p in &paths {
        assert_eq!(mode(p), 0o600, "{p:?}");
    }
}

#[cfg(unix)]
#[test]
fn preexisting_loose_file_is_tightened_and_existing_dir_untouched() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).expect("chmod dir");
    let file = dir.path().join("core-sw1.log");
    fs::write(&file, b"old\n").expect("seed");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("chmod file");

    let logger = start(&config(dir.path(), LogMode::Raw));
    logger.log_raw(b"new\n");
    logger.close().expect("close");

    let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(dir.path()), 0o755);
    assert_eq!(fs::read(&file).expect("read"), b"old\nnew\n");
}

#[cfg(unix)]
#[test]
fn symlink_target_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let victim = dir.path().join("victim");
    fs::write(&victim, b"keep").expect("seed");
    std::os::unix::fs::symlink(&victim, dir.path().join("core-sw1.log")).expect("symlink");

    let err = SessionLogger::start(
        &config(dir.path(), LogMode::Raw),
        &meta(),
        SessionLogPolicy::unrestricted(),
    )
    .err()
    .expect("must refuse");
    assert!(matches!(err, SessionLogError::Symlink(_)));
    assert_eq!(fs::read(&victim).expect("read"), b"keep");
}

// Windows: the log inherits the directory ACL (no per-file ACL is applied and no
// ACL inspection helper exists in transitus-core), so nothing is asserted there.

#[test]
fn drop_flushes_and_stops_writing_through_a_live_sink() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logger = start(&config(dir.path(), LogMode::PlainText));
    let path = logger.current_path();
    let mut sink = logger.text_sink().expect("sink");
    sink.text("buffered\n");

    drop(logger);
    // The writer finishes on its own thread.
    let deadline = Instant::now() + Duration::from_secs(60);
    while fs::read(&path).expect("read") != b"buffered\n" {
        assert!(Instant::now() < deadline, "the rest was not written");
        std::thread::sleep(Duration::from_millis(2));
    }

    // The sink outlives the logger (as it would inside a parser) but writes nothing.
    sink.text("late\n");
    assert_eq!(fs::read(&path).expect("read"), b"buffered\n");
}

#[test]
fn close_releases_the_handle_even_with_a_live_sink() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logger = start(&config(dir.path(), LogMode::PlainText));
    let path = logger.current_path();
    let mut sink = logger.text_sink().expect("sink");
    assert!(logger.is_open());
    assert!(open_handles_to(&path).is_none_or(|n| n == 1));

    logger.close().expect("close");
    logger.close().expect("close is idempotent");
    assert!(!logger.is_open());
    assert_eq!(open_handles_to(&path).unwrap_or(0), 0, "handle leaked");

    sink.text("ignored");
    assert!(logger.take_error().is_none());
    assert_eq!(fs::read(&path).expect("read"), b"");
}

/// Number of this process's open descriptors pointing at `path` (Linux only).
fn open_handles_to(path: &Path) -> Option<usize> {
    let fds = fs::read_dir("/proc/self/fd").ok()?;
    let target = fs::canonicalize(path).ok()?;
    Some(
        fds.filter_map(Result::ok)
            .filter_map(|e| fs::read_link(e.path()).ok())
            .filter(|l| *l == target)
            .count(),
    )
}

const DAY: u64 = 24 * 60 * 60;

fn touch(path: &Path, modified: SystemTime) {
    fs::write(path, b"x").expect("write");
    fs::File::options()
        .write(true)
        .open(path)
        .expect("open")
        .set_modified(modified)
        .expect("set_modified");
}

#[test]
fn retention_deletes_only_old_regular_log_files_directly_in_the_folder() {
    let root = tempfile::tempdir().expect("tempdir");
    let dir = root.path().join("logs");
    fs::create_dir(&dir).expect("dir");
    let old = at(EPOCH_2023);
    let now = at(EPOCH_2023 + 10 * DAY);
    touch(&dir.join("old.log"), old);
    touch(&dir.join("old.1.log"), old);
    touch(&dir.join("new.log"), at(EPOCH_2023 + 9 * DAY));
    touch(&dir.join("old.txt"), old);
    touch(&dir.join("old.log.bak"), old);
    let nested = dir.join("nested");
    fs::create_dir(&nested).expect("nested");
    touch(&nested.join("old.log"), old);
    #[cfg(unix)]
    {
        let outside = root.path().join("outside.log");
        touch(&outside, old);
        std::os::unix::fs::symlink(&outside, dir.join("link.log")).expect("symlink");
    }

    let report = LogRetention::sweep(&dir, LogRetention::age_of_days(5), now);

    assert_eq!(report.deleted, 2, "{report:?}");
    assert_eq!(report.skipped, 0);
    assert!(!dir.join("old.log").exists());
    assert!(!dir.join("old.1.log").exists());
    for kept in ["new.log", "old.txt", "old.log.bak", "nested/old.log"] {
        assert!(dir.join(kept).exists(), "{kept} must stay");
    }
    #[cfg(unix)]
    {
        assert!(
            root.path().join("outside.log").exists(),
            "link target must stay"
        );
        assert!(
            dir.join("link.log").symlink_metadata().is_ok(),
            "link must stay"
        );
    }
}

#[test]
fn retention_keeps_a_file_exactly_at_the_limit_and_one_modified_in_the_future() {
    let dir = tempfile::tempdir().expect("tempdir");
    let now = at(EPOCH_2023 + 10 * DAY);
    touch(&dir.path().join("edge.log"), at(EPOCH_2023 + 5 * DAY));
    touch(&dir.path().join("future.log"), at(EPOCH_2023 + 11 * DAY));

    let report = LogRetention::sweep(dir.path(), LogRetention::age_of_days(5), now);

    assert_eq!(report, SweepReport::default());
    assert!(dir.path().join("edge.log").exists());
    assert!(dir.path().join("future.log").exists());
}

#[test]
fn retention_of_a_missing_folder_is_an_empty_report() {
    let dir = tempfile::tempdir().expect("tempdir");
    let report = LogRetention::sweep(
        &dir.path().join("absent"),
        LogRetention::age_of_days(1),
        at(EPOCH_2023),
    );
    assert_eq!(report, SweepReport::default());
}

#[test]
fn retention_days_convert_to_whole_days() {
    assert_eq!(LogRetention::age_of_days(1), Duration::from_secs(DAY));
    assert_eq!(
        LogRetention::age_of_days(3650),
        Duration::from_secs(3650 * DAY)
    );
}

fn full_meta() -> SessionMetadata {
    SessionMetadata {
        protocol: "ssh".into(),
        folder: "Lab".into(),
        user: "admin".into(),
        port: Some(22),
        ..meta()
    }
}

fn default_config(dir: &Path) -> SessionLogConfig {
    SessionLogConfig {
        filename_template: DEFAULT_FILENAME_TEMPLATE.into(),
        ..config(dir, LogMode::Raw)
    }
}

/// A settable clock shared between a test and the logger it drives.
struct TestClock(Arc<AtomicU64>);

impl TestClock {
    fn new(secs: u64) -> Self {
        Self(Arc::new(AtomicU64::new(secs)))
    }

    fn set(&self, secs: u64) {
        self.0.store(secs, Ordering::SeqCst);
    }

    fn reader(&self) -> impl Fn() -> SystemTime + Send + 'static + use<> {
        let shared = Arc::clone(&self.0);
        move || at(shared.load(Ordering::SeqCst))
    }
}

fn start_as(config: &SessionLogConfig, meta: &SessionMetadata, clock: &TestClock) -> SessionLogger {
    SessionLogger::start_with_clock(
        config,
        meta,
        SessionLogPolicy::unrestricted(),
        clock.reader(),
    )
    .expect("start")
}

fn names(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(dir)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    found.sort();
    found
}

/// 2023-11-14T23:59:50Z, ten seconds before UTC midnight.
const BEFORE_MIDNIGHT: u64 = 1_700_006_390;

#[test]
fn the_default_name_is_the_local_date_and_the_session() {
    assert_eq!(
        resolve_file_name(DEFAULT_FILENAME_TEMPLATE, &meta(), at(EPOCH_2023)).expect("resolve"),
        "2023-11-14_core-sw1.log"
    );
    let east = SessionMetadata {
        utc_offset_seconds: 3 * 3600,
        ..meta()
    };
    assert_eq!(
        resolve_file_name(DEFAULT_FILENAME_TEMPLATE, &east, at(EPOCH_2023)).expect("resolve"),
        "2023-11-15_core-sw1.log",
        "22:13 UTC is already the next day three hours east"
    );
    let west = SessionMetadata {
        utc_offset_seconds: -23 * 3600,
        ..meta()
    };
    assert_eq!(
        resolve_file_name(DEFAULT_FILENAME_TEMPLATE, &west, at(EPOCH_2023)).expect("resolve"),
        "2023-11-13_core-sw1.log"
    );
}

#[test]
fn every_token_resolves_and_is_described() {
    for token in LogToken::ALL {
        assert!(!token.description().is_empty(), "{token:?}");
        assert_eq!(LogToken::from_name(token.name()), Some(token));
        let template = format!("{{{}}}", token.name());
        assert!(token.is_used_in(&template));
        let name = resolve_file_name(&template, &full_meta(), at(EPOCH_2023));
        assert!(
            name.as_ref().is_ok_and(|n| n.len() > ".log".len()),
            "{token:?}: {name:?}"
        );
    }
    let all: String = LogToken::ALL
        .iter()
        .map(|t| format!("{{{}}}", t.name()))
        .collect::<Vec<_>>()
        .join("_");
    assert_eq!(
        resolve_file_name(&all, &full_meta(), at(EPOCH_2023)).expect("resolve"),
        "2023-11-14_221320_2023_11_14_22_13_20_core-sw1_10.0.0.1_ssh_Lab_admin_22.log"
    );
    assert!(!LogToken::Date.is_used_in("{session}.log"));
    assert_eq!(LogToken::from_name("nope"), None);
    assert!(matches!(
        resolve_file_name("{nope}", &meta(), at(0)),
        Err(SessionLogError::InvalidTemplate(_))
    ));
}

#[test]
fn a_missing_value_leaves_no_run_of_separators() {
    for (template, expected) in [
        (
            "{session}_{user}_{port}_{host}.log",
            "core-sw1_10.0.0.1.log",
        ),
        ("{date}_{user}.log", "2023-11-14.log"),
        ("{user}_{session}", "core-sw1.log"),
        ("{session}-{folder}.log", "core-sw1.log"),
    ] {
        assert_eq!(
            resolve_file_name(template, &meta(), at(EPOCH_2023)).expect("resolve"),
            expected,
            "{template}"
        );
    }
}

#[test]
fn hostile_values_never_escape_the_folder() {
    let hostile = [
        "../../etc/x",
        "CON",
        "DOM\\user@x",
        "日本語",
        "",
        "...",
        "a:b*c",
    ];
    for value in hostile {
        let meta = SessionMetadata {
            session: value.into(),
            folder: value.into(),
            protocol: value.into(),
            user: value.into(),
            host: "h".into(),
            ..SessionMetadata::default()
        };
        let name = resolve_file_name(
            "{folder}_{protocol}_{user}_{session}_{host}.log",
            &meta,
            at(0),
        )
        .expect("resolve");
        assert!(!name.contains(['/', '\\', ':', '*']), "{name}");
        assert!(!name.starts_with(['.', '_', '-']), "{name}");
        assert!(name.len() > ".log".len(), "{name}");
    }
    let alone = |session: &str| {
        resolve_file_name(
            "{session}.log",
            &SessionMetadata {
                session: session.into(),
                ..SessionMetadata::default()
            },
            at(0),
        )
    };
    assert_eq!(alone("CON").expect("device name"), "_CON.log");
    assert_eq!(alone("com1").expect("device name"), "_com1.log");
    assert_eq!(alone("DOM\\user@x").expect("resolve"), "DOM_user_x.log");
    assert!(matches!(
        alone(""),
        Err(SessionLogError::InvalidTemplate(_))
    ));
    assert!(matches!(
        alone("日本語"),
        Err(SessionLogError::InvalidTemplate(_))
    ));
}

#[test]
fn a_name_always_ends_in_log_and_stays_short() {
    let name = |template: &str| resolve_file_name(template, &meta(), at(0)).expect("resolve");
    assert_eq!(name("{session}"), "core-sw1.log");
    assert_eq!(name("{session}.txt"), "core-sw1.txt.log");
    assert_eq!(name("x.LOG"), "x.LOG");
    assert!(matches!(
        resolve_file_name(".log", &meta(), at(0)),
        Err(SessionLogError::InvalidTemplate(_))
    ));

    let long = SessionMetadata {
        session: "a".repeat(400),
        ..meta()
    };
    let name = resolve_file_name("{date}_{session}.log", &long, at(0)).expect("resolve");
    assert!(name.len() <= 150, "{} bytes", name.len());
    assert!(name.starts_with("1970-01-01_aaa") && name.ends_with(".log"));
}

#[test]
fn same_day_connections_append_behind_a_separator() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = default_config(dir.path());
    let clock = TestClock::new(EPOCH_2023);
    let line = "--- 2023-11-14T22:13:20+00:00 | core-sw1 | ssh admin@10.0.0.1:22 ---\n";

    let first = start_as(&cfg, &full_meta(), &clock);
    first.begin_connection();
    first.log_raw(b"one\n");
    first.close().expect("close");
    let path = first.current_path();
    let before = fs::read(&path).expect("read");
    assert_eq!(
        String::from_utf8(before.clone()).expect("utf8"),
        format!("{line}one\n")
    );

    let second = start_as(&cfg, &full_meta(), &clock);
    assert_eq!(second.current_path(), path, "same file, no suffix");
    second.begin_connection();
    second.log_raw(b"two\n");
    second.close().expect("close");

    let all = fs::read(&path).expect("read");
    assert!(all.starts_with(&before), "the first bytes are untouched");
    assert_eq!(
        String::from_utf8(all).expect("utf8"),
        format!("{line}one\n\n{line}two\n")
    );
    assert_eq!(names(dir.path()), ["2023-11-14_core-sw1.log"]);
}

#[test]
fn the_separator_omits_missing_parts_and_strips_controls() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = default_config(dir.path());
    let serial = SessionMetadata {
        session: "con\u{1b}[31m\nsole".into(),
        host: "COM3".into(),
        protocol: "serial".into(),
        utc_offset_seconds: -(5 * 3600 + 30 * 60),
        ..SessionMetadata::default()
    };
    let logger = start_as(&cfg, &serial, &TestClock::new(EPOCH_2023));
    logger.log_raw(b"partial");
    logger.begin_connection();
    logger.close().expect("close");
    assert_eq!(
        String::from_utf8(read_all(&logger.segment_paths())).expect("utf8"),
        "partial\n--- 2023-11-14T16:43:20-05:30 | con[31msole | serial COM3 ---\n"
    );

    let bare = SessionLogger::start_with_clock(
        &SessionLogConfig {
            filename_template: "bare.log".into(),
            ..default_config(dir.path())
        },
        &SessionMetadata::default(),
        SessionLogPolicy::unrestricted(),
        || at(EPOCH_2023),
    )
    .expect("start");
    bare.begin_connection();
    bare.close().expect("close");
    assert_eq!(
        fs::read_to_string(bare.current_path()).expect("read"),
        "--- 2023-11-14T22:13:20+00:00 ---\n"
    );
}

#[test]
fn a_name_held_by_a_live_logger_gets_a_numbered_variant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = default_config(dir.path());
    let clock = TestClock::new(EPOCH_2023);

    let first = start_as(&cfg, &meta(), &clock);
    let second = start_as(&cfg, &meta(), &clock);
    first.log_raw(b"first line\n");
    second.log_raw(b"second line\n");
    first.log_raw(b"first again\n");
    second.log_raw(b"second again\n");
    assert_eq!(
        first.current_path().file_name().expect("name"),
        "2023-11-14_core-sw1.log"
    );
    assert_eq!(
        second.current_path().file_name().expect("name"),
        "2023-11-14_core-sw1-2.log"
    );
    first.close().expect("close");
    second.close().expect("close");
    assert_eq!(
        fs::read(first.current_path()).expect("read"),
        b"first line\nfirst again\n"
    );
    assert_eq!(
        fs::read(second.current_path()).expect("read"),
        b"second line\nsecond again\n"
    );

    // Closed loggers free their names again, and a dropped one does too.
    let third = start_as(&cfg, &meta(), &clock);
    assert_eq!(third.current_path(), first.current_path());
    third.log_raw(b"third\n");
    drop(third);
    let fourth = start_as(&cfg, &meta(), &clock);
    assert_eq!(fourth.current_path(), first.current_path());
    assert_eq!(
        names(dir.path()),
        ["2023-11-14_core-sw1-2.log", "2023-11-14_core-sw1.log"]
    );
    fourth.log_raw(b"fourth\n");
    fourth.close().expect("close");
    assert_eq!(
        fs::read(first.current_path()).expect("read"),
        b"first line\nfirst again\nthird\nfourth\n"
    );
}

#[test]
fn two_sessions_that_sanitize_to_one_name_do_not_share_a_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = default_config(dir.path());
    let clock = TestClock::new(EPOCH_2023);
    let named = |session: &str| SessionMetadata {
        session: session.into(),
        ..meta()
    };
    let a = start_as(&cfg, &named("core sw"), &clock);
    let b = start_as(&cfg, &named("core/sw"), &clock);
    assert_ne!(a.current_path(), b.current_path());
    assert_eq!(
        b.current_path().file_name().expect("name"),
        "2023-11-14_core_sw-2.log"
    );
}

#[test]
fn at_most_ninety_nine_loggers_share_one_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = default_config(dir.path());
    let clock = TestClock::new(EPOCH_2023);
    let live: Vec<SessionLogger> = (0..99).map(|_| start_as(&cfg, &meta(), &clock)).collect();
    assert_eq!(
        live[98].current_path().file_name().expect("name"),
        "2023-11-14_core-sw1-99.log"
    );
    let err = SessionLogger::start_with_clock(
        &cfg,
        &meta(),
        SessionLogPolicy::unrestricted(),
        clock.reader(),
    )
    .err()
    .expect("the hundredth is refused");
    assert!(matches!(err, SessionLogError::Io(_)), "{err}");
    assert_eq!(names(dir.path()).len(), 99);
}

#[test]
fn an_open_logger_moves_to_the_next_local_day_behind_a_separator() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = default_config(dir.path());
    let clock = TestClock::new(BEFORE_MIDNIGHT);
    let logger = start_as(&cfg, &meta(), &clock);
    logger.begin_connection();
    logger.log_raw(b"before\n");

    clock.set(BEFORE_MIDNIGHT + 20);
    logger.log_raw(b"after\n");
    let paths = logger.segment_paths();

    // The old day's name is free again while the logger is still open, the new one is held.
    let old_day = start_as(&cfg, &meta(), &TestClock::new(BEFORE_MIDNIGHT));
    assert_eq!(old_day.current_path(), paths[0]);
    let new_day = start_as(&cfg, &meta(), &TestClock::new(BEFORE_MIDNIGHT + 20));
    assert_eq!(
        new_day.current_path().file_name().expect("name"),
        "2023-11-15_core-sw1-2.log"
    );
    logger.close().expect("close");

    assert_eq!(paths.len(), 2);
    assert_eq!(
        paths[0].file_name().expect("name"),
        "2023-11-14_core-sw1.log"
    );
    assert_eq!(
        paths[1].file_name().expect("name"),
        "2023-11-15_core-sw1.log"
    );
    assert_eq!(logger.current_path(), paths[1]);
    assert_eq!(
        fs::read_to_string(&paths[0]).expect("read"),
        "--- 2023-11-14T23:59:50+00:00 | core-sw1 | 10.0.0.1 ---\nbefore\n"
    );
    assert_eq!(
        fs::read_to_string(&paths[1]).expect("read"),
        "--- 2023-11-15T00:00:10+00:00 | core-sw1 | 10.0.0.1 ---\nafter\n"
    );
}

#[test]
fn a_name_without_a_date_keeps_one_file_across_midnight() {
    // A time of day alone does not make a name daily either.
    for template in ["{session}.log", "{session}_{time}.log"] {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = SessionLogConfig {
            filename_template: template.into(),
            ..config(dir.path(), LogMode::Raw)
        };
        let clock = TestClock::new(BEFORE_MIDNIGHT);
        let logger = start_as(&cfg, &meta(), &clock);
        logger.log_raw(b"before\n");
        clock.set(BEFORE_MIDNIGHT + 20);
        logger.log_raw(b"after\n");
        logger.close().expect("close");

        assert_eq!(logger.segment_paths().len(), 1, "{template}");
        assert_eq!(
            fs::read(logger.current_path()).expect("read"),
            b"before\nafter\n"
        );
    }
}

#[test]
fn the_local_offset_decides_when_the_day_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = default_config(dir.path());
    let clock = TestClock::new(BEFORE_MIDNIGHT);
    let east = SessionMetadata {
        utc_offset_seconds: 3 * 3600,
        ..meta()
    };
    let logger = start_as(&cfg, &east, &clock);
    assert_eq!(
        logger.current_path().file_name().expect("name"),
        "2023-11-15_core-sw1.log"
    );

    // UTC midnight is 03:00 here: the day goes on.
    clock.set(BEFORE_MIDNIGHT + 20);
    logger.log_raw(b"one\n");
    assert_eq!(logger.segment_paths().len(), 1);

    // Local midnight is 21:00 UTC.
    clock.set(BEFORE_MIDNIGHT + 21 * 3600 + 20);
    logger.log_raw(b"two\n");
    let paths = logger.segment_paths();
    assert_eq!(paths.len(), 2);
    assert_eq!(
        paths[1].file_name().expect("name"),
        "2023-11-16_core-sw1.log"
    );
}

#[test]
fn validate_template_accepts_every_token_and_rejects_unusable_formats() {
    for good in [
        DEFAULT_FILENAME_TEMPLATE,
        "{date}_{session}_{user}.log",
        "{host}_{port}_{date}.log",
        "{user}.log",
        "{session}",
    ] {
        assert!(validate_template(good).is_ok(), "{good}");
    }
    for bad in [
        "{nope}.log",
        "{session}/x.log",
        r"..\{session}.log",
        "..",
        "",
        "{session",
        "a:{session}.log",
    ] {
        assert!(
            matches!(
                validate_template(bad),
                Err(SessionLogError::InvalidTemplate(_))
            ),
            "{bad:?} should be rejected"
        );
    }
}
