use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;

use tempfile::tempdir;

use super::*;

const NOON: u64 = 1_700_000_000 - 1_700_000_000 % 86_400 + 43_200;

/// A logger whose writer stops ahead of every entry until the gate is opened by dropping it.
struct Gated {
    logger: SessionLogger,
    gate: Option<mpsc::Sender<()>>,
    /// Signalled each time the writer reaches the gate.
    entered: mpsc::Receiver<()>,
    seconds: Arc<AtomicU64>,
}

impl Gated {
    fn open(&mut self) {
        self.gate = None;
    }

    /// Lets the writer do the entry it stands at.
    fn write_one(&self) {
        let gate = self.gate.as_ref().expect("the gate is closed");
        gate.send(()).expect("the writer waits");
    }

    /// Logs one entry and waits until the writer stands at it.
    fn stall_at(&self, entry: &[u8]) {
        self.logger.log_raw(entry);
        self.reached();
    }

    fn reached(&self) {
        self.entered
            .recv_timeout(LONG)
            .expect("the writer is stalled");
    }
}

/// Waits until the writer of `shared` closed its file.
fn wait_finished(shared: &Shared) {
    let (queue, _) = shared
        .changed
        .wait_timeout_while(shared.lock(), LONG, |queue| !queue.finished)
        .expect("wait");
    assert!(queue.finished);
}

fn config(dir: &Path) -> SessionLogConfig {
    SessionLogConfig {
        enabled: true,
        mode: LogMode::Raw,
        directory: dir.to_owned(),
        filename_template: "{date}.log".into(),
        ..SessionLogConfig::default()
    }
}

fn gated(config: &SessionLogConfig, limits: Limits) -> Gated {
    let (gate, wait) = mpsc::channel::<()>();
    let (reached, entered) = mpsc::channel();
    let seconds = Arc::new(AtomicU64::new(NOON));
    let clock = Arc::clone(&seconds);
    let logger = SessionLogger::start_writer(
        config,
        &SessionMetadata::sample(),
        SessionLogPolicy::unrestricted(),
        Box::new(move || {
            SystemTime::UNIX_EPOCH + Duration::from_secs(clock.load(Ordering::SeqCst))
        }),
        limits,
        move || {
            let _ = reached.send(());
            let _ = wait.recv();
        },
    )
    .expect("start");
    Gated {
        logger,
        gate: Some(gate),
        entered,
        seconds,
    }
}

/// A queue with room for `entries` entries of four bytes.
fn small(entries: usize, stall: Duration) -> Limits {
    Limits {
        queue_bytes: entries * (size_of::<Op>() + 4),
        stall,
        ..Limits::default()
    }
}

fn contents(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| fs::read_to_string(path).expect("read"))
        .collect()
}

const LONG: Duration = Duration::from_secs(60);

#[test]
fn logging_does_not_wait_for_a_stalled_disk() {
    let dir = tempdir().expect("dir");
    let mut log = gated(&config(dir.path()), Limits::default());

    log.logger.log_raw(b"one\n");
    log.entered
        .recv_timeout(LONG)
        .expect("the writer is stalled");
    log.logger.log_raw(b"two\n");

    log.open();
    assert_eq!(contents(&log.logger.segment_paths()), "one\ntwo\n");
}

#[test]
fn queued_output_is_written_in_order_with_connection_lines() {
    let dir = tempdir().expect("dir");
    let mut log = gated(&config(dir.path()), Limits::default());

    log.logger.begin_connection();
    log.logger.log_raw(b"first\n");
    log.logger.begin_connection();
    log.logger.log_raw(b"second\n");
    log.open();

    let text = contents(&log.logger.segment_paths());
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 5, "{text}");
    assert_eq!((lines[1], lines[4]), ("first", "second"), "{text}");
    assert!(lines[2].is_empty() && lines[0] == lines[3], "{text}");
}

#[test]
fn close_and_drop_write_everything_queued() {
    for close in [true, false] {
        let dir = tempdir().expect("dir");
        let mut log = gated(&config(dir.path()), Limits::default());
        let path = log.logger.current_path();
        for n in 0..100 {
            log.logger.log_raw(format!("{n}\n").as_bytes());
        }
        log.open();

        let shared = Arc::clone(&log.logger.shared);
        if close {
            log.logger.close().expect("close");
        }
        drop(log.logger);
        wait_finished(&shared);

        let expected: String = (0..100).map(|n| format!("{n}\n")).collect();
        assert_eq!(fs::read_to_string(path).expect("read"), expected, "{close}");
    }
}

#[test]
fn rotation_boundaries_match_the_one_write_per_call_rule() {
    let dir = tempdir().expect("dir");
    let config = SessionLogConfig {
        max_segment_bytes: Some(8),
        ..config(dir.path())
    };
    let mut log = gated(&config, Limits::default());

    for chunk in ["aaaa\n", "bb\n", "cccccccccccc\n", "d\n"] {
        log.logger.log_raw(chunk.as_bytes());
    }
    log.open();

    let segments: Vec<String> = log
        .logger
        .segment_paths()
        .iter()
        .map(|path| fs::read_to_string(path).expect("read"))
        .collect();
    assert_eq!(segments, ["aaaa\nbb\n", "cccccccccccc\n", "d\n"]);
}

#[test]
fn a_chunk_queued_before_midnight_goes_to_that_days_file() {
    let dir = tempdir().expect("dir");
    let mut log = gated(&config(dir.path()), Limits::default());

    log.logger.log_raw(b"today\n");
    log.seconds.store(NOON + 86_400, Ordering::SeqCst);
    log.logger.log_raw(b"tomorrow\n");
    log.open();

    let paths = log.logger.segment_paths();
    assert_eq!(paths.len(), 2, "{paths:?}");
    assert_eq!(contents(&paths[..1]), "today\n");
    assert!(contents(&paths[1..]).ends_with("tomorrow\n"));
}

#[test]
fn a_write_error_stops_the_log_and_is_reported_once() {
    let dir = tempdir().expect("dir");
    let config = SessionLogConfig {
        max_segment_bytes: Some(4),
        ..config(dir.path())
    };
    let mut log = gated(&config, Limits::default());
    let first = log.logger.current_path();
    // A directory where the next segment belongs makes the rotation fail.
    fs::create_dir(first.with_extension("1.log")).expect("block");
    log.open();

    log.logger.log_raw(b"kept");
    log.logger.log_raw(b"lost");
    assert!(log.logger.flush().is_err());

    assert!(!log.logger.is_open());
    assert!(log.logger.take_error().is_some());
    log.logger.log_raw(b"more");
    assert!(log.logger.take_error().is_none());
    assert_eq!(fs::read_to_string(&first).expect("read"), "kept");
}

#[test]
fn a_failed_write_calls_the_waker_and_close_returns_the_error() {
    let dir = tempdir().expect("dir");
    let config = SessionLogConfig {
        max_segment_bytes: Some(4),
        ..config(dir.path())
    };
    let mut log = gated(&config, Limits::default());
    fs::create_dir(log.logger.current_path().with_extension("1.log")).expect("block");
    let (changed, woken) = mpsc::channel();
    log.logger.on_change(move || {
        let _ = changed.send(());
    });

    log.logger.log_raw(b"kept");
    log.logger.log_raw(b"lost");
    log.open();

    woken.recv_timeout(LONG).expect("the failure is announced");
    assert!(log.logger.close().is_err(), "nobody took the error yet");
    log.logger.close().expect("reported once");
    assert!(log.logger.take_error().is_none());
}

#[test]
fn a_waker_set_after_the_failure_is_called_at_once() {
    let dir = tempdir().expect("dir");
    let config = SessionLogConfig {
        max_segment_bytes: Some(4),
        ..config(dir.path())
    };
    let mut log = gated(&config, Limits::default());
    fs::create_dir(log.logger.current_path().with_extension("1.log")).expect("block");
    log.open();
    log.logger.log_raw(b"kept");
    log.logger.log_raw(b"lost");
    wait_finished(&log.logger.shared);

    let (changed, woken) = mpsc::channel();
    log.logger.on_change(move || {
        let _ = changed.send(());
    });

    woken.try_recv().expect("the failure is announced");
}

#[test]
fn a_full_queue_is_held_until_it_drains_and_loses_nothing() {
    let dir = tempdir().expect("dir");
    let mut log = gated(&config(dir.path()), small(1, LONG));
    let (changed, woken) = mpsc::channel();
    log.logger.on_change(move || {
        let _ = changed.send(());
    });
    log.stall_at(b"aaaa");
    assert_eq!(log.logger.hold(), None, "there is room");
    log.logger.log_raw(b"bbbb");

    let left = log.logger.hold().expect("the queue is full");
    assert!(left <= LONG);
    assert!(woken.try_recv().is_err(), "nothing changed yet");
    log.open();

    woken.recv_timeout(LONG).expect("room again");
    assert_eq!(log.logger.hold(), None);
    log.logger.log_raw(b"cccc");
    assert_eq!(contents(&log.logger.segment_paths()), "aaaabbbbcccc");
    assert!(log.logger.take_error().is_none());
}

#[test]
fn a_disk_that_moves_gets_its_time_again() {
    let dir = tempdir().expect("dir");
    let mut log = gated(&config(dir.path()), small(1, LONG));
    log.stall_at(b"aaaa");
    log.logger.log_raw(b"bbbb");
    log.logger.log_raw(b"cccc");
    let earlier = Instant::now() - LONG / 2;
    {
        let mut queue = log.logger.shared.lock();
        queue.held_since = Some(earlier);
        queue.moved = earlier;
    }
    let left = log.logger.hold().expect("the queue is full");
    assert!(left <= LONG / 2, "{left:?}");

    log.write_one();
    log.reached();

    let left = log.logger.hold().expect("the queue is still full");
    assert!(left > LONG / 2, "{left:?}");
    log.open();
}

#[test]
fn a_disk_that_writes_nothing_while_the_queue_is_full_stops_the_log() {
    let dir = tempdir().expect("dir");
    let limits = Limits {
        wait: LONG,
        ..small(1, Duration::from_millis(10))
    };
    let mut log = gated(&config(dir.path()), limits);
    log.stall_at(b"aaaa");
    log.logger.log_raw(b"bbbb");

    while let Some(left) = log.logger.hold() {
        thread::sleep(left);
    }

    let error = log.logger.take_error().expect("an error");
    assert!(error.to_string().contains("disk too slow"), "{error}");
    assert!(!log.logger.is_open());
    let started = Instant::now();
    log.logger.close().expect("the error was taken");
    assert!(
        started.elapsed() < LONG,
        "a stopped log is not waited for again"
    );
    log.open();
    wait_finished(&log.logger.shared);
    let written = contents(&log.logger.segment_paths());
    assert_eq!(written, "aaaa", "what was queued is dropped");
}

#[test]
fn dropping_a_stalled_log_does_not_wait_and_the_rest_is_still_written() {
    let dir = tempdir().expect("dir");
    let limits = Limits {
        wait: LONG,
        ..Limits::default()
    };
    let log = gated(&config(dir.path()), limits);
    let path = log.logger.current_path();
    log.stall_at(b"aaaa");
    log.logger.log_raw(b"bbbb");
    let shared = Arc::clone(&log.logger.shared);

    let started = Instant::now();
    drop(log.logger);
    assert!(started.elapsed() < LONG);

    drop(log.gate);
    wait_finished(&shared);
    assert_eq!(fs::read_to_string(path).expect("read"), "aaaabbbb");
}

#[test]
fn stalled_logs_share_one_wait_at_the_end_and_are_counted() {
    const LOGS: u32 = 4;
    let wait = Duration::from_millis(500);
    let dir = tempdir().expect("dir");
    let writers = Writers::default();
    let mut logs: Vec<Gated> = (0..LOGS)
        .map(|_| gated(&config(dir.path()), Limits::default()))
        .collect();
    let paths: Vec<PathBuf> = logs.iter().map(|log| log.logger.current_path()).collect();
    for log in &logs {
        writers.add(&log.logger.shared);
        log.stall_at(b"late");
    }

    let started = Instant::now();
    assert_eq!(writers.finish(wait), 4);
    assert!(started.elapsed() < wait * (LOGS - 1), "one wait for all");

    // Every log was asked to close before the wait, so each one ends by itself.
    logs.iter_mut().for_each(Gated::open);
    assert_eq!(writers.finish(LONG), 0);
    assert_eq!(contents(&paths), "late".repeat(4));
}

#[test]
fn close_does_not_wait_for_queue_space() {
    let dir = tempdir().expect("dir");
    let limits = Limits {
        wait: Duration::from_millis(10),
        ..small(1, LONG)
    };
    let mut log = gated(&config(dir.path()), limits);
    let path = log.logger.current_path();
    log.logger.log_raw(b"aaaa");
    log.entered
        .recv_timeout(LONG)
        .expect("the writer is stalled");
    log.logger.log_raw(b"bbbb");

    let started = Instant::now();
    let error = log.logger.close().expect_err("the disk is still stalled");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < LONG);

    log.open();
    wait_finished(&log.logger.shared);
    assert_eq!(fs::read_to_string(path).expect("read"), "aaaabbbb");
}
