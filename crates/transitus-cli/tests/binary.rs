//! The `transitus-cli` binary as a scheduler starts it: process exit codes, the console
//! streams and `--detach`. Every run is headless on a temporary data directory, so a Transitus
//! running on the test machine is never touched.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const CLI: &str = env!("CARGO_BIN_EXE_transitus-cli");

struct Lab {
    dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn script(&self, name: &str, source: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, source).expect("script");
        path
    }

    fn run(&self, script: &Path, extra: &[&str]) -> Output {
        Command::new(CLI)
            .arg("run-script")
            .arg(script)
            .arg("--data-dir")
            .arg(self.data())
            .args(extra)
            .output()
            .expect("transitus-cli runs")
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn output_goes_to_stdout_errors_to_stderr_and_the_exit_code_says_how_it_ended() {
    let lab = Lab::new();
    let ok = lab.script("ok.lua", "print('hello from ' .. transitus.args.who)");
    let failing = lab.script("failing.js", "throw new Error('boom');");

    let success = lab.run(&ok, &["--arg", "who=cron"]);
    let failure = lab.run(&failing, &[]);
    let secret = lab.run(&ok, &["--arg", "password=hunter2"]);

    assert_eq!(success.status.code(), Some(0), "{}", text(&success.stderr));
    assert_eq!(text(&success.stdout).trim(), "hello from cron");
    assert_eq!(failure.status.code(), Some(1));
    assert!(text(&failure.stderr).contains("error: JavaScript:"));
    assert!(text(&failure.stderr).contains("boom"));
    assert_eq!(secret.status.code(), Some(2));
    assert!(text(&secret.stderr).contains("looks like a credential"));
    assert!(!text(&secret.stdout).contains("hunter2"));
}

#[test]
fn help_lists_every_flag_and_version_works() {
    let help = Command::new(CLI)
        .args(["run-script", "--help"])
        .output()
        .expect("help");
    let version = Command::new(CLI)
        .arg("--version")
        .output()
        .expect("version");

    assert_eq!(help.status.code(), Some(0));
    for flag in [
        "--arg",
        "--headless",
        "--data-dir",
        "--timeout",
        "--lock-wait",
        "--log",
        "--detach",
    ] {
        assert!(text(&help.stdout).contains(flag), "{flag}");
    }
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        text(&version.stdout).trim_end(),
        transitus_core::build_info::version_line()
    );
}

#[test]
fn a_detached_run_returns_at_once_and_logs_to_the_file() {
    let lab = Lab::new();
    let script = lab.script(
        "slow.lua",
        "for i = 1, 2000000 do end\nprint('finished ' .. transitus.args.job)",
    );
    let log = lab.dir.path().join("logs").join("job.log");

    let started = Instant::now();
    let detached = lab.run(
        &script,
        &[
            "--arg",
            "job=nightly",
            "--log",
            &log.to_string_lossy(),
            "--detach",
        ],
    );

    assert_eq!(
        detached.status.code(),
        Some(0),
        "{}",
        text(&detached.stderr)
    );
    assert!(text(&detached.stdout).contains("in the background"));
    let deadline = started + Duration::from_secs(60);
    let mut contents = String::new();
    while !contents.contains("exit 0 (success)") {
        assert!(
            Instant::now() < deadline,
            "the background run did not finish: {contents}"
        );
        std::thread::sleep(Duration::from_millis(100));
        contents = std::fs::read_to_string(&log).unwrap_or_default();
    }
    assert!(contents.contains("finished nightly"), "{contents}");
    assert!(contents.contains("(arguments: job)"), "{contents}");
    assert!(!contents.contains("job=nightly"), "{contents}");
}
