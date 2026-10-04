//! The startup check with real processes and the real `self_replace` (15-5).
//!
//! Like `swap_on_restart.rs`, the test copies its own binary into a temporary portable install
//! as `transitus[.exe]` - the "new version" - and runs that copy with the ignored child test
//! selected, once per start. The child runs the startup check of the copy's install with a
//! scripted answer and then "crashes" (exit 3) without a healthy mark, the way a broken new
//! version would. The previous version is a rollback directory holding different bytes. The
//! test binary in `target/` is never touched.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use semver::Version;
use transitus_update::health::{StartupOutcome, SwapLayout, UpdateHealth};
use transitus_update::relaunch::{
    ChildExit, ElevationProbe, LaunchSpec, LaunchedProcess, Relauncher, Spawner,
};
use transitus_update::{Answer, ScriptedPrompt, UpdateStateStore};

const CHILD_ANSWER: &str = "TRANSITUS_HEALTH_CHILD_ANSWER";
const CHILD_DOWNLOADS: &str = "TRANSITUS_HEALTH_CHILD_DOWNLOADS";
const FROM: &str = "1.0.0";
const TO: &str = "1.1.0";
const OLD_EXE: &[u8] = b"the previous transitus build";
/// The child's exit code for a start that ended without a healthy mark.
const CRASHED: i32 = 3;

fn v(text: &str) -> Version {
    Version::parse(text).expect("version")
}

fn exe_name() -> String {
    format!("transitus{}", std::env::consts::EXE_SUFFIX)
}

struct Install {
    _temp: tempfile::TempDir,
    app: PathBuf,
    downloads: PathBuf,
    new_exe: Vec<u8>,
}

impl Install {
    /// A portable install right after an update from 1.0.0 to 1.1.0, the copied test binary
    /// being 1.1.0.
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("tempdir");
        let app = temp.path().join("app");
        let rollback = app
            .join(".transitus-update")
            .join(format!("rollback-{FROM}"));
        fs::create_dir_all(app.join("data")).expect("data");
        fs::create_dir_all(&rollback).expect("rollback");
        let installed = app.join(exe_name());
        fs::copy(std::env::current_exe().expect("test binary"), &installed).expect("copy");
        fs::write(app.join("portable"), b"new").expect("marker");
        fs::write(app.join("lib.txt"), b"new lib").expect("lib");
        fs::write(app.join("data").join("settings.toml"), b"user data").expect("data file");
        fs::write(rollback.join(exe_name()), OLD_EXE).expect("old exe");
        fs::write(rollback.join("portable"), b"old").expect("old marker");
        fs::write(rollback.join("lib.txt"), b"old lib").expect("old lib");
        let install = Self {
            downloads: temp.path().join("updates"),
            new_exe: fs::read(&installed).expect("read copy"),
            app,
            _temp: temp,
        };
        let layout = install.layout();
        UpdateHealth::new(layout.clone(), &install.downloads)
            .record_applied(&v(FROM), &v(TO), &layout.rollback_for(&v(FROM)))
            .expect("marker");
        install
    }

    fn layout(&self) -> SwapLayout {
        SwapLayout::Portable {
            install_dir: self.app.clone(),
        }
    }

    /// One start of the installed copy; returns (exit code, questions asked, stdout).
    fn start(&self, answer: &str) -> (Option<i32>, usize, String) {
        let output = Command::new(self.app.join(exe_name()))
            .args(["health_child", "--exact", "--ignored", "--nocapture"])
            .args(["--test-threads", "1"])
            .env(CHILD_ANSWER, answer)
            .env(CHILD_DOWNLOADS, &self.downloads)
            .output()
            .expect("run the installed copy");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let asked = stdout
            .lines()
            // The harness prints `test health_child ... ` on the same line.
            .find_map(|line| line.split_once("asked=").map(|(_, count)| count))
            .unwrap_or_else(|| {
                panic!(
                    "child printed nothing: {stdout}\n{}",
                    String::from_utf8_lossy(&output.stderr)
                )
            })
            .trim()
            .parse()
            .expect("count");
        (output.status.code(), asked, stdout)
    }

    fn read(&self, relative: &str) -> Vec<u8> {
        fs::read(self.app.join(relative)).expect(relative)
    }

    fn failed_versions(&self) -> Vec<Version> {
        UpdateStateStore::open(&self.downloads)
            .expect("store")
            .load()
            .failed_versions
    }
}

#[test]
fn three_failed_starts_ask_and_roll_back_restores_the_original_bytes() {
    let install = Install::new();
    for _ in 0..2 {
        let (code, asked, stdout) = install.start("rollback");
        assert_eq!((code, asked), (Some(CRASHED), 0), "{stdout}");
    }
    let (code, asked, stdout) = install.start("rollback");
    assert_eq!((code, asked), (Some(0), 1), "{stdout}");
    assert!(
        stdout.contains("spawned="),
        "relaunched the restored version: {stdout}"
    );

    assert_eq!(
        install.read(&exe_name()),
        OLD_EXE,
        "the original bytes are back"
    );
    assert_eq!(install.read("lib.txt"), b"old lib");
    assert_eq!(install.read("portable"), b"old");
    assert_eq!(install.read("data/settings.toml"), b"user data");
    let failed = install
        .app
        .join(".transitus-update")
        .join(format!("failed-{TO}"));
    assert_eq!(
        fs::read(failed.join(exe_name())).expect("kept"),
        install.new_exe,
        "the failed version is kept aside"
    );
    assert!(!install.layout().marker_path().exists());
    assert_eq!(install.failed_versions(), vec![v(TO)]);
}

#[test]
fn keep_trying_moves_nothing_and_asks_again_at_the_third_following_start() {
    let install = Install::new();
    let asked: Vec<usize> = (0..6)
        .map(|_| {
            let (code, asked, stdout) = install.start("keep");
            assert_eq!(code, Some(CRASHED), "{stdout}");
            asked
        })
        .collect();
    assert_eq!(asked, [0, 0, 1, 0, 0, 1]);
    assert_eq!(install.read(&exe_name()), install.new_exe, "nothing moved");
    assert_eq!(install.read("lib.txt"), b"new lib");
    assert!(
        install
            .layout()
            .rollback_for(&v(FROM))
            .join("lib.txt")
            .is_file()
    );
    assert!(install.failed_versions().is_empty());
}

/// Prints instead of starting anything; the child is a test binary, not Transitus.
struct PrintingSpawner;

struct Finished;

impl LaunchedProcess for Finished {
    fn id(&self) -> u32 {
        0
    }

    fn try_exit(&mut self) -> io::Result<Option<ChildExit>> {
        Ok(Some(ChildExit::Success))
    }
}

impl Spawner for PrintingSpawner {
    fn spawn_detached(&self, spec: &LaunchSpec) -> io::Result<Box<dyn LaunchedProcess>> {
        println!("spawned={}", spec.program.display());
        Ok(Box::new(Finished))
    }

    fn spawn_through_shell(&self, spec: &LaunchSpec) -> io::Result<()> {
        println!("spawned={}", spec.program.display());
        Ok(())
    }
}

struct NotElevated;

impl ElevationProbe for NotElevated {
    fn is_elevated(&self) -> io::Result<bool> {
        Ok(false)
    }
}

#[test]
#[ignore = "child half of the failed-start tests: one start of the installed copy"]
fn health_child() {
    let (Some(answer), Some(downloads)) = (
        std::env::var_os(CHILD_ANSWER),
        std::env::var_os(CHILD_DOWNLOADS),
    ) else {
        return;
    };
    let current = std::env::current_exe().expect("current exe");
    // Only ever the temporary copy: cargo names test binaries `failed_start_rollback-<hash>`.
    assert_eq!(
        current.file_stem().and_then(|stem| stem.to_str()),
        Some("transitus"),
        "refusing to run the startup check for {}",
        current.display()
    );
    let answer = if answer == "rollback" {
        Answer::RollBack
    } else {
        Answer::KeepTrying
    };
    let install_dir = current.parent().map(Path::to_path_buf).expect("dir");
    let prompt = ScriptedPrompt::always(answer);
    let relauncher = Relauncher::new(Arc::new(PrintingSpawner), Arc::new(NotElevated));
    let outcome = UpdateHealth::new(
        SwapLayout::Portable { install_dir },
        PathBuf::from(downloads),
    )
    .on_startup(&v(TO), &prompt, &relauncher, Vec::new());
    println!("asked={}", prompt.asked());
    match outcome {
        StartupOutcome::Exit(code) => std::process::exit(i32::from(code)),
        // A broken new version: it never reaches a healthy mark.
        StartupOutcome::Continue => std::process::exit(CRASHED),
    }
}
