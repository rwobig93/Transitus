//! `xtask screenshots`: renders the GUI scenarios to PNG files for the documentation.
//!
//! Builds `transitus-app` with its dev-only `screenshots` feature (debug profile, so no release
//! artifact ever carries it), stages the executable with a `portable` marker so the run owns a
//! throwaway profile, runs it with `TRANSITUS_DEV_SCREENSHOT` and reads the `results.txt` the
//! run leaves next to the PNGs. The app seeds the fake profile itself (see
//! `crates/transitus-app/src/app/dev_screenshots/fixture.rs`). `oxipng` shrinks the files; a
//! missing `oxipng` fails the command before anything is built unless `no_optimize` is set.

use super::{XtaskCommand, workspace_root};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The environment variables the app reads (`dev_screenshots/scenario.rs`).
const REQUEST_VAR: &str = "TRANSITUS_DEV_SCREENSHOT";
const SCALE_VAR: &str = "TRANSITUS_DEV_SCREENSHOT_SCALE";

/// The file the app lists the outcome of every scenario in.
const RESULTS_FILE: &str = "results.txt";

/// A little more than the app's own limit for a whole run, so the app gives up first.
const RUN_LIMIT: Duration = Duration::from_secs(330);

/// Where the executable and its throwaway profile live, below the output directory.
const STAGE_DIR: &str = "stage";

/// Renders the scenarios of the GUI to PNG files.
pub struct ScreenshotsCommand {
    /// Pixels per logical pixel of the PNGs.
    pub scale: f32,
    /// One scenario by name; every scenario when `None`.
    pub scenario: Option<String>,
    /// Where the PNGs go.
    pub output: PathBuf,
    /// Leave the PNGs unoptimized instead of requiring `oxipng`.
    pub no_optimize: bool,
}

impl XtaskCommand for ScreenshotsCommand {
    fn name(&self) -> &'static str {
        "screenshots"
    }

    fn run(&self) -> Result<()> {
        let output = std::path::absolute(&self.output)
            .with_context(|| format!("bad output directory `{}`", self.output.display()))?;
        let optimizer = Optimizer::require(self.no_optimize, Optimizer::installed())?;
        let executable = Self::build()?;
        let stage = Stage::prepare(&output.join(STAGE_DIR), &executable)?;
        Self::clear_previous(&output)?;
        self.execute(&stage, &output)?;
        let results = Results::read(&output.join(RESULTS_FILE))?;
        let shrunk = optimizer.shrink(&results.written(&output));
        results.report(&output);
        shrunk?;
        results.verdict()
    }
}

impl ScreenshotsCommand {
    /// Builds the app with the screenshot feature and returns the executable cargo reports.
    fn build() -> Result<PathBuf> {
        let output = Command::new("cargo")
            .args([
                "build",
                "--locked",
                "-p",
                "transitus-app",
                "--features",
                "screenshots",
                "--message-format=json-render-diagnostics",
            ])
            .current_dir(workspace_root())
            .stderr(Stdio::inherit())
            .output()
            .context("failed to spawn cargo build")?;
        ensure!(
            output.status.success(),
            "cargo build exited with {}",
            output.status
        );
        BuiltExecutable::find(&String::from_utf8_lossy(&output.stdout), "transitus")
            .context("cargo reported no `transitus` executable")
    }

    /// Removes the PNGs and the results of an earlier run so none is mistaken for this one.
    fn clear_previous(output: &Path) -> Result<()> {
        fs::create_dir_all(output)
            .with_context(|| format!("cannot create {}", output.display()))?;
        for entry in fs::read_dir(output)? {
            let path = entry?.path();
            let stale = path.file_name().is_some_and(|name| name == RESULTS_FILE)
                || path.extension().is_some_and(|ext| ext == "png");
            if stale {
                fs::remove_file(&path)
                    .with_context(|| format!("cannot remove {}", path.display()))?;
            }
        }
        Ok(())
    }

    /// Runs the staged app and waits for it, killing it when it takes longer than [`RUN_LIMIT`].
    fn execute(&self, stage: &Stage, output: &Path) -> Result<()> {
        let scenario = self.scenario.as_deref().unwrap_or("all");
        println!(
            "capturing `{scenario}` at {}x into {}",
            self.scale,
            output.display()
        );
        let mut child = Command::new(stage.executable())
            .env(REQUEST_VAR, format!("{},{scenario}", output.display()))
            .env(SCALE_VAR, self.scale.to_string())
            .current_dir(stage.dir())
            .spawn()
            .with_context(|| format!("failed to start {}", stage.executable().display()))?;
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                ensure!(status.success(), "the app exited with {status}");
                return Ok(());
            }
            if started.elapsed() > RUN_LIMIT {
                let _ = child.kill();
                bail!(
                    "the app did not finish within {} seconds",
                    RUN_LIMIT.as_secs()
                );
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// The executable cargo names in its JSON build messages.
struct BuiltExecutable;

impl BuiltExecutable {
    /// The `executable` of the last artifact of the binary target `name` in `messages` (one JSON
    /// object per line).
    fn find(messages: &str, name: &str) -> Option<PathBuf> {
        messages
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|message| message["reason"] == "compiler-artifact")
            .filter(|message| message["target"]["name"] == name)
            .filter_map(|message| message["executable"].as_str().map(PathBuf::from))
            .next_back()
    }
}

/// The directory the app runs from: the executable and the `portable` marker that puts its
/// profile in `data` next to it.
struct Stage {
    dir: PathBuf,
    executable: PathBuf,
}

impl Stage {
    /// Copies `executable` into `dir` with a fresh `portable` marker and no profile.
    fn prepare(dir: &Path, executable: &Path) -> Result<Self> {
        if dir.exists() {
            fs::remove_dir_all(dir).with_context(|| format!("cannot clear {}", dir.display()))?;
        }
        fs::create_dir_all(dir)?;
        let target = dir.join(
            executable
                .file_name()
                .context("the executable has no name")?,
        );
        fs::copy(executable, &target)
            .with_context(|| format!("cannot copy {}", executable.display()))?;
        fs::write(dir.join("portable"), "").context("cannot write the portable marker")?;
        Ok(Self {
            dir: dir.to_path_buf(),
            executable: target,
        })
    }

    fn dir(&self) -> &Path {
        &self.dir
    }

    fn executable(&self) -> &Path {
        &self.executable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    Skipped,
    Failed,
}

/// One line of the results file.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    status: Status,
    scenario: String,
    detail: String,
}

/// What the app reports for each scenario.
#[derive(Debug)]
struct Results {
    entries: Vec<Entry>,
}

impl Results {
    fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| {
            format!(
                "the app left no {} (see the log in the stage data/logs folder)",
                path.display()
            )
        })?;
        Self::parse(&text)
    }

    /// Parses `status<TAB>scenario<TAB>detail` lines.
    fn parse(text: &str) -> Result<Self> {
        let entries = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let mut fields = line.splitn(3, '\t');
                let (status, scenario) = (fields.next(), fields.next());
                let status = match status {
                    Some("ok") => Status::Ok,
                    Some("skipped") => Status::Skipped,
                    Some("failed") => Status::Failed,
                    _ => bail!("unreadable results line `{line}`"),
                };
                Ok(Entry {
                    status,
                    scenario: scenario
                        .context("results line without a scenario")?
                        .to_owned(),
                    detail: fields.next().unwrap_or_default().to_owned(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { entries })
    }

    /// The PNGs of the captured scenarios.
    fn written(&self, output: &Path) -> Vec<PathBuf> {
        self.entries
            .iter()
            .filter(|entry| entry.status == Status::Ok)
            .map(|entry| output.join(format!("{}.png", entry.scenario)))
            .collect()
    }

    /// Prints one line per scenario with the pixel size read from the file; skipped scenarios
    /// are warnings.
    fn report(&self, output: &Path) {
        for entry in &self.entries {
            match entry.status {
                Status::Ok => {
                    let file = output.join(format!("{}.png", entry.scenario));
                    let size = PngSize::read(&file).map_or_else(
                        |err| format!("unreadable: {err}"),
                        |size| format!("{}x{}", size.width, size.height),
                    );
                    let note = entry.detail.strip_prefix(&size).unwrap_or(&entry.detail);
                    println!("ok       {:<24} {size}{note}", entry.scenario);
                }
                Status::Skipped => {
                    println!("warning: {:<24} skipped: {}", entry.scenario, entry.detail);
                }
                Status::Failed => {
                    println!("FAILED   {:<24} {}", entry.scenario, entry.detail);
                }
            }
        }
    }

    /// An error when a scenario failed or nothing was captured.
    fn verdict(&self) -> Result<()> {
        let failed: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| entry.status == Status::Failed)
            .map(|entry| entry.scenario.as_str())
            .collect();
        ensure!(failed.is_empty(), "scenarios failed: {}", failed.join(", "));
        ensure!(
            self.entries.iter().any(|entry| entry.status == Status::Ok),
            "no scenario was captured"
        );
        Ok(())
    }
}

/// The pixel size in a PNG's IHDR chunk.
#[derive(Debug, PartialEq, Eq)]
struct PngSize {
    width: u32,
    height: u32,
}

impl PngSize {
    const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

    fn read(path: &Path) -> Result<Self> {
        let mut header = [0_u8; 24];
        fs::File::open(path)
            .and_then(|mut file| file.read_exact(&mut header))
            .with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&header)
    }

    /// The first 24 bytes of a PNG: signature, IHDR length and type, width and height.
    fn parse(header: &[u8; 24]) -> Result<Self> {
        ensure!(header[..8] == Self::SIGNATURE, "not a PNG file");
        ensure!(&header[12..16] == b"IHDR", "no IHDR chunk");
        let number = |at: usize| {
            u32::from_be_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        Ok(Self {
            width: number(16),
            height: number(20),
        })
    }
}

/// How the PNGs are optimized: with `oxipng`, or not at all.
#[derive(Debug, PartialEq, Eq)]
enum Optimizer {
    Oxipng,
    Skip,
}

impl Optimizer {
    const INSTALL_HINT: &'static str = "oxipng is not installed: run `cargo install oxipng --locked`, or pass `--no-optimize` to keep the PNGs unoptimized";

    /// Whether `oxipng` runs on this machine.
    fn installed() -> bool {
        Command::new("oxipng")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    /// The optimizer for a run: [`Optimizer::Skip`] when `no_optimize`, otherwise `oxipng`, which
    /// must be `installed`.
    fn require(no_optimize: bool, installed: bool) -> Result<Self> {
        if no_optimize {
            return Ok(Self::Skip);
        }
        ensure!(installed, "{}", Self::INSTALL_HINT);
        Ok(Self::Oxipng)
    }

    /// Optimizes `files` in place; an error when `oxipng` fails.
    fn shrink(&self, files: &[PathBuf]) -> Result<()> {
        if *self == Self::Skip || files.is_empty() {
            return Ok(());
        }
        let status = Command::new("oxipng")
            .args(["--opt", "4", "--strip", "safe", "--quiet"])
            .args(files)
            .status()
            .context("failed to spawn oxipng")?;
        ensure!(status.success(), "oxipng exited with {status}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_executable_is_the_last_artifact_of_the_named_binary() {
        let messages = [
            r#"{"reason":"compiler-artifact","target":{"name":"serde"},"executable":null}"#,
            r#"{"reason":"compiler-artifact","target":{"name":"transitus"},"executable":"C:/t/debug/transitus.exe"}"#,
            "not json",
            r#"{"reason":"build-finished","success":true}"#,
        ]
        .join("\n");

        assert_eq!(
            BuiltExecutable::find(&messages, "transitus"),
            Some(PathBuf::from("C:/t/debug/transitus.exe"))
        );
        assert_eq!(BuiltExecutable::find(&messages, "other"), None);
    }

    #[test]
    fn results_lines_parse_and_a_failure_fails_the_run() {
        let results = Results::parse(
            "ok\tmain-dark\t1280x800\nskipped\tupdate\tnot in this build\nfailed\tsettings\tno shot\n",
        )
        .unwrap();

        assert_eq!(results.entries.len(), 3);
        assert_eq!(
            results.entries[1],
            Entry {
                status: Status::Skipped,
                scenario: "update".to_owned(),
                detail: "not in this build".to_owned()
            }
        );
        assert_eq!(
            results.written(Path::new("out")),
            [PathBuf::from("out").join("main-dark.png")]
        );
        let error = results.verdict().unwrap_err().to_string();
        assert!(error.contains("settings"), "{error}");
    }

    #[test]
    fn skips_alone_are_not_a_failure_but_nothing_captured_is() {
        let skipped = Results::parse("ok\ta\t1x1\nskipped\tb\twhy\n").unwrap();
        assert!(skipped.verdict().is_ok());

        let nothing = Results::parse("skipped\tb\twhy\n").unwrap();
        assert!(nothing.verdict().is_err());
        assert!(Results::parse("maybe\tb\twhy\n").is_err());
    }

    #[test]
    fn the_png_size_comes_from_the_ihdr_chunk() {
        let mut header = [0_u8; 24];
        header[..8].copy_from_slice(&PngSize::SIGNATURE);
        header[12..16].copy_from_slice(b"IHDR");
        header[16..20].copy_from_slice(&2560_u32.to_be_bytes());
        header[20..24].copy_from_slice(&1600_u32.to_be_bytes());

        assert_eq!(
            PngSize::parse(&header).unwrap(),
            PngSize {
                width: 2560,
                height: 1600
            }
        );
        header[0] = 0;
        assert!(PngSize::parse(&header).is_err());
    }

    #[test]
    fn staging_replaces_an_old_profile_and_marks_the_folder_portable() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("transitus.exe");
        fs::write(&exe, "binary").unwrap();
        let stage_dir = dir.path().join("stage");
        fs::create_dir_all(stage_dir.join("data")).unwrap();
        fs::write(stage_dir.join("data").join("old"), "x").unwrap();

        let stage = Stage::prepare(&stage_dir, &exe).unwrap();

        assert!(stage.dir().join("portable").is_file());
        assert_eq!(fs::read_to_string(stage.executable()).unwrap(), "binary");
        assert!(!stage_dir.join("data").exists());
    }

    #[test]
    fn a_missing_oxipng_is_an_error_unless_optimizing_is_off() {
        let error = Optimizer::require(false, false).unwrap_err().to_string();
        assert!(error.contains("cargo install oxipng --locked"), "{error}");
        assert!(error.contains("--no-optimize"), "{error}");
        assert_eq!(Optimizer::require(true, false).unwrap(), Optimizer::Skip);
        assert_eq!(Optimizer::require(false, true).unwrap(), Optimizer::Oxipng);
    }

    #[test]
    fn clearing_removes_only_earlier_results_and_pngs() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a.png", RESULTS_FILE, "keep.txt"] {
            fs::write(dir.path().join(name), "x").unwrap();
        }
        fs::create_dir(dir.path().join(STAGE_DIR)).unwrap();

        ScreenshotsCommand::clear_previous(dir.path()).unwrap();

        assert!(!dir.path().join("a.png").exists());
        assert!(!dir.path().join(RESULTS_FILE).exists());
        assert!(dir.path().join("keep.txt").exists());
        assert!(dir.path().join(STAGE_DIR).is_dir());
    }
}
