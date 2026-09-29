//! `xtask fuzz`: builds and runs the cargo-fuzz targets in `fuzz/`.
//!
//! Shared by the scheduled CI job (`ci/fuzz-scheduled.yml`) and local runs, so the
//! duration, per-input timeout, memory limit and corpus handling live in one place.
//! Needs a nightly toolchain and `cargo-fuzz` (neither is installed by the workspace
//! toolchain file), so it is not part of `xtask ci`.
//!
//! For each target it runs `cargo +<toolchain> fuzz run <target> <work-corpus>
//! <seed-corpus> [<regressions>] -- <libFuzzer flags>`:
//!
//! - The committed seed corpus `fuzz/corpus/<target>/` is passed as a read-only input
//!   directory; libFuzzer writes newly found inputs to the work corpus
//!   `<target dir>/fuzz-corpus/<target>/` (`$CARGO_TARGET_DIR`, default `target/`; CI may
//!   cache it between runs), so a run never modifies the committed seeds.
//! - `fuzz/regressions/<target>/` (saved reproducers of fixed crashes), when present, is
//!   replayed as a further input directory.
//! - Every target runs even if an earlier one fails; the command fails at the end if any
//!   target crashed, timed out (`-timeout`) or exceeded `-rss_limit_mb`. libFuzzer writes
//!   the reproducer to `fuzz/artifacts/<target>/` (the CI job keeps it as an artifact).
//!
//! The libFuzzer limits are per input, not per run: `-timeout` fails a single input that
//! takes longer than that many seconds (a runaway-line or reflow hang), `-rss_limit_mb`
//! fails when the process exceeds that much resident memory (unbounded growth), and
//! `-max_len` caps generated input size (default 128 KiB, above the parser's 64 KiB
//! `MAX_SEQUENCE_BYTES` so its oversize paths are reachable).

use super::{XtaskCommand, workspace_root};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};

/// Targets run when none are named: the terminal targets owned by 3-5. The RFB decoder
/// targets (7-7) are scheduled by their own job and selected with `--target`.
pub const DEFAULT_TARGETS: [&str; 2] = ["vt_parser", "grid_ops"];

/// `cargo-fuzz` version the docs and CI install; only used in the install hint.
pub const CARGO_FUZZ_VERSION: &str = "0.13.2";

/// Builds and runs cargo-fuzz targets for a bounded time.
pub struct FuzzCommand {
    /// Targets to run; empty means [`DEFAULT_TARGETS`].
    pub targets: Vec<String>,
    /// libFuzzer `-max_total_time` per target, in seconds.
    pub seconds: u64,
    /// Rustup toolchain passed as `cargo +<toolchain>`.
    pub toolchain: String,
    /// libFuzzer `-timeout` per input, in seconds.
    pub timeout: u64,
    /// libFuzzer `-rss_limit_mb`.
    pub rss_limit_mb: u64,
    /// libFuzzer `-max_len` in bytes.
    pub max_len: u64,
    /// Only build the targets (`cargo fuzz build`), do not run them.
    pub build_only: bool,
}

impl FuzzCommand {
    /// The targets to run, validated against `fuzz/fuzz_targets/<name>.rs` so a typo (or a
    /// path-like value) fails before any build starts.
    fn resolve_targets(&self, root: &Path) -> Result<Vec<String>> {
        let requested: Vec<String> = if self.targets.is_empty() {
            DEFAULT_TARGETS.iter().map(|t| (*t).to_string()).collect()
        } else {
            self.targets.clone()
        };
        for target in &requested {
            let valid_name = !target.is_empty()
                && target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !valid_name
                || !root
                    .join(format!("fuzz/fuzz_targets/{target}.rs"))
                    .is_file()
            {
                bail!("unknown fuzz target `{target}` (no fuzz/fuzz_targets/{target}.rs)");
            }
        }
        Ok(requested)
    }

    /// Arguments after `cargo` for one `cargo fuzz run` invocation.
    fn run_args(&self, target: &str, corpus_dirs: &[PathBuf]) -> Vec<String> {
        let mut args = vec![
            format!("+{}", self.toolchain),
            "fuzz".into(),
            "run".into(),
            "--fuzz-dir".into(),
            "fuzz".into(),
            target.into(),
        ];
        args.extend(corpus_dirs.iter().map(|d| d.display().to_string()));
        args.extend([
            "--".into(),
            format!("-max_total_time={}", self.seconds),
            format!("-timeout={}", self.timeout),
            format!("-rss_limit_mb={}", self.rss_limit_mb),
            format!("-max_len={}", self.max_len),
        ]);
        args
    }

    /// Corpus directories for a target: work dir first (libFuzzer writes new inputs there),
    /// then the committed seeds, then saved reproducers when any exist.
    fn corpus_dirs(root: &Path, target: &str) -> Result<Vec<PathBuf>> {
        // Under `CARGO_TARGET_DIR` when set (a fast volume in Docker), else `target/`.
        let build_dir = std::env::var_os("CARGO_TARGET_DIR")
            .map_or_else(|| root.join("target"), |dir| root.join(dir));
        let work = build_dir.join("fuzz-corpus").join(target);
        fs::create_dir_all(&work)
            .with_context(|| format!("failed to create {}", work.display()))?;
        let mut dirs = vec![work];
        let seeds = root.join("fuzz/corpus").join(target);
        if seeds.is_dir() {
            dirs.push(seeds);
        }
        let regressions = root.join("fuzz/regressions").join(target);
        if regressions.is_dir() {
            dirs.push(regressions);
        }
        Ok(dirs)
    }

    fn ensure_cargo_fuzz(&self, root: &Path) -> Result<()> {
        let available = Process::new("cargo")
            .args([&format!("+{}", self.toolchain), "fuzz", "--version"])
            .current_dir(root)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !available {
            bail!(
                "`cargo +{tc} fuzz` is not available; install it with `rustup toolchain install {tc} \
                 --profile minimal` and `cargo install --locked cargo-fuzz --version {CARGO_FUZZ_VERSION}`",
                tc = self.toolchain
            );
        }
        Ok(())
    }
}

impl XtaskCommand for FuzzCommand {
    fn name(&self) -> &'static str {
        "fuzz"
    }

    fn run(&self) -> Result<()> {
        let root = workspace_root();
        let targets = self.resolve_targets(&root)?;
        self.ensure_cargo_fuzz(&root)?;

        if self.build_only {
            let status = Process::new("cargo")
                .args([&format!("+{}", self.toolchain), "fuzz", "build"])
                .args(["--fuzz-dir", "fuzz"])
                .current_dir(&root)
                .status()
                .context("failed to spawn `cargo fuzz build`")?;
            if !status.success() {
                bail!("`cargo fuzz build` exited with {status}");
            }
            return Ok(());
        }

        let mut failed = Vec::new();
        for target in &targets {
            println!(
                "==> xtask fuzz: `{target}` for {}s (timeout {}s/input, rss {} MiB, max_len {})",
                self.seconds, self.timeout, self.rss_limit_mb, self.max_len
            );
            let dirs = Self::corpus_dirs(&root, target)?;
            let status = Process::new("cargo")
                .args(self.run_args(target, &dirs))
                .current_dir(&root)
                .status()
                .with_context(|| format!("failed to spawn `cargo fuzz run {target}`"))?;
            if !status.success() {
                eprintln!("==> xtask fuzz: `{target}` failed ({status})");
                failed.push(target.as_str());
            }
        }

        if !failed.is_empty() {
            bail!(
                "fuzz target(s) failed: {}; reproducers are in fuzz/artifacts/<target>/ \
                 (replay with `cargo +{} fuzz run <target> <file>`)",
                failed.join(", "),
                self.toolchain
            );
        }
        println!("==> xtask fuzz: all targets ran without findings");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Command;
    use crate::commands::dispatch;

    fn command(targets: &[&str]) -> FuzzCommand {
        FuzzCommand {
            targets: targets.iter().map(|t| (*t).to_string()).collect(),
            seconds: 300,
            toolchain: "nightly".into(),
            timeout: 10,
            rss_limit_mb: 2048,
            max_len: 131_072,
            build_only: false,
        }
    }

    #[test]
    fn dispatch_maps_fuzz_variant_to_fuzz_command() {
        let command = dispatch(&Command::Fuzz {
            targets: Vec::new(),
            seconds: 300,
            toolchain: "nightly".into(),
            timeout: 10,
            rss_limit_mb: 2048,
            max_len: 131_072,
            build_only: false,
        });
        assert_eq!(command.name(), "fuzz");
    }

    #[test]
    fn default_targets_are_the_terminal_targets() {
        let targets = command(&[]).resolve_targets(&workspace_root()).unwrap();
        assert_eq!(targets, ["vt_parser", "grid_ops"]);
    }

    #[test]
    fn rfb_targets_are_selectable_by_name() {
        let targets = command(&["rfb_zrle"])
            .resolve_targets(&workspace_root())
            .unwrap();
        assert_eq!(targets, ["rfb_zrle"]);
    }

    #[test]
    fn unknown_or_path_like_targets_are_rejected() {
        let root = workspace_root();
        for bad in ["nope", "", "../vt_parser", "vt_parser --help"] {
            assert!(command(&[bad]).resolve_targets(&root).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn run_args_pass_limits_after_the_separator() {
        let dirs = [PathBuf::from("work"), PathBuf::from("seeds")];
        let args = command(&[]).run_args("vt_parser", &dirs);
        assert_eq!(
            args,
            [
                "+nightly",
                "fuzz",
                "run",
                "--fuzz-dir",
                "fuzz",
                "vt_parser",
                "work",
                "seeds",
                "--",
                "-max_total_time=300",
                "-timeout=10",
                "-rss_limit_mb=2048",
                "-max_len=131072",
            ]
        );
    }
}
