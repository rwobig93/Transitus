//! Shared [`XtaskCommand`] trait and the dispatch table mapping a parsed
//! [`Command`] to the struct that implements it.
//!
//! Every subcommand is a small, independently constructible and testable
//! unit rather than a free function, so `cargo xtask ci` and the standalone
//! `cargo xtask <stage>` invocations share exactly one code path each.

mod changelog;
mod ci;
mod commit_lint;
mod deny;
mod deps_audit;
mod fmt_check;
mod fuzz;
mod icons;
mod lint;
mod package;
mod package_protection;
mod pre_push;
mod release_guard;
mod release_manifest;
mod release_notes;
mod screenshots;
mod test;
mod third_party_notices;
mod version;

pub use changelog::ChangelogCommand;
pub use ci::CiCommand;
pub use commit_lint::CommitLintCommand;
pub use deny::DenyCommand;
pub use deps_audit::DepsAuditCommand;
pub use fmt_check::FmtCheckCommand;
pub use fuzz::FuzzCommand;
pub use icons::IconsCommand;
pub(crate) use lint::StaticChecks;
pub use lint::{DocsLinksCommand, LintCommand};
pub use package::PackageCommand;
pub use package_protection::PackageProtectionCommand;
pub use pre_push::PrePushCommand;
pub use release_guard::ReleaseGuardCommand;
pub use release_manifest::ReleaseManifestCommand;
pub use release_notes::ReleaseNotesCommand;
pub use screenshots::ScreenshotsCommand;
pub use test::TestCommand;
pub use third_party_notices::ThirdPartyNoticesCommand;
pub use version::VersionCommand;

use crate::cli::Command;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};

/// A single, independently runnable and testable `xtask` subcommand.
pub trait XtaskCommand {
    /// Short, stable name used in stage/dispatch output and tests.
    fn name(&self) -> &'static str;

    /// Executes the command, streaming any child process output to this
    /// process's own stdout/stderr.
    fn run(&self) -> Result<()>;
}

/// Maps a parsed CLI [`Command`] to the [`XtaskCommand`] that implements it.
pub fn dispatch(command: &Command) -> Box<dyn XtaskCommand> {
    match command {
        Command::Ci => Box::new(CiCommand),
        Command::FmtCheck => Box::new(FmtCheckCommand),
        Command::Lint => Box::new(LintCommand),
        Command::DocsLinks => Box::new(DocsLinksCommand),
        Command::Test => Box::new(TestCommand),
        Command::Deny { only } => Box::new(DenyCommand { only: *only }),
        Command::PrePush { base } => Box::new(PrePushCommand { base: base.clone() }),
        Command::ReleaseGuard { secrets_only } => Box::new(ReleaseGuardCommand {
            secrets_only: *secrets_only,
        }),
        Command::PackageProtection {
            package,
            rules,
            settings,
        } => Box::new(PackageProtectionCommand {
            package: package.clone(),
            rules: rules.clone(),
            settings: settings.clone(),
        }),
        Command::Fuzz {
            targets,
            seconds,
            toolchain,
            timeout,
            rss_limit_mb,
            max_len,
            build_only,
        } => Box::new(FuzzCommand {
            targets: targets.clone(),
            seconds: *seconds,
            toolchain: toolchain.clone(),
            timeout: *timeout,
            rss_limit_mb: *rss_limit_mb,
            max_len: *max_len,
            build_only: *build_only,
        }),
        Command::Package {
            kind,
            version,
            e2e_update_hooks,
        } => Box::new(PackageCommand {
            kind: *kind,
            version: version.clone(),
            e2e_update_hooks: *e2e_update_hooks,
        }),
        Command::Version { action } => Box::new(VersionCommand {
            action: action.clone(),
        }),
        Command::Changelog => Box::new(ChangelogCommand),
        Command::Screenshots {
            scale,
            scenario,
            output,
            no_optimize,
        } => Box::new(ScreenshotsCommand {
            scale: *scale,
            scenario: scenario.clone(),
            output: output.clone(),
            no_optimize: *no_optimize,
        }),
        Command::DepsAudit { tools } => Box::new(DepsAuditCommand { tools: *tools }),
        Command::Icons { check } => Box::new(IconsCommand { check: *check }),
        Command::CommitLint { ref_range, title } => Box::new(CommitLintCommand {
            ref_range: ref_range.clone(),
            title: title.clone(),
        }),
        Command::ReleaseNotes { tag, output, repo } => Box::new(ReleaseNotesCommand {
            tag: tag.clone(),
            output: output.clone(),
            repo: repo.clone(),
        }),
        Command::ReleaseManifest {
            dist,
            version,
            commit,
            output_dir,
            notes_file,
        } => Box::new(ReleaseManifestCommand {
            dist: dist.clone(),
            version: version.clone(),
            commit: commit.clone(),
            output_dir: output_dir.clone(),
            notes_file: notes_file.clone(),
        }),
        Command::ThirdPartyNotices { output } => Box::new(ThirdPartyNoticesCommand {
            output: output.clone(),
        }),
    }
}

/// Runs `program args…`, streaming the child's stdout/stderr to this
/// process's own, and returns an error if the child fails to spawn or
/// exits non-zero.
pub(crate) fn run_streaming(program: &str, args: &[&str]) -> Result<()> {
    run_streaming_in(None, program, args)
}

/// [`run_streaming`] with an explicit working directory (`None` inherits this process's).
pub(crate) fn run_streaming_in(dir: Option<&Path>, program: &str, args: &[&str]) -> Result<()> {
    let mut process = Process::new(program);
    process.args(args);
    if let Some(dir) = dir {
        process.current_dir(dir);
    }
    let status = process
        .status()
        .with_context(|| format!("failed to spawn `{program} {}`", args.join(" ")))?;

    if !status.success() {
        bail!("`{program} {}` exited with {status}", args.join(" "));
    }

    Ok(())
}

/// Returns the workspace root (the directory containing the root
/// `Cargo.toml`), resolved from this crate's own manifest directory at
/// compile time rather than the process's current working directory.
///
/// `xtask` is always invoked as `cargo run -p xtask -- …` (directly, or via
/// `scripts/xtask.sh`/`scripts/xtask.ps1`), which cargo will happily do from
/// any directory inside the workspace, so child processes spawned by
/// packaging/notices commands (`cargo build`, `cargo deb`, `wix build`, …)
/// must not assume the inherited CWD is the workspace root.
pub(crate) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask/Cargo.toml always has a parent directory")
        .to_path_buf()
}

/// A crate feature that `xtask lint` (and, when `tests` is set, `xtask test`) also checks in an
/// extra pass, because code behind it is otherwise never compiled by the workspace-wide runs.
pub(crate) struct FeaturePass {
    pub package: &'static str,
    pub features: &'static str,
    /// Also run the package's tests with the feature on. Off for `transitus-app`, whose whole
    /// suite would run a second time on every pipeline; clippy still compiles its feature code
    /// and tests.
    pub tests: bool,
}

impl FeaturePass {
    /// The e2e update hooks (test builds only; see crates/transitus-update/src/e2e.rs), and the
    /// GUI screenshot hook (`xtask screenshots`; never in a package).
    pub(crate) const ALL: &'static [FeaturePass] = &[
        FeaturePass {
            package: "transitus-update",
            features: "e2e-test-hooks",
            tests: true,
        },
        FeaturePass {
            package: "transitus-app",
            features: "e2e-update-hooks",
            tests: false,
        },
        FeaturePass {
            package: "transitus-app",
            features: "screenshots",
            tests: false,
        },
        FeaturePass {
            package: "transitus-app",
            features: "gpu-fault-injection",
            tests: false,
        },
    ];

    /// `-p <package> --features <features>`, to append to a cargo command.
    pub(crate) fn cargo_args(&self) -> [&'static str; 4] {
        ["-p", self.package, "--features", self.features]
    }
}

/// Returns `true` if `cargo nextest` is installed and runnable.
pub(crate) fn nextest_available() -> bool {
    Process::new("cargo")
        .args(["nextest", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}
