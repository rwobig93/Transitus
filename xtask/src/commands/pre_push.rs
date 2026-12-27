//! `xtask pre-push`: the cheap checks to run before every push.
//!
//! Everything long-running (full clippy, the test suite, Linux, packaging) runs in the merge
//! request pipeline; this command catches what a push would fail on fastest: formatting, the
//! repository-file checks of `xtask lint`, commit messages, dependency policy and type checks of the workspace and the fuzz workspace.

use super::{
    CommitLintCommand, DenyCommand, FmtCheckCommand, Git, StaticChecks, XtaskCommand, run_streaming,
};
use anyhow::{Result, bail};
use std::time::{Duration, Instant};

/// One check of `xtask pre-push`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrePushStep {
    FmtCheck,
    ToolchainPins,
    DevOnlyFeatures,
    DocsLinks,
    ProjectMap,
    ProtectedCache,
    CommitLint,
    Deny,
    Check,
    FuzzCheck,
}

impl PrePushStep {
    /// Every step, in the order they run.
    const ALL: [Self; 10] = [
        Self::FmtCheck,
        Self::ToolchainPins,
        Self::DevOnlyFeatures,
        Self::DocsLinks,
        Self::ProjectMap,
        Self::ProtectedCache,
        Self::CommitLint,
        Self::Deny,
        Self::Check,
        Self::FuzzCheck,
    ];

    /// Arguments of the `cargo` call behind [`PrePushStep::Check`].
    const CHECK_ARGS: [&'static str; 4] = ["check", "--workspace", "--all-targets", "--locked"];

    /// Arguments of the `cargo` call behind [`PrePushStep::FuzzCheck`].
    const FUZZ_CHECK_ARGS: [&'static str; 5] = [
        "check",
        "--manifest-path",
        "fuzz/Cargo.toml",
        "--locked",
        "--all-targets",
    ];

    fn label(self) -> &'static str {
        match self {
            Self::FmtCheck => "fmt-check",
            Self::ToolchainPins => "toolchain-pins",
            Self::DevOnlyFeatures => "dev-only-features",
            Self::DocsLinks => "docs-links",
            Self::ProjectMap => "project-map",
            Self::ProtectedCache => "protected-cache",
            Self::CommitLint => "commit-lint",
            Self::Deny => "deny",
            Self::Check => "cargo check",
            Self::FuzzCheck => "fuzz check",
        }
    }

    fn run(self, base: &BaseRef) -> Result<()> {
        match self {
            Self::FmtCheck => FmtCheckCommand.run(),
            Self::ToolchainPins => StaticChecks::toolchain_pins(),
            Self::DevOnlyFeatures => StaticChecks::dev_only_features(),
            Self::DocsLinks => StaticChecks::docs_links(),
            Self::ProjectMap => StaticChecks::project_map(),
            Self::ProtectedCache => StaticChecks::protected_cache(),
            Self::CommitLint => {
                base.verify()?;
                CommitLintCommand {
                    ref_range: Some(base.range()),
                    title: None,
                }
                .run()
            }
            Self::Deny => DenyCommand { only: None }.run(),
            Self::Check => run_streaming("cargo", &Self::CHECK_ARGS),
            Self::FuzzCheck => run_streaming("cargo", &Self::FUZZ_CHECK_ARGS),
        }
    }
}

/// The ref whose commits a push does not need to lint.
struct BaseRef(String);

impl BaseRef {
    /// The commits a push adds on top of the base.
    fn range(&self) -> String {
        format!("{}..HEAD", self.0)
    }

    /// Hint shown when the base ref does not exist, so a missing remote ref is never a silent skip.
    fn missing_hint(&self) -> String {
        format!(
            "base ref `{}` does not exist, so the commits to push cannot be found; run \
             `git fetch origin main` or pass another ref with `--base <ref>`",
            self.0
        )
    }

    fn verify(&self) -> Result<()> {
        let exists = Git::here()
            .try_run([
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{}^{{commit}}", self.0),
            ])?
            .is_some();
        if !exists {
            bail!("{}", self.missing_hint());
        }
        Ok(())
    }
}

/// How one step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepStatus {
    Passed,
    Failed,
    NotRun,
}

/// The result of one step and how long it took.
#[derive(Debug, Clone, Copy)]
struct StepOutcome {
    step: PrePushStep,
    status: StepStatus,
    elapsed: Duration,
}

/// Runs `steps` in order through `run`, stopping at the first failure. Steps after a failure are
/// reported as [`StepStatus::NotRun`]. Returns the outcomes and the first error.
fn execute(
    steps: &[PrePushStep],
    mut run: impl FnMut(PrePushStep) -> Result<()>,
) -> (Vec<StepOutcome>, Option<anyhow::Error>) {
    let mut outcomes = Vec::with_capacity(steps.len());
    let mut failure = None;
    for (index, &step) in steps.iter().enumerate() {
        if failure.is_some() {
            outcomes.push(StepOutcome {
                step,
                status: StepStatus::NotRun,
                elapsed: Duration::ZERO,
            });
            continue;
        }
        println!(
            "==> xtask pre-push [{}/{}]: {}",
            index + 1,
            steps.len(),
            step.label()
        );
        let started = Instant::now();
        let result = run(step);
        let status = if result.is_ok() {
            StepStatus::Passed
        } else {
            StepStatus::Failed
        };
        outcomes.push(StepOutcome {
            step,
            status,
            elapsed: started.elapsed(),
        });
        if let Err(error) = result {
            failure = Some(error.context(format!("pre-push step `{}` failed", step.label())));
        }
    }
    (outcomes, failure)
}

/// One line per step with its result and timing, plus the total.
fn summary(outcomes: &[StepOutcome]) -> String {
    let width = outcomes
        .iter()
        .map(|outcome| outcome.step.label().len())
        .max()
        .unwrap_or(0);
    let mut lines = vec!["==> xtask pre-push summary".to_string()];
    let mut total = Duration::ZERO;
    for outcome in outcomes {
        total += outcome.elapsed;
        let seconds = format!("{:.1}s", outcome.elapsed.as_secs_f64());
        let (mark, time) = match outcome.status {
            StepStatus::Passed => ("ok     ", seconds),
            StepStatus::Failed => ("FAILED ", seconds),
            StepStatus::NotRun => ("not run", String::new()),
        };
        lines.push(format!(
            "    {mark} {:width$}  {time}",
            outcome.step.label()
        ));
    }
    lines.push(format!("    total {:.1}s", total.as_secs_f64()));
    lines.join("\n")
}

/// Runs the pre-push checks in order, stopping at the first failure.
pub struct PrePushCommand {
    pub base: String,
}

impl XtaskCommand for PrePushCommand {
    fn name(&self) -> &'static str {
        "pre-push"
    }

    fn run(&self) -> Result<()> {
        let base = BaseRef(self.base.clone());
        let (outcomes, failure) = execute(&PrePushStep::ALL, |step| step.run(&base));
        println!("{}", summary(&outcomes));
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Command;
    use crate::commands::{dispatch, workspace_root};

    #[test]
    fn dispatch_maps_pre_push_variant_to_pre_push_command() {
        let command = dispatch(&Command::PrePush {
            base: "origin/main".to_string(),
        });
        assert_eq!(command.name(), "pre-push");
    }

    #[test]
    fn steps_run_cheapest_first_and_the_cargo_checks_last() {
        let labels: Vec<_> = PrePushStep::ALL.iter().map(|step| step.label()).collect();
        assert_eq!(
            labels,
            [
                "fmt-check",
                "toolchain-pins",
                "dev-only-features",
                "docs-links",
                "project-map",
                "protected-cache",
                "commit-lint",
                "deny",
                "cargo check",
                "fuzz check"
            ]
        );
    }

    #[test]
    fn cargo_check_covers_every_target_with_the_lockfile() {
        assert_eq!(
            PrePushStep::CHECK_ARGS,
            ["check", "--workspace", "--all-targets", "--locked"]
        );
    }

    #[test]
    fn fuzz_check_matches_the_pipeline_job() {
        let pipeline = std::fs::read_to_string(workspace_root().join("ci/quality.yml"))
            .expect("ci/quality.yml is readable");
        let job = pipeline
            .split("\nlint:fuzz:")
            .nth(1)
            .expect("the pipeline defines lint:fuzz");
        let script = job
            .lines()
            .skip_while(|line| line.trim() != "script:")
            .nth(1)
            .expect("lint:fuzz has a script line")
            .trim()
            .trim_start_matches("- ");
        assert_eq!(
            script,
            format!("cargo {}", PrePushStep::FUZZ_CHECK_ARGS.join(" "))
        );
    }

    #[test]
    fn base_ref_range_ends_at_head() {
        assert_eq!(BaseRef("origin/main".into()).range(), "origin/main..HEAD");
        assert_eq!(BaseRef("dev".into()).range(), "dev..HEAD");
    }

    #[test]
    fn missing_base_hint_names_the_ref_and_the_ways_out() {
        let hint = BaseRef("origin/gone".into()).missing_hint();
        assert!(hint.contains("`origin/gone`"));
        assert!(hint.contains("git fetch origin main"));
        assert!(hint.contains("--base"));
    }

    #[test]
    fn execute_runs_every_step_in_order_when_all_pass() {
        let mut seen = Vec::new();
        let (outcomes, failure) = execute(&PrePushStep::ALL, |step| {
            seen.push(step);
            Ok(())
        });
        assert!(failure.is_none());
        assert_eq!(seen, PrePushStep::ALL);
        assert!(outcomes.iter().all(|o| o.status == StepStatus::Passed));
    }

    #[test]
    fn execute_stops_at_the_first_failure_and_marks_the_rest_not_run() {
        let mut seen = Vec::new();
        let (outcomes, failure) = execute(&PrePushStep::ALL, |step| {
            seen.push(step);
            if step == PrePushStep::CommitLint {
                bail!("bad header");
            }
            Ok(())
        });
        assert_eq!(
            seen,
            [
                PrePushStep::FmtCheck,
                PrePushStep::ToolchainPins,
                PrePushStep::DevOnlyFeatures,
                PrePushStep::DocsLinks,
                PrePushStep::ProjectMap,
                PrePushStep::ProtectedCache,
                PrePushStep::CommitLint
            ]
        );
        let statuses: Vec<_> = outcomes.iter().map(|o| o.status).collect();
        assert_eq!(
            statuses,
            [
                StepStatus::Passed,
                StepStatus::Passed,
                StepStatus::Passed,
                StepStatus::Passed,
                StepStatus::Passed,
                StepStatus::Passed,
                StepStatus::Failed,
                StepStatus::NotRun,
                StepStatus::NotRun,
                StepStatus::NotRun
            ]
        );
        let error = format!("{:?}", failure.expect("a failure is reported"));
        assert!(error.contains("commit-lint") && error.contains("bad header"));
    }

    #[test]
    fn summary_lists_every_step_with_its_status() {
        let (outcomes, _) = execute(&PrePushStep::ALL, |step| {
            if step == PrePushStep::Deny {
                bail!("advisory db unreachable");
            }
            Ok(())
        });
        let text = summary(&outcomes);
        for step in PrePushStep::ALL {
            assert!(text.contains(step.label()), "missing {}", step.label());
        }
        assert_eq!(text.matches("FAILED").count(), 1);
        assert_eq!(text.matches("not run").count(), 2);
        assert!(text.contains("total"));
    }
}
