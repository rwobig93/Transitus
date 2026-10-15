//! `xtask ci`: runs fmt-check, lint, test and deny in order.

use super::{DenyCommand, FmtCheckCommand, LintCommand, TestCommand, XtaskCommand};
use anyhow::{Context, Result};

/// Composite command mirroring the CI pipeline's quality gate: runs
/// fmt-check, lint, test, then deny in sequence, stopping at the first
/// failure.
pub struct CiCommand;

impl XtaskCommand for CiCommand {
    fn name(&self) -> &'static str {
        "ci"
    }

    fn run(&self) -> Result<()> {
        let stages: [&dyn XtaskCommand; 4] = [
            &FmtCheckCommand,
            &LintCommand,
            &TestCommand,
            &DenyCommand { only: None },
        ];

        for stage in stages {
            println!("==> xtask ci: running `{}`", stage.name());
            stage
                .run()
                .with_context(|| format!("ci stage `{}` failed", stage.name()))?;
        }

        println!("==> xtask ci: all stages passed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_ci_variant_to_ci_command() {
        let command = dispatch(&Command::Ci);
        assert_eq!(command.name(), "ci");
    }
}
