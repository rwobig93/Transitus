//! `xtask lint`: runs clippy with warnings denied.

use super::{XtaskCommand, run_streaming};
use anyhow::Result;

/// Runs `cargo clippy --workspace --all-targets -- -D warnings`.
pub struct LintCommand;

impl XtaskCommand for LintCommand {
    fn name(&self) -> &'static str {
        "lint"
    }

    fn run(&self) -> Result<()> {
        run_streaming(
            "cargo",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_lint_variant_to_lint_command() {
        let command = dispatch(&Command::Lint);
        assert_eq!(command.name(), "lint");
    }
}
