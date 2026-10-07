//! `xtask lint`: enforces `[workspace.metadata.transitus].dev-only-features` (2-8), checks that
//! the Rust toolchain pins agree, then runs clippy with warnings denied.

mod dev_only_features;
mod toolchain_pins;

use super::{FeaturePass, XtaskCommand, run_streaming, workspace_root};
use anyhow::Result;
use dev_only_features::DevOnlyFeatureCheck;
use toolchain_pins::ToolchainPinCheck;

/// Runs the dev-only-feature and toolchain pin checks, then
/// `cargo clippy --workspace --all-targets -- -D warnings`, then the same for each
/// [`FeaturePass`] with its feature on.
pub struct LintCommand;

impl XtaskCommand for LintCommand {
    fn name(&self) -> &'static str {
        "lint"
    }

    fn run(&self) -> Result<()> {
        let workspace_root = workspace_root();
        DevOnlyFeatureCheck::from_workspace(&workspace_root)?.check_workspace(&workspace_root)?;
        ToolchainPinCheck::from_workspace(&workspace_root)?.check()?;

        const DENY_WARNINGS: [&str; 3] = ["--", "-D", "warnings"];
        run_streaming(
            "cargo",
            &[
                &["clippy", "--workspace", "--all-targets"][..],
                &DENY_WARNINGS,
            ]
            .concat(),
        )?;
        for pass in FeaturePass::ALL {
            run_streaming(
                "cargo",
                &[
                    &["clippy", "--all-targets"][..],
                    &pass.cargo_args(),
                    &DENY_WARNINGS,
                ]
                .concat(),
            )?;
        }
        Ok(())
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
