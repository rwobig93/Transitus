//! `xtask changelog`.
//!
//! Regenerates `CHANGELOG.md` at the repository root from Conventional Commits, using
//! the grouping and header-`!`-only breaking-change documentation in `cliff.toml`
//! (`git-cliff`'s own bump computation is not used here or anywhere else in `xtask`;
//! see the `KNOWN LIMITATION` note in `cliff.toml` and `xtask/src/commands/version.rs`).

use super::XtaskCommand;
use anyhow::{Context, Result, bail};
use std::process::Command as Process;

/// Generates `CHANGELOG.md` from Conventional Commits.
pub struct ChangelogCommand;

impl XtaskCommand for ChangelogCommand {
    fn name(&self) -> &'static str {
        "changelog"
    }

    fn run(&self) -> Result<()> {
        let status = Process::new("git-cliff")
            .args(["--config", "cliff.toml", "--output", "CHANGELOG.md"])
            .status()
            .context(
                "failed to spawn `git-cliff`; is it installed? \
                 (`cargo install --locked git-cliff@2.14.2`)",
            )?;

        if !status.success() {
            bail!("`git-cliff --config cliff.toml --output CHANGELOG.md` exited with {status}");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_changelog_variant_to_changelog_command() {
        let command = dispatch(&Command::Changelog);
        assert_eq!(command.name(), "changelog");
    }
}
