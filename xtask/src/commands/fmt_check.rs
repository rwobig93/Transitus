//! `xtask fmt-check`: checks formatting without modifying files.

use super::{XtaskCommand, run_streaming};
use anyhow::Result;

/// Runs `cargo fmt --all -- --check`.
pub struct FmtCheckCommand;

impl XtaskCommand for FmtCheckCommand {
    fn name(&self) -> &'static str {
        "fmt-check"
    }

    fn run(&self) -> Result<()> {
        run_streaming("cargo", &["fmt", "--all", "--", "--check"])
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_fmt_check_variant_to_fmt_check_command() {
        let command = dispatch(&Command::FmtCheck);
        assert_eq!(command.name(), "fmt-check");
    }
}
