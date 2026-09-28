//! `xtask deny`: runs all `cargo-deny` checks.

use super::{XtaskCommand, run_streaming};
use anyhow::Result;

/// Runs `cargo deny check`, covering advisories, bans, licenses and
/// sources in one pass.
pub struct DenyCommand;

impl XtaskCommand for DenyCommand {
    fn name(&self) -> &'static str {
        "deny"
    }

    fn run(&self) -> Result<()> {
        run_streaming("cargo", &["deny", "check"])
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_deny_variant_to_deny_command() {
        let command = dispatch(&Command::Deny);
        assert_eq!(command.name(), "deny");
    }
}
