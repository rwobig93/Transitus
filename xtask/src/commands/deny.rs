//! `xtask deny`: runs all `cargo-deny` checks.

use super::{XtaskCommand, run_streaming_in, workspace_root};
use anyhow::Result;

/// Runs `cargo deny check` on the workspace (advisories, bans, licenses and sources in one
/// pass), then the checks that apply to the separate `fuzz/` workspace.
pub struct DenyCommand;

impl DenyCommand {
    /// Each entry is the argument list of one `cargo` invocation, run from the workspace root.
    /// The fuzz pass skips `licenses`: libfuzzer-sys is `(MIT OR Apache-2.0) AND NCSA`.
    const PASSES: &'static [&'static [&'static str]] = &[
        &["deny", "check"],
        &[
            "deny",
            "--manifest-path",
            "fuzz/Cargo.toml",
            "--config",
            "fuzz/deny.toml",
            "check",
            "advisories",
            "sources",
            "bans",
        ],
    ];
}

impl XtaskCommand for DenyCommand {
    fn name(&self) -> &'static str {
        "deny"
    }

    fn run(&self) -> Result<()> {
        let root = workspace_root();
        for args in Self::PASSES {
            run_streaming_in(Some(&root), "cargo", args)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::DenyCommand;
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_deny_variant_to_deny_command() {
        let command = dispatch(&Command::Deny);
        assert_eq!(command.name(), "deny");
    }

    #[test]
    fn passes_cover_the_workspace_and_the_fuzz_workspace_without_licenses() {
        assert_eq!(DenyCommand::PASSES[0], ["deny", "check"]);
        assert_eq!(
            DenyCommand::PASSES[1],
            [
                "deny",
                "--manifest-path",
                "fuzz/Cargo.toml",
                "--config",
                "fuzz/deny.toml",
                "check",
                "advisories",
                "sources",
                "bans",
            ]
        );
        assert_eq!(DenyCommand::PASSES.len(), 2);
    }
}
