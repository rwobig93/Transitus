//! `xtask audit`: runs `cargo-audit` on both lockfiles.

use super::{XtaskCommand, run_streaming_in, workspace_root};
use anyhow::Result;

/// Runs `cargo audit` on the workspace lockfile (ignores come from `.cargo/audit.toml`, which
/// cargo-audit reads relative to the working directory), then on `fuzz/Cargo.lock`, which
/// belongs to a separate workspace the first pass does not see. Needs `cargo-audit` and network
/// access to fetch the advisory database, so it is not part of `xtask ci`.
pub struct AuditCommand;

impl AuditCommand {
    /// Each entry is the argument list of one `cargo` invocation, run from the workspace root.
    const PASSES: &'static [&'static [&'static str]] =
        &[&["audit"], &["audit", "--file", "fuzz/Cargo.lock"]];
}

impl XtaskCommand for AuditCommand {
    fn name(&self) -> &'static str {
        "audit"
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
    use super::AuditCommand;
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_audit_variant_to_audit_command() {
        let command = dispatch(&Command::Audit);
        assert_eq!(command.name(), "audit");
    }

    #[test]
    fn passes_scan_the_workspace_and_the_fuzz_lockfile() {
        assert_eq!(AuditCommand::PASSES[0], ["audit"]);
        assert_eq!(
            AuditCommand::PASSES[1],
            ["audit", "--file", "fuzz/Cargo.lock"]
        );
        assert_eq!(AuditCommand::PASSES.len(), 2);
    }
}
