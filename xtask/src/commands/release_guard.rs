//! `xtask release-guard`: builds the release profile and runs the update-hook marker scan on it.

use super::{XtaskCommand, run_streaming_in, workspace_root};
use anyhow::Result;

/// Builds `transitus-app` and `transitus-cli` in release mode, then runs the test that scans
/// the release `transitus` binary for the e2e update hook marker. Two release compiles of the
/// GUI, so it is not part of `xtask ci`.
pub struct ReleaseGuardCommand;

impl ReleaseGuardCommand {
    /// Each entry is the argument list of one `cargo` invocation, run from the workspace root.
    const STEPS: &'static [&'static [&'static str]] = &[
        &[
            "build",
            "--release",
            "-p",
            "transitus-app",
            "-p",
            "transitus-cli",
        ],
        &[
            "test",
            "--release",
            "-p",
            "transitus-app",
            "--test",
            "update_hooks_release_guard",
        ],
    ];
}

impl XtaskCommand for ReleaseGuardCommand {
    fn name(&self) -> &'static str {
        "release-guard"
    }

    fn run(&self) -> Result<()> {
        let root = workspace_root();
        for args in Self::STEPS {
            run_streaming_in(Some(&root), "cargo", args)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ReleaseGuardCommand;
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_release_guard_variant_to_release_guard_command() {
        let command = dispatch(&Command::ReleaseGuard);
        assert_eq!(command.name(), "release-guard");
    }

    #[test]
    fn steps_build_the_release_binaries_then_scan_them() {
        assert_eq!(
            ReleaseGuardCommand::STEPS[0],
            [
                "build",
                "--release",
                "-p",
                "transitus-app",
                "-p",
                "transitus-cli"
            ]
        );
        assert_eq!(
            ReleaseGuardCommand::STEPS[1],
            [
                "test",
                "--release",
                "-p",
                "transitus-app",
                "--test",
                "update_hooks_release_guard"
            ]
        );
        assert_eq!(ReleaseGuardCommand::STEPS.len(), 2);
    }
}
