//! `xtask test`: runs the workspace test suite.

use super::{XtaskCommand, nextest_available, run_streaming};
use anyhow::Result;

/// Runs `cargo nextest run --workspace`, falling back to
/// `cargo test --workspace` with a warning if nextest is not installed.
pub struct TestCommand;

impl XtaskCommand for TestCommand {
    fn name(&self) -> &'static str {
        "test"
    }

    fn run(&self) -> Result<()> {
        if nextest_available() {
            run_streaming("cargo", &["nextest", "run", "--workspace"])
        } else {
            eprintln!("warning: cargo-nextest not found; falling back to `cargo test --workspace`");
            run_streaming("cargo", &["test", "--workspace"])
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_test_variant_to_test_command() {
        let command = dispatch(&Command::Test);
        assert_eq!(command.name(), "test");
    }
}
