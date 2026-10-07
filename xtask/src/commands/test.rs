//! `xtask test`: runs the workspace test suite.

use super::{FeaturePass, XtaskCommand, nextest_available, run_streaming};
use anyhow::Result;

/// Runs `cargo nextest run --workspace`, falling back to
/// `cargo test --workspace` with a warning if nextest is not installed,
/// then the tests of each [`FeaturePass`] that asks for them, with its feature on.
pub struct TestCommand;

impl XtaskCommand for TestCommand {
    fn name(&self) -> &'static str {
        "test"
    }

    fn run(&self) -> Result<()> {
        let runner: &[&str] = if nextest_available() {
            &["nextest", "run"]
        } else {
            eprintln!("warning: cargo-nextest not found; falling back to `cargo test --workspace`");
            &["test"]
        };
        run_streaming("cargo", &[runner, &["--workspace"]].concat())?;
        for pass in FeaturePass::ALL.iter().filter(|pass| pass.tests) {
            run_streaming("cargo", &[runner, &pass.cargo_args()[..]].concat())?;
        }
        Ok(())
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

    #[test]
    fn every_feature_pass_names_a_real_feature_of_its_package() {
        for pass in crate::commands::FeaturePass::ALL {
            let manifest = crate::commands::workspace_root()
                .join("crates")
                .join(pass.package)
                .join("Cargo.toml");
            let text = std::fs::read_to_string(&manifest).unwrap();
            let parsed: toml::Value = toml::from_str(&text).unwrap();
            assert!(
                parsed
                    .get("features")
                    .and_then(|features| features.get(pass.features))
                    .is_some(),
                "{} has no feature `{}`",
                manifest.display(),
                pass.features
            );
        }
    }
}
