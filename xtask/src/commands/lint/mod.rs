//! `xtask lint`: enforces `[workspace.metadata.transitus].dev-only-features`, checks that
//! the Rust toolchain pins agree and the CI Dockerfiles pin their base images by digest, checks the RDP credential logging audit record, checks the
//! documentation links and the project map, checks that protected-ref CI jobs share no cache key with merge request
//! jobs, then runs clippy with warnings denied.

mod ci_config;
mod dev_only_features;
mod dockerfile_pins;
mod docs_links;
mod logging_audit;
mod project_map;
mod protected_cache;
mod toolchain_pins;

use super::{FeaturePass, XtaskCommand, run_streaming, workspace_root};
use anyhow::Result;
use dev_only_features::DevOnlyFeatureCheck;
use dockerfile_pins::DockerfilePinCheck;
use docs_links::DocsLinkCheck;
use logging_audit::LoggingAuditCheck;
use project_map::ProjectMapCheck;
use protected_cache::ProtectedCacheCheck;
use toolchain_pins::ToolchainPinCheck;

/// The checks of `xtask lint` that read repository files and need no compiler, so
/// `xtask pre-push` can run them without clippy.
pub(crate) struct StaticChecks;

impl StaticChecks {
    /// Fails when a member enables a dev-only feature outside `[dev-dependencies]`.
    pub(crate) fn dev_only_features() -> Result<()> {
        let workspace_root = workspace_root();
        DevOnlyFeatureCheck::from_workspace(&workspace_root)?.check_workspace(&workspace_root)
    }

    /// Fails when the Rust version pins of the toolchain file, CI image and scripts differ, or a
    /// CI Dockerfile has a base image without a digest or a floating installer.
    pub(crate) fn toolchain_pins() -> Result<()> {
        let workspace_root = workspace_root();
        ToolchainPinCheck::from_workspace(&workspace_root)?.check()?;
        DockerfilePinCheck::from_workspace(&workspace_root)?.check()
    }

    /// Fails when a crate on the RDP credential path changed version since the logging audit.
    pub(crate) fn logging_audit() -> Result<()> {
        LoggingAuditCheck::from_workspace(&workspace_root())?.check()
    }

    /// Fails on a broken documentation link or anchor, or a docs page the index does not list.
    pub(crate) fn docs_links() -> Result<()> {
        DocsLinkCheck::from_workspace(&workspace_root()).check()
    }

    /// Fails when the project map is over its size limits or names a path that does not exist.
    pub(crate) fn project_map() -> Result<()> {
        ProjectMapCheck::from_workspace(&workspace_root()).check()
    }

    /// Fails when a CI job of a protected ref shares a cache key with a merge request job.
    pub(crate) fn protected_cache() -> Result<()> {
        ProtectedCacheCheck::from_workspace(&workspace_root())?.check()
    }
}

/// `xtask docs-links`: only the documentation link check.
pub struct DocsLinksCommand;

impl XtaskCommand for DocsLinksCommand {
    fn name(&self) -> &'static str {
        "docs-links"
    }

    fn run(&self) -> Result<()> {
        StaticChecks::docs_links()
    }
}

/// Runs the dev-only-feature, toolchain pin, logging audit, docs link, project map and protected
/// cache checks, then `cargo clippy --workspace --all-targets -- -D warnings`, then the same for
/// each [`FeaturePass`] with its feature on.
pub struct LintCommand;

impl XtaskCommand for LintCommand {
    fn name(&self) -> &'static str {
        "lint"
    }

    fn run(&self) -> Result<()> {
        StaticChecks::dev_only_features()?;
        StaticChecks::toolchain_pins()?;
        StaticChecks::logging_audit()?;
        StaticChecks::docs_links()?;
        StaticChecks::project_map()?;
        StaticChecks::protected_cache()?;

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

    #[test]
    fn dispatch_maps_docs_links_variant_to_docs_links_command() {
        let command = dispatch(&Command::DocsLinks);
        assert_eq!(command.name(), "docs-links");
    }
}
