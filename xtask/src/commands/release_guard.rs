//! `xtask release-guard`: checks that no release secret reached the job, then builds the release
//! profile and runs the update-hook marker scan on it.

use super::{XtaskCommand, run_streaming_in, workspace_root};
use anyhow::{Result, bail};
use std::ffi::OsStr;

/// The release secrets that GitLab must hand only to the job of their environment
/// (`ci/release.yml`): the signing pair to `sign-manifest`, the tag push token to `tag-release`, the
/// GitHub mirror token to `publish-github`.
/// Any other job that sees one of them, a package job compiling third-party build scripts above
/// all, means the variable's environment scope is missing.
pub struct SecretScopeCheck;

impl SecretScopeCheck {
    const SECRETS: [&'static str; 4] = [
        "MINISIGN_SECRET_KEY_B64",
        "MINISIGN_KEY_PASSWORD",
        "RELEASE_TOKEN",
        "WT_GITHUB_MIRROR_TOKEN",
    ];

    /// The names of the release secrets present in `env`, in [`Self::SECRETS`] order. A secret
    /// counts as present even when empty: GitLab only injects a variable whose scope matches.
    pub fn violations<K, V>(env: impl IntoIterator<Item = (K, V)>) -> Vec<&'static str>
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        let present: Vec<K> = env.into_iter().map(|(name, _)| name).collect();
        Self::SECRETS
            .into_iter()
            .filter(|secret| {
                present
                    .iter()
                    .any(|name| name.as_ref() == OsStr::new(secret))
            })
            .collect()
    }

    /// Fails with the names, never the values, of the release secrets in this process's
    /// environment.
    pub fn check() -> Result<()> {
        let found = Self::violations(std::env::vars_os());
        if !found.is_empty() {
            bail!(
                "release secrets reached this job: {}. Scope each variable to its environment \
                 (Settings > CI/CD > Variables), see docs/dev/ci-security.md",
                found.join(", ")
            );
        }
        println!("release-guard: no release secret in the environment");
        Ok(())
    }
}

/// Fails when a release secret is in the environment ([`SecretScopeCheck`]), then builds
/// `transitus-app` and `transitus-cli` in release mode and runs the test that scans the release
/// `transitus` binary for the e2e update hook marker. Two release compiles of the GUI, so it is
/// not part of `xtask ci`. Both compiles deny warnings of the workspace crates
/// (`build.warnings`, which keeps the build cache valid unlike `-D warnings`), because code
/// behind `debug_assertions` hides release-only warnings from the debug gate.
pub struct ReleaseGuardCommand {
    /// Stop after the environment check.
    pub secrets_only: bool,
}

impl ReleaseGuardCommand {
    /// The `cargo` option that turns warnings of the workspace crates into errors.
    const DENY_WARNINGS: &'static str = r#"--config=build.warnings="deny""#;

    /// Each entry is the argument list of one `cargo` invocation, run from the workspace root.
    const STEPS: &'static [&'static [&'static str]] = &[
        &[
            "build",
            "--release",
            "--locked",
            Self::DENY_WARNINGS,
            "-p",
            "transitus-app",
            "-p",
            "transitus-cli",
        ],
        &[
            "test",
            "--release",
            "--locked",
            Self::DENY_WARNINGS,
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
        SecretScopeCheck::check()?;
        if self.secrets_only {
            return Ok(());
        }
        let root = workspace_root();
        for args in Self::STEPS {
            run_streaming_in(Some(&root), "cargo", args)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ReleaseGuardCommand, SecretScopeCheck};
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_release_guard_variant_to_release_guard_command() {
        let command = dispatch(&Command::ReleaseGuard {
            secrets_only: false,
        });
        assert_eq!(command.name(), "release-guard");
    }

    #[test]
    fn a_job_without_release_secrets_passes() {
        let env = [
            ("CI_COMMIT_TAG", "v1.2.3"),
            ("CI_JOB_TOKEN", "job-token"),
            ("MINISIGN_PUBLIC_KEY", "public"),
            ("RELEASE_TOKEN_NOTE", "not the token"),
            ("WT_GITHUB_MIRROR_TOKEN_NOTE", "not the token"),
        ];
        assert!(SecretScopeCheck::violations(env).is_empty());
    }

    #[test]
    fn every_release_secret_in_the_environment_is_a_violation() {
        let env = [
            ("RELEASE_TOKEN", "glpat-x"),
            ("WT_GITHUB_MIRROR_TOKEN", "ghp_x"),
            ("PATH", "/usr/bin"),
            ("MINISIGN_KEY_PASSWORD", "hunter2"),
            ("MINISIGN_SECRET_KEY_B64", "a2V5"),
        ];
        assert_eq!(
            SecretScopeCheck::violations(env),
            [
                "MINISIGN_SECRET_KEY_B64",
                "MINISIGN_KEY_PASSWORD",
                "RELEASE_TOKEN",
                "WT_GITHUB_MIRROR_TOKEN"
            ]
        );
    }

    #[test]
    fn an_empty_secret_still_counts_as_present() {
        assert_eq!(
            SecretScopeCheck::violations([("WT_GITHUB_MIRROR_TOKEN", "")]),
            ["WT_GITHUB_MIRROR_TOKEN"]
        );
        assert_eq!(
            SecretScopeCheck::violations([("MINISIGN_KEY_PASSWORD", "")]),
            ["MINISIGN_KEY_PASSWORD"]
        );
    }

    #[test]
    fn steps_build_the_release_binaries_then_scan_them() {
        assert_eq!(
            ReleaseGuardCommand::STEPS[0],
            [
                "build",
                "--release",
                "--locked",
                ReleaseGuardCommand::DENY_WARNINGS,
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
                "--locked",
                ReleaseGuardCommand::DENY_WARNINGS,
                "-p",
                "transitus-app",
                "--test",
                "update_hooks_release_guard"
            ]
        );
        assert_eq!(ReleaseGuardCommand::STEPS.len(), 2);
    }
}
