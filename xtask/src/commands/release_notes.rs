//! `xtask release-notes`.
//!
//! Renders the release-notes markdown for exactly one `v*` tag, for
//! `glab release create --notes-file` in `ci/release.yml`'s `publish-release`
//! job. Uses the same `git-cliff` + repo-root `cliff.toml` grouping as
//! `xtask changelog` (one source of truth for how commits are presented), but
//! scoped to the commits between the previous reachable `v*` tag and the
//! requested tag instead of the whole history.
//!
//! ## Scoping contract
//!
//! - Previous tag: `git describe --tags --abbrev=0 --match 'v*' <tag>^`, i.e.
//!   the nearest `v*` tag reachable from the tag's first parent. None when the
//!   tag is the first release (or its commit is a root commit).
//! - The `git-cliff` range is passed as commit SHAs, never tag names:
//!   `<prev-sha>..<tag-sha>`, or the lone `<tag-sha>` for a first release
//!   (git-cliff 2.14 rejects a lone tag name as a range but accepts a lone
//!   commit SHA as "history up to this commit").
//! - Output is the git-cliff body with the changelog header stripped, so the
//!   notes start at the `## [<version>] - <date>` heading. Always ends with a
//!   single trailing newline.
//!
//! The tag defaults to `CI_COMMIT_TAG`, so the tag pipeline can run
//! `xtask release-notes --output target/release/release-notes.md` unchanged.

use super::{XtaskCommand, workspace_root};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as Process;

/// Generates release notes for the tag being released.
pub struct ReleaseNotesCommand {
    pub tag: Option<String>,
    pub output: Option<PathBuf>,
    pub repo: Option<PathBuf>,
}

impl ReleaseNotesCommand {
    /// Resolves the tag from `--tag`, falling back to `CI_COMMIT_TAG`.
    fn resolve_tag(&self) -> Result<String> {
        resolve_tag_from(self.tag.as_deref(), std::env::var("CI_COMMIT_TAG").ok())
    }
}

/// The pure core of [`ReleaseNotesCommand::resolve_tag`], taking the
/// `CI_COMMIT_TAG` value as an argument so it is testable without mutating
/// process-global environment state (see `package::naming` for the same
/// pattern and rationale).
fn resolve_tag_from(cli_tag: Option<&str>, ci_commit_tag: Option<String>) -> Result<String> {
    let tag = cli_tag
        .map(str::to_string)
        .or(ci_commit_tag)
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .context("no tag given: pass `--tag vX.Y.Z` or run in a tag pipeline (`CI_COMMIT_TAG`)")?;
    if !tag.starts_with('v') {
        bail!("`{tag}` is not a release tag (release tags are `vMAJOR.MINOR.PATCH`)");
    }
    Ok(tag)
}

/// Builds the `git-cliff` commit range for a release, from commit SHAs.
fn cliff_range(previous_sha: Option<&str>, tag_sha: &str) -> String {
    match previous_sha {
        Some(previous) => format!("{previous}..{tag_sha}"),
        None => tag_sha.to_string(),
    }
}

/// Normalizes git-cliff's output to trimmed markdown with exactly one
/// trailing newline, substituting a placeholder when git-cliff renders
/// nothing (e.g. a manually pushed tag with no releasable commits).
fn normalize_notes(raw: &str, tag: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        format!("## {tag}\n\nNo user-facing changes.\n")
    } else {
        format!("{trimmed}\n")
    }
}

/// Renders release notes for one tag of one repository.
struct ReleaseNotesRenderer {
    repo: PathBuf,
    config: PathBuf,
}

impl ReleaseNotesRenderer {
    fn git(&self, args: &[&str]) -> Result<Option<String>> {
        let output = Process::new("git")
            .arg("-C")
            .arg(&self.repo)
            .args(args)
            .output()
            .with_context(|| format!("failed to spawn `git {}`", args.join(" ")))?;
        if !output.status.success() {
            return Ok(None);
        }
        Ok(Some(
            String::from_utf8(output.stdout)
                .context("git output was not valid UTF-8")?
                .trim()
                .to_string(),
        ))
    }

    /// Resolves `<rev>^{commit}` to a full commit SHA.
    fn commit_sha(&self, rev: &str) -> Result<Option<String>> {
        self.git(&[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
    }

    /// The nearest `v*` tag reachable from `tag`'s first parent, if any.
    fn previous_tag(&self, tag: &str) -> Result<Option<String>> {
        self.git(&[
            "describe",
            "--tags",
            "--abbrev=0",
            "--match",
            "v*",
            &format!("{tag}^"),
        ])
    }

    fn render(&self, tag: &str) -> Result<String> {
        let tag_sha = self
            .commit_sha(&format!("refs/tags/{tag}"))?
            .with_context(|| {
                format!(
                    "tag `{tag}` does not exist in `{}` (fetch tags first: `git fetch --tags`)",
                    self.repo.display()
                )
            })?;
        let previous_sha = match self.previous_tag(tag)? {
            Some(previous) => Some(
                self.commit_sha(&format!("refs/tags/{previous}"))?
                    .with_context(|| format!("previous tag `{previous}` did not resolve"))?,
            ),
            None => None,
        };
        let range = cliff_range(previous_sha.as_deref(), &tag_sha);

        let output = Process::new("git-cliff")
            .arg("--config")
            .arg(&self.config)
            .arg("--repository")
            .arg(&self.repo)
            .args(["--strip", "header", &range])
            .env("NO_COLOR", "1")
            .output()
            .context(
                "failed to spawn `git-cliff`; is it installed? \
                 (`cargo install --locked git-cliff@2.14.2`)",
            )?;
        if !output.status.success() {
            bail!(
                "`git-cliff {range}` exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let raw = String::from_utf8(output.stdout).context("git-cliff output was not UTF-8")?;
        Ok(normalize_notes(&raw, tag))
    }
}

impl XtaskCommand for ReleaseNotesCommand {
    fn name(&self) -> &'static str {
        "release-notes"
    }

    fn run(&self) -> Result<()> {
        let tag = self.resolve_tag()?;
        let repo = self.repo.clone().unwrap_or_else(|| PathBuf::from("."));
        if !repo.join(".git").exists() {
            bail!("`{}` is not a git repository root", repo.display());
        }
        let renderer = ReleaseNotesRenderer {
            repo,
            config: workspace_root().join("cliff.toml"),
        };
        let notes = renderer.render(&tag)?;

        match &self.output {
            Some(path) => write_notes(path, &notes)?,
            None => print!("{notes}"),
        }
        Ok(())
    }
}

fn write_notes(path: &Path, notes: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create `{}`", parent.display()))?;
    }
    fs::write(path, notes).with_context(|| format!("failed to write `{}`", path.display()))?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_release_notes_variant_to_release_notes_command() {
        let command = dispatch(&Command::ReleaseNotes {
            tag: None,
            output: None,
            repo: None,
        });
        assert_eq!(command.name(), "release-notes");
    }

    #[test]
    fn resolve_tag_prefers_cli_then_ci_commit_tag() {
        assert_eq!(
            resolve_tag_from(Some("v1.2.3"), Some("v9.9.9".to_string())).unwrap(),
            "v1.2.3"
        );
        assert_eq!(
            resolve_tag_from(None, Some("v0.4.1".to_string())).unwrap(),
            "v0.4.1"
        );
    }

    #[test]
    fn resolve_tag_rejects_missing_empty_and_non_release_tags() {
        assert!(resolve_tag_from(None, None).is_err());
        assert!(resolve_tag_from(None, Some("  ".to_string())).is_err());
        assert!(resolve_tag_from(Some("1.2.3"), None).is_err());
    }

    #[test]
    fn cliff_range_uses_sha_range_or_lone_sha_for_first_release() {
        assert_eq!(cliff_range(Some("aaa"), "bbb"), "aaa..bbb");
        assert_eq!(cliff_range(None, "bbb"), "bbb");
    }

    #[test]
    fn normalize_notes_trims_and_substitutes_placeholder() {
        assert_eq!(
            normalize_notes("\n## [0.2.0]\n\n\n", "v0.2.0"),
            "## [0.2.0]\n"
        );
        assert_eq!(
            normalize_notes("  \n", "v0.2.0"),
            "## v0.2.0\n\nNo user-facing changes.\n"
        );
    }
}
