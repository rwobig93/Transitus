//! `xtask release-notes`.
//!
//! Renders the notes for exactly one `v*` tag, from the Conventional Commit headers of the
//! commits since the previous tag, in up to three forms:
//!
//! - `--output` (stdout without it): the Markdown of the release page, with commit links and the
//!   Install and Verify blocks;
//! - `--plain-output`: the same sections as plain text;
//! - `--app-output`: the same sections as Markdown without links, for the app to draw.
//!
//! Sections, only when they have entries: Breaking changes (any type with the header `!`, with
//! the text of its `BREAKING CHANGE:` footer), New features (`feat`), Fixes (`fix`) and
//! Performance (`perf`). Other types are left out. `xtask changelog` draws the same document per
//! tag.
//!
//! ## Scoping contract
//!
//! - Previous tag: `git describe --tags --abbrev=0 --match 'v*' <tag>^`, i.e. the nearest `v*`
//!   tag reachable from the tag's first parent. None when the tag is the first release (or its
//!   commit is a root commit).
//! - The range is `<prev-sha>..<tag-sha>`, or the whole history of `<tag-sha>` for a first
//!   release. Merge commits are skipped.
//!
//! The tag defaults to `CI_COMMIT_TAG`, so the tag pipeline needs no `--tag`.

mod document;
mod markdown;

pub(crate) use document::{Commit, ReleaseDocument};
pub(crate) use markdown::NotesRenderer;

use super::{Git, XtaskCommand};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

/// Generates release notes for the tag being released.
pub struct ReleaseNotesCommand {
    pub tag: Option<String>,
    pub output: Option<PathBuf>,
    pub plain_output: Option<PathBuf>,
    pub app_output: Option<PathBuf>,
    pub project_url: Option<String>,
    pub repo: Option<PathBuf>,
}

/// The project whose commits and files the notes link to.
const DEFAULT_PROJECT_URL: &str = "https://gitlab.wobig.tech/applications/transitus";

impl ReleaseNotesCommand {
    /// Resolves the tag from `--tag`, falling back to `CI_COMMIT_TAG`.
    fn resolve_tag(&self) -> Result<String> {
        resolve_tag_from(self.tag.as_deref(), std::env::var("CI_COMMIT_TAG").ok())
    }
}

/// `--project-url`, else `CI_PROJECT_URL`, else the project's own URL, without a closing `/`.
pub(crate) fn project_url(cli: Option<&str>, ci_project_url: Option<String>) -> String {
    cli.map(str::to_string)
        .or(ci_project_url)
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| DEFAULT_PROJECT_URL.to_string())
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

/// The release history of one repository.
pub(crate) struct History {
    repo: PathBuf,
}

impl History {
    pub(crate) fn new(repo: impl Into<PathBuf>) -> Self {
        Self { repo: repo.into() }
    }

    pub(crate) fn git(&self) -> Git {
        Git::in_repo(&self.repo)
    }

    /// Resolves `<rev>^{commit}` to a full commit SHA.
    fn commit_sha(&self, rev: &str) -> Result<Option<String>> {
        self.git().try_run([
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
    }

    /// The nearest `v*` tag reachable from `tag`'s first parent, if any.
    fn previous_tag(&self, tag: &str) -> Result<Option<String>> {
        self.git().try_run([
            "describe",
            "--tags",
            "--abbrev=0",
            "--match",
            "v*",
            &format!("{tag}^"),
        ])
    }

    /// The document of the non-merge commits in `range`, oldest first.
    pub(crate) fn document(&self, range: &str) -> Result<ReleaseDocument> {
        let log = self.git().run([
            "log",
            "--no-merges",
            "--reverse",
            "--format=%H%x1f%h%x1f%s%x1f%b%x1e",
            range,
        ])?;
        let commits: Vec<Commit> = log
            .split('\u{1e}')
            .filter_map(|record| {
                let mut fields = record.trim_start_matches(['\r', '\n']).splitn(4, '\u{1f}');
                Some(Commit {
                    sha: fields.next()?.to_string(),
                    short: fields.next()?.to_string(),
                    subject: fields.next()?.to_string(),
                    body: fields.next()?.to_string(),
                })
            })
            .collect();
        Ok(ReleaseDocument::from_commits(&commits))
    }

    /// The document of one release: what is new in `tag` since the tag before it.
    pub(crate) fn release(&self, tag: &str) -> Result<ReleaseDocument> {
        let tag_sha = self
            .commit_sha(&format!("refs/tags/{tag}"))?
            .with_context(|| {
                format!(
                    "tag `{tag}` does not exist in `{}` (fetch tags first: `git fetch --tags`)",
                    self.repo.display()
                )
            })?;
        let range = match self.previous_tag(tag)? {
            Some(previous) => {
                let previous_sha = self
                    .commit_sha(&format!("refs/tags/{previous}"))?
                    .with_context(|| format!("previous tag `{previous}` did not resolve"))?;
                format!("{previous_sha}..{tag_sha}")
            }
            None => tag_sha,
        };
        self.document(&range)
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
        let document = History::new(repo).release(&tag)?;
        let renderer = NotesRenderer::new(&document);
        let url = project_url(
            self.project_url.as_deref(),
            std::env::var("CI_PROJECT_URL").ok(),
        );
        let page = renderer.release_page(tag.trim_start_matches('v'), &url);

        match &self.output {
            Some(path) => write_notes(path, &page)?,
            None => print!("{page}"),
        }
        if let Some(path) = &self.plain_output {
            write_notes(path, &renderer.plain())?;
        }
        if let Some(path) = &self.app_output {
            write_notes(path, &renderer.app(&tag))?;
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
            plain_output: None,
            app_output: None,
            project_url: None,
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
    fn project_url_prefers_cli_then_ci_then_the_project() {
        let ci = Some("https://ci.example/p/".to_string());
        assert_eq!(
            project_url(Some("https://cli.example/p"), ci.clone()),
            "https://cli.example/p"
        );
        assert_eq!(project_url(None, ci), "https://ci.example/p");
        assert_eq!(project_url(None, None), DEFAULT_PROJECT_URL);
    }
}
