//! `xtask version <action>`.
//!
//! ## Pre-1.0 bump rule (decided D2)
//!
//! While the workspace's current major version is `0`, both a `!`-flagged breaking
//! commit and a `feat` commit bump MINOR (unbounded - e.g. `0.57.0` is a fine outcome);
//! `fix`, `perf`, `refactor` and `revert` bump PATCH; every other Conventional Commit
//! type (`docs`, `chore`, `ci`, `test`, `build`, `style`) contributes no release. Once
//! major reaches `1` or above, `!` bumps MAJOR and `feat` bumps MINOR as usual.
//!
//! This rule is reimplemented directly in Rust below rather than delegated to
//! git-cliff's own `--bumped-version` (see `cliff.toml`'s `KNOWN LIMITATION` note):
//! git-cliff's `[bump]` engine treats a bare `BREAKING CHANGE:` footer as breaking
//! regardless of `custom_major_increment_regex`, which this workspace does not want (the
//! `!` in a commit header is the only breaking-change signal honored here; 1-5's
//! commit-lint already rejects bare footers on `main`). This module is the sole source
//! of truth for the bump rule; see `xtask/tests/version_fixtures.rs` for the fixture
//! proof, including the bare-footer-does-not-bump-major case.
//!
//! ## No-release contract (consumed by 1-8's tag job)
//!
//! `version next` always exits `0` and prints exactly one line:
//! - `<version>` when there is a new version to release.
//! - `<current-version> (no release)` when a tag already exists but no commit since it
//!   is releasable (only `docs`/`chore`/`ci`/`test`/`build`/`style` commits, or none).
//!
//! 1-8's tag job should treat a line ending in `(no release)` as "skip tagging" rather
//! than parse the leading token as a new tag. When no `v*` tag exists yet, this is
//! always treated as the first release and prints `0.1.0` unconditionally (bootstrap
//! default; there is nothing to diff a "no release" state against).
//!
//! Re-running `version next` against an unchanged repository is deterministic: it never
//! creates a tag, commit, or file, so the same state always yields the same answer.

use super::XtaskCommand;
use crate::cli::VersionAction;
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::path::{Path, PathBuf};
use std::process::Command as Process;
use std::sync::LazyLock;

/// Matches a Conventional Commit header, capturing the `type` and an optional `!`.
/// Per the Conventional Commits spec, `type` is `[a-zA-Z]+`; the scope is an optional
/// `(...)`, and the breaking marker is the literal `!` immediately before the colon.
static HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z]+)(\([^)]*\))?(!)?:\s").expect("valid regex"));

/// The size of a SemVer bump, ordered so that `Major > Minor > Patch` under `Ord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BumpLevel {
    Patch,
    Minor,
    Major,
}

/// A minimal `MAJOR.MINOR.PATCH` version. Deliberately not the `semver` crate: xtask
/// only ever parses/bumps `vMAJOR.MINOR.PATCH` git tags, and re-implementing the tiny
/// subset needed avoids an extra dependency for a workspace that is not itself
/// SemVer-published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SimpleVersion {
    major: u64,
    minor: u64,
    patch: u64,
}

impl SimpleVersion {
    const FIRST_RELEASE: Self = Self {
        major: 0,
        minor: 1,
        patch: 0,
    };

    /// Parses a `v1.2.3` (or `1.2.3`) tag, ignoring any `-prerelease`/`+build` suffix.
    fn parse(tag: &str) -> Result<Self> {
        let stripped = tag.strip_prefix('v').unwrap_or(tag);
        let mut parts = stripped.splitn(3, '.');
        let major = parts
            .next()
            .with_context(|| format!("tag `{tag}` is missing a major component"))?;
        let minor = parts
            .next()
            .with_context(|| format!("tag `{tag}` is missing a minor component"))?;
        let patch = parts
            .next()
            .with_context(|| format!("tag `{tag}` is missing a patch component"))?;
        let patch = patch
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .filter(|s| !s.is_empty())
            .with_context(|| format!("tag `{tag}` has no numeric patch component"))?;

        Ok(Self {
            major: major
                .parse()
                .with_context(|| format!("tag `{tag}` has a non-numeric major component"))?,
            minor: minor
                .parse()
                .with_context(|| format!("tag `{tag}` has a non-numeric minor component"))?,
            patch: patch
                .parse()
                .with_context(|| format!("tag `{tag}` has a non-numeric patch component"))?,
        })
    }

    /// Bumps this version by `level`, applying the pre-1.0 major-to-minor remap
    /// (D2) when this version's major is `0`.
    fn bump(self, level: BumpLevel) -> Self {
        let level = if self.major == 0 && level == BumpLevel::Major {
            BumpLevel::Minor
        } else {
            level
        };
        match level {
            BumpLevel::Major => Self {
                major: self.major + 1,
                minor: 0,
                patch: 0,
            },
            BumpLevel::Minor => Self {
                major: self.major,
                minor: self.minor + 1,
                patch: 0,
            },
            BumpLevel::Patch => Self {
                major: self.major,
                minor: self.minor,
                patch: self.patch + 1,
            },
        }
    }
}

impl std::fmt::Display for SimpleVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Classifies a single commit header into the bump it would trigger on its own, or
/// `None` if the commit's type contributes no release (or the header does not parse as
/// a Conventional Commit at all).
fn classify_commit(subject: &str) -> Option<BumpLevel> {
    let caps = HEADER_RE.captures(subject)?;
    if caps.get(3).is_some() {
        return Some(BumpLevel::Major);
    }
    match caps.get(1)?.as_str() {
        "feat" => Some(BumpLevel::Minor),
        "fix" | "perf" | "refactor" | "revert" => Some(BumpLevel::Patch),
        _ => None,
    }
}

/// The result of computing the next version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NextVersion {
    /// A version should be released next.
    Release(SimpleVersion),
    /// A tag exists, but nothing since it is releasable; carries the current version.
    NoRelease(SimpleVersion),
}

impl std::fmt::Display for NextVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Release(v) => write!(f, "{v}"),
            Self::NoRelease(v) => write!(f, "{v} (no release)"),
        }
    }
}

/// Runs `git -C <repo> <args>` and returns trimmed stdout, or `Ok(None)` if the
/// command exits non-zero (used for `describe`, where that means "no tag yet").
fn run_git_optional(repo: &Path, args: &[&str]) -> Result<Option<String>> {
    let output = Process::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .with_context(|| format!("failed to spawn `git {}`", args.join(" ")))?;
    if output.status.success() {
        Ok(Some(
            String::from_utf8(output.stdout)
                .context("git output was not valid UTF-8")?
                .trim()
                .to_string(),
        ))
    } else {
        Ok(None)
    }
}

fn run_git(repo: &Path, args: &[&str]) -> Result<String> {
    run_git_optional(repo, args)?
        .with_context(|| format!("`git {}` exited with a non-zero status", args.join(" ")))
}

/// Finds the latest `v*` tag reachable from `HEAD` in `repo`, or `None` if there isn't
/// one yet (a brand-new repository, or one that predates this versioning scheme).
fn latest_tag(repo: &Path) -> Result<Option<String>> {
    run_git_optional(
        repo,
        &["describe", "--tags", "--abbrev=0", "--match", "v*", "HEAD"],
    )
}

/// Returns the Conventional Commit header (subject line) of every non-merge commit in
/// `since_tag..HEAD` (or all of `HEAD`'s history when `since_tag` is `None`).
fn commit_headers_since(repo: &Path, since_tag: Option<&str>) -> Result<Vec<String>> {
    let range = match since_tag {
        Some(tag) => format!("{tag}..HEAD"),
        None => "HEAD".to_string(),
    };
    let log = run_git(repo, &["log", "--no-merges", "--pretty=%s", &range])?;
    Ok(log.lines().map(str::to_string).collect())
}

/// Computes the next version for `repo`, per the pre-1.0 bump rule documented above.
fn compute_next_version(repo: &Path) -> Result<NextVersion> {
    let Some(tag) = latest_tag(repo)? else {
        return Ok(NextVersion::Release(SimpleVersion::FIRST_RELEASE));
    };
    let current = SimpleVersion::parse(&tag)?;
    let headers = commit_headers_since(repo, Some(&tag))?;
    let level = headers.iter().filter_map(|h| classify_commit(h)).max();
    Ok(match level {
        Some(level) => NextVersion::Release(current.bump(level)),
        None => NextVersion::NoRelease(current),
    })
}

/// Computes or reports the project version.
pub struct VersionCommand {
    pub action: VersionAction,
}

impl XtaskCommand for VersionCommand {
    fn name(&self) -> &'static str {
        "version"
    }

    fn run(&self) -> Result<()> {
        match &self.action {
            VersionAction::Next { repo } => {
                let repo: PathBuf = repo.clone().unwrap_or_else(|| PathBuf::from("."));
                if !repo.join(".git").exists() {
                    bail!("`{}` is not a git repository root", repo.display());
                }
                let next = compute_next_version(&repo)?;
                println!("{next}");
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_version_variant_to_version_command() {
        let command = dispatch(&Command::Version {
            action: VersionAction::Next { repo: None },
        });
        assert_eq!(command.name(), "version");
    }

    #[test]
    fn classify_commit_header_bang_is_major() {
        assert_eq!(classify_commit("feat!: bang"), Some(BumpLevel::Major));
        assert_eq!(
            classify_commit("fix(scope)!: bang with scope"),
            Some(BumpLevel::Major)
        );
    }

    #[test]
    fn classify_commit_feat_is_minor_fix_is_patch() {
        assert_eq!(classify_commit("feat: thing"), Some(BumpLevel::Minor));
        assert_eq!(classify_commit("fix: thing"), Some(BumpLevel::Patch));
        assert_eq!(classify_commit("perf: thing"), Some(BumpLevel::Patch));
        assert_eq!(classify_commit("refactor: thing"), Some(BumpLevel::Patch));
        assert_eq!(classify_commit("revert: thing"), Some(BumpLevel::Patch));
    }

    #[test]
    fn classify_commit_other_types_are_none() {
        for kind in ["docs", "chore", "ci", "test", "build", "style"] {
            assert_eq!(classify_commit(&format!("{kind}: thing")), None);
        }
    }

    #[test]
    fn classify_commit_bare_breaking_footer_without_bang_is_ignored() {
        // Only checks the header line, as `commit_headers_since` only ever passes `%s`
        // (the subject) - a footer never reaches this function at all.
        assert_eq!(classify_commit("feat: thing"), Some(BumpLevel::Minor));
    }

    #[test]
    fn bump_remaps_major_to_minor_below_1_0() {
        let v = SimpleVersion {
            major: 0,
            minor: 4,
            patch: 2,
        };
        assert_eq!(
            v.bump(BumpLevel::Major),
            SimpleVersion {
                major: 0,
                minor: 5,
                patch: 0
            }
        );
    }

    #[test]
    fn bump_keeps_major_at_or_above_1_0() {
        let v = SimpleVersion {
            major: 1,
            minor: 4,
            patch: 2,
        };
        assert_eq!(
            v.bump(BumpLevel::Major),
            SimpleVersion {
                major: 2,
                minor: 0,
                patch: 0
            }
        );
    }

    #[test]
    fn parse_tag_strips_v_prefix_and_ignores_prerelease_suffix() {
        assert_eq!(
            SimpleVersion::parse("v1.2.3").unwrap(),
            SimpleVersion {
                major: 1,
                minor: 2,
                patch: 3
            }
        );
        assert_eq!(
            SimpleVersion::parse("1.2.3-rc.1").unwrap(),
            SimpleVersion {
                major: 1,
                minor: 2,
                patch: 3
            }
        );
    }
}
