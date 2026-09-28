//! `xtask commit-lint [ref_range] [--title <title>]`.
//!
//! Enforces this workspace's Conventional Commits header format,
//! `type(scope)!: subject`, where a leading `!` immediately before the colon
//! is the *only* signal a commit (or MR title) is a breaking change (D1,
//! `temp/todo/1-5-commit-lint-and-hooks.md`). A `BREAKING CHANGE:` (or
//! `BREAKING-CHANGE:`) footer without a leading `!` on the header is an
//! **error**, not a silent no-op - this keeps the header the single source
//! of breaking-change truth that `xtask version next`
//! (`xtask/src/commands/version.rs`) already relies on.
//!
//! Three modes, selected by which arguments are given:
//! - **range** (`ref_range` containing `..`): lints every non-merge,
//!   non-auto-generated commit (see [`is_auto_generated`]) in a
//!   `base..head` git ref range - used by the CI job (`ci/commit-lint.yml`)
//!   against `$CI_MERGE_REQUEST_DIFF_BASE_SHA..$CI_COMMIT_SHA`.
//! - **message file** (`ref_range` given, not containing `..`): lints the
//!   full commit message read from that file path - used by the
//!   `commit-msg` lefthook hook, which passes `{1}` (the path git gives the
//!   hook) as this argument.
//! - **title** (`--title`): lints a single literal header line with no body,
//!   used by the CI job's squash-title step against
//!   `$CI_MERGE_REQUEST_TITLE`.
//!
//! Omitting both `ref_range` and `--title` reads a single message from
//! stdin. `--title` and `ref_range` are mutually exclusive.
//!
//! This module has its own header regex rather than reusing
//! `version.rs`'s private `HEADER_RE`: that regex only classifies a bump
//! level from `type` and `!` and does not validate `type` against an
//! allowed set or capture a non-empty `subject`, both of which this linter
//! requires, and it is not `pub`. Duplicating a five-line regex was judged
//! cheaper and safer than widening an already-shipped, differently-scoped
//! module (1-6) to serve a second, stricter caller.

use super::XtaskCommand;
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::fs;
use std::io::Read;
use std::process::Command as Process;
use std::sync::LazyLock;

/// Conventional Commit types this workspace accepts on a header.
const ALLOWED_TYPES: &[&str] = &[
    "feat", "fix", "perf", "refactor", "revert", "docs", "chore", "ci", "test", "build", "style",
];

/// Matches a Conventional Commit header: `type(scope)!: subject`. `scope`,
/// when present, must be non-empty; `!` is optional and is the sole
/// breaking-change signal (D1); `subject` must be non-empty.
static HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?P<type>[A-Za-z]+)(\((?P<scope>[^)]+)\))?(?P<bang>!)?: (?P<subject>.+)$")
        .expect("valid regex")
});

/// Matches a `BREAKING CHANGE:` or `BREAKING-CHANGE:` footer line (both
/// forms are equivalent per the Conventional Commits spec).
static BREAKING_FOOTER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^BREAKING[ -]CHANGE:").expect("valid regex"));

struct ParsedHeader<'a> {
    commit_type: &'a str,
    bang: bool,
}

/// Parses a single header line. Returns `None` when the line does not match
/// `type(scope)!: subject` at all - a distinct failure from "matches but
/// `type` is not in [`ALLOWED_TYPES`]", which [`lint_message`] reports
/// separately.
fn parse_header(header: &str) -> Option<ParsedHeader<'_>> {
    let caps = HEADER_RE.captures(header)?;
    Some(ParsedHeader {
        commit_type: caps.name("type")?.as_str(),
        bang: caps.name("bang").is_some(),
    })
}

/// Lints one full commit message (header, optionally followed by a body and
/// footers) and returns every violation found, each prefixed with `label`
/// (e.g. `commit a1b2c3d` or `MR title`) so a caller linting many commits at
/// once can point at the exact offender.
fn lint_message(label: &str, message: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let header = message.lines().next().unwrap_or("").trim_end();

    let Some(parsed) = parse_header(header) else {
        errors.push(format!(
            "{label}: header `{header}` does not match `type(scope)!: subject`"
        ));
        return errors;
    };

    if !ALLOWED_TYPES.contains(&parsed.commit_type) {
        errors.push(format!(
            "{label}: unknown commit type `{}` (allowed: {})",
            parsed.commit_type,
            ALLOWED_TYPES.join(", ")
        ));
    }

    // D1: a bare `BREAKING CHANGE:` footer without `!` on the header is
    // rejected outright, not silently treated as non-breaking.
    if !parsed.bang {
        for (index, line) in message.lines().enumerate().skip(1) {
            if BREAKING_FOOTER_RE.is_match(line) {
                errors.push(format!(
                    "{label}: line {}: `{}` footer found but the header has no `!` - \
                     add `!` after the type/scope instead, e.g. `{}!: ...` \
                     (D1: `!` is the only breaking-change signal this project honors)",
                    index + 1,
                    line.trim_end(),
                    parsed.commit_type
                ));
                break;
            }
        }
    }

    errors
}

/// Strips git's `#`-prefixed comment lines from a raw commit-message
/// buffer before linting. The `commit-msg` hook (and an interactive `git
/// commit` editor buffer more generally) may still contain these when the
/// hook runs, so a comment line must never be mistaken for a header or a
/// `BREAKING CHANGE:` footer.
fn strip_comment_lines(message: &str) -> String {
    message
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `true` for git's own default auto-generated subjects: an explicit merge
/// commit that slipped past `--no-merges` (defensive; `--no-merges` already
/// excludes multi-parent commits), or a `git revert` commit's default
/// `Revert "..."` subject. Neither is authored against this project's
/// Conventional Commits convention, so range mode skips them rather than
/// forcing every revert to be hand-edited into `revert: ...` form.
fn is_auto_generated(subject: &str) -> bool {
    subject.starts_with("Merge ") || subject.starts_with("Revert \"")
}

/// Runs `git <args>` in the current directory and returns its stdout.
fn run_git(args: &[&str]) -> Result<String> {
    let output = Process::new("git")
        .args(args)
        .output()
        .with_context(|| format!("failed to spawn `git {}`", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "`git {}` exited with {}: {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    String::from_utf8(output.stdout).context("git output was not valid UTF-8")
}

/// Returns `(hash, full_message)` for every non-merge, non-auto-generated
/// commit in `range`, oldest first.
fn commits_in_range(range: &str) -> Result<Vec<(String, String)>> {
    const FIELD_SEP: char = '\u{1f}';
    const RECORD_SEP: char = '\u{1e}';
    let log = run_git(&[
        "log",
        "--no-merges",
        &format!("--format=%H{FIELD_SEP}%B{RECORD_SEP}"),
        range,
    ])?;

    let mut commits = Vec::new();
    for record in log.split(RECORD_SEP) {
        let record = record.trim_matches('\n');
        if record.is_empty() {
            continue;
        }
        let Some((hash, body)) = record.split_once(FIELD_SEP) else {
            continue;
        };
        let body = body.trim_end_matches('\n');
        if is_auto_generated(body.lines().next().unwrap_or("")) {
            continue;
        }
        commits.push((hash.to_string(), body.to_string()));
    }
    Ok(commits)
}

/// Lints a commit message or a `base..head` git ref range against the
/// Conventional Commits header format.
pub struct CommitLintCommand {
    pub ref_range: Option<String>,
    pub title: Option<String>,
}

impl XtaskCommand for CommitLintCommand {
    fn name(&self) -> &'static str {
        "commit-lint"
    }

    fn run(&self) -> Result<()> {
        if self.ref_range.is_some() && self.title.is_some() {
            bail!(
                "`commit-lint` accepts either a ref-range/message-file argument or `--title`, \
                 not both"
            );
        }

        let errors = if let Some(title) = &self.title {
            lint_message("MR title", title)
        } else if let Some(ref_range) = &self.ref_range {
            if ref_range.contains("..") {
                let commits = commits_in_range(ref_range)?;
                let mut errors = Vec::new();
                for (hash, message) in &commits {
                    let short = &hash[..hash.len().min(7)];
                    errors.extend(lint_message(&format!("commit {short}"), message));
                }
                errors
            } else {
                let raw = fs::read_to_string(ref_range)
                    .with_context(|| format!("failed to read commit message file `{ref_range}`"))?;
                lint_message("commit message", &strip_comment_lines(&raw))
            }
        } else {
            let mut raw = String::new();
            std::io::stdin()
                .read_to_string(&mut raw)
                .context("failed to read commit message from stdin")?;
            lint_message("commit message", &strip_comment_lines(&raw))
        };

        if errors.is_empty() {
            Ok(())
        } else {
            bail!(errors.join("\n"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Command;
    use crate::commands::dispatch;

    #[test]
    fn dispatch_maps_commit_lint_variant_to_commit_lint_command() {
        let command = dispatch(&Command::CommitLint {
            ref_range: Some("base..head".to_string()),
            title: None,
        });
        assert_eq!(command.name(), "commit-lint");
    }

    #[test]
    fn accepts_feat_bang_scope_as_breaking() {
        let errors = lint_message("commit x", "feat(vault)!: change wrap format");
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn accepts_fix_as_non_breaking() {
        let errors = lint_message("commit x", "fix: correct off-by-one");
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn rejects_bare_breaking_change_footer_without_bang() {
        let errors = lint_message(
            "commit abc1234",
            "feat: add a new capability\n\nBREAKING CHANGE: this footer alone is not enough",
        );
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("commit abc1234"));
        assert!(errors[0].contains("line 3"));
        assert!(errors[0].contains("BREAKING CHANGE:"));
    }

    #[test]
    fn rejects_bare_breaking_change_hyphen_footer_without_bang() {
        let errors = lint_message(
            "commit x",
            "fix: correct a bug\n\nBREAKING-CHANGE: also equivalent per spec",
        );
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn breaking_footer_with_bang_is_accepted() {
        let errors = lint_message(
            "commit x",
            "feat(vault)!: change wrap format\n\nBREAKING CHANGE: old vaults must be re-wrapped",
        );
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn rejects_unknown_type() {
        let errors = lint_message("commit x", "wip: not a real type");
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("unknown commit type"));
    }

    #[test]
    fn rejects_header_with_no_colon() {
        let errors = lint_message("commit x", "this is not a conventional commit header");
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("does not match"));
    }

    #[test]
    fn rejects_empty_subject() {
        let errors = lint_message("commit x", "feat: ");
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn strip_comment_lines_drops_hash_prefixed_lines_only() {
        let stripped = strip_comment_lines("feat: add thing\n# comment\nbody line\n#also comment");
        assert_eq!(stripped, "feat: add thing\nbody line");
    }

    #[test]
    fn is_auto_generated_recognizes_git_merge_and_revert_subjects() {
        assert!(is_auto_generated("Merge branch 'feature' into 'main'"));
        assert!(is_auto_generated("Revert \"feat: add a new capability\""));
        assert!(!is_auto_generated("feat: add a new capability"));
    }
}
