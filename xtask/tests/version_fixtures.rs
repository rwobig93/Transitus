//! Fixture-repo proof for `xtask version next`'s bump rule.
//!
//! Each test builds a throwaway `git init` repository under a `tempfile::TempDir`,
//! seeds it with a small commit history, and asserts on the exact stdout of the compiled
//! `xtask version next --repo <fixture>` binary (`xtask/src/commands/version.rs`, the sole
//! source of truth for the tag job).
//!
//! Fixture repos set `user.name`/`user.email` and disable `commit.gpgsign`/
//! `tag.gpgsign` locally so these tests never depend on host git configuration.

use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

/// Runs `git -C <repo> <args>`, panicking with the captured stderr on failure.
fn git(repo: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn `git {}`: {error}", args.join(" ")));
    assert!(
        output.status.success(),
        "`git {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Initializes a throwaway repo with a local, host-independent git identity and no
/// signing, so tests never depend on the host's git config or GPG setup.
fn init_repo() -> TempDir {
    let dir = TempDir::new().expect("failed to create tempdir");
    git(dir.path(), &["init", "--quiet", "--initial-branch=main"]);
    git(dir.path(), &["config", "user.name", "xtask fixture"]);
    git(
        dir.path(),
        &["config", "user.email", "xtask-fixture@example.invalid"],
    );
    git(dir.path(), &["config", "commit.gpgsign", "false"]);
    git(dir.path(), &["config", "tag.gpgsign", "false"]);
    dir
}

/// Creates an empty (no file changes needed) commit with the given full message
/// (subject, optionally followed by a blank line and a body/footer).
fn commit(repo: &Path, message: &str) {
    git(repo, &["commit", "--quiet", "--allow-empty", "-m", message]);
}

fn tag(repo: &Path, name: &str) {
    git(repo, &["tag", name]);
}

/// Runs the compiled `xtask` binary as `xtask version next --repo <repo>` and returns
/// its trimmed stdout. Panics (with stderr attached) on a non-zero exit.
fn xtask_version_next(repo: &Path) -> String {
    let exe = env!("CARGO_BIN_EXE_xtask");
    let output = Command::new(exe)
        .args(["version", "next", "--repo"])
        .arg(repo)
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn `{exe}`: {error}"));
    assert!(
        output.status.success(),
        "`xtask version next --repo {}` failed: {}",
        repo.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("xtask stdout was not valid UTF-8")
        .trim()
        .to_string()
}

#[test]
fn only_fixes_since_tag_bump_patch() {
    let repo = init_repo();
    commit(repo.path(), "feat: initial release");
    tag(repo.path(), "v1.2.3");
    commit(repo.path(), "fix: correct a bug");
    commit(repo.path(), "fix: correct another bug");

    assert_eq!(xtask_version_next(repo.path()), "1.2.4");
}

#[test]
fn feat_since_tag_bumps_minor() {
    let repo = init_repo();
    commit(repo.path(), "feat: initial release");
    tag(repo.path(), "v1.2.3");
    commit(repo.path(), "feat: add a new capability");

    assert_eq!(xtask_version_next(repo.path()), "1.3.0");
}

#[test]
fn feat_bang_bumps_major_when_current_major_at_least_1() {
    let repo = init_repo();
    commit(repo.path(), "feat: initial release");
    tag(repo.path(), "v1.2.3");
    commit(repo.path(), "feat!: incompatible change");

    assert_eq!(xtask_version_next(repo.path()), "2.0.0");
}

#[test]
fn feat_bang_bumps_major_when_current_major_is_zero() {
    let repo = init_repo();
    commit(repo.path(), "feat: initial release");
    tag(repo.path(), "v0.3.4");
    commit(repo.path(), "feat!: incompatible change");

    assert_eq!(xtask_version_next(repo.path()), "1.0.0");
}

#[test]
fn feat_bang_releases_1_0_0_from_0_18_0() {
    let repo = init_repo();
    commit(repo.path(), "feat: initial release");
    tag(repo.path(), "v0.18.0");
    commit(repo.path(), "feat!: incompatible change");

    assert_eq!(xtask_version_next(repo.path()), "1.0.0");
}

/// Proves the header-only breaking-change rule: a bare `BREAKING CHANGE:` footer
/// without a `!` on the header must NOT trigger a major bump - only the `feat` type on
/// the header drives the bump (minor), exactly as if the footer were not there. This
/// closes the "unverified" flag in `docs/dev/design-notes.md` for `xtask version
/// next`.
#[test]
fn bare_breaking_change_footer_without_bang_does_not_bump_major() {
    let repo = init_repo();
    commit(repo.path(), "feat: initial release");
    tag(repo.path(), "v1.2.3");
    commit(
        repo.path(),
        "feat: add a new capability\n\nBREAKING CHANGE: this footer alone must not bump major",
    );

    assert_eq!(xtask_version_next(repo.path()), "1.3.0");
}

#[test]
fn no_releasable_commits_reports_no_release_with_current_version() {
    let repo = init_repo();
    commit(repo.path(), "feat: initial release");
    tag(repo.path(), "v1.2.3");
    commit(repo.path(), "docs: update readme");
    commit(repo.path(), "chore: bump a dependency");

    assert_eq!(xtask_version_next(repo.path()), "1.2.3 (no release)");
}

#[test]
fn no_tag_yet_defaults_to_first_release() {
    let repo = init_repo();
    commit(repo.path(), "chore: scaffold project");
    commit(repo.path(), "feat: first feature");

    assert_eq!(xtask_version_next(repo.path()), "0.1.0");
}

#[test]
fn rerunning_against_unchanged_state_is_deterministic() {
    let repo = init_repo();
    commit(repo.path(), "feat: initial release");
    tag(repo.path(), "v1.2.3");
    commit(repo.path(), "fix: correct a bug");

    let first = xtask_version_next(repo.path());
    let second = xtask_version_next(repo.path());
    assert_eq!(first, second);
    assert_eq!(first, "1.2.4");
}
