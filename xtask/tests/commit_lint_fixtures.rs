//! Fixture-repo proof for `xtask commit-lint`'s range, message-file and
//! title modes (item 1-5, D1).
//!
//! Each test builds a throwaway `git init` repository under a
//! `tempfile::TempDir`, seeds it with a small commit history, and asserts on
//! the exit status and stderr of the compiled `xtask commit-lint` binary run
//! with that repository as its current directory (this command always
//! operates on the process's current directory - there is no `--repo`
//! override, unlike `xtask version next`).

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

/// Initializes a throwaway repo with a local, host-independent git identity
/// and no signing, so tests never depend on the host's git config or GPG
/// setup.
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

/// Creates an empty (no file changes needed) commit with the given full
/// message (subject, optionally followed by a blank line and a body/footer).
fn commit(repo: &Path, message: &str) {
    git(repo, &["commit", "--quiet", "--allow-empty", "-m", message]);
}

/// Runs the compiled `xtask` binary as `xtask commit-lint <args>` with `repo`
/// as the current directory, returning `(success, stderr)`.
fn xtask_commit_lint(repo: &Path, args: &[&str]) -> (bool, String) {
    let exe = env!("CARGO_BIN_EXE_xtask");
    let output = Command::new(exe)
        .arg("commit-lint")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn `{exe}`: {error}"));
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn range_mode_accepts_valid_history() {
    let repo = init_repo();
    commit(repo.path(), "chore: scaffold project");
    let base = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    commit(repo.path(), "feat(vault): add argon2id kdf");
    commit(repo.path(), "fix: correct off-by-one");

    let (ok, stderr) = xtask_commit_lint(repo.path(), &[&format!("{base}..HEAD")]);
    assert!(ok, "expected success, got stderr: {stderr}");
}

#[test]
fn range_mode_rejects_bare_breaking_change_footer_naming_commit_and_line() {
    let repo = init_repo();
    commit(repo.path(), "chore: scaffold project");
    let base = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    commit(
        repo.path(),
        "feat: add a new capability\n\nBREAKING CHANGE: this footer alone must not be silently accepted",
    );

    let (ok, stderr) = xtask_commit_lint(repo.path(), &[&format!("{base}..HEAD")]);
    assert!(!ok, "expected failure");
    assert!(stderr.contains("commit "), "stderr: {stderr}");
    assert!(stderr.contains("line 3"), "stderr: {stderr}");
    assert!(stderr.contains("BREAKING CHANGE:"), "stderr: {stderr}");
}

#[test]
fn range_mode_skips_git_revert_default_subject() {
    let repo = init_repo();
    commit(repo.path(), "chore: scaffold project");
    let base = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(repo.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    commit(repo.path(), "feat: add a new capability");
    commit(repo.path(), "Revert \"feat: add a new capability\"");

    let (ok, stderr) = xtask_commit_lint(repo.path(), &[&format!("{base}..HEAD")]);
    assert!(ok, "expected success, got stderr: {stderr}");
}

#[test]
fn title_mode_accepts_breaking_bang_and_rejects_bad_title() {
    let repo = init_repo();
    commit(repo.path(), "chore: scaffold project");

    let (ok, stderr) = xtask_commit_lint(
        repo.path(),
        &["--title", "feat(vault)!: change wrap format"],
    );
    assert!(ok, "expected success, got stderr: {stderr}");

    let (ok, stderr) = xtask_commit_lint(repo.path(), &["--title", "not a conventional title"]);
    assert!(!ok, "expected failure");
    assert!(stderr.contains("does not match"), "stderr: {stderr}");
}

#[test]
fn message_file_mode_lints_a_commit_msg_hook_style_file() {
    let repo = init_repo();
    commit(repo.path(), "chore: scaffold project");

    let message_file = repo.path().join("COMMIT_EDITMSG");
    std::fs::write(&message_file, "fix: correct off-by-one\n# comment line\n").unwrap();

    let (ok, stderr) = xtask_commit_lint(repo.path(), &[message_file.to_str().unwrap()]);
    assert!(ok, "expected success, got stderr: {stderr}");

    std::fs::write(
        &message_file,
        "BREAKING CHANGE: bad message with no header\n",
    )
    .unwrap();
    let (ok, _stderr) = xtask_commit_lint(repo.path(), &[message_file.to_str().unwrap()]);
    assert!(!ok, "expected failure");
}

#[test]
fn ref_range_and_title_are_mutually_exclusive() {
    let repo = init_repo();
    commit(repo.path(), "chore: scaffold project");

    let (ok, stderr) = xtask_commit_lint(repo.path(), &["--title", "fix: x", "HEAD..HEAD"]);
    assert!(!ok, "expected failure");
    assert!(stderr.contains("not both"), "stderr: {stderr}");
}
