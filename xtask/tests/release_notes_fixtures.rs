//! Fixture-repo proof for `xtask release-notes`: the notes for a tag contain
//! exactly the releasable commits between the previous `v*` tag and that tag,
//! grouped by the repo-root `cliff.toml`, and nothing after the tag.
//!
//! Like `version_fixtures.rs`, each test seeds a throwaway `git init` repo
//! with a host-independent identity and requires `git-cliff` on `PATH`
//! (present in the Linux CI image and on the Windows runner).

use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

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

fn commit(repo: &Path, message: &str) {
    git(repo, &["commit", "--quiet", "--allow-empty", "-m", message]);
}

fn annotated_tag(repo: &Path, name: &str) {
    git(repo, &["tag", "-a", name, "-m", name]);
}

/// Runs `xtask release-notes --repo <repo> --tag <tag>` and returns stdout.
fn release_notes(repo: &Path, tag: &str) -> String {
    let exe = env!("CARGO_BIN_EXE_xtask");
    let output = Command::new(exe)
        .args(["release-notes", "--tag", tag, "--repo"])
        .arg(repo)
        .env_remove("CI_COMMIT_TAG")
        .output()
        .unwrap_or_else(|error| panic!("failed to spawn `{exe}`: {error}"));
    assert!(
        output.status.success(),
        "`xtask release-notes --tag {tag}` failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("stdout was not UTF-8")
}

fn seeded_repo() -> TempDir {
    let repo = init_repo();
    let path = repo.path();
    commit(path, "feat: first feature");
    commit(path, "docs: first docs");
    annotated_tag(path, "v0.1.0");
    commit(path, "fix(core): second fix");
    commit(path, "feat!: second breaking feature");
    commit(path, "chore: second chore");
    annotated_tag(path, "v0.2.0");
    commit(path, "feat: unreleased feature");
    repo
}

#[test]
fn notes_are_scoped_to_commits_since_previous_tag() {
    let repo = seeded_repo();
    let notes = release_notes(repo.path(), "v0.2.0");

    assert!(notes.starts_with("## [0.2.0] - "), "{notes}");
    assert!(notes.contains("### Features"), "{notes}");
    assert!(notes.contains("### Bug Fixes"), "{notes}");
    assert!(notes.contains("Second breaking feature"), "{notes}");
    assert!(notes.contains("*(core)* Second fix"), "{notes}");
    assert!(!notes.contains("First feature"), "{notes}");
    assert!(!notes.contains("Unreleased feature"), "{notes}");
    assert!(!notes.contains("chore"), "{notes}");
    assert!(
        !notes.contains("# Changelog"),
        "header must be stripped: {notes}"
    );
    assert!(
        notes.ends_with('\n') && !notes.ends_with("\n\n"),
        "{notes:?}"
    );
}

#[test]
fn lines_are_sorted_by_scope_within_each_group_with_unscoped_last() {
    let repo = init_repo();
    let path = repo.path();
    for message in [
        "feat(zeta): z one",
        "feat: bare b",
        "feat(alpha): a one",
        "feat(beta)!: breaking b",
        "feat(alpha): a two",
        "fix(core): c",
        "fix: bare fix",
        "fix(app): a fix",
    ] {
        commit(path, message);
    }
    annotated_tag(path, "v0.1.0");
    let notes = release_notes(path, "v0.1.0");

    let normalized = notes.replace("\r\n", "\n");
    let (_, groups) = normalized.split_once("\n\n").expect("notes have a heading");
    let expected = "\
### Features

- *(alpha)* A one
- *(alpha)* A two
- *(beta)* [**breaking**] Breaking b
- *(zeta)* Z one
- Bare b

### Bug Fixes

- *(app)* A fix
- *(core)* C
- Bare fix
";
    assert_eq!(groups, expected, "{notes}");
}

#[test]
fn breaking_footer_text_follows_its_entry_and_a_footerless_breaking_entry_has_none() {
    let repo = init_repo();
    let path = repo.path();
    commit(
        path,
        "feat(vault)!: change wrap format\n\nBREAKING CHANGE: re-wrap old vaults\nbefore upgrading",
    );
    commit(path, "fix(app)!: drop the flag");
    commit(path, "feat: plain");
    annotated_tag(path, "v1.0.0");
    let notes = release_notes(path, "v1.0.0").replace("\r\n", "\n");

    assert!(
        notes.contains(
            "- *(vault)* [**breaking**] Change wrap format\n  Upgrade: re-wrap old vaults before upgrading\n"
        ),
        "{notes}"
    );
    assert_eq!(notes.matches("Upgrade:").count(), 1, "{notes}");
}

#[test]
fn first_release_notes_cover_history_up_to_the_tag_only() {
    let repo = seeded_repo();
    let notes = release_notes(repo.path(), "v0.1.0");

    assert!(notes.starts_with("## [0.1.0] - "), "{notes}");
    assert!(notes.contains("First feature"), "{notes}");
    assert!(!notes.contains("Second fix"), "{notes}");
    assert!(!notes.contains("[0.2.0]"), "{notes}");
}

#[test]
fn unknown_tag_fails() {
    let repo = seeded_repo();
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["release-notes", "--tag", "v9.9.9", "--repo"])
        .arg(repo.path())
        .output()
        .expect("failed to spawn xtask");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not exist"));
}

#[test]
fn output_flag_writes_the_same_notes_to_a_file() {
    let repo = seeded_repo();
    let out = repo.path().join("out").join("release-notes.md");
    let status = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["release-notes", "--tag", "v0.2.0", "--repo"])
        .arg(repo.path())
        .arg("--output")
        .arg(&out)
        .status()
        .expect("failed to spawn xtask");
    assert!(status.success());
    let written = std::fs::read_to_string(&out).expect("notes file was not written");
    assert_eq!(written, release_notes(repo.path(), "v0.2.0"));
}

#[test]
fn breaking_commits_of_skipped_types_are_kept_and_other_skipped_types_stay_out() {
    let repo = init_repo();
    let path = repo.path();
    commit(path, "feat: plain");
    commit(path, "chore: quiet chore");
    commit(path, "docs: quiet docs");
    commit(
        path,
        "chore(release)!: 2.0.0\n\nBREAKING CHANGE: re-allow the vault secret",
    );
    annotated_tag(path, "v2.0.0");
    let notes = release_notes(path, "v2.0.0").replace("\r\n", "\n");

    assert!(
        notes
            .contains("- *(release)* [**breaking**] 2.0.0\n  Upgrade: re-allow the vault secret\n"),
        "{notes}"
    );
    assert!(!notes.contains("Quiet chore"), "{notes}");
    assert!(!notes.contains("Quiet docs"), "{notes}");
}
