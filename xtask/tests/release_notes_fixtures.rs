//! Fixture-repo proof for `xtask release-notes`: the notes for a tag hold the visible commits
//! between the previous `v*` tag and that tag, in the release page, plain and app forms.
//!
//! Like `version_fixtures.rs`, each test seeds a throwaway `git init` repo with a
//! host-independent identity.

use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

const PROJECT: &str = "https://gitlab.example/group/app";

fn git(repo: &Path, args: &[&str]) -> String {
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
    String::from_utf8_lossy(&output.stdout).trim().to_string()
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

/// A repository whose tag `v1.0.0` covers `messages`, in order.
fn tagged(messages: &[&str]) -> TempDir {
    let repo = init_repo();
    for message in messages {
        commit(repo.path(), message);
    }
    annotated_tag(repo.path(), "v1.0.0");
    repo
}

fn run(repo: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["release-notes", "--project-url", PROJECT, "--repo"])
        .arg(repo)
        .args(args)
        .env_remove("CI_COMMIT_TAG")
        .output()
        .expect("failed to spawn xtask")
}

/// The three outputs for one tag.
struct Notes {
    page: String,
    plain: String,
    app: String,
}

fn notes(repo: &Path, tag: &str) -> Notes {
    let out = TempDir::new().expect("failed to create tempdir");
    let path = |name: &str| out.path().join("out").join(name);
    let (page, plain, app) = (path("page.md"), path("plain.txt"), path("app.md"));
    let output = run(
        repo,
        &[
            "--tag",
            tag,
            "--output",
            page.to_str().expect("path"),
            "--plain-output",
            plain.to_str().expect("path"),
            "--app-output",
            app.to_str().expect("path"),
        ],
    );
    assert!(
        output.status.success(),
        "`xtask release-notes --tag {tag}` failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let read = |path| std::fs::read_to_string(path).expect("notes file was not written");
    Notes {
        page: read(page),
        plain: read(plain),
        app: read(app),
    }
}

#[test]
fn sections_use_exaro_titles_and_hide_refactor_and_revert() {
    let repo = tagged(&[
        "perf: faster",
        "fix: fixed",
        "refactor: moved",
        "revert: undone",
        "docs: written",
        "chore: tidied",
        "not conventional",
        "feat: added.",
    ]);
    let notes = notes(repo.path(), "v1.0.0");

    assert_eq!(
        notes.app,
        "## New features\n\n- Added\n\n## Fixes\n\n- Fixed\n\n## Performance\n\n- Faster\n"
    );
    let sha = git(repo.path(), &["log", "-1", "--format=%H", "HEAD"]);
    let short = git(repo.path(), &["log", "-1", "--format=%h", "HEAD"]);
    assert!(
        notes.page.starts_with(&format!(
            "## New features\n\n- Added ([{short}]({PROJECT}/-/commit/{sha}))\n"
        )),
        "{}",
        notes.page
    );
}

#[test]
fn entries_sort_by_readable_scope_ignoring_case_unscoped_last_and_stable() {
    let repo = tagged(&[
        "feat(zeta): z one",
        "feat: bare b",
        "feat(alpha): a one",
        "feat(Beta): b",
        "feat(alpha): a two",
        "feat: bare a",
    ]);
    assert_eq!(
        notes(repo.path(), "v1.0.0").plain,
        "New features\n\n- Alpha: A one\n- Alpha: A two\n- Beta: B\n- Zeta: Z one\n- Bare b\n- Bare a\n"
    );
}

#[test]
fn multi_word_and_acronym_scopes_read_well() {
    let repo = tagged(&[
        "fix(file-browser): a",
        "fix(ssh,sftp): b",
        "fix(rdp_clipboard): c",
    ]);
    assert_eq!(
        notes(repo.path(), "v1.0.0").plain,
        "Fixes\n\n- File browser: A\n- RDP clipboard: C\n- SSH, SFTP: B\n"
    );
}

#[test]
fn duplicates_are_listed_once() {
    let repo = tagged(&["fix(app): same", "fix(app): same.", "fix: same"]);
    assert_eq!(
        notes(repo.path(), "v1.0.0").plain,
        "Fixes\n\n- App: Same\n- Same\n"
    );
}

#[test]
fn breaking_entry_carries_the_footer_paragraph_and_a_hidden_type_with_bang_is_listed() {
    let repo = tagged(&[
        "chore(release)!: 2.0.0\n\nBREAKING CHANGE: re-wrap old vaults\nbefore upgrading.\n\nCo-Authored-By: a <a@example.invalid>",
        "fix(app)!: drop the flag",
    ]);
    assert_eq!(
        notes(repo.path(), "v1.0.0").plain,
        "Breaking changes\n\n- App: Drop the flag\n- Release: 2.0.0. Re-wrap old vaults before upgrading\n"
    );
}

#[test]
fn a_commit_with_bang_is_listed_only_under_breaking_changes() {
    let repo = tagged(&["feat(vault)!: change wrap format", "feat: plain"]);
    assert_eq!(
        notes(repo.path(), "v1.0.0").plain,
        "Breaking changes\n\n- Vault: Change wrap format\n\nNew features\n\n- Plain\n"
    );
}

#[test]
fn a_release_with_nothing_visible_says_maintenance() {
    let repo = tagged(&["refactor: moved", "docs: written"]);
    let notes = notes(repo.path(), "v1.0.0");
    let maintenance = "Maintenance release with internal improvements\n";

    assert_eq!(notes.plain, maintenance);
    assert_eq!(notes.app, maintenance);
    assert!(
        notes
            .page
            .starts_with(&format!("{maintenance}\n## Install\n")),
        "{}",
        notes.page
    );
}

#[test]
fn install_and_verify_name_the_tag_version_assets() {
    let repo = tagged(&["feat: added"]);
    let page = notes(repo.path(), "v1.0.0").page;

    for expected in [
        "transitus-1.0.0-windows-x86_64.msi",
        "transitus-1.0.0-windows-x86_64.zip",
        "sudo apt install ./transitus-1.0.0-linux-x86_64.deb",
        "transitus-1.0.0-linux-x86_64.AppImage",
        "transitus-1.0.0-linux-x86_64.tar.gz",
        "flatpak install --user ./transitus-1.0.0-linux-x86_64.flatpak",
        "minisign -V -p transitus.pub -m release-manifest.json\n",
        "jq -r '.assets[] | \"\\(.sha256)  \\(.name)\"' release-manifest.json | sort -k2 | diff - <(sort -k2 SHA256SUMS)\n",
        "sha256sum -c --ignore-missing SHA256SUMS\n",
        "jq -r '.components[] | \"\\(.name) \\(.version)\"' transitus-1.0.0.cdx.json",
        "/-/blob/v1.0.0/packaging/keys/transitus.pub",
        "/-/blob/v1.0.0/README.md#install",
    ] {
        assert!(page.contains(expected), "missing {expected}: {page}");
    }
    let key = include_str!("../../packaging/keys/transitus.pub");
    assert!(key.contains("23E96C26D7128E8C"), "{key}");
}

#[test]
fn plain_output_has_no_markup_links_or_install_block() {
    let repo = tagged(&["feat(ssh): use `known_hosts` [all] *now*"]);
    assert_eq!(
        notes(repo.path(), "v1.0.0").plain,
        "New features\n\n- SSH: Use `known_hosts` [all] *now*\n"
    );
}

#[test]
fn app_output_is_markdown_without_commit_links_or_install_block() {
    let repo = tagged(&["feat(ssh): added"]);
    assert_eq!(
        notes(repo.path(), "v1.0.0").app,
        "## New features\n\n- **SSH:** Added\n"
    );
}

#[test]
fn an_oversized_app_output_ends_at_an_entry_with_the_full_notes_link() {
    let filler = "x".repeat(900);
    let mut messages: Vec<String> = (0..20).map(|n| format!("feat: {n:02} {filler}")).collect();
    messages.push(format!("fix: last {filler}"));
    let messages: Vec<&str> = messages.iter().map(String::as_str).collect();
    let repo = tagged(&messages);
    let app = notes(repo.path(), "v1.0.0").app;

    assert!(app.len() <= 16 * 1024, "{}", app.len());
    let (body, link) = app.split_once("\n\n[").expect("a closing link");
    let (body, last) = body.rsplit_once('\n').expect("entries");
    assert!(last.ends_with(&filler), "an entry was cut: {last}");
    assert!(body.starts_with("## New features\n"), "{body}");
    assert!(
        !body.contains("## Fixes"),
        "an empty heading stayed: {body}"
    );
    assert_eq!(
        link,
        "Read the full release notes](https://github.com/rwobig93/Transitus/releases/tag/v1.0.0)\n"
    );
}

#[test]
fn markdown_characters_in_commit_text_are_escaped_outside_code_spans() {
    let repo =
        tagged(&["fix!: a_b *c* [d] <e> & \\f `g_*<` ``h`_`` i`\n\nBREAKING CHANGE: set x_y"]);
    let expected = "A\\_b \\*c\\* \\[d\\] \\<e> \\& \\\\f `g_*<` ``h`_`` i`. Set x\\_y";
    let notes = notes(repo.path(), "v1.0.0");

    assert_eq!(notes.app, format!("## Breaking changes\n\n- {expected}\n"));
    assert!(
        notes.page.contains(&format!("- {expected} ([")),
        "{}",
        notes.page
    );
}

#[test]
fn notes_are_scoped_to_commits_since_the_previous_tag() {
    let repo = tagged(&["feat: first"]);
    commit(repo.path(), "fix: second");
    annotated_tag(repo.path(), "v1.0.1");
    commit(repo.path(), "feat: unreleased");

    assert_eq!(notes(repo.path(), "v1.0.1").plain, "Fixes\n\n- Second\n");
    assert_eq!(
        notes(repo.path(), "v1.0.0").plain,
        "New features\n\n- First\n"
    );
}

#[test]
fn without_an_output_the_page_goes_to_stdout() {
    let repo = tagged(&["feat: first"]);
    let output = run(repo.path(), &["--tag", "v1.0.0"]);

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        notes(repo.path(), "v1.0.0").page
    );
}

#[test]
fn unknown_tag_fails() {
    let repo = tagged(&["feat: first"]);
    let output = run(repo.path(), &["--tag", "v9.9.9"]);

    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not exist"));
}
