# Implementation agent brief (template)

Reusable brief for parallel worktree agents (used for phase 17). Replace <branch> and the plan path; give each agent non-overlapping files.

Repository: C:\Users\admin\source\transitus. Integration branch: <branch>.

1. You run in a git worktree created from an older commit. FIRST run `git checkout --detach <branch>` (the tree is clean, so this is non-destructive; never use `git reset --hard`) and confirm `git rev-parse HEAD` equals `git rev-parse <branch>`. Commit on that detached HEAD; report the sha.
2. temp/ is gitignored and exists only in the main repo: read your plan item at C:\Users\admin\source\transitus\temp\todo\<item>.md and C:\Users\admin\source\transitus\.claude\memories\repo\project-map.md (and build-and-ci.md if you build or test something unusual).
3. Verify the plan's "current state" against the code before changing anything. If the item is already done, or turns out to need an owner product/design decision, stop and report without committing.
4. Edit only the files the plan lists, plus Cargo.lock when a dependency changes and tests next to the code. Shared hotspots (strings.rs, app.rs, policy/merge/settings files, ci/semgrep-baseline.*): touch only the section/anchor the plan names. Do NOT edit .claude/memories/ - put proposed project-map lines in your report.
5. New dependency: confirm the latest version on crates.io (web) and its license against deny.toml before adding.
6. Code rules: match existing style; minimum code; reusable types with methods over loose functions; single-line comments only where logic is not self-evident; no banners, no references to tools/LLMs/plan ids in code comments; `-` never em dashes. Tests must fail if the logic regresses.
7. Write logs only inside your worktree or under a file name containing your plan id (scratch dirs are shared). Run `cargo xtask ci` in the worktree (scripts/xtask.sh ci also works). It must be green. If an unrelated test fails, rerun once and report it. If you add `unsafe` or a Semgrep-relevant pattern, note it (Semgrep runs in CI only).
8. Make ONE commit: Conventional Commits, GPG-signed (never disable signing; if pinentry times out, stop and report), body summarising the change and the backlog lines it closes, last line `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Do not push. Never write under C:\Users\admin\.claude.
9. After committing: append a short `## Outcome` section (commit sha, what changed, deviations) to the plan file and move it with `mv` from C:\Users\admin\source\transitus\temp\todo\ to C:\Users\admin\source\transitus\temp\finished\.
10. Report back in <=12 lines: commit sha, `cargo xtask ci` result, tests added, deviations from the plan, proposed project-map lines, new problems found (one line each, for the backlog).
11. Linux clippy also runs in CI; Docker is up again, so prefer `scripts/linux-check.sh <crate>` for Linux-only code before committing. Code whose value depends on the target (`cfg!(windows)`, `#[cfg(target_os = ...)]` modules, Linux-only files) must also be clippy-clean on Linux: avoid patterns Linux clippy flags (e.g. a manual `Default` that is derivable once `cfg!(windows)` is `false`, complex inline `fn` pointer types). Re-read such code with the Linux branch in mind.
12. Semgrep runs only in CI and fails on any finding not in ci/semgrep-baseline.json. New Dockerfiles, `unsafe`, process spawning or similar patterns: check the baseline for the matching rule and add the triaged entry (json + md count) in the same commit.
13. Disk hygiene: remove any Docker containers, images or volumes you create (other than the scripts' default volumes) before reporting; never leave copies of build output outside your worktree's target/.
