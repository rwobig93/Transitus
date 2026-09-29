# Build and CI facts (verified 2026-09-28)

- `cargo xtask <cmd>` (alias in `.cargo/config.toml`) and `scripts/xtask.{sh,ps1}` run xtask from `target/xtask`; never run it from `target/debug` - nested nextest builds relink xtask and Windows refuses to overwrite the running exe.
- `cargo xtask ci` = fmt-check, lint (clippy -D warnings), test (nextest), deny; must pass before any commit.
- Adding an xtask subcommand touches shared `xtask/src/cli.rs` and `xtask/src/commands/mod.rs` (exhaustive dispatch match); parallel items adding subcommands collide there - serialize them or pre-assign the edits.
- Version bump rule lives in `xtask/src/commands/version.rs`, not git-cliff: git-cliff's bump engine treats a bare `BREAKING CHANGE:` footer as major regardless of `cliff.toml`.
- Package version: `--version` > `CI_COMMIT_TAG` (v stripped) > `0.0.0-dev`; each package kind writes `SHA256SUMS.<kind>`; `xtask release-manifest` merges them.
- Local Linux packaging on Windows: run in the CI image via Docker with a named volume for `target/`; bind mounts are too slow for python-runtime's ~4500 files.
- Git Bash mangles `msiexec /a /qn` args - set `MSYS_NO_PATHCONV=1`.
- This host has .NET runtimes only (no SDK): run WiX 5 from the extracted `wix` nupkg (`tools/net6.0/any/wix.exe`) on PATH, no global install.
- Crate features that must only be enabled from `[dev-dependencies]` are listed in root `Cargo.toml` `[workspace.metadata.transitus].dev-only-features`; `cargo xtask lint` fails if a member enables one elsewhere.
- CI Linux jobs run as root (no USER in `ci/linux/Dockerfile`); uid-dependent tests must handle root, and plain `cargo test` (threads, one process) must pass too - nextest's per-process isolation hides global-state clashes such as a second `tracing` global subscriber.
- Local Linux test check from Git Bash: `MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W):/src:ro" -v <vol>:/target -e CARGO_TARGET_DIR=/target -e TRANSITUS_REQUIRE_SOFTHSM=1 -w /src rust:1.98.1-bookworm bash -c "apt-get update && apt-get install -y --no-install-recommends libpcsclite-dev softhsm2 && cargo test --locked --workspace --exclude xtask --no-fail-fast"`; run it before closing a phase.
- Worktree-isolated agents: `temp/` is gitignored so it is absent in worktrees (give absolute main-checkout paths), and new worktrees start from `main`, not the current branch (have agents `git merge --ff-only <feature-branch>` first).
- cargo-fuzz needs nightly + cargo-fuzz and runs only via `cargo xtask fuzz` (fuzz/ is its own workspace, outside `cargo xtask ci`/deny); overflow checks are on, so overflow is a finding. On Windows run it in Docker (`rust:1.98.1-bookworm`) with named volumes `transitus-fuzz-{cargo,rustup,target}` and keep the work corpus under `CARGO_TARGET_DIR` - a bind-mounted corpus is ~10x slower.
