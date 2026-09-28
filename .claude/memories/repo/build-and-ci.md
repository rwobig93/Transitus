# Build and CI facts (verified 2026-09-28)

- `cargo xtask <cmd>` (alias in `.cargo/config.toml`) and `scripts/xtask.{sh,ps1}` run xtask from `target/xtask`; never run it from `target/debug` - nested nextest builds relink xtask and Windows refuses to overwrite the running exe.
- `cargo xtask ci` = fmt-check, lint (clippy -D warnings), test (nextest), deny; must pass before any commit.
- Adding an xtask subcommand touches shared `xtask/src/cli.rs` and `xtask/src/commands/mod.rs` (exhaustive dispatch match); parallel items adding subcommands collide there - serialize them or pre-assign the edits.
- Version bump rule lives in `xtask/src/commands/version.rs`, not git-cliff: git-cliff's bump engine treats a bare `BREAKING CHANGE:` footer as major regardless of `cliff.toml`.
- Package version: `--version` > `CI_COMMIT_TAG` (v stripped) > `0.0.0-dev`; each package kind writes `SHA256SUMS.<kind>`; `xtask release-manifest` merges them.
- Local Linux packaging on Windows: run in the CI image via Docker with a named volume for `target/`; bind mounts are too slow for python-runtime's ~4500 files.
- Git Bash mangles `msiexec /a /qn` args - set `MSYS_NO_PATHCONV=1`.
- This host has .NET runtimes only (no SDK): run WiX 5 from the extracted `wix` nupkg (`tools/net6.0/any/wix.exe`) on PATH, no global install.
