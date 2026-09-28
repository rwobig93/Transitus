# Project Map

Concise map of where things live so agents find what they need without re-scanning the tree.
Keep it current: one line per significant area, `path - what lives here / when to look here`.
No prose, no exhaustive file listings.

## Areas

- README.md - project pitch, build status and license badges, link to docs/
- Cargo.toml - workspace root; owns the `members` list (one path per line, append only)
- rust-toolchain.toml, rustfmt.toml, .editorconfig, deny.toml - pinned toolchain, formatting and cargo-deny license/ban policy
- crates/transitus-core, transitus-vault, transitus-term, transitus-proto, transitus-ssh, transitus-telnet, transitus-serial, transitus-display, transitus-rdp, transitus-script, transitus-import, transitus-update - lib crate skeletons (see architecture table in `temp/todo/0-0-overview.md` lines 9-35)
- crates/transitus-app, transitus-cli - bin crate skeletons (GUI and CLI binaries)
- xtask/ - `cargo xtask` source of truth for ci/fmt-check/lint/test/deny/package/version/changelog/commit-lint/release-notes/release-manifest/third-party-notices; one `XtaskCommand` struct per file in `src/commands/`
- scripts/ - thin wrappers (`xtask.ps1`, `xtask.sh`) and host setup scripts; no logic duplicated from xtask
- .cargo/config.toml - `cargo xtask` alias (runs xtask from target/xtask)
- scripts/release/ - release job shell steps (tag-release, sign-manifest, publish-release) run by `ci/release.yml`
- packaging/ - per-format assets (wix, deb, appimage, tarball), pinned python-runtime manifest, minisign public keys `packaging/keys/`
- about.toml - cargo-about config for THIRD-PARTY-NOTICES
- lefthook.yml, CONTRIBUTING.md - local commit-msg hook and contribution rules
- ci/, .gitlab-ci.yml - CI image Dockerfile (`ci/linux/`), per-concern job includes `ci/*.yml`; root file holds workflow, stages, `CI_LINUX_IMAGE`, include list
- docs/dev/ - developer docs (windows runner setup, CI/release process)
- cliff.toml - git-cliff changelog config (bump logic authoritative in `xtask/src/commands/version.rs`)
- crates/transitus-rfb, transitus-smartcard - not yet created; added by items 7-5 and 2-7 respectively, each appending its own `members` line
- .claude/memories/repo/ - repo specific memories; keep to a minimum, context must provide long term benefit
- .claude/memories/repo/build-and-ci.md - verified xtask, packaging and local CI gotchas
- temp/ - agent working docs: research `temp/research/`, plans `temp/todo/` (start at 0-0-overview.md), finished `temp/finished/`, human review `temp/human-review/` (scope.md, phase-1-pipeline-checks.md), backlog `temp/backlog.md`
