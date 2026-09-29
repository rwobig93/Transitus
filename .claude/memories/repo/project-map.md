# Project Map

Concise map of where things live so agents find what they need without re-scanning the tree.
Keep it current: one line per significant area, `path - what lives here / when to look here`.
No prose, no exhaustive file listings.

## Areas

- README.md - project pitch, build status and license badges, link to docs/
- Cargo.toml - workspace root; owns the `members` list (one path per line, append only)
- rust-toolchain.toml, rustfmt.toml, .editorconfig, deny.toml - pinned toolchain, formatting and cargo-deny license/ban policy
- crates/transitus-core - domain model (src/model/), TOML store with atomic writes/backups/lock/polling watcher (src/storage/), settings + admin policy overlay (src/settings/), tracing + redacting Secret<T> (src/logging/), AppPaths/portable mode (src/paths.rs)
- crates/transitus-vault - credential vault: DEK/KEK key slots, Argon2id, XChaCha20-Poly1305, keyring + master-password KEKs, headless provider
- crates/transitus-term - terminal engine: grid, scrollback, reflow, selection, Unicode width (UCD notes in lib.rs); VT parser (parser.rs, csi.rs, osc.rs, charset.rs), security gate trait (gate.rs) and concrete escape policy + length bounds (security_gate.rs), ReplyChannel (reply.rs); session logging (session_log.rs); highlight overlay engine (highlight.rs, profiles/, benches/); depends on transitus-core
- crates/transitus-term/benches/ - criterion benches (highlight_throughput, parser_throughput, scrollback_memory, reflow_cost); baselines in doc comments
- crates/transitus-proto - Transport trait, ConnectionLifecycle/reconnect, keepalive scheduler, reusable MockTransport
- crates/transitus-rfb - own RFB/VNC client core: handshake, security-type registry, decoder and pseudo-encoding plug-in points
- crates/transitus-rfb/src/decoders/, src/pseudo/ - Hextile/ZRLE/Tight(PNG) decoders with shared pixel/zlib helpers; Cursor, DesktopSize, LastRect, ContinuousUpdates, Fence, QEMU key, Extended Clipboard pseudo-encodings, ServerFeatures
- fuzz/ - cargo-fuzz project (own workspace, not a root member): targets vt_parser, grid_ops, rfb_*; src/ shared harnesses + seed generator, corpus/ seeds, regressions/ reproducers; see fuzz/README.md
- crates/transitus-smartcard - PC/SC and PKCS#11 (cryptoki) service, module discovery, PinPrompt trait
- crates/transitus-ssh, transitus-telnet, transitus-serial, transitus-display, transitus-rdp, transitus-script, transitus-import, transitus-update - lib crate skeletons (see architecture table in temp/todo/0-0-overview.md)
- crates/transitus-app, transitus-cli - bin crate skeletons (GUI and CLI binaries)
- xtask/ - `cargo xtask` source of truth for ci/fmt-check/lint/test/deny/package/version/changelog/commit-lint/release-notes/release-manifest/third-party-notices/fuzz; one `XtaskCommand` struct per file in `src/commands/`
- scripts/ - thin wrappers (`xtask.ps1`, `xtask.sh`) and host setup scripts; no logic duplicated from xtask
- .cargo/config.toml - `cargo xtask` alias (runs xtask from target/xtask)
- scripts/release/ - release job shell steps (tag-release, sign-manifest, publish-release) run by `ci/release.yml`
- packaging/ - per-format assets (wix, deb, appimage, tarball), pinned python-runtime manifest, minisign public keys `packaging/keys/`
- about.toml - cargo-about config for THIRD-PARTY-NOTICES
- lefthook.yml, CONTRIBUTING.md - local commit-msg hook and contribution rules
- ci/, .gitlab-ci.yml - CI image Dockerfile (`ci/linux/`), per-concern job includes `ci/*.yml`; root file holds workflow, stages, `CI_LINUX_IMAGE`, include list; ci/fuzz-scheduled.yml is the scheduled-only terminal fuzz job (limits in its header)
- docs/dev/ - developer docs (windows runner setup, CI/release process)
- docs/admin/ - admin-facing docs (smart card pcscd/polkit on Linux)
- cliff.toml - git-cliff changelog config (bump logic authoritative in `xtask/src/commands/version.rs`)
- .claude/memories/repo/ - repo specific memories; keep to a minimum, context must provide long term benefit
- .claude/memories/repo/build-and-ci.md - verified xtask, packaging and local CI gotchas
- temp/ - agent working docs: research `temp/research/`, plans `temp/todo/` (start at 0-0-overview.md), finished `temp/finished/`, human review `temp/human-review/` (scope.md, phase-N-pipeline-checks.md), backlog `temp/backlog.md`
