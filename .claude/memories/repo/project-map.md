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
- fuzz/ - cargo-fuzz project (own workspace, not a root member): targets vt_parser, grid_ops, rfb_*, scp_parser; src/ shared harnesses + seed generator, corpus/ seeds, regressions/ reproducers; see fuzz/README.md
- crates/transitus-smartcard - PC/SC and PKCS#11 (cryptoki) service, module discovery, PinPrompt trait
- crates/transitus-ssh - russh client: connect/handshake (client.rs, handler.rs), pluggable auth registry/negotiator (auth.rs, signer.rs), agents (agent.rs), key/PPK loading (keys.rs), PTY sessions (pty.rs), Transport impl + keepalive hooks (transport.rs), host key hook (verifier.rs); tests/ run an in-process russh server
- crates/transitus-telnet - Telnet Transport: bounded IAC parser (iac.rs), RFC 1143 negotiation for ECHO/SGA/BINARY/NAWS/TTYPE (negotiate.rs), I/O-free session + fuzz_session entry (session.rs), TelnetTransport with NOP keepalive and non-dismissible unencrypted warning (transport.rs)
- crates/transitus-serial - SerialTransport (Transport impl), port.rs (PortBackend/SerialLink, SystemBackend over tokio-serial, enumeration, SerialConfig, unplug/permission classification), transport.rs (SerialControl break/DTR/RTS, reconnect_policy), fake.rs (FakeBackend); PTY tests in tests/pty.rs
- crates/transitus-display, transitus-rdp, transitus-script, transitus-import, transitus-update - lib crate skeletons (see architecture table in temp/todo/0-0-overview.md)
- crates/transitus-ssh/src/algorithms.rs, profile.rs - russh algorithm catalog (legacy-flagged, name validation) and AlgorithmProfile (Modern/Legacy network gear, ProfileLibrary, policy, LegacyReport) filling SshConnectConfig.algorithms
- crates/transitus-ssh/src/{hostkey,known_hosts,cert}.rs - host key verification: KnownHostsVerifier (TOFU prompt, changed-key override, strict KEX/legacy policy), OpenSSH known_hosts parser + Transitus store (<data>/ssh/known_hosts), @cert-authority host certificate checks
- crates/transitus-ssh/src/{jump,proxy,tunnel}.rs - jump/proxy chaining: ProxyChain resolve + cycle check, ChainConnector/ChainEnvironment per-hop setup, HTTP CONNECT/SOCKS4/5 handshakes with fuzzable pub parsers, russh-free TunnelStream for RDP/VNC/telnet
- crates/transitus-ssh/src/forward.rs + forward/socks.rs - local/remote/dynamic (SOCKS5) port forwarding: ForwardManager, ForwardPolicy, inbound ForwardRouter, SOCKS5 server parser (socks::parse fuzz entry)
- crates/transitus-ssh/src/x11.rs, x11/{proto,display}.rs - X11 forwarding: untrusted-by-default, fake-cookie substitution, X SECURITY untrusted cookie, bounded setup parser, local DISPLAY/Xauthority discovery; docs/user/x11-forwarding.md
- crates/transitus-ssh/src/transfer.rs, transfer/paths.rs - protocol-neutral TransferQueue/TransferJob/TransferBackend (SFTP and SCP backends), untrusted remote-name sanitizing
- crates/transitus-ssh/src/sftp.rs, sftp/ - SftpSession + RemoteFs trait, FsTransferBackend (temp file + rename, resume, cancel), plan_upload/plan_download, MemoryFs, chmod helpers; tests/sftp.rs (in-process russh-sftp server), tests/sftp_e2e.rs + scripts/sftp-e2e.sh (real OpenSSH in Docker)
- crates/transitus-ssh/src/scp.rs, scp/ - legacy SCP TransferBackend (exec.rs channel, sink.rs download, source.rs upload), prepare_transfers applies the session TransferMode
- crates/transitus-ssh/src/scp/wire/ - self-contained sans-IO SCP codec (records, acks, sink decoder, name checks, path quoting), also compiled into fuzz/ by #[path]
- crates/transitus-ssh/src/gssapi.rs (+ gssapi/{sspi,system_gss}.rs) - Kerberos gssapi-with-mic backend (SSPI on Windows, dlopen'ed system GSSAPI on Unix); scripts/kerberos-e2e.sh + tests/kerberos_e2e.rs real-KDC e2e; docs/admin/kerberos.md
- crates/transitus-ssh/src/fido/ - FIDO sk-* signer (mod.rs: FidoSigner, verify_assertion, CounterStore, resident keys), backends linux_hid.rs (ctap-hid-fido2), windows_webauthn.rs (webauthn.dll FFI), windows_hid.rs (elevated HID fallback)
- crates/transitus-ssh/src/smartcard/ - SmartCardSigner over PKCS#11 (pkcs11.rs via transitus-smartcard) and Windows CNG (windows_cng.rs + windows_cng/native.rs); mod.rs SignScheme, KeyFilter, PIN prompt bridge; x509.rs minimal DER reader
- crates/transitus-app - iced 0.14 GUI binary `transitus`: app.rs (App/Message/update/view routing, "how to add a feature" doc), layout.rs (regions/Slots), theme.rs (+ ../../themes/*.toml, user themes in config dir), settings_screen.rs, session_lock.rs (vault lock on resume), strings.rs (all UI text); assets/fonts/ JetBrains Mono + OFL
- crates/transitus-app/src/session/ - terminal sessions: Sessions registry + API for 6-1/8-1 (mod.rs), connect.rs state machine, pump.rs bounded byte pump/InputQueue, status_bar.rs persistent warnings bar, prompt.rs auth/host-key/username dialogs + PromptHub, spec.rs ConnectSpec/SessionKey, transports.rs Connector/SystemConnector (SSH direct/chain, Telnet, serial, auth registry); test_support.rs in-process SSH/Telnet servers + Harness; session_lock.rs (shares the vault as Arc<Mutex<Vault>>)
- crates/transitus-app/src/widgets/ - custom widgets; terminal/ = GPU terminal widget (mod.rs Terminal model + iced shader::Program, glyph_atlas.rs cosmic-text/swash atlas, frame.rs grid-to-instances diff, overlay.rs selection/cursor/links/highlight, cell_pipeline.rs wgpu pipeline, shader.wgsl, demo.rs debug feed, input.rs key/mouse encoding + selection + InputLayer, ime.rs preedit, clipboard.rs paste/OSC 52/prompts)
- crates/transitus-app/src/panels/ - dockable panels: PanelHost contract + Panels registry (mod.rs), dock.rs pure dock model, state.rs persisted layout via SingletonStore, view.rs chrome; session_tree.rs + session_tree/ (model.rs tree/filter/drop rules, repo.rs stores + polling watcher, quick_connect.rs; requests leave via App::session_tree_action)
- crates/transitus-app/src/panels/sftp_panel.rs (+ sftp_panel/browser.rs) - per-session dual-pane SFTP PanelHost; App::open_sftp_for_session/close_sftp_for_session
- crates/transitus-app/src/dialogs/ - modal dialogs; session_editor/ (form.rs draft + lock policy, general.rs, protocol_tabs.rs registry, profiles.rs selectors, store.rs, state.rs, mod.rs shell); profile_editors/ (shell.rs generic list/save/delete/default + ProfileEditor trait, kind.rs store + delete guard, defaults.rs, color.rs + color_import.rs, highlight.rs, keepalive.rs, mod.rs profile_types! registry)
- crates/transitus-app/src/workspace/ - center tabs and tiling: mod.rs (Workspace host API, Message/Event, shortcuts, teardown doc), tiling.rs (Tiling over pane_grid + grid view), tabs.rs (Tile tab strip, tab drag/drop types, tab bar), content.rs (Content enum, Tab, LiveTracker leak counter), persist.rs (saved layout + WorkspaceStore, bounds checks)
- crates/transitus-app/src/windows.rs, window_modes.rs - multi-window: WindowRegistry (roles, per-window scale, focus/MRU, WindowRequest, FromWindow subscription scoping; reused by 7-3/7-6) and Central/Session-list modes (per-window workspaces, tab drag-out, open_session for 5-11, mode-switch rules)
- themes/ - built-in theme files (dark.toml, light.toml) embedded by transitus-app
- crates/transitus-cli - bin crate skeleton (CLI binary)
- xtask/ - `cargo xtask` source of truth for ci/fmt-check/lint/test/deny/package/version/changelog/commit-lint/release-notes/release-manifest/third-party-notices/fuzz; one `XtaskCommand` struct per file in `src/commands/`
- scripts/ - thin wrappers (`xtask.ps1`, `xtask.sh`) and host setup scripts; no logic duplicated from xtask
- scripts/linux-check.sh - clippy + tests of given packages on Linux in the CI Rust image with SoftHSM2 and TRANSITUS_REQUIRE_SOFTHSM=1 (Docker, named volumes)
- scripts/{sftp,scp,kerberos}-e2e.sh - Docker interop tests against real OpenSSH (SFTP, SCP -O + transfer benchmark) and an MIT KDC (Kerberos); not part of cargo xtask ci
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
