# Architecture

Audience: developers

Transitus is a Rust workspace: an [iced](https://iced.rs) 0.14 GUI (`transitus`), a console client (`transitus-cli`), and a set of library crates that hold the domain model, protocols and tooling. The dependency direction is one way: the GUI depends on everything, protocols depend on a small shared base, and nothing depends on the GUI

## Where things live

| Path | What lives there |
| --- | --- |
| `crates/transitus-core` | Domain model (sessions, folders, profiles, button bars, broadcast groups), TOML storage with atomic writes, backups, a cross-process lock and a polling watcher, settings and the admin policy overlay, redacting logging and `Secret<T>`, `AppPaths` and portable mode, the pure broadcast and variable logic |
| `crates/transitus-vault` | Credential vault: random data key, key slots wrapped by an Argon2id master password or the OS keyring, XChaCha20-Poly1305 entries, crash-safe data key rotation. See the [vault page](../user/vault.md) |
| `crates/transitus-smartcard` | Shared PC/SC and PKCS#11 service, module discovery, the PIN prompt trait |
| `crates/transitus-fido` | Shared FIDO security key transport for SSH sk keys and RDP WebAuthn redirection: USB HID through hidapi, NFC over PC/SC and BLE over BlueZ, CTAPHID framing, PIN tokens, getAssertion and credential management. Application protocols stay in their own crates |
| `crates/transitus-term` | Terminal engine: grid, scrollback, reflow, Unicode width, VT parser, the escape-sequence security gate, session logging, the regex highlight engine |
| `crates/transitus-proto` | The `Transport` trait, connection lifecycle and reconnect, the keepalive scheduler, the port knock sender (`knock.rs`, which runs before a dial and is injected with a `KnockTransport` so tests need no sockets), a reusable `MockTransport` |
| `crates/transitus-ssh` | russh client: pluggable authentication (agent, keys, FIDO, smart card, Kerberos), host key verification, algorithm profiles, jump and proxy chains, port and X11 forwarding, SFTP and SCP |
| `crates/transitus-telnet`, `crates/transitus-serial` | Telnet with its own IAC handling, and serial over tokio-serial |
| `crates/transitus-ftp` | Own FTP and FTPS client (plain, explicit and implicit TLS, passive or active, through the session proxy or jump chain) behind the SFTP `RemoteFs`, so the file browser and transfer queue work against it unchanged; FTPS certificate trust with pins and a prompt |
| `crates/transitus-local` | Local shell sessions: the default shell on a Unix pty or Windows ConPTY, as a `Transport` |
| `crates/transitus-process-tree` | Starts a program together with everything it starts (process group on Unix, Job Object on Windows), so ending the run ends all of it |
| `crates/transitus-vault-keepass` | KeePass databases (KDB, KDBX3, KDBX4) as a read-only credential source |
| `crates/transitus-vault-bitwarden` | The Bitwarden CLI (`bw`) as a read-only credential source, run as a short-lived child process |
| `crates/transitus-display` | Protocol-neutral framebuffer, scaling, input mapping and clipboard bridge shared by RDP and VNC |
| `crates/transitus-rdp` | RDP client on IronRDP with a pure Rust H.264 decoder (`rust_h264`): TLS and pinned certificates, NLA, channels (clipboard, drive, smart card), multi-monitor, server redirection, RD Gateway on `ironrdp-mstsgu` (`gateway.rs`: a `Dialer::routed` with its own certificate trust) |
| `crates/transitus-rfb` | Own RFB (VNC) client: handshake, security types, decoders, pseudo-encodings, screen layouts |
| `crates/transitus-script` | Automation API model, script host with Lua (Luau) and JavaScript (QuickJS) engines, out-of-process Python runner, local JSON-RPC server |
| `crates/transitus-import` | Native encrypted export and import, and the SecureCRT, PuTTY, Remmina and OpenSSH config importers |
| `crates/transitus-update` | Self-update: release feed client, signed manifest and minisign verification, resumable download, per install type install (MSI, portable, AppImage, deb download), rollback and health, `UpdateService` and its persisted state |
| `crates/transitus-gpu-recovery` | Process-wide graphics device loss and renderer rebuild state (`DeviceLoss`, `Rebuild` outcomes and requests) and `RebuildPolicy` (surface recovery limit, backoff, storm limit) and `BackendPlan` (the ordered graphics backend attempts: hardware first, then a software adapter), shared by the vendored iced crates and the app |
| `crates/transitus-app` | The `transitus` GUI binary |
| `crates/transitus-cli` | The `transitus-cli` binary and library: `run-script` (headless or forwarded to a running app), `forget-host`, `export`, `import` and `vault unattended` |
| `xtask/`, `scripts/` | Build, test, package, version and release logic, and thin shell wrappers |
| `ci/`, `.gitlab-ci.yml` | CI image and per-concern job files |
| `packaging/` | Per-format package assets, the pinned Python runtime manifest, the minisign public keys |
| `fuzz/` | cargo-fuzz targets. Its own workspace, outside `cargo xtask ci` |
| `vendor/cryoglyph` | cryoglyph 0.1.0 (iced's text renderer) with `lru` 0.18.2, to clear RUSTSEC-2026-0253, until iced depends on a release that has it (see `Cargo.toml`) |
| `vendor/ironrdp-pdu` | ironrdp-pdu 0.12.0 whose RSA key size check counts whole bytes, so the licensing key of xrdp 0.9 (64 bytes, 511 significant bits) is accepted again, until an ironrdp-pdu release does the same (see `Cargo.toml`) |
| `vendor/iced_wgpu`, `vendor/iced_winit` | iced_wgpu 0.14.0 and iced_winit 0.14.1 with device-loss handling: a lost device is reported to `transitus-gpu-recovery` instead of panicking in `present`, and the renderer is rebuilt for every open window without closing it. `iced_wgpu` also tries the backends of the `BackendPlan` in order, so a failing one falls through to the next and a software adapter comes before tiny-skia Each `Cargo.toml` header lists the changes and when to remove them |
| `examples/` | Lua, JavaScript and Python examples and the pure-Python `transitus` client package |
| `docs/` | User, admin and developer documentation |

`transitus-import` is a dependency of `transitus-app`, used by the import and export views (`crates/transitus-app/src/import_export/`); `transitus-smartcard` is not a direct dependency and reaches the app through `transitus-ssh` and `transitus-rdp`

Each crate's `lib.rs` and module docs describe its contract and internals; start there. `cargo doc --workspace --no-deps --open` renders them

## Layers

```text
transitus (GUI)              transitus-cli
   |                              |
   +-- app shell: panels, workspace, dialogs, windows
   +-- session integration: SSH, Telnet, serial, RDP, VNC tabs
   +-- automation: GuiHost, local API, Scripts panel
        |
protocol crates: ssh, telnet, serial, rdp, rfb, script, import, update
        |
shared: proto (Transport), display, term, smartcard, vault
        |
core: model, storage, settings and policy, logging, paths
```

Everything below the GUI is plain Rust without iced, so it is tested without a window. The GUI keeps its logic in plain types (`Tiling`, `TreeModel`, the editor forms) and uses iced only for thin views

## How things fit together

### Storage and settings

Entities are one TOML file each under typed folders (`sessions/<id>.toml`, `profiles/color/...`), written through a temp file and rename under a file lock, with rotating backups and a fallback to the newest valid backup when a file is corrupt. Several processes (the GUI and `transitus-cli`) can share a folder. The effective settings are `policy > user > default`: an admin policy (registry on Windows, `/etc/transitus/policy.d` on Linux) is read-only and marks the fields it sets as locked. The UI greys out locked fields, but the protection is where settings are resolved, never in the UI

Profiles (color, highlight, keepalive, SSH algorithm, button bar and the eight protocol kinds) have a window-free layer in `transitus-core::profiles`: a `ProfileKind` per type, `ProfileStore` with the delete guard (the sessions and protocol profiles that use a profile are listed, and are pointed at another profile or back at what they inherit when it is deleted), the default of a button bar (the bar assignments) or of a protocol (`profiles/protocol/defaults.toml`) and the name rules. Color, highlight, keepalive and SSH algorithm profiles have no default of their own: it is a unit of the protocol default profiles (`InProtocolProfiles`, `ProfileKind::DEFAULT_IN`). `profiles/defaults.toml` is what older builds wrote, and only the migration reads it. A caller supplies a `ProfileValidator` for what only it can check; the app passes the SSH algorithm gate of `transitus-ssh`. The profile editors window and the automation API both work on this layer. A kind can have built-in profiles (`ProfileKind::builtins()`, `builtin()`, `is_builtin()`): only highlight does, from `profiles::builtin`, which embeds TOML sources with colour roles and shared fragments and gives each of the 12 profiles a stable UUIDv5 id pinned in tests. `ProfileStore::list` and `load` merge them in, and `save_validated` and `delete` refuse them (`SaveError::BuiltIn`, `DeleteError::BuiltIn`). Tests in `transitus-term` (`builtin_highlight.rs` with `builtin_corpus/`) gate every built-in: compile, ASCII word boundary lint, size caps and a golden corpus

### Protocol profiles and inheritance

A session sets only what is special about it; the rest comes from a protocol profile ([user guide](../user/profiles.md#protocol-profiles)). Four pieces carry that:

- The overlay. [`model/inherit.rs`](../../crates/transitus-core/src/model/inherit.rs) holds the `inheritable!` macro. One field list emits three structs: `XOverrides` (the sparse overlay a session or a profile stores, a unit that is unset is not written), `XSettings` (the resolved values) and `XSources` (which layer each value came from). A unit whose value can be "nothing" is an enum with a keyword (`"none"`, `"direct"`, `"off"`) instead of `Option<Option<T>>`, because TOML has no null. [`model/protocol_settings.rs`](../../crates/transitus-core/src/model/protocol_settings.rs) has one group per kind of setting with its `builtin()` baseline, and [`model/protocol_profile.rs`](../../crates/transitus-core/src/model/protocol_profile.rs) composes them into the eight `XProtocolProfile` structs with `protocol_profile!`, so the groups a protocol uses are exactly those of its profile kind. A list unit (the port forwards) is one unit, never merged
- The resolver. `ProtocolProfileSet::resolve` in [`profiles/protocol/resolve.rs`](../../crates/transitus-core/src/profiles/protocol/resolve.rs) is the only place a session's effective settings are computed: per unit the session, else one parent (the profile it names, or the protocol's default profile when it names none), else the `PolicyBaseline`, else the built-in value. `Effective` carries each group's settings with a `FieldSource` (`Session`, `Profile`, `DefaultProfile`, `Policy`, `BuiltIn`), which the editors print as the "from" caption and the API returns from `sessions.get_effective`. Connect paths, editors, the bulk editor and the API all read it, so nothing re-derives a default
- The checks. `check_connect_through` and `SessionSnapshot` in [`profiles/protocol/chain.rs`](../../crates/transitus-core/src/profiles/protocol/chain.rs) refuse a connect-through loop or a chain over `MAX_CHAIN_HOPS` (16, the same limit as `transitus-ssh`) for a change of a session, a profile or a default, with the path named. [`settings/locks.rs`](../../crates/transitus-core/src/settings/locks.rs) judges admin locks over resolved values (`changed_locked_effective`) and over profile saves (`changed_locked_overrides`), through one rule table
- The migration. `MigrationRunner` in [`profiles/protocol/migrate.rs`](../../crates/transitus-core/src/profiles/protocol/migrate.rs) runs once from `App::boot`, before any store opens, and records its steps in `profiles/protocol/migrations.toml`. Before the first step of a run it copies `sessions/`, `profiles/` and `settings.toml` into `<backups>/pre-protocol-profiles-<UTC time>/` and compares the copy byte for byte. The first step gives each protocol an empty "Default" profile and rewrites schema 1 sessions as schema 2, unsetting a unit only when the resolved values stay as they were (`Session::clear_baseline_equal`, `resolves_alike`). The second step moves the default color, highlight, keepalive and SSH algorithm profile of `profiles/defaults.toml` into units of the protocol profiles. The third step seeds the Settings values the profiles took over (input options, tab title, action bar, logging) into the default profiles. A step that fails is not recorded and runs again at the next start, and the older values stay in the settings file and in `defaults.toml` for builds that read them. The store migrator of `Session` (`StoredEntity::migrator`) and the native import only raise the version and keep every value set: they have no profile context, and a restored snapshot or an imported old bundle must not start inheriting what the importing computer's profiles set

Open tabs follow a profile change through `Sessions::reapply_profiles`, `RdpSessions::reapply_profiles` and `VncSessions::reapply_profiles`, which re-resolve and touch only colors, highlight, input options, the action bar and titles, never a credential, port, hop or forward, so the credential rules in the [security model](security-model.md#protocol-profiles-and-inherited-credentials) cannot be bypassed that way. The importers leave a unit unset when it equals the built-in value (`Units::Behaviour`), and the native export carries protocol profiles with a closure over what they refer to

### Sessions and transports

A connection is a `Transport` (`transitus-proto`) driven by a `ConnectionLifecycle`. Sessions are created from a `ConnectSpec`, resolved from a saved session or a quick connect, with its proxy chain. `session::transports` is the one place that turns a spec into SSH, Telnet or serial, with the auth registry, algorithm profile and keepalive. The terminal tab pumps bytes through bounded queues. RDP and VNC tabs are remote display tabs (`Content::RemoteDisplay`) that share one widget and differ in a protocol-specific `Chrome`

### Terminal engine

`transitus-term` parses with `vte`, keeps a grid and reflow-aware scrollback, and asks a `SecurityGate` before acting on host-initiated sequences that touch the user's machine (clipboard, title report, query replies, links). The widget in `transitus-app` draws the grid on the GPU with a glyph atlas. Highlighting is a separate overlay layer and never alters cells

Two limits are accepted, not bugs. REP (`CSI n b`) repeats the last printed character only up to the end of the line, like VTE, so a larger count is clamped ([`csi.rs`](../../crates/transitus-term/src/csi.rs), `repeat_last`). A grapheme cluster is capped at 64 bytes (`MAX_CLUSTER_BYTES` in [`grid.rs`](../../crates/transitus-term/src/grid.rs)): a combining or joining character that would grow a cluster past it is consumed and not stored

### Automation

The API is one model (`transitus-script::api`): a `Request` enum, an `Api` dispatcher and a `Host` trait for what only the live GUI can answer (tabs, connecting). The GUI implements `Host` with `GuiHost`; the CLI implements an `ApiBackend` that is either local (headless stores) or a forward to a running GUI over the local JSON-RPC server. Lua and JavaScript engines run in process under limits and a capability manifest; Python runs out of process with a scoped token. The schema, editor typings and Python stubs are generated from the model; the stored types (`ProtocolConfig` and everything under it, profiles) derive `JsonSchema` in `transitus-core` behind its `jsonschema` feature, which only `transitus-script` enables, so a new field or type there reaches the typings with no second description. A type serde stores in a shape the typings generator cannot read (an externally tagged enum) gets a `schema_with` function next to it. Two rules of the model are enforced in the dispatcher, not in each method. Tab binding: a script run acts on the tab it started from unless its manifest holds `tabs:any`, and `TabAccess::admit` in [`api/host.rs`](../../crates/transitus-script/src/api/host.rs) checks every call against the tabs its method targets (`Request::tab_targets` classifies each method, so a new method must be classified). Secret handles: a secret typed for a run (`ui.secret`, a `secret` form field or parameter) lives in `RunSecrets` ([`host/secrets.rs`](../../crates/transitus-script/src/host/secrets.rs)) for that run only, a script holds an opaque `SecretHandle`, and only `tabs.run_command` accepts one, as `secret_input`

### Updates

`transitus-update` owns the update lifecycle in one `UpdateService`: a worker thread runs checks, downloads and installs in turn, and the app only renders its `UpdateStatus` and forwards user actions as commands. [`crates/transitus-app/src/updates/`](../../crates/transitus-app/src/updates/) is the app side. It starts the service, tells it what is open (sessions, RDP, VNC, scripts, transfers) so that an install waits for the last session, draws the status bar indicator and the update window, and carries out a restart after the GUI loop ends. Policy is enforced in the service, never by hiding UI. A check verifies the manifest signature, so an unsigned version is never announced, and the asset hash in the signed manifest is the only thing that decides what is installed. A portable or AppImage update is swapped in place with a rollback copy and a start marker (`health.rs`) that asks to roll back after three failed starts. An MSI is handed to `msiexec` and a helper relaunches the app unelevated. `transitus --check-for-updates` and `transitus --rollback-update` run in `main.rs` before the GUI starts. The user and admin pages are [Updates](../user/updates.md) and [Update check policy](../admin/update-check-policy.md), and the two-build test, a local release check that CI does not run, is [`scripts/update-e2e/`](../../scripts/update-e2e/README.md)

### Threads

The UI runs on iced's loop. Connections run as tokio tasks. An RDP session and each script run have a thread of their own, and report back through channels as messages. Long operations such as store loads and connects run as iced `Task`s so that `update` does not block

## Security seams

| Seam | Where | What it guarantees |
| --- | --- | --- |
| `SecurityGate` | `transitus-term/src/gate.rs`, `security_gate.rs` | Host-initiated actions are decided by policy, bounded and fail closed |
| `Secret<T>` and `ResolvedString` | `transitus-core` | A secret prints and serialises as `[REDACTED]`, and is wiped on drop |
| `Vault::rotate_dek` | `transitus-vault/src/rotate.rs` (protocol in the module docs) | A new data key re-encrypts every entry and is wrapped for every slot, entry backups are purged, and the old key opens nothing in the folder afterwards. A crash at any step leaves every entry readable with any slot and a re-run finishes it; entry writes share the `vault.toml` lock and refuse a stale key (`KeyChanged`). Copies made before the rotation keep their own snapshot |
| `Vault::list_labels` / `set_label` | `transitus-vault/src/{entry,vault}.rs` | An entry's display label is a second sealed blob (`Purpose::EntryLabel`, bound to the entry id, same DEK) in `EntryRecord.label`, omitted while unset so unlabelled records keep the schema 1 shape and old records load unchanged; builds without labels refuse a labelled record (`deny_unknown_fields`). `list_labels` decrypts label blobs only (an unreadable label is `None`); `set_label` re-seals only that blob and is refused during an unfinished rotation. Rotation re-encrypts the label with its entry. The native export carries labels in an optional section after the credentials, left out when none has a label |
| `Vault::list_summaries` / `username` | `transitus-vault/src/vault.rs` | Listing and username lookup without decrypting a secret. `list_summaries` returns an `EntrySummary` (id, label, username) per entry and decrypts the label and username blobs only; a blob that is missing or unreadable is `None` for that field, and an entry that cannot be read at all is listed with both `None`. `username` decrypts one entry's username blob only and is `None` when there is none or it cannot be read (logged); it errors as `get_entry` does for a missing entry, an id mismatch or a changed key. Both need an unlocked vault and return the locked error otherwise |
| Admin policy overlay | `transitus-core/src/settings/` | Policy wins over user settings and is enforced at resolution time |
| `HostKeyVerifier`, certificate and identity pins | `transitus-ssh`, `transitus-rdp`, `transitus-rfb` | Nothing is trusted silently; a changed identity is refused unless the user verifies it, and an admin can remove that option |
| Capability manifest and scoped tokens | `transitus-script` | A script gets only what it lists; the local API checks a token on every connection |
| Untrusted-input parsers | SCP wire codec, importers, SOCKS and proxy replies, known_hosts, X11 setup, transfer names, Telnet, RDP smart card IOCTLs, VT parser, RFB decoders | Bounded, fail closed, fuzzed |
| E2E update hooks | `transitus-update/src/e2e.rs`, `xtask/src/commands/package/hooks_guard.rs` | The test hooks exist only behind a cargo feature, talk to a loopback server only and trust one test key that replaces the release keys. `xtask package --e2e-update-hooks` is refused on a tag pipeline, and any package built without the flag fails when its binaries carry the hooks marker |

### Secret copies we cannot wipe

Typed passwords, PINs, prompt answers and the RPC bearer token that Transitus code holds are wrapped in `Secret` or `Zeroizing`, so they are wiped when dropped. Copies that live in a dependency stay behind until the allocator reuses the memory. These are accepted residuals, and locking them in memory (mlock) is out of scope for such short-lived copies:

- iced `text_input` keeps its own `String` of what is typed, and iced clones messages carrying typed text
- russh and ssh-key parse buffers, including keyboard-interactive answers handed to russh
- the IronRDP connector `Credentials` hold the RDP password as a plain `String`; since connector 0.13.0 its `Debug` redacts the password, and Transitus never `Debug`-prints the connector
- the tokio `BufReader` that wraps each connection of the local API server keeps the `rpc.authenticate` line in its 8 KiB buffer until the connection is dropped and the buffer is freed, unwiped. The same user can read process memory, and the same bearer token sits in `BearerToken` and the keyring

The local API's own frame buffer is not on this list: `FrameBuf` (`transitus-script/src/rpc/protocol.rs`, used by `read_frame`) grows by copying into a larger buffer and wiping the old one, so it never leaves an earlier copy of an `rpc.authenticate` line behind. That guarantee covers `FrameBuf` only, not the `BufReader` buffer above

## Extension seams

| To add | Do this |
| --- | --- |
| A GUI feature | Follow the six steps in the docs of [`app.rs`](../../crates/transitus-app/src/app.rs): own module and `Message`, one variant, one field, one arm, one slot in the view. Items add; they do not restructure existing arms |
| A panel | Implement `PanelHost` and register it in `App::with_parts` (see [`panels/mod.rs`](../../crates/transitus-app/src/panels/mod.rs)) |
| A session protocol option | Add the field to the model, then in `session_editor/protocol_tabs.rs` the four places its docs list |
| A profile type | Implement `ProfileKind` (in `transitus-core::profiles`) and `ProfileEditor`, add one line to `profile_types!` |
| An automation API method | Add one line to the `methods!` list in `transitus-script/src/api/request.rs`, implement it in the service, then run [`scripts/regenerate-api.sh`](../../scripts/regenerate-api.sh) and commit the regenerated schema, typings and Python stubs. A test fails when they drift |
| A remote display protocol | Produce a `SharedFramebuffer` and consume `RemoteInputEvent`s through `transitus-display`, and attach a `Chrome` to the tab |
| An importer | Implement `Importer` so it returns an `ImportBundle` without touching storage, and add a fuzz target |
| A xtask command | One `XtaskCommand` struct per file under `xtask/src/commands/`, one variant in `cli.rs` and one arm in `dispatch` |

## User-facing text and i18n

Transitus is English only. Every user-facing string of the GUI lives in one module, [`crates/transitus-app/src/strings/`](../../crates/transitus-app/src/strings/): a `const`, or a `fn` when it takes arguments or depends on an enum. This is the seam a future i18n framework would replace without touching call sites. No translation is shipped, and nothing here implies one. The rules:

- Widget code never passes a string literal to `text(...)`, `button(...)`, `checkbox(...)`, `toggler(...)`, `text_input(...)`, `Text::new(...)` or `tooltip(...)`. A test in `source_rules` scans the GUI sources and fails if one does
- A label that depends on an enum is a `match` without a wildcard arm, so a new variant does not compile until it has a string
- Log messages, TOML keys and other developer-facing text are not user text and stay where they are used

## Testing approach

Plain types carry the behaviour and have unit tests; the iced glue is thin. Protocol crates test against in-process servers (an in-process russh and SFTP server, mock RFB servers, a fake serial backend) and a reusable `MockTransport`. Real-server interop (OpenSSH, MIT Kerberos, xrdp, x11vnc, wayvnc) runs in Docker from `scripts/` and in the interop CI jobs on merge requests that touch the crate. Parsers of untrusted input have cargo-fuzz targets. See [Build, test and package](build.md)
