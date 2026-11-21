# Security model

Audience: developers

This page records the threat model and the security rules the code relies on. Module docs in the crates point here instead of restating the reasoning. The rules are invariants: a change that breaks one needs a decision, not just a patch

## Threat model

Assets: vault (passwords, SSH private keys, FIDO references), known_hosts and CA trust store, session configs (they describe corporate topology), SFTP files, clipboard, scripting engine and local API, update channel, admin policy, session logs

Actors: the operator, a malicious remote host, an on-path attacker, another local user or process, a compromised update server or CI, a malicious import file, a physical-access insider

Trust boundaries:

- the user session against other local users (pipe or socket, clipboard, memory)
- the app against the remote host (protocol parsers)
- the app against the update server
- the app against imported files
- the scripting engine against the host OS

| Category | Top threats |
| --- | --- |
| Spoofing | Host key or certificate accepted blindly, spoofed update server, RDP or VNC without certificate or NLA validation |
| Tampering | Key exchange downgrade (Terrapin, CVE-2023-48795), tampered update, tampered import, escape-sequence injection |
| Information disclosure | Vault memory dump (mRemoteNG class), OSC 52 clipboard, secrets in swap, plaintext secrets for headless runs, plaintext export |
| Denial of service | Malformed protocol or import data crashing the app, local API flooding |
| Elevation of privilege | Local API hijack by another user, script sandbox escape, malicious update payload |
| Repudiation | Low priority; tamper-evident logs later |

## Credential vault

Implemented in `crates/transitus-vault`

- KDF is Argon2id. The OWASP minimum is m=19 MiB, t=2, p=1 (alternative m=46 MiB, t=1, p=1)
- AEAD is XChaCha20-Poly1305 (192-bit nonce). Avoid AES-GCM with random 96-bit nonces for a long-lived vault
- Key hierarchy: a random data-encryption key (DEK) encrypts the entries; a key-encryption key (KEK) wraps the DEK. The KEK comes from Argon2id(master password) or from the OS keyring (Windows Credential Manager or DPAPI, Secret Service). Switching between keyring and master password is only a DEK re-wrap, and that is a design invariant
- No default key: every KEK source needs a real secret, and an empty password or a missing keyring entry is an error
- Decrypt on demand: unlocking decrypts only the DEK, and one entry is decrypted when it is read. Eager bulk decryption with a static key was mRemoteNG CVE-2023-30367
- Encryption state is an invariant: persisted types hold only header, nonce and ciphertext, and plaintext types do not implement `Serialize`. A downgrade must fail loudly (mRemoteNG #1346 silently saved an encrypted file decrypted after an upgrade)
- The versioned header is the AEAD associated data, so any header change fails decryption
- Memory: keys are zeroized on drop and on lock. `mlock` or `VirtualLock` is best effort (Linux `RLIMIT_MEMLOCK` is often 64 KiB), so it degrades with a warning
- Clipboard: Transitus never copies a vault secret to the clipboard, and nothing it puts there is cleared on a timer or kept out of the Windows cloud clipboard and clipboard history. A private key pasted into the vault manager is cleared from the clipboard right after the paste, when the clipboard still holds that text; a clipboard manager or Windows clipboard history (Win+V) may already have kept a copy, so reading the key from a file is the safer path
- The vault locks on idle, and on screen lock and suspend when the lock on screen lock setting is on (off by default), and the DEK is zeroized on lock
- Entry labels are the exception to "nothing decrypted survives lock": `vault.find` needs them, so the app decrypts them at unlock into an in-memory map (`crates/transitus-vault/src/label_cache.rs`) that stays after lock until the vault is dropped (in the app, when it exits). Labels name credentials, never hold them; usernames and secrets are not cached
- Script secrets are a second store in the vault folder (`script-secrets/<id>.toml`, `crates/transitus-vault/src/script_secret.rs`), never mixed into `entries/`, so no credential listing, picker, label lookup or import/export can return one. Name, value and allowed-scripts list are sealed separately under the DEK with their own header purposes and the record id bound, so no blob can stand in for another. Nothing about them is cached or survives lock: a lookup by name decrypts the names under the vault lock. While one exists `vault.toml` carries a `script_secrets` flag that older builds reject, so an older build cannot rotate the DEK past them
- Export is encrypted only, with its own passphrase. There is no plaintext export of secrets

## External credential sources

Implemented in `crates/transitus-vault` (`source.rs`, `link.rs`), `crates/transitus-vault-keepass` and `crates/transitus-vault-bitwarden`. A credential can link to an item of a KeePass database or a Bitwarden account instead of holding its own secret

- Sources are read-only. Transitus never writes to a KDBX file or to Bitwarden
- A link is an ordinary vault entry with a label, username and tags of its own plus the source and item ids, so sessions and profiles reference it like any credential. It holds no secret. Source settings are not secret and live outside the vault in `credential-sources.toml`
- `Vault::get_entry` refuses a link (`ExternalEntry`), so a caller that was never written for links fails closed instead of using an empty secret. Only `Vault::open_entry` returns a `PendingFetch`, and the source is called after the caller has released the vault, so a slow `bw` call never holds the vault mutex
- Sources lock exactly when the vault locks: idle lock, **Lock vault**, and screen lock or suspend while that vault setting is on (`crates/transitus-app/src/session_lock/sources.rs`). There is no stricter rule for sources. A `PendingFetch` goes through a `SourceHandle`, so a fetch opened before a lock still refuses once the vault has locked
- Transitus never caches fetched item values and never lists secrets in bulk
- KeePass: KDBX encrypts the whole payload, so the vault's decrypt-on-demand rule (CVE-2023-30367) cannot hold inside it. An unlocked KeePass source keeps the parsed database and the composite key (password and key file bytes) in memory until it locks. This is accepted: holding the password already decrypts the file, so the exposure is the same. Locking drops both, and an unlock or reload that finishes after a lock is discarded. The file is re-parsed when its length or modification time changes, because KeePassXC can save while Transitus runs. The database is capped at 64 MiB and the key file at 1 MiB
- Bitwarden: `bw` runs as a short-lived child process and nothing of Bitwarden is linked. Secrets reach a child only as environment variables: the master password through `bw unlock --raw --passwordenv <random name>` and the session key as `BW_SESSION`. Argv never carries a secret, because other users can read it. The only thing kept while unlocked is the session key
- Every `bw` child starts from a cleared environment plus an allowlist (`INHERITED_ENV` in `crates/transitus-vault-bitwarden/src/runner.rs`: `PATH`, `PATHEXT`, the home and profile folders, `SystemRoot`, the temp folders), so `NODE_OPTIONS` and similar variables cannot inject code into the Node-based CLI. Arguments are fixed literals plus a UUID or a search term of at most 128 characters
- `bw serve` is rejected: it is a long-lived localhost REST server whose controls are hostname binding and Origin blocking only, so any local process, or any local user on a shared host, could read the unlocked vault
- A source's `bw` normally gets a data folder of its own (`BITWARDENCLI_APPDATA_DIR`, by default `<data>/credential-sources/<source id>/bitwarden-cli`), because `bw lock` locks every shell session that shares the data folder. Using the CLI's default folder or a folder the user chooses is an explicit choice that the credential manager warns about
- The `bw` executable is an absolute path: the policy key `BitwardenCliPath` pins it, otherwise it is resolved once when the source is configured and shown. The npm release 2026.4.0 was malicious, so that version is refused: an npm install by its `package.json` before anything runs, a standalone binary by `bw --version`. Calls time out (unlock 60 s, others 20 s) and the child is killed. Stdout is capped at 1 MiB in a zeroizing buffer, stderr at 4 KiB and never logged raw
- Exports never contain an external secret. `export.rs` uses `entry_origin` and `open_entry` without fetching, so a link travels as source id, item id and kind, plus where the source lives (never how it is unlocked). A file with links is written as format version 2, so older builds fail loudly. An imported source asks for its unlock secret and is never unlocked or contacted by the import
- Attended and unattended readers differ. A script, the local API or an automatic reconnect never asks a person: it unlocks a source only with the vault password entry the source names, and only while `ForbidUnattendedExternalSources` is off. Headless `transitus-cli` runs write `external-source-unlock` and `external-read` lines (source id, entry id, result, never an item id or a value) to `vault-audit.log`, and a read whose audit line cannot be written is refused and the source is locked again
- Residual risks, accepted and documented:
  - the `keepass` crate's internal buffers and the `Command` environment (`OsString`) that carries the master password and session key to `bw` are not zeroized
  - there is no `mlock` or `VirtualLock` for backend memory, so it can reach swap
  - a hibernation with the vault lock setting off keeps source state in memory like the data key
  - a malicious or replaced `bw` binary reads the master password. The absolute path, the policy pin, the version refusal and the environment allowlist reduce this and cannot prevent it
  - a vault that holds links is refused by older builds, so an older build cannot rotate the key past records it cannot read

## Local API and scripting

Implemented in `crates/transitus-script`

- Embedded scripts run in a sandbox with capability grants for filesystem and process access
- Two independent controls guard the local API:
  - the OS: a named pipe with an explicit DACL for the owner SID only (first instance, remote clients rejected), or a Unix socket with mode 0600 in a 0700 `XDG_RUNTIME_DIR` directory, never `/tmp`
  - a per-install random bearer token (kept in the OS keyring) as defense in depth
- Headless and scheduled runs hold no plaintext secrets in scripts or task definitions. Unattended unlock (`transitus-cli vault unattended enable`) is opt-in and an accepted risk: its key, in the OS keyring of the scheduler account (Credential Manager or Secret Service) in its own key slot, opens the whole vault for any program running as that account. Mitigations: enable needs a terminal, a warning that names the risk, an exact confirmation phrase and the master password read without echo, and refuses root; a change of the interactive key (master password) drops the slot in the same write (`Vault::switch_kek`); the slot is revocable separately from interactive unlock; every unlock is written to `vault-audit.log`, and an unlock that cannot be audited does not happen. Credentials (passwords, SSH keys) never cross the local API, by decision: forwarded runs and headless Python runs cannot resolve them
- Script secrets reverse that decision for themselves only: `secrets.get` returns a value and `secrets.set` takes one, over the local API too. A call needs three conditions the user sets to agree: the run holds `secrets:read` or `secrets:write`, its manifest's `secrets` key lists the name, and the secret's encrypted allowed-scripts list names the script. The scope is checked where every scope is; `Api::admit_script_secret` (`crates/transitus-script/src/api/service.rs`) then checks the `ForbidScriptSecrets` policy, that the caller is a script run with an identity, and the manifest listing, in that order, before the host is asked, so a script without the scope learns nothing about which secrets exist; the vault itself enforces the allowed list (`get_script_secret_for`, `set_script_secret_for`), so a host cannot skip it. A write creates a secret allowing only its writer and never edits a list; replacing needs the writer listed
- The script identity is derived by the host from the canonical path of the file it runs (`ScriptIdentities` in `crates/transitus-script/src/host/identity.rs`): the path below the script library, `builtin:<path>`, or `file:<canonical path>`, never from anything the script says. No content hash is pinned: a script is meant to be edited, a pinned hash would make users re-allow by reflex, and it would not stop the realistic attacker, since a Python script already runs as the user and can rewrite any script file. Accepted limit: the identity is asserted by the process that runs the script. A forwarded CLI run sends it to the GUI with the owner token (`rpc.set_origin`, `rpc.issue_token`), so any code holding the per-install owner token can claim any identity. The allowed list stops a script from granting itself by editing its manifest and stops unrelated scripts; it is not a boundary against code already running as the user outside the sandbox
- Script secret values are masked like typed secrets: `RunSecrets::watch` adds every value a run reads or writes to its mask set, so run reports, run log lines, errors and in-process Python output show `<secret>`; a forwarded CLI run masks its own Lua and JavaScript output (`RemoteApi`), but a forwarded Python run's stdout and `--log` never pass through Transitus and cannot be masked. Uses and refusals at the manifest or allowed-list step are audited without the value: in `vault-audit.log` for headless runs (`crates/transitus-cli/src/audit.rs`), as info and warning lines in the GUI log
- `export.write` lets a script write a copy of the saved configuration, so it has a scope of its own (`export:write`) and four limits. The passphrase is a secret handle that `Api::write_export` resolves in the run's `RunSecrets` (the handle sits where `HandleParam` allows one, so a script never holds the text and the masks of run output apply). Credentials are never in the file: `ScriptExport` (`crates/transitus-cli/src/export.rs`, shared by the window and a headless run) reads the stores and the settings but is never given a vault. A Lua or JavaScript script needs the target inside its `filesystem` grant (`Capabilities::check_request`), and an existing file is replaced only with `force`. Python scripts and local API clients are not sandboxed and write wherever their user can
- `import.apply` reads such a file back and can overwrite sessions, folders, profiles, settings and script triggers (which start scripts on their own), so it has its own scope (`import:write`, needed for a preview too because it reads a file of the user's) and needs the user's consent for every write. A preview (the default) writes nothing. In the window `GuiHost::import_apply` (`crates/transitus-app/src/automation/host.rs`) stages the import, shows a confirmation built by `ImportReport::confirmation` (`crates/transitus-script/src/api/import.rs`) through the `ui.confirm` dialog, whose banner names the script from its trusted origin, and writes only on **Import**; the scope does not skip it, an unattended run is refused before the file is read, and Cancel writes nothing. Names from the file are shown without control or bidi characters, cut short and the list bounded, so a crafted file cannot flood or reshape the dialog. A headless run has nobody to ask, so `HeadlessHost` applies only when `run-script` was started with `--allow-import`, and refuses settings while a Transitus on the same store runs (it would overwrite them from memory). `ScriptImport` (`crates/transitus-cli/src/import.rs`) is never given a vault: it drops the credentials, credential links and credential sources of the file and clears the references to them, applies settings and script settings only with `apply_settings`, leaves the settings `LockedFields` names unchanged and lists them, and writes all or nothing through `ImportPreview::apply`. The passphrase handle and the `filesystem` check work as for `export.write`
- `vault.set_tags` and `vault.clear_tags` let a script choose which credential a tagged session without its own credential signs in with, so they have a scope of their own (`credentials:write`) that no other scope includes and nothing grants by default. They write the entry's sealed tags blob only (`Vault::set_tags`, shared by both hosts through `VaultTagWrite` in `crates/transitus-cli/src/vault_tags.rs`): the secret, label and user name are never read or returned. Tags are checked with the session tag rules (`Tags::normalize`) before the host is asked, and an empty list is refused so clearing is explicit. A locked vault fails `unavailable` (an attended GUI run gets the unlock dialog, a headless run uses the unattended key and its audited unlock). In the window each write is logged with the run and the entry id, never the tags (`GuiHost`); a headless write is covered by the audited unattended unlock. A script without `sessions:write` can still redirect existing sessions this way, which is why the scope is separate from `vault:list`
- `tabs.add_forward` opens a listener from a script, so it has a scope of its own (`tabs:forward`, also needed to list and stop forwards) and goes through the same driver as a saved forward: the administrator policy (forwarding off, binds beyond loopback forbidden), the SOCKS login rules and the limit of 32 forwards apply, and a SOCKS login can only name a vault entry by id, never carry a typed login. A change lasts for the current connection and is never saved to the session. The call is a write for the tab hold (`TabBusy`) and reaches only the bound tab without `tabs:any`
- Secret bindings let the user bind a `secret` parameter to a script secret in the script's Properties window. The per-script settings file (`script-settings.toml`, `crates/transitus-core/src/model/script_settings.rs`) holds only the secret's name, never a value. Before a run starts, `BoundSecrets` (`crates/transitus-script/src/host/bound.rs`) reads the value through `Host::script_secret` as the identity the host derived from the running file, not one named in the settings file, so the vault enforces the secret's allowed list and editing or copying the settings file cannot hand a secret to a script the secret does not allow. The binding is the user's own choice, so it needs no manifest scope or `secrets` key; `ForbidScriptSecrets` is checked first. The script gets a run handle (`RunSecrets`), so no plaintext sits in `args`, logs or history, and a value typed into the form replaces the binding for that run only. A binding on a parameter that is not a `secret` is reported stale and ignored, because its value would travel as text in `args`. A headless run reads bindings with the unattended key and never prompts; a forwarded run cannot hold a value in the GUI and refuses a required binding
- The Properties window never reads a value: it lists names only while the vault is unlocked (`crates/transitus-app/src/automation/script_windows/secrets.rs`). Its Allow action widens a secret's allowed list only after a confirmation that names the script and the secret, only with the window's own host-derived identity, keeps the value (`save_script_secret` with no new value), is refused under `ForbidScriptSecrets` and at the list cap, and is logged with the script and the name only (`GuiHost::grant_script_secret`)
- A run is bound to one tab. `TabAccess` (`crates/transitus-script/src/api/host.rs`) makes the dispatcher refuse a call that targets another tab (`tab_out_of_scope`) or any tab when the run has none (`tab_not_bound`), for every language, and a Python run keeps its binding with its token inside Transitus, so no API call widens it. Only the manifest scope `tabs:any` lifts it, and the built-in scripts never declare it
- Secrets a user types for a run are never given to the script. `ui.secret` and `secret` fields return an opaque handle (`SecretHandle`, held in `RunSecrets` in `crates/transitus-script/src/host/secrets.rs`); the value stays in Transitus memory for that run, is wiped when the run ends, fails, is cancelled or its token expires, and is never written to disk, a log, the run output or an error. Only `tabs.run_command` takes a handle (`secret_input`) and types it itself, output that echoes the secret is replaced by `<secret>`, and an unattended run cannot create one
- What a run reports with `run.set_progress` and `run.set_result` is shown and stored, so it is masked before it reaches the host: text shaped like a secret handle and the secrets typed for that run become `<secret>` (`crates/transitus-script/src/api/report.rs`, `RunSecrets::mask`), and the local API server masks the bearer token the connection authenticated with in every `run.*` call (`crates/transitus-script/src/rpc/redact.rs`). Only the whole token is matched, not a partial copy
- Output-driven automation (wait-for triggers) is high risk, because terminal output is attacker-controlled (see the iTerm2 entries below)

## Imported files

- Imported files are untrusted: bounds-checked, fuzzed, fail closed, and no field is ever executed
- A malformed import must not produce a store that crashes the next launch (mRemoteNG #2278), so imports are validated before they are written
- Foreign secrets (for example Remmina 3DES passwords) are decrypted transiently and re-encrypted under the vault immediately

## Terminal escape sequences

Implemented in `crates/transitus-term` (`SecurityGate`)

- OSC 52 write is gated; OSC 52 read is always disabled. The recommended default is deny or prompt. The app ships a deliberate human decision for `Allow` as the default, see `Osc52Policy` in `crates/transitus-core/src/settings/user_settings.rs`, and the setting is lockable by admin policy
- Title report and echo-back are disabled or bounded (CVE-2024-38396, iTerm2 title report with tmux)
- DECRQSS and query replies are bounded (CVE-2022-45872, iTerm2 RCE from output; CVE-2026-41253, iTerm2 SSH-integration RCE)
- OSC 8 hyperlink spoofing is a design risk with no verified CVE: show the real URL on hover and confirm before opening
- A 2023 survey found 10 CVEs from escape-sequence handling, so the parser is fuzzed in CI (survey: [dgl.cx](https://dgl.cx/2023/09/ansi-terminal-security))

## SSH, RDP and VNC defaults

- SSH host keys: trust on first use with a fingerprint prompt, a known_hosts compatible store, and `@cert-authority` host CAs
- Legacy algorithms are an opt-in per profile with a persistent warning indicator; never downgrade silently
- Strict KEX (Terrapin countermeasure): warn when the peer lacks it
- Agent forwarding is off by default with a warning; prefer jump hosts. X11 is untrusted by default and trusted is an explicit opt-in
- RDP enforces NLA by default with a warned opt-out, and validates the server certificate (OS store or pin) with no silent self-signed accept
- RDP WebAuthn redirection is off by default and each session opts in. Every request passes the request guard (sizes, structure, known commands, the rpId against the signed client data), then the administrator's site list (`rdp_webauthn_allowed_sites`, refusals are logged without request content), then the Allow prompt (default on, Deny focused, no answer is Deny, forced by `rdp_webauthn_prompt`), and only then the authenticator. A gateway that disables all device redirection turns it off. See [RDP WebAuthn redirection](../admin/rdp-webauthn-redirection.md)
- RDP follows a Server Redirection PDU (an RD Connection Broker) up to 3 times in a row. The credentials reach a redirect target only after its certificate passed the same check as any server (OS store or pin, question naming the target); the certificate inside the PDU is never trusted. The routing token (a load-balancing cookie, not a credential) is sent in the clear before that check, like the routing cookie
- RD Gateway: the gateway certificate passes the operating system roots or the gateway's own pins (`<data>/rdp/gateway-certificates`, a separate `CertificateTrust`, so a gateway pin never vouches for a server and the reverse) before any account reaches the gateway; an untrusted one is a question naming the gateway and its inherited sign-in, and a session without a gateway trust refuses it without asking. `ironrdp-tls` writes the gateway leg's TLS secrets to `SSLKEYLOGFILE` when that variable is set (it cannot be turned off there), and Basic sign-in sends the password inside that verified TLS. A gateway combined with a jump host, a proxy or an app-wide proxy for the gateway's host is refused and never falls back to a direct connection. The gateway password stays in `Secret`s that are wiped on drop; `GwConnectTarget` (whose `Debug` prints the password) is built inside the connect only and its password zeroized after it. `ironrdp-mstsgu` brings sspi's HTTP client and with it `aws-lc-rs` as a second crypto provider; Transitus installs `ring` as the process default
- RDP clipboard text is shared in both directions by default: new, quick-connect and imported sessions, and saved sessions without an explicit clipboard value, get Both, while a saved value (Off included) is kept. Rationale: copy and paste is what users expect of an RDP client; local text is only offered when the user clicks into, returns to or pastes into the display, and is handed over when the server asks for it (delayed rendering). The admin policy `rdp_clipboard = false` still forces it Off at every connect and locks the field. Drive and smart card redirection stay off by default, and the VNC clipboard stays Off (deny by default, like OSC 52)
- A port knock sequence is a weak shared secret, not a vault secret. It is stored in clear text in the session or protocol profile file (`options.knock` and `knock`, see `crates/transitus-core/src/model/port_knock.rs`), can be observed on the network path, and the API returns it to any script with `sessions:read`. A native export carries it inside the passphrase-sealed envelope. It is never logged: the `Debug` output of the sequence and its steps hides the ports, the engine in `crates/transitus-proto/src/knock.rs` logs the host and the step count at debug level (a failed step logs its number and the I/O error kind), and a rejected sequence names the step and the limit, never a port. Limits bound what a stored sequence can do: 16 steps, 10,000 ms per pause, 60 s of pauses, one SYN or one 0x00 datagram per step. Only the first host the client dials is knocked: a destination behind a jump host or proxy is never knocked, a connection over an existing stream (`SshClient::connect_stream`) never knocks, and a quick connect inherits no sequence
- VNC classic auth is DES with 8-character passwords and no transport encryption: prefer VeNCrypt with TLS, recommend an SSH tunnel, and warn on DES-only servers
- VNC Strongest available guards against a rewritten security offer (`SecurityNegotiator::guard_unverified_servers`): once a TLS certificate or RA2 key of the host and port is pinned, only VeNCrypt (not Plain) and RA2 are negotiated and anything else fails before a password is sent; without a pin the user is asked before a password goes over a type that does not check the server (VNC password, Tight, ARD, MS-Logon II), with an answer that can cover the tab. A security type the session chooses is not guarded. A server whose certificate the OS store trusts has no pin, so a downgrade there gets the question rather than the refusal

## Protocol profiles and inherited credentials

Implemented in `crates/transitus-app/src/credential_origin.rs` and the connect paths. A credential or user name that a session sets itself is the user's choice for that server and is used as before. One that comes from a protocol profile was chosen for many servers, so it must not reach a server that has not proved its identity

- Server identity is verified before an inherited credential is used. SSH, SFTP, SCP and every jump hop check the host key during key exchange, before any authentication request, and a hop's credential waits for its own key. RDP and FTPS check the certificate in the TLS handshake. VNC counts only when every security type it may negotiate authenticates the server (VeNCrypt without plaintext, RA2)
- A transport without server authentication never gets an inherited credential: plain FTP and VNC that may negotiate None, VNC password, Tight or ARD withhold it, and the connect behaves as if the session had none. The opt-in `allow_cleartext_credential` on the session or its profile lifts that, and never relaxes the rule where the server can be checked. Telnet and serial read no credential at all
- A quick connect has no session to opt in, so it takes no credential and no jump host from the default profile. Only an FTP or VNC default profile with the opt-in on can give it a credential
- The trust questions name the login (`InheritedLogin::sign_in_note`): SSH names the destination's login in the host key question, FTPS, RDP and VNC in their identity questions, and the RD Gateway question the credential that signs in to the gateway (the session's inherited one, or a gateway vault entry a profile chose). A hop whose own login is inherited is not named yet. A withheld or unencrypted use shows a notice at each connect
- An RDP connect with an inherited credential sends an empty routing cookie (`RoutingCookie::Empty`), so the user name is not in the clear before the certificate is checked
- There are no credential locks: no policy key exists for them. The locks that exist (forwarding, redirection, proxy) judge the resolved values, see [admin policy](../admin/policy-reference.md#locks-and-protocol-profiles). The automation API lets a script clear `allow_cleartext_credential` but not turn it on (`CleartextGuard`)
- A change of a profile reaches open tabs only for colors, highlight, cursor blink, scrollback lines, input options, the action bar and titles, so a live change can never swap a credential, port or hop under a running connection
- Imported files stay untrusted: an older native bundle keeps every value explicit, so an import never makes a session pick up whatever the importing computer's default profile sets

## Admin policy and enterprise

- Policy comes from Windows `HKLM\Software\Policies\Transitus` and Linux `/etc/transitus/policy.d/*.toml` (a root-owned directory). Policy overrides user config and locks the UI; any field present in policy is authoritative. On Unix the directory and each file must be root-owned and not group- or world-writable, otherwise they are ignored and reported
- Proxy resolution: the system proxy is the default, a user setting overrides it, and an admin policy overrides both. Proxy credentials live in the vault
- Logging: typed secret fields never serialize and redaction is by construction
- FIPS is future work: crypto sits behind a trait so a validated backend can be swapped in without a vault format change

## Updates

- The release manifest is signed with minisign (Ed25519). The public keys are embedded and the signature is verified before anything is applied, in addition to HTTPS
- Rollback protection: the signed manifest carries the version and a lower or equal version is refused
- Sigstore keyless signing does not trust a self-managed GitLab, so a protected CI key signs instead
- Unsigned Windows binaries trigger SmartScreen warnings; reputation is per hash and resets per version (documented for enterprise deployers in `docs/admin/smartscreen-and-signing.md`)
- AppImage: AppImageUpdate signature verification has historically been partial, so Transitus layers its own minisign verification

## Supply chain and CI

- `cargo-deny` runs on merge request pipelines as `deny:policy` (bans, licenses, sources) and `deny:advisories`, and `deny:advisories` also runs daily on a schedule
- The toolchain is pinned (`rust-toolchain.toml`), `Cargo.lock` is committed, and images and components are pinned by digest
- The `CI_JOB_TOKEN` allowlist is scoped, variables are protected and masked, and the minisign key exists only in the protected release job
- Rust SAST is the `sast:semgrep-rust` job (pinned Semgrep image and rules, see [ci-security.md](ci-security.md)); confirm the ruleset coverage when it changes
- Secret Detection runs on merge requests (free tier)
- `cargo-fuzz` targets cover the VT parser, protocol framing and the import parsers
- Audit of the current pipeline: [ci-security.md](ci-security.md)

## Incidents in other apps that the design avoids

| Incident | Rule in Transitus |
| --- | --- |
| mRemoteNG CVE-2023-30367: static default key, weak KDF, AES-CBC, decrypted config in memory | No default keys, Argon2id, per-entry decrypt, zeroize |
| mRemoteNG #1346: encrypted file saved decrypted after an upgrade | Encryption state is an invariant that fails loudly on downgrade |
| mRemoteNG #1395, #2278, #961: connection file truncated or overwritten on a crash or bad save | `storage/atomic_write.rs` writes a same-directory temp file, syncs it and renames it over the target; `storage/backup.rs` keeps rotating pre-write backups the store falls back to when the primary file is corrupt |
| mRemoteNG #2278: import produced a malformed store that crashed the next launch | Imports are validated and fail closed |
| Windows auto-update failing on file locks and leaving a broken install | Swap on restart, verify before apply, keep a rollback |
| Tabby: closed tabs never freed their renderer | Teardown regression tests for every session type |
