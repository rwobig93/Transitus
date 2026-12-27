# Admin policy reference

Audience: administrators

Admin policy is a read-only settings source that always wins over what a user chose. A setting an administrator manages shows as locked in the Settings window, and scripts that use the local API cannot change the session fields it locks (the jump host or proxy, RDP clipboard, drive and smart card redirection, RDP smart card sign-in without NLA, RDP without NLA, SSH port forwarding, SSH forwards beyond loopback, SSH agent forwarding and SSH X11 forwarding). The source of truth for every name on this page is `crates/transitus-core/src/settings/policy/` (value names, accepted values) and `merge.rs` (which fields lock)

## Where policy lives

| Platform | Location | Format |
| --- | --- | --- |
| Windows | `HKEY_LOCAL_MACHINE\Software\Policies\Transitus` | One registry value per setting, names below |
| Linux | `/etc/transitus/policy.d/*.toml` | One TOML key per setting, names below |

Policy applies to every install type, portable ones included. Transitus only reads policy and never writes it

## How policy is applied

- Precedence is policy, then the user's setting, then the built-in default. A setting present in policy is locked, whatever the user's settings file says
- Policy is read when Transitus starts and again each time a user saves a setting in the Settings window. Saving applies the changed policy to the sessions that start afterwards, new tabs and reconnects, with no restart; a tab that is already connected keeps what it connected with. The log level is the exception: it is only read at start-up
- Absent means unmanaged: the user stays free to choose. Several settings are allow switches (`RdpClipboard`, `ForbidChangedIdentityUpdate` and similar): only the restricting value changes behaviour, the other value leaves the choice to the user
- An invalid value is never guessed at. It is rejected, the setting stays unmanaged, and the problem is listed under "Administrator policy problems" in the Settings window and written to the log. Enum names are case-sensitive exact names, DWORDs and ports are range-checked and never truncated
- Windows: only `HKLM` is read, never `HKCU`. A value of the wrong registry type (a DWORD where a string is expected, or the reverse) is rejected and listed as a problem like any other invalid value, so create string values as `REG_SZ` and flags as `REG_DWORD`
- Linux: every `*.toml` file directly inside the directory is read in file name order, and a later file overrides an earlier one per top-level key (a table such as `[proxy]` is replaced as a whole, not merged). A key that is not in the table below (a typo) is reported as a problem; so is `rdp_h264_library`, which earlier builds read and which is now ignored ([RDP H.264](rdp-h264.md)). A file that cannot be read or is not valid TOML is skipped as a whole, written to the log and listed under "Administrator policy problems" in the Settings window, while the other files still apply
- Linux permissions: the directory and its files must be readable by all users (for example `0755` and `0644`). A directory or file a user cannot read does not apply to that user and is listed under "Administrator policy problems"
- Linux trust checks: Transitus ignores the whole directory unless it is a directory owned by root (uid 0) that is not writable by group or others (mode `0755` or stricter, no `g+w` or `o+w`). Inside a trusted directory it skips each `*.toml` file that is not a regular file (a symlink counts as not regular), is not owned by root, or is writable by group or others, and still applies the other files. Every ignored directory or file is written to the log and listed under "Administrator policy problems" in the Settings window with the reason, so a rejected file never silently counts as "no policy" (see [Linux files](#linux-files))

## Settings

40 settings, 48 registry values plus the `ProtocolProfiles` and `SshKnownHostsFiles` subkeys. Booleans are `REG_DWORD` on Windows and TOML `true` or `false` on Linux

| Setting | Registry value | TOML key | Allowed values | Unmanaged default |
| --- | --- | --- | --- | --- |
| Theme | `Theme` (string) | `theme` | `Dark`, `Light`, `System`, `HighContrastDark`, `HighContrastLight`, `SystemHighContrast` | `Dark` |
| Window mode | `WindowMode` (string) | `window_mode` | `Central`, `SessionList` | `Central` |
| Session transcript logging default | `SessionLoggingDefault` (DWORD) | `session_logging_default` | `0` or any other number, `false` or `true` | off |
| OSC 52 clipboard write | `Osc52Policy` (string) | `osc52_policy` | `Deny`, `Prompt`, `Allow` | `Allow` |
| Local automation API | `LocalApiEnabled` (DWORD) | `local_api_enabled` | `0` or `1`, `false` or `true` | on |
| Default proxy | `ProxyMode` (string), plus `ProxyKind`, `ProxyHost`, `ProxyPort`, `ProxySocksVersion`, `ProxyUser` | `proxy` | `System`, or `Custom` with kind, host, port and optionally SOCKS version and user name | `System` |
| Log level | `LogLevel` (string) | `log_level` | `Error`, `Warn`, `Info`, `Debug`, `Trace` | `Info` (applied at start-up, and again at once whenever a setting is saved in Settings) |
| Graphics backend | `GraphicsBackend` (string) | `graphics_backend` | `Auto`, `Direct3D12`, `Vulkan`, `OpenGl`, `Software` | `Auto` (applied at start-up, restart to change) |
| PKCS#11 module | `Pkcs11ModulePath` (string) | `pkcs11_module_path` | an absolute path to the module file | auto-discovery |
| RDP clipboard | `RdpClipboard` (DWORD) | `rdp_clipboard` | `0` or `1`, `false` or `true` | allowed |
| RDP drive redirection | `RdpDriveRedirection` (DWORD) | `rdp_drive_redirection` | `0` or `1`, `false` or `true` | allowed |
| RDP smart card redirection | `RdpSmartCardRedirection` (DWORD) | `rdp_smartcard_redirection` | `0` or `1`, `false` or `true` | allowed |
| RDP smart card sign-in without NLA | `RdpSmartCardNlaFallback` (DWORD) | `rdp_smartcard_nla_fallback` | `0` or `1`, `false` or `true` | allowed |
| RDP WebAuthn redirection | `RdpWebAuthnRedirection` (DWORD) | `rdp_webauthn_redirection` | `0` or `1`, `false` or `true` | allowed |
| RDP WebAuthn request prompt | `RdpWebAuthnPrompt` (DWORD) | `rdp_webauthn_prompt` | `1` or `true` forces the prompt, `0` or `false` leaves it to each session | each session decides |
| RDP WebAuthn allowed sites | `RdpWebAuthnAllowedSites` (string) | `rdp_webauthn_allowed_sites` | host names, comma-separated string on Windows, array of strings in TOML | every site allowed |
| RDP audio output | `RdpAudioOutput` (DWORD) | `rdp_audio_output` | `0` or `1`, `false` or `true` | allowed (each session starts with it off) |
| RDP graphics pipeline with H.264 | `RdpH264` (DWORD) | `rdp_h264` | `0` or `1`, `false` or `true` | allowed (each session starts with it off; see [RDP H.264](rdp-h264.md)) |
| RDP sessions require an RD Gateway | `RdpGatewayRequired` (DWORD) | `rdp_gateway_required` | `1` or `true` refuses a session without a gateway and sends every connection through it, `0` or `false` leaves it to each session | each session decides |
| Lock the RD Gateway host | `RdpGatewayHostLocked` (DWORD) | `rdp_gateway_host_locked` | `1` or `true` keeps the gateway host and port of a session as stored, `0` or `false` leaves them to each session | each session decides |
| RDP sessions without NLA (TLS only) | `RdpAllowTlsOnly` (DWORD) | `rdp_allow_tls_only` | `0` or `1`, `false` or `true` | allowed |
| SSH port forwarding | `SshPortForwarding` (DWORD) | `ssh_port_forwarding` | `0` or `1`, `false` or `true` | allowed |
| SSH forwards beyond loopback | `SshNonLoopbackBinds` (DWORD) | `ssh_non_loopback_binds` | `0` or `1`, `false` or `true` | allowed, with the forward's own opt-in |
| SSH agent forwarding | `SshAgentForwarding` (DWORD) | `ssh_agent_forwarding` | `0` or `1`, `false` or `true` | allowed |
| SSH X11 forwarding | `SshX11Forwarding` (DWORD) | `ssh_x11_forwarding` | `0` or `1`, `false` or `true` | allowed |
| Local shell sessions | `LocalShellSessions` (DWORD) | `local_shell_sessions` | `0` or `1`, `false` or `true` | allowed |
| SSH port knocking | `SshPortKnocking` (DWORD) | `ssh_port_knocking` | `0` or `1`, `false` or `true` | allowed |
| Changed server identities | `ForbidChangedIdentityUpdate` (DWORD) | `forbid_changed_identity_update` | `0` or `1`, `false` or `true` | users may update |
| Update checks | `UpdatesEnabled` (DWORD) | `updates_enabled` | `0` or `1`, `false` or `true` | on |
| Update check interval | `UpdateCheckIntervalHours` (DWORD) | `update_check_interval_hours` | `1` to `720` | `24` |
| Update mode | `UpdateMode` (string), plus five `UpdateInstallWindow*` DWORDs | `update_mode` | `Notify`, or `Auto` with an install window | `Notify` |
| Terminal escape sequence strict mode | `EscapeStrictMode` (DWORD) | `escape_strict_mode` | `0` or `1`, `false` or `true` | off |
| Maximum terminal scrollback lines | `TerminalScrollbackMaxLines` (DWORD) | `terminal_scrollback_max_lines` | `0` to `100000` | no cap, sessions keep up to `100000` |
| Connect confirmation threshold | `ConnectConfirmAbove` (DWORD) | `connect_confirm_above` | `0` to `1000` | users choose, default `5` |
| Ask before closing live sessions | `ConfirmCloseLiveSessions` (DWORD) | `confirm_close_live_sessions` | `0` or `1`, `false` or `true` | users choose, on |
| Close session tabs on disconnect | `CloseTabOnDisconnect` (DWORD) | `close_tab_on_disconnect` | `0` or `1`, `false` or `true` | users choose, off |
| Collapse session list on open | `CollapseSessionListOnOpen` (DWORD) | `collapse_session_list_on_open` | `0` or `1`, `false` or `true` | users choose, on |
| Collapse editor sections | `EditorCollapseSections` (DWORD) | `editor_collapse_sections` | `0` or `1`, `false` or `true` | users choose, on |
| Expand sections that match a search | `EditorExpandOnSearch` (DWORD) | `editor_expand_on_search` | `0` or `1`, `false` or `true` | users choose, on |
| Clear session scrollback on reconnect | `ClearScrollbackOnReconnect` (DWORD) | `clear_scrollback_on_reconnect` | `0` or `1`, `false` or `true` | users choose, off |
| SSH unknown host keys | `SshHostKeyTofu` (DWORD) | `ssh_host_key_tofu` | `0` or `1`, `false` or `true` | users choose, prompt |
| SSH strict key exchange required | `SshStrictKexRequired` (DWORD) | `ssh_strict_kex_required` | `0` or `1`, `false` or `true` | users choose, warn only |
| SSH legacy host key algorithms | `SshAllowLegacyHostKeyAlgorithms` (DWORD) | `ssh_allow_legacy_host_key_algorithms` | `0` or `1`, `false` or `true` | users choose, refused |
| SSH known hosts files | subkey `SshKnownHostsFiles`, one string value per file | `ssh_known_hosts_files` | absolute paths, array of strings in TOML | only the user's and the system-wide OpenSSH files are read |
| SSH hosts covered by a host CA | `SshCaHostsRequireCertificate` (DWORD) | `ssh_ca_hosts_require_certificate` | `0` or `1`, `false` or `true` | users are asked with a danger prompt |
| SSH legacy algorithm profiles | `SshForbidLegacyAlgorithms` (DWORD) | `ssh_forbid_legacy_algorithms` | `0` or `1`, `false` or `true` | legacy profiles allowed |
| SSH allowed algorithm profiles | `SshAllowedProfiles` (string) | `ssh_allowed_profiles` | profile ids, comma-separated string on Windows, array of strings in TOML | every profile allowed |
| Unattended vault unlock | `ForbidUnattendedVaultUnlock` (DWORD) | `forbid_unattended_vault_unlock` | `0` or `1`, `false` or `true` | users may turn it on |
| Vault idle lock maximum | `VaultIdleLockMaxMinutes` (DWORD) | `vault_idle_lock_max_minutes` | `1` to `10080` minutes | users choose, including never; 1 day by default |
| Vault lock on screen lock | `LockVaultOnScreenLock` (DWORD) | `lock_vault_on_screen_lock` | `0` or `1`, `false` or `true` | users choose, off |
| Script secrets | `ForbidScriptSecrets` (DWORD) | `forbid_script_secrets` | `0` or `1`, `false` or `true` | scripts may use the script secrets that allow them |
| Script triggers | `ForbidScriptTriggers` (DWORD) | `forbid_script_triggers` | `0` or `1`, `false` or `true` | users may set triggers |
| KeePass credential sources | `ForbidKeePassSources` (DWORD) | `forbid_keepass_sources` | `0` or `1`, `false` or `true` | users may add KeePass sources |
| Bitwarden CLI credential source | `ForbidBitwardenCliSource` (DWORD) | `forbid_bitwarden_cli_source` | `0` or `1`, `false` or `true` | users may add Bitwarden CLI sources |
| Bitwarden CLI executable | `BitwardenCliPath` (string) | `bitwarden_cli_path` | an absolute path to the `bw` executable | each source names its executable or `bw` is found on the `PATH` |
| Unattended external sources | `ForbidUnattendedExternalSources` (DWORD) | `forbid_unattended_external_sources` | `0` or `1`, `false` or `true` | a source with a vault entry as its unlock password may be unlocked without asking |
| Provided protocol profiles | subkey `ProtocolProfiles`, one string value per profile | `protocol_profiles` | `[[protocol_profiles]]` tables in TOML, one TOML inline table per registry value, see [protocol-profiles-policy.md](protocol-profiles-policy.md) | none |

Every switch except `SessionLoggingDefault` is a security switch: a DWORD other than 0 or 1 is rejected, the setting stays unmanaged and the problem is listed. This includes the four older `Rdp*` values, which earlier builds read any non-zero DWORD as allowed: an `Rdp*` value of `2` or more is now reported and no longer locks anything. Only `SessionLoggingDefault` reads any non-zero DWORD as on, because it is a default and not a restriction. In TOML every boolean must be a real boolean, so `1` or `"no"` is rejected

### What each setting does

| Setting | Effect | Applied in this build |
| --- | --- | --- |
| Theme, window mode | Lock the choice in the Settings window and set the value everywhere. `SystemHighContrast` switches to a high-contrast theme while the operating system's high-contrast setting is on, and behaves like `System` otherwise. A locked theme also overrides a custom theme the user picked. An unknown theme name is rejected and listed under **Administrator policy problems** | Yes |
| Session transcript logging default | `0` forbids transcript logging for every session and locks it off. `1` is a baseline, not a lock: sessions of SSH, Telnet and Serial log unless their protocol profile or the session itself turns logging off. See [Locks and protocol profiles](#locks-and-protocol-profiles) | Yes |
| OSC 52 clipboard write | `Deny` blocks a program in a terminal from writing the clipboard, `Prompt` asks every time, `Allow` writes a single line of visible text silently and still asks for text with a line break, invisible or direction-control characters (such as U+202E or a zero-width space), other control characters, or binary data. With every setting, a write from a terminal that does not have keyboard focus, such as a background tab, is dropped. Reading the clipboard from a terminal is always denied and is not a setting | Yes |
| Local automation API | `0` stops the API server from starting and locks the toggle off, `1` locks it on. See [local-api-policy.md](local-api-policy.md) | Yes |
| Default proxy | The app-wide proxy for new connections and update checks, see [Proxy](deployment.md#proxy-configuration). Locking it also locks the per-session jump host field, and a session's own jump host is ignored when it connects while the policy locks the proxy (only the policy proxy applies, even for a session file edited outside the app) | Yes |
| Log level | Sets the diagnostic log verbosity. There is no off value | Yes. A running Transitus picks up a changed policy when a setting is saved in Settings and applies the level at once, without a restart; the **Application log level** row under **Logging** in Settings is locked while the policy sets the level |
| Graphics backend | Locks the backend the renderer draws with and the Graphics backend row in Settings. A named backend is the only one tried and `Software` uses only the software adapter, which is slow. The `WGPU_BACKEND` environment variable still overrides it | Yes, applied at start-up (restart to change) |
| PKCS#11 module | Locks the smart card module used for SSH smart card authentication to this path. A relative path is rejected and listed, a network path is allowed (users cannot set one themselves). On Windows a present but empty value locks auto-discovery | Yes, applies to the next connection |
| RDP clipboard, drive redirection, smart card redirection | `0` turns that RDP channel off in every session and locks the per-session option off | Yes |
| RDP smart card sign-in without NLA | `0` forbids it. See [rdp-smartcard-sign-in.md](rdp-smartcard-sign-in.md) | Yes |
| RDP WebAuthn redirection | `0` turns it off in every session and locks the per-session option off. See [rdp-webauthn-redirection.md](rdp-webauthn-redirection.md) | Yes |
| RDP WebAuthn request prompt | `1` asks the user before every request and locks the per-session option on | Yes |
| RDP sessions without NLA (TLS only) | `0` forbids them: the session editor locks the choice to NLA, scripts cannot save a TLS-only session and a stored TLS-only session is refused at connect time. See [rdp-nla-policy.md](rdp-nla-policy.md) | Yes |
| SSH port forwarding, forwards beyond loopback, agent forwarding, X11 forwarding | `0` forbids that forwarding: a session connects without it and says so, the session editor locks it, scripts cannot turn it on. `1` leaves the choice to each session. See [ssh-forwarding-policy.md](ssh-forwarding-policy.md) | Yes |
| Local shell sessions | `0` forbids local shells: no example session, bare `localhost` keeps its network meaning, a saved local shell refuses to open and scripts and the automation API refuse them. SSH to `localhost` is not affected. See [local-shell-policy.md](local-shell-policy.md) | Yes |
| SSH port knocking | `0` forbids port knocking: no knock is sent by SSH, SFTP or SCP, the knock fields are locked and scripts cannot add or change a knock. Stored sequences stay on disk, unused. See [ssh-port-knocking-policy.md](ssh-port-knocking-policy.md) | Yes |
| Changed server identities | `1` removes "accept the changed identity" from VNC, RDP and SSH host key prompts and refuses it in the protocol layers. See [changed-identity-policy.md](changed-identity-policy.md) | Yes |
| Update checks | `0` makes no request to the update server at all (manual checks included) and refuses installs. `1` keeps background checks on and locks that. See [update-check-policy.md](update-check-policy.md) | Yes |
| Update check interval | Hours between background checks, rejected (never clamped) outside 1 to 720 | Yes |
| Update mode | `Notify` announces updates. `Auto` also installs them inside a daily window on chosen days of the week, see below | Yes |
| Terminal escape sequence strict mode | `1` denies every reply a program in a terminal can ask Transitus for (window title reports, DECRQSS and color queries) and every OSC 52 clipboard action, in every terminal, whatever the user chose. Hyperlinks still ask before opening. `0` locks strict mode off. The Settings window then shows a locked "Strict terminal escapes" row | Yes |
| Maximum terminal scrollback lines | The most history lines any terminal tab keeps, rejected (never clamped) outside 0 to 100000; `0` keeps no history. A session or protocol profile that asks for more is held to the cap, the editors show the cap and refuse a larger value, and stored values stay on disk. See [terminal-scrollback-policy.md](terminal-scrollback-policy.md) | Yes, new tabs and reconnects, and open tabs when settings are saved |
| Connect confirmation threshold | The number of sessions a multi-connect may open before it asks first, rejected (never clamped) outside 0 to 1000; `0` never asks. The Settings window shows a locked "Ask before connecting to more than" row. Scripts and the local API are never asked | Yes, at once when settings are saved or the policy reloads |
| Ask before closing live sessions | `1` asks before one action disconnects two or more sessions, `0` turns the question off. Either value locks the row in Settings | Yes, at once when settings are saved or the policy reloads |
| Close session tabs on disconnect | `1` closes a session tab of any protocol once its session was connected and then ended, lost its connection or was disconnected by the user. A tab whose connect failed stays open with its reason and Retry, and a tab a running script holds stays open. `0` locks the setting off. The Settings window then shows a locked "Close tab on disconnect" row | Yes, at once when settings are saved or the policy reloads |
| Collapse session list on open | `1` slides an unpinned session list away when a session opens from it and locks that on. `0` keeps the list open and locks that. A pinned list always stays. The Settings window then shows a locked "Collapse session list on open" row | Yes, at once when settings are saved or the policy reloads |
| Collapse editor sections | `1` starts editor sections other than General collapsed and locks that on. `0` opens every section expanded and locks that. The Settings window then shows a locked "Collapse editor sections" row | Yes, at once when settings are saved or the policy reloads |
| Expand sections that match a search | `1` expands the editor sections that hold a match while searching and locks that on. `0` leaves them as they are and locks that. The Settings window then shows a locked "Expand sections that match a search" row | Yes, at once when settings are saved or the policy reloads |
| Clear session scrollback on reconnect | `1` erases a terminal tab's scrollback history on every reconnect of that tab (Retry, Reconnect, host-wide retry and automatic reconnects) and locks that on; the visible screen stays and a first connect never clears. `0` keeps the history and locks that. The Settings window then shows a locked "Clear session scrollback on reconnect" row | Yes, at once when settings are saved or the policy reloads |
| SSH unknown host keys | `0` refuses a host key that is not in a known hosts file, without a prompt (OpenSSH `StrictHostKeyChecking=yes`). `1` keeps the trust-on-first-use prompt and locks it on. A changed key is refused either way | Yes, applies to the next connection |
| SSH strict key exchange required | `1` refuses SSH servers that do not support strict key exchange. `0` locks the warning-only behaviour | Yes, applies to the next connection |
| SSH legacy host key algorithms | `0` refuses DSA and short RSA host keys and SHA-1 `ssh-rsa` host key signatures. `1` accepts them and locks that | Yes, applies to the next connection |
| SSH known hosts files | More known_hosts files every host key check reads, see [Known hosts files](#known-hosts-files). Policy files add to the list | Yes, applies to the next connection |
| SSH hosts covered by a host CA | A host that an `@cert-authority` line covers but that offers a plain key or a certificate from another authority, as when someone strips its certificate, is never asked about with the ordinary prompt. Unmanaged or `0`: a danger prompt names the authority, and accepting needs a tick that the key was checked. `1` refuses such a host unless its key is already trusted | Yes, applies to the next connection |
| SSH legacy algorithm profiles | `1` refuses to connect with any [algorithm profile](../user/profiles.md#ssh-algorithm-profiles) that has **Allow legacy algorithms** on, the built-in **Legacy network gear** profile and a session's own custom algorithm set included. The session fails with a message that the administrator forbids it and never falls back to another profile. `0` allows them and locks that | Yes, applies to the next connection |
| SSH allowed algorithm profiles | Only the listed profiles may be used, see [Allowed SSH profiles](#allowed-ssh-profiles) | Yes, applies to the next connection |
| Unattended vault unlock | `1` refuses `transitus-cli vault unattended enable` (exit code 6) and stops headless runs and `transitus-cli export --with-credentials` from using a key that was turned on before (exit code 8, nothing read from the keyring); an administrator's `0` leaves it to the user. `vault unattended disable` keeps working, so a user can remove the key. There is no Settings window row; the credential manager's unattended unlock row says that the administrator does not allow it | Yes, at the next `transitus-cli` run; the credential manager row updates when Settings are saved |
| Vault idle lock maximum | The longest time without keyboard, mouse or touch input before the vault locks, rejected (never clamped) outside 1 to 10080 minutes (7 days). A user's longer time, or **Never**, is held to it and a shorter one stays. The Settings window shows a locked **Lock vault when idle** row with the time in effect, and an import does not change the setting. Time the machine is suspended counts, and the vault then locks at the first check after the machine resumes; set **Vault lock on screen lock** as well to lock it before the machine sleeps | Yes, at once when settings are saved |
| Vault lock on screen lock | `1` locks the vault when the operating system reports a screen lock or a suspend, and when Transitus notices a resume, whatever the user chose. `0` locks the setting off. The Settings window then shows a locked **Lock vault on screen lock or sleep** row, and an import does not change the setting | Yes, at once when settings are saved |
| Script secrets | `1` makes every `secrets.get` and `secrets.set` of a script fail with `permission_denied` ("your administrator does not allow scripts to use script secrets"), in the window, for runs `transitus-cli` forwards to it and for headless `transitus-cli` runs. The script secrets stay in the vault. Credentials (passwords and keys) are not affected, and scripts never read those over the API anyway. See [script secrets](../user/scripting.md#script-secrets) | Yes, in the window when Settings are saved, at the next `transitus-cli` run |
| Script triggers | `1` means no script runs on app start, unlock, schedule or interval; manual runs, button bars and the command line are unaffected. Runs waiting to start are dropped, runs already started finish, and a script's Properties window shows its triggers read-only | Yes, in the window when Settings are saved |
| KeePass credential sources | `1` stops Transitus from opening KeePass sources; credentials that link to one fail and show that the administrator blocks them | Yes, applies to the next connection |
| Bitwarden CLI credential source | `1` stops Transitus from running the Bitwarden CLI; credentials that link to a Bitwarden source fail and show that the administrator blocks them | Yes, applies to the next connection |
| Bitwarden CLI executable | Every Bitwarden source runs this program; a relative path is rejected and listed | Yes, applies to the next connection |
| Unattended external sources | `1` keeps headless runs and scripts from unlocking a source with its vault entry; a locked source stays unavailable there | Yes, applies to the next run |
| Provided protocol profiles | Read-only protocol profiles every user can pick, make a protocol default and duplicate, but not change or delete. Unlike the other TOML keys, the profiles of several policy files add up (in file name order, a repeated id or name keeps the first). Each refused profile is reported on its own. See [protocol-profiles-policy.md](protocol-profiles-policy.md) | Yes, read at start-up |

### Locks and protocol profiles

Sessions take settings they do not set themselves from [protocol profiles](../user/profiles.md#protocol-profiles). The locks on this page judge the value a session ends up with, not only what is stored in the session file, and they judge what a profile saves. No registry value or TOML key was added for this, and the Group Policy templates are unchanged

- At connect, a lock restricts the resolved value, as it does a value stored in the session. SSH forwarding, agent forwarding and X11 that a profile turns on and policy forbids are left off and the session connects without them, RDP clipboard, drive and smart card redirection stay off, and a resolved TLS-only RDP setting that policy forbids is refused
- When a user or a script saves a session, a profile or a protocol default, the change is checked on the resolved values. A value inherited from a profile that policy forbids is refused, a profile that turns on a forbidden feature cannot be saved or made the default, and resetting a setting to inherited is refused when what it would inherit turns on a locked feature. A script gets `permission_denied` naming the lock
- The proxy lock also covers a jump host or proxy that a profile provides, not only the session's own: it is ignored at connect and only the app-wide policy proxy applies, and the connect through of a profile cannot be edited while the proxy is locked
- A lock that forces `SessionLoggingDefault` to `0` wins over a profile or session that turns logging on. A value of `1` is only the starting point: a profile or a session may still choose off
- A policy change applies to connections that start afterwards: new tabs and reconnects. An open tab keeps what it connected with and is never disconnected. When a change makes a setting stricter and a connected tab still has what it forbids (an SSH port forward, agent or X11 forwarding, legacy algorithms, an algorithm profile that is no longer allowed, an RDP clipboard, shared folder, redirected smart card or a TLS-only session), the tab shows a warning in its status bar that the policy now forbids it and to reconnect; the reconnect resolves the policy again and removes the warning
- There are no locks on credentials. A credential a profile gives is used only after the server has proved its identity, or when the user opted in to sending it unencrypted, see [security model](../dev/security-model.md#protocol-profiles-and-inherited-credentials)

### Allowed SSH profiles

`SshAllowedProfiles` (Windows) and `ssh_allowed_profiles` (Linux) list the algorithm profiles sessions may use. A session whose profile is not listed fails to connect with a message naming the profile, and nothing falls back to another one. The list is checked against the profile a session ends up with: its own choice, else the one its protocol profile sets (the default profile of the protocol when the session names none), else **Modern**, so a list that omits **Modern** also refuses every session that picks no profile. A session with its own custom algorithm set counts as the profile **Session override**, which is refused unless its id is listed

| Profile | Id |
| --- | --- |
| Modern (built in) | `7f2da8c1-5b3e-4c6a-9d10-000000000001` |
| Legacy network gear (built in) | `7f2da8c1-5b3e-4c6a-9d10-000000000002` |
| Session override (a session's custom algorithm set) | `7f2da8c1-5b3e-4c6a-9d10-000000000003` |
| A saved profile | the file name (without `.toml`) under `profiles/ssh-config` in the data folder |

- Windows: one `REG_SZ` with the ids separated by commas, for example `7f2da8c1-5b3e-4c6a-9d10-000000000001,7f2da8c1-5b3e-4c6a-9d10-000000000002`
- Linux: `ssh_allowed_profiles = ["7f2da8c1-5b3e-4c6a-9d10-000000000001"]`
- One invalid id rejects the whole list: it is reported under **Administrator policy problems** and the setting stays unmanaged, so the list is never applied in part. Repeated ids count once
- An empty list (a blank string, or `[]`) is valid and allows no profile, so every SSH connection is refused, jump hosts included. Use it only on purpose
- It combines with `SshForbidLegacyAlgorithms`: a profile must be listed and not legacy when both are set

### Known hosts files

Every SSH host key check reads, besides the Transitus store, the user's `~/.ssh/known_hosts` and the system-wide OpenSSH file: `%ProgramData%\ssh\ssh_known_hosts` on Windows, `/etc/ssh/ssh_known_hosts` on Linux. `SshKnownHostsFiles` (Windows) and `ssh_known_hosts_files` (Linux) add more files, for example a list of host certificate authorities or revoked keys. Transitus never writes any of them

- An `@revoked` line in any file refuses that key, even for a host whose key a user accepted and stored before, and the changed-key override cannot bring it back
- An `@cert-authority` line in any file trusts the host certificates that CA signs for the matching hosts, with no prompt. A matching host without such a certificate gets a danger prompt, or is refused with `SshCaHostsRequireCertificate`
- A file that does not exist counts as empty. A file that cannot be read, or that is over the size limits, lets known keys connect with a warning but refuses unknown hosts instead of asking. A malformed line for a host refuses that host's unknown keys the same way
- Windows: one `REG_SZ` per file in the subkey, any value names, for example `1` = `C:\ProgramData\Contoso\ssh\known_hosts`. Linux: `ssh_known_hosts_files = ["/srv/ssh/known_hosts"]`
- A relative path is ignored and reported under **Administrator policy problems**, and the other files still apply

### Allowed WebAuthn sites

`RdpWebAuthnAllowedSites` (Windows) and `rdp_webauthn_allowed_sites` (Linux) limit which websites a Remote Desktop server may ask the user's security key or Windows Hello to sign in to. The server chooses the site of every request, so a compromised server could otherwise ask for any site. A request for another site is answered with access denied without a prompt and without reaching the key, and one line in the log records the refused site and the remote host. See [RDP WebAuthn redirection](rdp-webauthn-redirection.md) for the whole feature

| Entry | Matches |
| --- | --- |
| `login.example.com` | that host only |
| `*.example.com` | `a.example.com` and `a.b.example.com`, not `example.com` itself and not `evilexample.com` |

- Windows: one `REG_SZ` with the entries separated by commas, for example `login.example.com,*.corp.example`
- Linux: `rdp_webauthn_allowed_sites = ["login.example.com", "*.corp.example"]`
- Entries are not case sensitive and a trailing dot is ignored. List the bare domain as its own entry when it should match too
- A host name has at least two labels, and a wildcard is only valid at the start with at least two labels after it, so `*.com` is invalid. Write an international name in punycode. A scheme, port, path, address or space makes an entry invalid
- An invalid entry is ignored and reported under **Administrator policy problems**, and the other entries still apply. A list with no valid entry, a blank value and `[]` all allow no site. A list with more than 256 entries is refused as a whole
- Requests that name no site, such as listing the credentials of every site, are refused while a list is set

### Proxy values

| Windows value | TOML | Meaning |
| --- | --- | --- |
| `ProxyMode` = `System` | `proxy = "System"` | No policy proxy: sessions and update checks follow the system proxy, see [Proxy configuration](deployment.md#proxy-configuration) |
| `ProxyMode` = `Custom` | `[proxy.Custom]` | Use the proxy below |
| `ProxyKind` = `Http` or `Socks` (string, default `Http`) | `kind = "Http"` or `"Socks"` | Proxy protocol. Any other name rejects the whole proxy setting |
| `ProxyHost` (string) | `host = "proxy.example.com"` | Required and not empty for `Custom` |
| `ProxyPort` (DWORD) | `port = 3128` | Required for `Custom`, 1 to 65535 |
| `ProxySocksVersion` = `V5`, `V4` or `V4a` (string, default `V5`) | `socks_version = "v5"`, `"v4"` or `"v4a"` | SOCKS version of a `Socks` proxy, ignored for `Http`. Registry names are case-sensitive and any other name rejects the whole proxy setting |
| `ProxyUser` (string) | `username = "svc-proxy"` | Proxy user name, or the user id for SOCKS4 and SOCKS4a. At most 255 bytes, no control characters |

A policy proxy carries no password: SOCKS4 and SOCKS4a send the user id and need none, but an HTTP or SOCKS5 proxy that asks for a password cannot be authenticated through policy. A `v4` or `v4a` proxy with a `credential` in the TOML form is rejected

### Update mode values

| Windows value | TOML | Meaning |
| --- | --- | --- |
| `UpdateMode` = `Notify` or `Auto` | `[update_mode]` with `mode = "Notify"` or `"Auto"` | Notify announces, Auto installs when allowed |
| `UpdateInstallWindowStartHour`, `UpdateInstallWindowStartMinute` (DWORD) | `install_window.start_hour`, `start_minute` | Window start, local time, hour 0 to 23, minute 0 to 59 |
| `UpdateInstallWindowEndHour`, `UpdateInstallWindowEndMinute` (DWORD) | `install_window.end_hour`, `end_minute` | Window end, exclusive |
| `UpdateInstallWindowDays` (DWORD) | `install_window.days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]` | Days of the week the window applies to, default every day |

The five window values are only read for `Auto`, and a missing one counts as 0 (one of the wrong registry type rejects `Auto` instead), except the days, which count as every day. The window repeats on the chosen days and may cross midnight; a window that crosses midnight belongs to the day it starts on, so a Saturday 23:00 to 02:00 window also covers Sunday until 02:00 even when Sunday is not chosen. Weekdays and times are the machine's local time. A start equal to the end means the whole day (on the chosen days)

`UpdateInstallWindowDays` is a bitmask: Monday 1, Tuesday 2, Wednesday 4, Thursday 8, Friday 16, Saturday 32, Sunday 64, added together. 127 is every day, 31 is Monday to Friday, 96 is the weekend. `0`, a value above 127 and a day list that is empty or names an unknown day (the names are `mon` to `sun`) are rejected and reported under **Administrator policy problems**, and the whole update mode stays unmanaged. Even in `Auto` mode an install is held back while any session is open, and a per-machine MSI or a deb is never installed without a person ([update details](../user/updates.md))

## Examples

### Windows

```powershell
$key = "HKLM:\Software\Policies\Transitus"
New-Item -Path $key -Force | Out-Null
New-ItemProperty -Path $key -Name UpdatesEnabled -PropertyType DWord -Value 0 -Force | Out-Null
New-ItemProperty -Path $key -Name Osc52Policy -PropertyType String -Value "Deny" -Force | Out-Null
```

The same with `reg.exe`

```bat
reg add "HKLM\Software\Policies\Transitus" /v UpdatesEnabled /t REG_DWORD /d 0 /f
reg add "HKLM\Software\Policies\Transitus" /v Osc52Policy /t REG_SZ /d Deny /f
```

Group Policy Preferences (Computer Configuration, Preferences, Windows Settings, Registry) can write the same values, or use the [ADMX template](#group-policy-templates)

### Linux files

```toml
# /etc/transitus/policy.d/10-transitus.toml
updates_enabled = false
local_api_enabled = false
osc52_policy = "Deny"
forbid_changed_identity_update = true
rdp_clipboard = false
escape_strict_mode = true
confirm_close_live_sessions = true
close_tab_on_disconnect = true
collapse_session_list_on_open = true
editor_collapse_sections = true
editor_expand_on_search = true
clear_scrollback_on_reconnect = false

[proxy.Custom]
kind = "Http"
host = "proxy.example.com"
port = 3128

[update_mode]
mode = "Auto"

[update_mode.install_window]
start_hour = 1
start_minute = 30
end_hour = 3
end_minute = 0
```

Keep single values above the first table header, because TOML assigns every line after `[proxy.Custom]` to that table. Make the directory and files root-owned and not writable by group or others, or Transitus ignores them

```sh
sudo install -d -m 0755 -o root -g root /etc/transitus/policy.d
sudo install -m 0644 -o root -g root 10-transitus.toml /etc/transitus/policy.d/
```

On Linux a TOML policy cannot lock `pkcs11_module_path` to auto-discovery: an empty string is rejected as a path that is not absolute (the registry form for that is a present but empty `Pkcs11ModulePath`)

## Group Policy templates

[`templates/transitus.admx`](templates/transitus.admx) and [`templates/en-US/transitus.adml`](templates/en-US/transitus.adml) define every Windows setting above under Computer Configuration, Administrative Templates, Transitus. Copy them as for any custom template

| File | Destination |
| --- | --- |
| `transitus.admx` | `%SystemRoot%\PolicyDefinitions` or the domain Central Store `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions` |
| `en-US\transitus.adml` | the `en-US` folder inside that same `PolicyDefinitions` folder |

How the template maps to the registry values

- Enabled or Disabled on a switch writes the DWORD 1 or 0 (for example Disabled on "Local automation API" writes `LocalApiEnabled` = 0). Not configured removes the value
- A setting that picks a value (theme, proxy, update mode and so on) writes its value when Enabled. Disabled and Not configured both write nothing
- The template follows Microsoft's ADMX schema ([MS-GPREG ADMX Policy Definition Schema](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpreg/81a89003-5121-4216-b788-fde8daa71c78)) and the structure of the templates Windows ships. Every registry value name, the enum names and the numeric ranges were checked against `policy.rs`, and every string and presentation reference was checked to resolve. It has not been loaded into the Group Policy editor, so open it once in a test environment before rolling it out. A unit test in `policy.rs` fails when the template's value names, the ADML string references or the names on this page drift from `policy.rs`, so change them together

There is no ADMX for Linux, and no Intune or MDM policy mapping is shipped

## Controls that have no policy key

These are enforced inside the code but have no registry value or TOML key, so an administrator cannot set them

| Control | State |
| --- | --- |
| Legacy SSH algorithms | The SSH layer can forbid every legacy-flagged profile (`AlgorithmPolicy`), but the app always passes the default (nothing forbidden), and nothing reads policy for it. Legacy algorithms are opt-in per algorithm profile and show a warning |
| Turning diagnostic logging off | `LogLevel` is the only logging key and it has no off value. Session transcript logging has its own switch, `SessionLoggingDefault` |
| OSC 52 read, window title report, terminal replies | Always denied or validated, not configurable |
| Kerberos credential delegation | Off by default and chosen per session; delegated to the destination server only, never to jump hosts |
| Install scope of the MSI | Chosen with `msiexec` properties at install time, see [deployment.md](deployment.md) |
| RD Gateway | Handed out through a provided RDP protocol profile, see [rdp-gateway.md](rdp-gateway.md); no key requires or locks a gateway, and a policy custom proxy refuses gateway sessions |

The Windows registry is the only place a managed setting can come from on Windows and the policy directory on Linux. A setting not listed under [Settings](#settings) is not read from either
