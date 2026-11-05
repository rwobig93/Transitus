# Transitus documentation

Audience: users, administrators and developers looking for the right page

Each page states its audience in its first lines. Pages describe what the program does today, and mark what is not implemented yet

## Users

Start with the [Quickstart](user/quickstart.md) for your first connection, then the page for what you want to do next

| Page | Covers |
| --- | --- |
| [Quickstart](user/quickstart.md) | First start, the `localhost` local shell, an SSH session, the connect bar, SFTP, a remote desktop, a vault credential and a first script, each step linking to its full guide |
| [Sessions](user/sessions.md) | Create, edit and open sessions of every protocol, the connect bar, local shells, inherited settings, SSH authentication, host keys, jump hosts and proxies, port knocking, SFTP, SCP and FTP sessions, terminal behaviour (cursor blink, blinking text, scrollback) and its security defaults, session logging |
| [Remote desktop](user/remote-desktop.md) | RDP and VNC: security, certificates, clipboard, shared folder, smart card, multiple monitors |
| [Folders and the session tree](user/folders.md) | Organise, search, move and quick connect |
| [Profiles](user/profiles.md) | Protocol profiles and inheritance, color, highlight, keepalive and SSH algorithm profiles, the upgrade from earlier versions |
| [Highlighting](user/highlighting.md) | Regex rules that colour terminal output, and the built-in highlight profiles |
| [Tabs and tiles](user/tiling.md) | Tabs, splits, maximize, saved layout and shortcuts |
| [Window modes](user/window-modes.md) | One window with tabs, or one window per session |
| [Send to several sessions](user/broadcast.md) | Run one line on many terminals |
| [Button bars](user/button-bars.md) | One-click strings, variables, prompts and script buttons |
| [SFTP file browser](user/sftp.md) | Two-pane browser, transfer queue, conflicts and permissions; SFTP, SCP and FTP file-manager tabs |
| [Forwarding](user/forwarding.md), [X11 forwarding](user/x11-forwarding.md) | Port, X11 and agent forwarding, and their current status |
| [Scripting](user/scripting.md) | Lua, JavaScript and Python scripts, capabilities, the API |
| [Command line and scheduled runs](user/cli-and-scheduler.md) | `transitus-cli run-script`, tab binding, exit codes, cron and Task Scheduler; `forget-host`, `export`, `import` and `vault unattended` in short |
| [Built-in scripts](user/builtin-scripts.md) | Ready-made sysadmin scripts for SSH tabs: disks, domain join, cleanup, updates, audits |
| [Script examples and the Python client](scripting-examples.md) | Worked examples and the `transitus` Python package |
| [Sync sessions from NetBox or Nautobot](user/inventory-sync.md) | Get the sync scripts, store the API token as a script secret or in a file, dry-run and apply from the Scripts panel or `transitus-cli`, schedule with cron, systemd or Task Scheduler |
| [Inventory sync conventions](scripting-inventory-sync.md) | Parameters, API token sources, folder tree, ownership rules and output of the NetBox and Nautobot sync scripts |
| [Run scripts from the command line and on a schedule](cli-scheduling.md) | The full guide to the CLI: options, parameters, built-in scripts, exit codes, cron and Task Scheduler, export and import, unattended vault unlock |
| [Import and export](user/import-export.md) | Export and import in the window and on the command line, the encrypted file, and the SecureCRT, PuTTY, Remmina and OpenSSH config importers |
| [Credential vault](user/vault.md) | Creating a vault, managing its credentials, locking, unattended unlock for headless runs, and how secrets are protected |
| [Settings and data folders](user/settings.md) | The sections of the settings window, themes, protocol defaults, network proxy, where files live, backups |
| [Updates](user/updates.md) | The update notice, what each button does, install types, automatic mode, going back, `transitus --check-for-updates` |

## Administrators

| Page | Covers |
| --- | --- |
| [Administrator guide](admin/README.md) | Where to start, and every administrator page by task |
| [Deploy Transitus](admin/deployment.md) | Silent installs of the MSI, deb, AppImage and portable builds, the packaged built-in scripts, applying and checking policy, the proxy |
| [Policy reference](admin/policy-reference.md) | Every registry value and TOML key, with allowed values, defaults and effect; the [ADMX](admin/templates/transitus.admx) and [ADML](admin/templates/en-US/transitus.adml) templates for Group Policy |
| [SmartScreen and signing](admin/smartscreen-and-signing.md) | What Windows shows for the unsigned binaries and how to deploy around it |
| [Local automation API policy](admin/local-api-policy.md) | Turn the local API off |
| [Changed server identities policy](admin/changed-identity-policy.md) | Forbid accepting a changed host key, certificate or VNC identity |
| [Update check policy](admin/update-check-policy.md) | Turn update checks off or set their schedule, proxy and firewall needs, `transitus --check-for-updates` for scripts |
| [RDP without NLA policy](admin/rdp-nla-policy.md) | Forbid RDP sessions without Network Level Authentication |
| [SSH forwarding policy](admin/ssh-forwarding-policy.md) | Forbid SSH port, agent and X11 forwarding |
| [Local shell policy](admin/local-shell-policy.md) | Forbid local shell sessions |
| [SSH port knocking policy](admin/ssh-port-knocking-policy.md) | Forbid SSH port knocking |
| [Terminal scrollback policy](admin/terminal-scrollback-policy.md) | Cap the history lines of terminal tabs |
| [Protocol profiles policy](admin/protocol-profiles-policy.md) | Provide read-only protocol profiles |
| [Kerberos](admin/kerberos.md) | Single sign-on for SSH |
| [Smart cards on Linux](admin/smartcard-linux.md) | pcscd and polkit setup |
| [RDP smart card sign-in](admin/rdp-smartcard-sign-in.md) | Signing in to RDP servers with a card |
| [RDP WebAuthn redirection](admin/rdp-webauthn-redirection.md) | Security keys and Windows Hello inside RDP sessions: policies, the Allow prompt, the site list |
| [RD Gateway](admin/rdp-gateway.md) | Hand out an RD Gateway, and its proxy, firewall, certificate and Kerberos needs |

Policy comes from the registry key `HKLM\Software\Policies\Transitus` on Windows and `/etc/transitus/policy.d/*.toml` on Linux. See [Settings](user/settings.md#administrator-policy)

## Developers

| Page | Covers |
| --- | --- |
| [Build, test and package](dev/build.md) | Toolchain, prerequisites, xtask, tests, packages, third-party notices |
| [Architecture](dev/architecture.md) | Crates, layers, security and extension seams, the strings catalog |
| [Contributing](dev/contributing.md), [CONTRIBUTING.md](../CONTRIBUTING.md) | Workflow, checks, conventions, commit messages |
| [Release process](dev/release-process.md) | Versioning, tagging, signing, publishing, the signed release notes |
| [CI security](dev/ci-security.md) | Audit of the pipeline's security posture |
| [Security model](dev/security-model.md) | Threat model and the security rules the code relies on: vault, local API, escape sequences, policy, updates, supply chain |
| [Design notes](dev/design-notes.md) | Reasoning behind the VNC client, SSH authentication, stack and packaging choices, and the RDP smart card NLA decision |
| [Windows runner](dev/windows-runner.md) | Setting up the Windows GitLab runner |
| [Built-in scripts developer guide](../builtin-scripts/README.md), [Docker e2e lanes](../builtin-scripts/tests/e2e/README.md) | Add a built-in script, run its tests, the fixtures and the container lanes |
| [Update end-to-end test](../scripts/update-e2e/README.md) | Local release check: two real builds, a loopback release server, every install type and the failure cases |
| [Linux runner](dev/linux-runner.md) | Pruning this project's stale volumes on the shared Linux docker runner |
| [Smart card SSH manual checks](dev/smartcard-ssh-manual-checks.md) | Hardware verification steps |
| [RDP WebAuthn manual checks](dev/webauthn-rdp-manual-checks.md) | Security keys and Windows Hello over RDP, per host kind |
| [IME review](dev/ime-review.md) | CJK input method checks per platform, with the IME trace |
| [Fuzzing](../fuzz/README.md) | Running and extending the fuzz targets |

## Known limits

These parts exist in the code but are not available from the app yet, or are only partly wired in. Each user page says the same where it matters

| Area | State |
| --- | --- |
| Credential vault | Changing the master password and rotating the data key have no window yet ([Vault](user/vault.md)) |
| Export and import | The window (**Settings > Import and export**) and `transitus-cli export` and `import` work on the encrypted file; no script API call does. PuTTY host keys are listed but not imported ([Import and export](user/import-export.md)) |
| Forwarding | Sessions start their port, X11 (trusted after a confirmation on every connection) and agent forwarding when they connect. SOCKS forwards that require credentials do not start yet, and no panel or script call changes forwards of a connected session ([Forwarding](user/forwarding.md)) |
| SCP | The **File transfer** row of the session dialog selects it. A server without SFTP gets a panel with typed remote paths and no listing, new folder, rename, delete or permissions, and no resume ([SFTP](user/sftp.md)) |
| Sessions | No tag editor, and no per-session tab or tree color (terminal colors come from [color profiles](user/profiles.md#color-profiles)) |
| File sessions | An FTP tab opens connections as it needs them, so a server that goes away shows as failing actions rather than a lost connection. FTP active mode works only without a jump host or proxy ([FTP and FTPS sessions](user/sftp.md#ftp-and-ftps-sessions)) |
| RDP and VNC | RDP tabs are not reached by the send panel or button bars |
| Accessibility | High contrast is detected on Windows and on Linux desktops with the portal or GNOME setting only, and a change is noticed at the next system theme change; no keyboard focus traversal for buttons, and some workspace shortcuts are also sent to the remote program. No screen-reader support, because iced 0.14 has no AccessKit integration ([iced #552](https://github.com/iced-rs/iced/issues/552), [PR #3111](https://github.com/iced-rs/iced/pull/3111)). Transitus makes no claim of conformance to any accessibility standard |
| Languages | English only. User-facing text is kept in one module so a translation framework can be added later; no translation is shipped |
