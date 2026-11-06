# Transitus documentation

Find the page for what you want to do, grouped by who it is for

## Users

Start with the [Quickstart](user/quickstart.md) for your first connection, then the page for what you want to do next

### Get started

| Page | Covers |
| --- | --- |
| [Quickstart](user/quickstart.md) | Your first connection, file browser, remote desktop, credential and script |
| [Sessions](user/sessions.md) | Create, edit and open sessions of every protocol |
| [SSH sign-in and host keys](user/ssh-authentication.md) | User name, authentication methods, smart cards, host keys and legacy algorithms |
| [Terminal behaviour](user/terminal-behaviour.md) | Keys and clipboard, scrollback, blinking text, logging and tab text |
| [Remote desktop](user/remote-desktop.md) | RDP and VNC security, clipboard, shared folder, monitors |
| [Folders and the session tree](user/folders.md) | Organise, search, move and quick connect |
| [Screenshots](user/screenshots.md) | The main window, settings, credentials and update window in pictures |

### Customise

| Page | Covers |
| --- | --- |
| [Profiles](user/profiles.md) | Protocol profiles, inheritance, colour, keepalive and SSH algorithm profiles |
| [Highlighting](user/highlighting.md) | Regex rules that colour terminal output |
| [Settings and data folders](user/settings.md) | Settings window sections, themes, proxy, file locations, backups |
| [Window modes](user/window-modes.md) | One window with tabs, or one window per session |
| [Tabs and tiles](user/tiling.md) | Tabs, splits, maximize, saved layout and shortcuts |

### Work faster

| Page | Covers |
| --- | --- |
| [Send to several sessions](user/broadcast.md) | Run one line on many terminals |
| [Button bars](user/button-bars.md) | One-click strings, variables, prompts and script buttons |
| [SFTP file browser](user/sftp.md) | Two-pane browser, transfer queue, SCP and FTP file tabs |
| [Forwarding](user/forwarding.md) | Port, X11 and agent forwarding |
| [X11 forwarding](user/x11-forwarding.md) | Run remote graphical programs through SSH |

### Secrets and data

| Page | Covers |
| --- | --- |
| [Credential vault](user/vault.md) | Create a vault, manage credentials, lock and unattended unlock |
| [Import and export](user/import-export.md) | Encrypted export file and the SecureCRT, PuTTY, Remmina and OpenSSH importers |
| [Updates](user/updates.md) | The update notice, install types, automatic mode, going back |

### Automation

| Page | Covers |
| --- | --- |
| [Scripting](user/scripting.md) | Lua, JavaScript and Python scripts, parameters, properties |
| [Script API reference](user/scripting-api.md) | Every `transitus` call a script can make |
| [Ask the user from a script](user/scripting-dialogs.md) | The `transitus.ui` dialogs |
| [Secrets in scripts](user/scripting-secrets.md) | Secret handles and script secrets |
| [Script capabilities and tab binding](user/scripting-capabilities.md) | The manifest, tab binding, the tab lock, the grants file |
| [Run scripts automatically](user/script-triggers.md) | Triggers at app start, on unlock or lock, at a time or an interval; pause, the failures list, triggers versus cron |
| [Script examples and the Python client](user/script-examples.md) | Worked examples and the `transitus` Python package |
| [Run scripts from the command line and on a schedule](user/cli-and-scheduler.md) | First run, cron and Task Scheduler |
| [Command line reference](user/cli-reference.md) | Every option, parameter, exit code and log format |
| [Built-in scripts](user/builtin-scripts.md) | Ready-made sysadmin scripts for SSH tabs |
| [Commands the built-in scripts run](user/builtin-scripts-commands.md) | The command lines each built-in script types into the tab |
| [Sync sessions from NetBox or Nautobot](user/inventory-sync.md) | Run the inventory sync scripts, store the token, schedule them |
| [Inventory sync conventions](user/inventory-sync-reference.md) | Parameters, token sources, folder tree and ownership rules |

## Administrators

Policy comes from the registry key `HKLM\Software\Policies\Transitus` on Windows and `/etc/transitus/policy.d/*.toml` on Linux. See [Settings](user/settings.md#administrator-policy)

### Deploy and configure

| Page | Covers |
| --- | --- |
| [Administrator guide](admin/README.md) | Where to start, and every administrator page by task |
| [Deploy Transitus](admin/deployment.md) | Silent installs, packaged built-in scripts, applying and checking policy |
| [Policy reference](admin/policy-reference.md) | Every registry value and TOML key, with the [ADMX](admin/templates/transitus.admx) and [ADML](admin/templates/en-US/transitus.adml) templates |
| [SmartScreen and signing](admin/smartscreen-and-signing.md) | What Windows shows for unsigned binaries and how to deploy around it |
| [Protocol profiles policy](admin/protocol-profiles-policy.md) | Provide read-only protocol profiles |

### Restrict features

| Page | Covers |
| --- | --- |
| [Local automation API policy](admin/local-api-policy.md) | Turn the local API off |
| [Changed server identities policy](admin/changed-identity-policy.md) | Forbid accepting a changed host key, certificate or VNC identity |
| [Update check policy](admin/update-check-policy.md) | Turn update checks off or set their schedule |
| [RDP without NLA policy](admin/rdp-nla-policy.md) | Forbid RDP sessions without Network Level Authentication |
| [SSH forwarding policy](admin/ssh-forwarding-policy.md) | Forbid SSH port, agent and X11 forwarding |
| [Local shell policy](admin/local-shell-policy.md) | Forbid local shell sessions |
| [SSH port knocking policy](admin/ssh-port-knocking-policy.md) | Forbid SSH port knocking |
| [Terminal scrollback policy](admin/terminal-scrollback-policy.md) | Cap the history lines of terminal tabs |

### Sign-in and gateways

| Page | Covers |
| --- | --- |
| [Kerberos](admin/kerberos.md) | Single sign-on for SSH |
| [Smart cards on Linux](admin/smartcard-linux.md) | pcscd and polkit setup |
| [RDP smart card sign-in](admin/rdp-smartcard-sign-in.md) | Sign in to RDP servers with a card |
| [RDP WebAuthn redirection](admin/rdp-webauthn-redirection.md) | Security keys and Windows Hello inside RDP sessions |
| [RD Gateway](admin/rdp-gateway.md) | Hand out an RD Gateway, with its proxy, firewall and certificate needs |

## Developers

### Build and contribute

| Page | Covers |
| --- | --- |
| [Build, test and package](dev/build.md) | Toolchain, xtask, tests, packages, third-party notices |
| [Contributing](dev/contributing.md), [CONTRIBUTING.md](../CONTRIBUTING.md) | Workflow, checks, conventions, commit messages |
| [Release process](dev/release-process.md) | Versioning, tagging, signing, publishing, signed release notes |

### Design and security

| Page | Covers |
| --- | --- |
| [Architecture](dev/architecture.md) | Crates, layers, extension seams, the strings catalog |
| [Security model](dev/security-model.md) | Threat model and the security rules the code relies on |
| [Design notes](dev/design-notes.md) | Reasoning behind the VNC client, SSH authentication, stack and packaging |
| [CI security](dev/ci-security.md) | Audit of the pipeline's security posture |

### Testing and runners

| Page | Covers |
| --- | --- |
| [Built-in scripts developer guide](../builtin-scripts/README.md), [Docker e2e lanes](../builtin-scripts/tests/e2e/README.md) | Add a built-in script, run its tests and container lanes |
| [Update end-to-end test](../scripts/update-e2e/README.md) | Local release check with two builds and a loopback release server |
| [Fuzzing](../fuzz/README.md) | Run and extend the fuzz targets |
| [Windows runner](dev/windows-runner.md) | Set up the Windows GitLab runner |
| [Linux runner](dev/linux-runner.md) | Prune this project's stale volumes on the shared Linux runner |
| [Smart card SSH manual checks](dev/smartcard-ssh-manual-checks.md) | Hardware verification steps |
| [RDP WebAuthn manual checks](dev/webauthn-rdp-manual-checks.md) | Security keys and Windows Hello over RDP, per host kind |
| [IME review](dev/ime-review.md) | CJK input method checks per platform |

## Known limits

These parts are missing or only partly available. Each user page says the same where it matters

| Area | State |
| --- | --- |
| Export and import | The window (**Settings > Import and export**) and `transitus-cli export` and `import` work on the encrypted file; scripts can write an export (`export.write`, without credentials) but no script import call exists. PuTTY host keys are added only when you tick **Trust these host keys** in the window ([Import and export](user/import-export.md)) |
| SCP | Transfers cannot resume: one that stops starts over. A device without SFTP and without a POSIX shell gets a panel with typed remote paths only ([SCP](user/sftp.md#scp)) |
| File sessions | FTP active mode works only without a jump host or proxy ([FTP and FTPS sessions](user/sftp.md#ftp-and-ftps-sessions)) |
| Accessibility | High contrast is detected on Windows and on Linux desktops with the portal or GNOME setting only, and a change is noticed within a few seconds while System + contrast is the chosen theme; the remote action bar and the answer buttons of a terminal prompt are pointer-only (the tab menu and the prompt shortcuts do the same), and the full-screen monitor windows send every key except Ctrl+Alt+Enter to the remote program. No screen-reader support, because iced 0.14 has no AccessKit integration ([iced #552](https://github.com/iced-rs/iced/issues/552), [PR #3111](https://github.com/iced-rs/iced/pull/3111)). Transitus makes no claim of conformance to any accessibility standard |
| Languages | English only. User-facing text is kept in one module so a translation framework can be added later; no translation is shipped |
