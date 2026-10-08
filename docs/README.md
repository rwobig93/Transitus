# Transitus documentation

Audience: users, administrators and developers looking for the right page

Each page states its audience in its first lines. Pages describe what the program does today, and mark what is not implemented yet

## Users

Start with [Sessions](user/sessions.md) to connect, then the page for what you want to do next

| Page | Covers |
| --- | --- |
| [Sessions](user/sessions.md) | Create, edit and open SSH, Telnet and serial sessions; authentication, host keys, terminal behaviour and its security defaults, session logging |
| [Remote desktop](user/remote-desktop.md) | RDP and VNC: security, certificates, clipboard, shared folder, smart card, multiple monitors |
| [Folders and the session tree](user/folders.md) | Organise, search, move and quick connect |
| [Profiles](user/profiles.md) | Color, highlight, keepalive and SSH algorithm profiles, defaults |
| [Highlighting](user/highlighting.md) | Regex rules that colour terminal output |
| [Tabs and tiles](user/tiling.md) | Tabs, splits, maximize, saved layout and shortcuts |
| [Window modes](user/window-modes.md) | One window with tabs, or one window per session |
| [Send to several sessions](user/broadcast.md) | Run one line on many terminals |
| [Button bars](user/button-bars.md) | One-click strings, variables, prompts and script buttons |
| [SFTP file browser](user/sftp.md) | Two-pane browser, transfer queue, conflicts and permissions |
| [Forwarding](user/forwarding.md), [X11 forwarding](user/x11-forwarding.md) | Port, X11 and agent forwarding, and their current status |
| [Scripting](user/scripting.md) | Lua, JavaScript and Python scripts, capabilities, the API |
| [Command line and scheduled runs](user/cli-and-scheduler.md) | `transitus-cli run-script`, exit codes, cron and Task Scheduler |
| [Script examples and the Python client](scripting-examples.md) | Worked examples and the `transitus` Python package |
| [Run scripts from the command line and on a schedule](cli-scheduling.md) | The full guide to the CLI |
| [Import and export](user/import-export.md) | The engine, its formats and its status |
| [Credential vault](user/vault.md) | How secrets are protected, and what works today |
| [Settings and data folders](user/settings.md) | The settings screen, themes, where files live, backups |
| [Updates](user/updates.md) | The update notice, what each button does, install types, automatic mode, going back, `transitus --check-for-updates` |

## Administrators

| Page | Covers |
| --- | --- |
| [Local automation API policy](admin/local-api-policy.md) | Turn the local API off |
| [Changed server identities policy](admin/changed-identity-policy.md) | Forbid accepting a changed host key, certificate or VNC identity |
| [Update check policy](admin/update-check-policy.md) | Turn update checks off or set their schedule, proxy and firewall needs, `transitus --check-for-updates` for scripts |
| [Kerberos](admin/kerberos.md) | Single sign-on for SSH |
| [Smart cards on Linux](admin/smartcard-linux.md) | pcscd and polkit setup |
| [RDP smart card sign-in](admin/rdp-smartcard-sign-in.md) | Signing in to RDP servers with a card |

Policy comes from the registry key `HKLM\Software\Policies\Transitus` on Windows and `/etc/transitus/policy.d/*.toml` on Linux. See [Settings](user/settings.md#administrator-policy)

## Developers

| Page | Covers |
| --- | --- |
| [Build, test and package](dev/build.md) | Toolchain, prerequisites, xtask, tests, packages, third-party notices |
| [Architecture](dev/architecture.md) | Crates, layers, security and extension seams, the strings catalog |
| [Contributing](dev/contributing.md), [CONTRIBUTING.md](../CONTRIBUTING.md) | Workflow, checks, conventions, commit messages |
| [Release process](dev/release-process.md) | Versioning, tagging, signing, publishing, the signed release notes |
| [CI security](dev/ci-security.md) | Audit of the pipeline's security posture |
| [Windows runner](dev/windows-runner.md) | Setting up the Windows GitLab runner |
| [Update end-to-end test](../scripts/update-e2e/README.md) | Local release check: two real builds, a loopback release server, every install type and the failure cases |
| [Linux runner](dev/linux-runner.md) | Pruning this project's stale volumes on the shared Linux docker runner |
| [Smart card SSH manual checks](dev/smartcard-ssh-manual-checks.md) | Hardware verification steps |
| [IME review](dev/ime-review.md) | CJK input method checks per platform, with the IME trace |
| [Fuzzing](../fuzz/README.md) | Running and extending the fuzz targets |

## Known limits

These parts exist in the code but are not available from the app yet, or are only partly wired in. Each user page says the same where it matters

| Area | State |
| --- | --- |
| Credential vault | The vault library is complete. The app has no create or unlock flow, so it runs without a vault and asks for passwords when connecting ([Vault](user/vault.md)) |
| Export and import | The engine and the SecureCRT, PuTTY and Remmina importers exist. No menu, command or script call reaches them ([Import and export](user/import-export.md)) |
| Color and highlight profiles | Editable, with a preview and a test box, but not applied to terminals. Terminal colors follow the app theme ([Profiles](user/profiles.md)) |
| Forwarding | Port, X11 and agent forwarding are implemented in the SSH engine. No session setting, panel or script call enables them ([Forwarding](user/forwarding.md)) |
| SCP | The **File transfer** row of the session dialog selects it, and the file browser always needs SFTP ([SFTP](user/sftp.md)) |
| Custom algorithms, Kerberos delegation | The session dialog stores them, but a connection does not apply them yet ([Sessions](user/sessions.md)) |
| Button bars | No editor. Bars are imported from, and exported to, the clipboard ([Button bars](user/button-bars.md)) |
| Sessions | No stored SSH user name, no tag editor, no per-session color. Session logging has no switch in the window |
| RDP and VNC | RDP through a jump host or proxy is refused. VNC tabs are not restored with a saved layout, and VNC and RDP tabs are not reached by the send panel or button bars |
| Settings | The theme choice offers only the built-in themes, and custom themes can only replace those by id |
| Accessibility | High contrast is detected on Windows and on Linux desktops with the portal or GNOME setting only, and a change is noticed at the next system theme change; no keyboard focus traversal for buttons, and some workspace shortcuts are also sent to the remote program. Transitus makes no claim of conformance to any accessibility standard |
| Languages | English only. User-facing text is kept in one module so a translation framework can be added later; no translation is shipped |
