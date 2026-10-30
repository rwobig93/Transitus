# Transitus

Transitus is a terminal and remote desktop client for Windows and Linux. It keeps your SSH, Telnet, serial, RDP, VNC and file-transfer connections in one folder tree and opens them as tabs and tiles in a single window

Audience: people who want to use Transitus, install it for the first time or find the right documentation page. Administrators and developers will find their pages in the [documentation](#documentation) table

Transitus is a pre-1.0 project: breaking changes are possible, and some features are only partly wired into the window. The [known limits](docs/README.md#known-limits) list exactly which

![The Transitus main window: the session tree on the left, a terminal tab in the middle and the panel tabs along the bottom, in the dark theme](docs/assets/screenshots/main-dark.png)

## What you can do

- **Connect to anything.** SSH with public key, agent, security key, smart card, Kerberos, password and keyboard-interactive sign-in, host key verification, jump hosts, port knocking and algorithm profiles for old network gear. Telnet, serial, RDP (NLA, pinned certificates, clipboard, shared folder, smart card, multiple monitors), VNC (VeNCrypt, RA2, Apple Remote Desktop, multiple screens) and a [local shell](docs/user/sessions.md#local-shell) on your own computer. See [Sessions](docs/user/sessions.md) and [Remote desktop](docs/user/remote-desktop.md)
- **Open connections fast.** Press Alt+R to reach the [connect bar](docs/user/sessions.md#connect-bar): type part of a saved name to open it, or `user@host:port` to connect without saving. Bare `localhost` opens a local shell
- **Organise.** Nested [folders](docs/user/folders.md) with search, [protocol profiles](docs/user/profiles.md#protocol-profiles) that hold the defaults of each protocol so a session sets only what is special about it (your administrator can provide read-only ones, and each protocol has a read-only built-in one), [tabs and tiles](docs/user/tiling.md), and a choice of [one window or one window per session](docs/user/window-modes.md)
- **Transfer files.** An [SFTP, SCP and FTP file browser](docs/user/sftp.md) with two panes, drag and drop and a resumable transfer queue
- **Work faster.** [Send one line to several sessions](docs/user/broadcast.md) at once and click [button bars](docs/user/button-bars.md) with variables and prompts. The strip beside the drawer tabs keeps the controls of the active tab (the send target, the buttons of the shown bar, script buttons) within reach while the drawer is closed
- **Read terminal output.** Per session or per protocol: [scrollback](docs/user/sessions.md#cursor-and-scrollback) of up to 100,000 lines, copy on select, tab text and session logging. 12 [built-in highlight profiles](docs/user/highlighting.md#built-in-profiles) cover Linux, network gear, Windows, databases and more, and your own rules can use [palette and role colors and capture groups](docs/user/highlighting.md#palette-and-role-colors)
- **Keep secrets safe.** An encrypted [credential vault](docs/user/vault.md) for passwords, SSH keys and key file references that opens with a master password or the system keyring, and can [lock itself](docs/user/vault.md#locking) when the computer sleeps or the screen locks if you turn that on, where the operating system reports it. [Export and import](docs/user/import-export.md) moves your setup in an encrypted file and brings in connections from SecureCRT, PuTTY, Remmina and OpenSSH config
- **Automate.** [Lua, JavaScript and Python scripts](docs/user/scripting.md) over a local API, with dialogs that ask you a question and a call that runs a command on a tab and returns what it printed. A script reaches a local shell only with the `tabs:local` scope, and a session can keep its screen from scripts altogether. [Ready-made sysadmin scripts](docs/user/builtin-scripts.md) ship for SSH tabs, and a [command-line client](docs/user/cli-and-scheduler.md) runs scripts from cron and Task Scheduler
- **Stay current.** Transitus checks for new releases, glows its name in the title bar when one waits and installs only after verifying the project's signature. See [Updates](docs/user/updates.md)
- **Safe by default.** Remote programs cannot read your clipboard or window title, hyperlinks and multi-line pastes ask first, unknown server identities need your confirmation, and secrets are kept out of logs. See [Sessions](docs/user/sessions.md#what-the-remote-host-may-do-to-your-terminal) for the defaults, including that clipboard write (OSC 52) is allowed unless you change it

Transitus is English only and makes no claim of accessibility-standard conformance; buttons are not reachable by keyboard focus traversal. Details are in [Known limits](docs/README.md#known-limits)

## Install

Download a package for your system from the [releases page](https://gitlab.wobig.tech/applications/transitus/-/releases). Packages are for x86_64

| System | Package | Install |
| --- | --- | --- |
| Windows | `transitus-<version>-windows-x86_64.msi` | Double-click it. It installs for the current user by default |
| Windows, no installer | `transitus-<version>-windows-x86_64.zip` | Extract it anywhere writable and run `transitus.exe` |
| Debian and Ubuntu | `transitus-<version>-linux-x86_64.deb` | `sudo apt install ./transitus-<version>-linux-x86_64.deb` |
| Other Linux | `transitus-<version>-linux-x86_64.AppImage` | `chmod +x` the file and run it |
| Other Linux, no installer | `transitus-<version>-linux-x86_64.tar.gz` | Extract it and run `transitus` |

- The Windows programs are not signed with a code-signing certificate, so Windows SmartScreen may warn on first run. See [SmartScreen and signing](docs/admin/smartscreen-and-signing.md)
- The AppImage and the tarball need an XDG desktop portal (for example `xdg-desktop-portal-gtk`) or `zenity` for the open and save dialogs. The deb pulls one in
- `transitus-cli`, the command-line client, is installed next to `transitus`
- Updates, install types and how to go back a version: [Updates](docs/user/updates.md). Silent and managed installs: [Deploy Transitus](docs/admin/deployment.md)

## Get started

The full walk-through is the [Quickstart](docs/user/quickstart.md). In short:

1. Start `transitus`. If the Sessions panel is empty, double-click the `localhost` example to open a shell on your computer
2. In the Sessions panel choose **New session**, enter a name and a host, choose a protocol and **Save**
3. Double-click the session to connect. Accept the host key the first time you connect to a host
4. Press Alt+R to open or connect to anything else from the connect bar
5. Choose **Open SFTP** in the Extensibility drawer to move files, or create a vault with the shield button in the toolbar to save passwords

## Documentation

| For | Page | Covers |
| --- | --- | --- |
| Everyone | [Quickstart](docs/user/quickstart.md) | First start to a connected session, a file transfer, a remote desktop and a saved password |
| Users | [User guide index](docs/README.md#users) | One page per task: sessions, folders, profiles, tabs and tiles, SFTP, vault, settings, updates |
| Users | [Sessions](docs/user/sessions.md), [Remote desktop](docs/user/remote-desktop.md), [Credential vault](docs/user/vault.md) | The pages most people need first |
| Users | [Import and export](docs/user/import-export.md) | Move your connections in from SecureCRT, PuTTY, Remmina or an OpenSSH config |
| Scripting | [Scripting](docs/user/scripting.md), [Script examples and the Python client](docs/scripting-examples.md) | Lua, JavaScript and Python scripts and the API |
| Scripting | [Command line and scheduled runs](docs/user/cli-and-scheduler.md), [Built-in scripts](docs/user/builtin-scripts.md) | `transitus-cli`, cron, Task Scheduler and the ready-made scripts |
| Administrators | [Administrator guide](docs/admin/README.md) | Deployment, the [policy reference](docs/admin/policy-reference.md), Group Policy templates and one page per policy |
| Developers | [Build](docs/dev/build.md), [Architecture](docs/dev/architecture.md), [Contributing](docs/dev/contributing.md), [Release process](docs/dev/release-process.md) | Build, test, package and release |

The complete list is the [documentation index](docs/README.md)

## For administrators

An administrator policy locks settings and switches features off: the local automation API, updates, local shell sessions, SSH forwarding and port knocking, RDP without NLA, the terminal history length, accepting changed server identities, and read-only protocol profiles for every user. Policy comes from the registry on Windows (with [ADMX and ADML templates](docs/admin/templates/transitus.admx) for Group Policy) and from `/etc/transitus/policy.d/*.toml` on Linux. Start with [Deploy Transitus](docs/admin/deployment.md) and the [Policy reference](docs/admin/policy-reference.md)

## For developers

Transitus is written in Rust with the iced GUI toolkit. To build it from source, run the tests or send a change, see [Build, test and package](docs/dev/build.md), [Architecture](docs/dev/architecture.md) and [Contributing](docs/dev/contributing.md). Commit messages follow the format in [CONTRIBUTING.md](CONTRIBUTING.md). The project lives at <https://gitlab.wobig.tech/applications/transitus>

## License

Transitus is released under the [MIT License](LICENSE). Packages include `THIRD-PARTY-NOTICES`, the licenses of the components they bundle. Every Rust dependency is used under a permissive license except `serialport`, which is under the MPL-2.0 (a weak, file-level copyleft). How the notices are produced is described in [Build](docs/dev/build.md#third-party-notices)
