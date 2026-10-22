# Transitus

A Rust + iced SecureCRT competitor for Windows and Linux with first-class SSH, RDP and VNC

[![pipeline status](https://gitlab.wobig.tech/applications/transitus/badges/main/pipeline.svg)](https://gitlab.wobig.tech/applications/transitus/-/commits/main)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Audience: anyone deciding whether to use Transitus, installing it for the first time or looking for the right documentation page

Transitus keeps your saved connections in a folder tree and opens them as tabs and tiles. It is a pre-1.0 project: breaking changes are possible, and some features are only partly wired into the window. The [known limits](docs/README.md#known-limits) list exactly which

![The Transitus main window: the session tree on the left, a terminal tab in the middle and the panel tabs along the bottom, in the dark theme](docs/assets/screenshots/main-dark.png)

## Features

- **Protocols.** SSH with public key, agent, security key, smart card, Kerberos, password and keyboard-interactive authentication, host key verification, algorithm profiles for old network gear, jump hosts and port knocking. Telnet, serial, RDP (NLA, pinned certificates, clipboard, shared folder, smart card, multiple monitors) and VNC (VeNCrypt, RA2, Apple Remote Desktop, multiple screens). See [Sessions](docs/user/sessions.md) and [Remote desktop](docs/user/remote-desktop.md)
- **Organise.** Nested [folders](docs/user/folders.md) with search and quick connect, [protocol profiles](docs/user/profiles.md#protocol-profiles) that hold the defaults of each protocol so a session sets only what is special about it, [color, highlight, keepalive and SSH algorithm profiles](docs/user/profiles.md), [tabs and tiles](docs/user/tiling.md), and a choice of [one window or one window per session](docs/user/window-modes.md)
- **Work faster.** [Send to several sessions](docs/user/broadcast.md) at once, [button bars](docs/user/button-bars.md) with variables and prompts, and an [SFTP and FTP file browser](docs/user/sftp.md) with a resumable transfer queue
- **Terminal.** Per session or per protocol: [scrollback](docs/user/sessions.md#cursor-and-scrollback) of up to 100,000 lines, cursor and text blinking, copy on select, tab text and session logging, plus 12 [built-in highlight profiles](docs/user/highlighting.md#built-in-profiles) for Linux, network gear, Windows, databases and more
- **Automate.** [Lua, JavaScript and Python scripts](docs/user/scripting.md) over a local API, with dialogs that ask the user a question, a call that runs a command on a tab and returns what it printed, and [ready-made sysadmin scripts](docs/user/builtin-scripts.md) for SSH tabs. A [command-line client](docs/user/cli-and-scheduler.md) runs scripts for cron and Task Scheduler, and exports and imports the encrypted export file
- **Secure by default.** Remote programs cannot read your clipboard or window title, hyperlinks and multi-line pastes ask first, unknown server identities need your confirmation, and secrets are kept out of logs. See [Sessions](docs/user/sessions.md#what-the-remote-host-may-do-to-your-terminal) for the defaults, including that clipboard write (OSC 52) is allowed unless you change it
- **Enterprise controls.** An administrator policy can lock settings and switch features off: see the [admin pages](docs/README.md#administrators)

Transitus is English only and makes no claim of accessibility-standard conformance; buttons are not reachable by keyboard focus traversal. Details are in [Known limits](docs/README.md#known-limits)

## Quick start

Download a package from the [releases page](https://gitlab.wobig.tech/applications/transitus/-/releases):

| System | Package |
| --- | --- |
| Windows | `.msi` installer (per user by default), or a portable `.zip` |
| Linux | `.deb`, an `.AppImage`, or a portable `.tar.gz` |

Then:

1. Start `transitus`
2. In the Sessions panel use the **New folder** and **New session** icon buttons at the top, enter a host and save
3. Double-click the session to connect

More detail is in [Sessions](docs/user/sessions.md#quickstart-connect-over-ssh). `transitus-cli` is installed next to `transitus`

To build from source, see [Build, test and package](docs/dev/build.md)

## Documentation

| For | Start with |
| --- | --- |
| Users | [User guide index](docs/README.md#users) |
| Administrators | [Admin pages](docs/README.md#administrators) |
| Developers | [Build](docs/dev/build.md), [Architecture](docs/dev/architecture.md), [Contributing](docs/dev/contributing.md), [Release process](docs/dev/release-process.md) |

## License

Transitus is released under the [MIT License](LICENSE). Packages include `THIRD-PARTY-NOTICES`, the licenses of the components they bundle. Every Rust dependency is used under a permissive license except `serialport`, which is under the MPL-2.0 (a weak, file-level copyleft). How the notices are produced is described in [Build](docs/dev/build.md#third-party-notices)
