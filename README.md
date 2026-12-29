# Transitus

Transitus is a terminal and remote desktop client for Windows and Linux. It keeps your SSH, Telnet, serial, RDP, VNC and file-transfer connections in one folder tree and opens them as tabs and tiles in a single window

![The Transitus main window: the session tree on the left, a terminal tab in the middle and the panel tabs along the bottom, in the dark theme](docs/assets/screenshots/main-dark.png)

## What you can do

See the [screenshots](docs/user/screenshots.md) for the app running

- **Connect to anything:** SSH, Telnet, serial, RDP, VNC and a local shell - see [Sessions](docs/user/sessions.md) and [Remote desktop](docs/user/remote-desktop.md)
- **Open connections fast:** press Alt+R for the [connect bar](docs/user/sessions.md#connect-bar) and type a saved name or `user@host:port`, optionally after `protocol>`
- **Organise:** nested [folders](docs/user/folders.md), [protocol profiles](docs/user/profiles.md#protocol-profiles) and [tabs and tiles](docs/user/tiling.md)
- **Transfer files:** an [SFTP, SCP and FTP file browser](docs/user/sftp.md) with a resumable transfer queue
- **Work faster:** [send one line to several sessions](docs/user/broadcast.md) and click [button bars](docs/user/button-bars.md)
- **Read terminal output:** [scrollback](docs/user/terminal-behaviour.md#cursor-and-scrollback), logging and [highlight profiles](docs/user/highlighting.md)
- **Keep secrets safe:** an encrypted [credential vault](docs/user/vault.md) and an [encrypted export file](docs/user/import-export.md)
- **Automate:** [Lua, JavaScript and Python scripts](docs/user/scripting.md) and a [command-line client](docs/user/cli-and-scheduler.md) for cron and Task Scheduler
- **Sync from your inventory:** built-in NetBox and Nautobot scripts turn your devices into folders and sessions, preview the changes before applying them, and can be copied and modified - see [Sync sessions from NetBox or Nautobot](docs/user/inventory-sync.md)
- **Stay current:** signature-verified [updates](docs/user/updates.md)

## Install

Download a package for your system from the [releases page](https://github.com/rwobig93/Transitus/releases). Packages are for x86_64 Windows and x86_64 Linux. The Linux packages need a distribution with glibc 2.39 or newer, such as Ubuntu 24.04, except the Flatpak, which brings its own runtime

| System | Package | Install |
| --- | --- | --- |
| Windows | `transitus-<version>-windows-x86_64.msi` | Double-click it. It installs for the current user by default |
| Windows, no installer | `transitus-<version>-windows-x86_64.zip` | Extract it anywhere writable and run `transitus.exe` |
| Debian and Ubuntu | `transitus-<version>-linux-x86_64.deb` | `sudo apt install ./transitus-<version>-linux-x86_64.deb` |
| Other Linux | `transitus-<version>-linux-x86_64.AppImage` | `chmod +x` the file and run it |
| Other Linux, sandboxed | `transitus-<version>-linux-x86_64.flatpak` | `flatpak install --user ./transitus-<version>-linux-x86_64.flatpak`, see [Flatpak](docs/admin/flatpak.md) for its limits |
| Other Linux, no installer | `transitus-<version>-linux-x86_64.tar.gz` | Extract it and run `transitus` |

- The Windows programs are not signed with a code-signing certificate, so Windows SmartScreen may warn on first run. See [SmartScreen and signing](docs/admin/smartscreen-and-signing.md)
- The AppImage and the tarball need an XDG desktop portal (for example `xdg-desktop-portal-gtk`) or `zenity` for the open and save dialogs. The deb pulls one in
- `transitus-cli`, the command-line client, is installed next to `transitus`
- The Flatpak does not read administrator policy and runs local shells inside its sandbox
- Updates, install types and how to go back a version: [Updates](docs/user/updates.md). Silent and managed installs: [Deploy Transitus](docs/admin/deployment.md)

## Get started

The full walk-through is the [Quickstart](docs/user/quickstart.md). In short:

1. Start `transitus`. If the Sessions panel is empty, double-click the `localhost` example to open a shell on your computer
2. In the Sessions panel choose **New session**, enter a name and a host, choose a protocol and **Save**
3. Double-click the session to connect. Accept the host key the first time you connect to a host
4. Press Alt+R to open or connect to anything else from the connect bar
5. Choose **Open SFTP** in the Extensibility drawer to move files, or create a vault with the shield button in the toolbar to save passwords

## Documentation

| Audience | Start here |
| --- | --- |
| Users | [Quickstart](docs/user/quickstart.md), then the [user guide](docs/README.md#users) |
| Administrators | [Administrator guide](docs/admin/README.md) and the [policy reference](docs/admin/policy-reference.md) |
| Scripting | [Scripting](docs/user/scripting.md) and [Built-in scripts](docs/user/builtin-scripts.md) |
| Developers | [Build, test and package](docs/dev/build.md) and [Contributing](docs/dev/contributing.md) |

The complete list is the [documentation index](docs/README.md)

Transitus works with the keyboard and follows high contrast, but has [no screen-reader support](docs/user/settings.md#accessibility)

## Changelog

Release notes for every version are on the [releases page](https://github.com/rwobig93/Transitus/releases), also published on GitLab. They are generated from the commit messages when a version is tagged, and a breaking change carries its upgrade steps. The repository has no `CHANGELOG.md`

## Contributing and community

Code development, merge requests and pipelines are on [GitLab](https://gitlab.wobig.tech/applications/transitus). Bug reports and feature requests go to [GitHub issues](https://github.com/rwobig93/Transitus/issues), and releases are published on [GitHub](https://github.com/rwobig93/Transitus/releases) and GitLab. Read [Contributing](CONTRIBUTING.md) before you open a merge request, and follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report a vulnerability by email as described in the [Security policy](SECURITY.md)

## License

Transitus is released under the [MIT License](LICENSE). Packages include `THIRD-PARTY-NOTICES`, the licenses of the components they bundle, described in [Build](docs/dev/build.md#third-party-notices)
