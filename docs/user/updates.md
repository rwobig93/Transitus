# Updates

Audience: people who use Transitus and want to know how it is updated

## Status in this build

In-app update checks and installs are not active in this build. Transitus does not look for new versions, shows no update notice and installs nothing on its own. The update engine (`crates/transitus-update`) is built and tested, but no part of the app calls it yet, and there is no update setting in the Settings screen

Until that changes, update by hand:

1. Open the releases page at <https://gitlab.wobig.tech/applications/transitus/-/releases>
2. Download the package that matches how you installed Transitus (the table below)
3. Check it against `SHA256SUMS` from the same release. The [release process](../dev/release-process.md) shows how, and how to verify the signed `release-manifest.json`
4. Install it as described for your install type

| You installed with | Download | Install it by |
| --- | --- | --- |
| Windows MSI, just for you | `transitus-<version>-windows-x86_64.msi` | Running the new MSI. It replaces the old version |
| Windows MSI, for all users | the same MSI | Running it as an administrator (same scope as before). It replaces the old version |
| Windows portable zip | `transitus-<version>-windows-x86_64.zip` | Extracting it over the old folder, keeping the `data` folder |
| Debian or Ubuntu package | `transitus-<version>-linux-x86_64.deb` | `sudo apt install ./transitus-<version>-linux-x86_64.deb` |
| AppImage | `transitus-<version>-linux-x86_64.AppImage` | Replacing the old file |
| Linux portable tarball | `transitus-<version>-linux-x86_64.tar.gz` | Extracting it over the old folder, keeping the `data` folder |

Your sessions and settings stay where they are. To go back to an older version on Windows with an MSI, uninstall the newer one first: Windows Installer refuses to install an older version over a newer one

## What the update engine does

This describes what the finished feature will do, as the engine is written today. It is not available yet

- It checks for a new stable release every 24 hours (an administrator can change the interval). It asks the project's release server over https for the latest release and sends nothing but a `User-Agent` of `Transitus/<version>`. Pre-releases are ignored
- A check only finds out that a newer version exists. Nothing is downloaded until an install is started
- Before installing, it verifies the release manifest's signature against keys built into Transitus, refuses any version that is not newer than the one running, and checks the package's size and SHA-256 against the signed manifest. If anything fails, your installed version is left alone
- It follows your system proxy settings unless a proxy is configured in Transitus, and an administrator's proxy policy wins over both

### Notify or automatic

The default is notify: Transitus tells you about a new version and installs nothing until you say so. Automatic mode is for administrators and power users (a setting in the settings file or an admin policy). In automatic mode Transitus installs only

- inside a daily time window (local time, the same window every day, no day-of-week choice), and
- while no session is open. If an update comes due while you are connected, it waits until you close your last session, even if the window has ended by then, or until the next start

### What happens per install type

| Install type | Automatic mode | When you start the install yourself |
| --- | --- | --- |
| Windows MSI, per-user | Installs with only a progress window and no approval prompt, then Transitus exits so Windows Installer can replace its files | Same |
| Windows MSI, per-machine | Never installs on its own: notify only | Windows asks for administrator approval (the UAC prompt) |
| Windows portable zip, Linux tarball | Installed from the downloaded archive and takes effect when you restart. The previous version stays in `.transitus-update/rollback-<version>` next to the program, and your `data` folder is not touched | Same |
| AppImage | Replaces the `.AppImage` file and takes effect when you restart. The previous file stays next to it as `<file>.previous` | Same |
| Debian package | Never installs on its own: Transitus downloads and verifies the package, and you install it with root rights (`sudo apt install ./<file>.deb`) | Same |
| Anything else (a development build, a moved program) | Notify only | Not possible |

Transitus asks for administrator approval only for a per-machine MSI that you started yourself, and it never runs `sudo` or otherwise escalates on Linux. If an install fails part way, it undoes the change; if it cannot fully undo it, it tells you where the previous files are

## For administrators

An administrator can turn update checks off completely or set the interval and the mode with admin policy ([update policy](../admin/update-check-policy.md), [all policy settings](../admin/policy-reference.md)). Those settings are read and checked today, and take effect once in-app updates are switched on
