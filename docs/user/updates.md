# Updates

Audience: users

Transitus looks for new stable releases by itself, shows a notice in the status bar when one exists and installs it when you say so. Every update is checked against the project's signature before anything is installed, and your sessions and settings stay where they are. An administrator can turn updates off or set the schedule ([admin policy](../admin/update-check-policy.md))

To read what changed in earlier versions, choose **Release notes** under [Updates in Settings](settings.md#updates). It opens the project's releases page in your web browser and is only a link: Transitus does not check for updates when you use it

## Install an update

1. When a new version exists, the status bar shows a pill `Update 1.2.0 available`. Choose it, click the glowing application name in the title bar (or in the toolbar with the system title bar), or choose **Update now** in [Settings](settings.md#updates), to open the update window. It shows **Current version**, **Available version**, **Download size**, **What will happen** (a numbered list of steps) for your install type and the **Changelog** with its headings, lists and bold text (releases without formatted notes show plain text). **PageUp**, **PageDown**, **Home** and **End** scroll it, and Tab reaches the link buttons of release pages in it. When a release has no notes, the changelog links to the release page instead
2. Choose **Install now** (**Download now** for a Debian package). Transitus downloads the package, shows the progress in the same window and verifies it. **Close** closes the window and the download goes on. **Cancel download** stops it, and **Resume** continues where it left off
3. If sessions are open, Transitus asks first, in the same window: **Close N sessions and install**, or **Install on next start**. **Cancel** goes back. The question starts on **Cancel**, so a stray Enter never closes your sessions
4. Finish as your install type needs, see [what happens per install type](#what-happens-per-install-type)

While an update waits for you (a new version, a downloaded Debian package or a restart), the application name at the left end of the title bar glows in the theme's accent color and has a dot in front of it, and its tip names the update. The glow pulses slowly, and stays steady when the system asks for reduced motion. It is a button: click it, or reach it with **Tab** and press **Enter** or **Space**, to open the update window. With the system title bar, which Transitus cannot style, the name appears with the glow at the left end of the toolbar for as long as an update waits

The update window is a window of its own, so you can keep working in Transitus while it is open. It follows the whole update: the details, the download, the question about open sessions, a failure and the restart. It closes by itself when there is nothing left to show

The check itself only finds out that a newer version exists. Nothing is downloaded until you choose to install

![The update window with the current and available versions, the download size, the numbered steps of what will happen, the changelog and the Install now, Remind me tomorrow, Skip this version, Release page and Close buttons](../assets/screenshots/update.png)

## What the status bar says

The update state is a pill at the right end of the status bar, just left of the **Details** button when the active tab has one, so nothing overlaps the button. The pills share the row with the status text and keep their width, so the text gives way to them. From the left the right end reads the script failures pill, the warnings pill of the active session, the update pill and **Details**. Click the pill, or reach it with **Tab** (it comes after the warnings pill and before **Details**) and press **Enter**, to open the update window. The pill states the state in words as well as color: the primary color for a new version, the success color for an update that is ready (a downloaded package, a restart to finish, an install that waits), the warning color for a failure and the running color while a download or install is under way. With the status bar hidden the pill is not shown, and the glowing application name in the title bar still points to the update

Right-click a pill at the right end of the status bar to dismiss it: the update pill, the warnings pill, the script failures pill and the **No graphics device** pill. Hover a pill for the hint **Right-click to dismiss**. A dismissed pill comes back when what it says changes: a new update state or version (download progress alone does not count), a different set of warnings for that tab, a new script failure or a new state of the graphics device. A warnings pill dismissed on one tab stays visible on the others. Dismissing the script failures pill counts the failures as seen without opening the list, and dismissing the **Update X installed** notice pill removes it for good ([After an update](#after-an-update)). Dismissals last until Transitus closes. The input capture pill and the connection state do not react to a right-click

![The status bar with the Update 1.4.0 available pill at its right end, next to a 2 script failures pill](../assets/screenshots/status-pills.png)

| Pill | Meaning | Choose it to |
| --- | --- | --- |
| `Update X available` | A newer version exists | See the details and install |
| `Downloading update N percent` | The package is coming in | See progress, cancel |
| `Download paused` | The download was stopped | Resume |
| `Installing update` | The update is being applied | Wait |
| `Restart to finish the update` | Installed, takes effect on restart | **Restart now** or **Later** |
| `Update X downloaded` | A Debian package was downloaded and verified | Copy the install command |
| `Update X installs on next start` | You chose **Install on next start** | Install now instead |
| `Update X installs when sessions close` | Automatic mode waits for your last session to close | Install now instead |
| `Update failed` or `Update check failed` | See the sentence in the update window | **Retry** where offered |
| `Update X installed` or `Update X was not installed` | Result of a Windows Installer run, shown once on the next start | Read what to do next |

A check that fails in the background stays quiet until the third one in a row. A check you start yourself always reports its result

## After an update

The first start of a newer version shows the pill `Update 1.2.0 installed` in the status bar, however the update was installed: by Transitus, by a package or by copying a new version over the old one. It shows with updates turned off too

Choose the pill to read from which version to which Transitus was updated, and the changelog of the new version. The changelog comes with the program, so it shows offline and with updates turned off. It covers the installed version only; earlier versions are on the release page. A build without it, such as one from source, shows the versions alone. **Release page** opens that version's page on the releases site. **PageUp**, **PageDown**, **Home** and **End** scroll the changelog

![The update window after an update, with the old and the new version, the changelog and the Release page and Close buttons](../assets/screenshots/update-installed.png)

Right-click the pill, or choose **Close** or press Escape in the window, to dismiss the notice for good. Closing the window from the title bar keeps the pill. The notice also goes away when Transitus closes

There is no notice after a first install, after going back to an older version or in a development build. It appears again after the next update to a newer version, also one that follows a rollback. Installs of different versions that share one data folder show it each time the newer one starts after the older one. When a Windows Installer update fails, its own notice shows instead

## Check for an update yourself

While Transitus is up to date, click the application name at the left end of the title bar to check at once. Its tip reads `Transitus <version> - click to check for updates`. The click needs the pointer, and pressing and dragging the name still moves the window. The result is recorded under **Last check** in [Settings](settings.md#updates). When it says that Transitus is up to date but the release signature could not be checked, the server did not deliver the signed data of its newest release, so check again later. A new version shows the usual notice, and the name starts to glow. **Check now** in Settings runs the same check

To spare the update server, a manual check cannot start within 30 seconds of the start of the previous one, whichever of the two you used. A click in that time does nothing, and **Check now** in Settings is disabled with the note **Checked a moment ago - try again shortly**. With the system title bar the name is not a button while no update waits, so use **Check now**

Transitus checks once about 10 seconds after each start (when **Automatically check for updates** is on and updates are not turned off), then at the configured interval. An update found earlier is shown in the status bar straight away and replaced by the result of that check. Until then the update window shows its download size and changelog as not known yet and **Install now** is unavailable. **Check now** in the window checks at once, and the window shows the result

## What each button does

| Button | Effect |
| --- | --- |
| **Install now** | Starts the install. **Download now** for a Debian package, which only downloads |
| **Remind me tomorrow** | Hides this version from background checks for 24 hours |
| **Skip this version** | Hides this version from background checks until a newer one is released. **Check now** in Settings still shows it |
| **Release page** | Opens the release page in your browser (only an https page on the project's GitHub releases or on its GitLab release server opens) |
| **Check now** | Checks again for an update found before Transitus last closed, so it can be installed |
| **Close** | Closes the update window and changes nothing |
| **Open log folder** | Shows the log folder, or the installer log folder after a failed Windows Installer run |
| **Copy command** | Copies the `sudo apt install` command of a downloaded Debian package |
| **Restart now** / **Later** | Restarts into the new version now, or keeps working in the old one |

## What happens per install type

Settings shows your install type under **Updates** ([Settings](settings.md#updates))

| Install type | When you choose Install now | In automatic mode |
| --- | --- | --- |
| Windows MSI, per-user | Transitus asks to close, Windows Installer installs the update with only a progress window and Transitus starts again. No approval prompt | The same, inside the install window |
| Windows MSI, per-machine | Transitus asks to close, Windows asks for administrator approval (the UAC prompt), then Transitus closes while Windows Installer installs. Declining the prompt changes nothing | Never installs on its own: notify only |
| Windows portable zip, Linux tarball | The update is installed at once and takes effect when you restart. The previous version stays in `.transitus-update/rollback-<version>` next to the program, and your `data` folder is not touched | The same, inside the install window |
| AppImage | The `.AppImage` file is replaced and takes effect when you restart. The previous file stays next to it as `<file>.previous` | The same, inside the install window |
| Debian package | Transitus downloads and verifies the package, then shows the command to install it with root rights: `sudo apt install <file>.deb`. It never runs `sudo` itself | Never installs on its own |
| Flatpak | Not possible. The update window announces the release and offers the release page: install the new `.flatpak` file, or run `flatpak update` for a copy from a Flatpak repository ([Flatpak](../admin/flatpak.md#update)) | Notify only |
| Anything else (a development build, a moved program) | Not possible. The update window offers the release page | Notify only |

An update installs in the scope of the installed MSI, and no setting or policy changes that scope

With several Transitus windows open, only one of them installs a portable or AppImage update at a time. The others report that a restart is needed once it is installed

If an install fails part way, Transitus undoes the change. If it cannot fully undo it, the message names the folder that holds the previous files. A portable update that is cut off, for example by a power loss, is undone at the next start. So is a rollback to the previous version, and Transitus then offers it again. A file you put in the place of a moved one before that start is kept next to it, with `.set-aside` added to its name

## Notify or automatic

The default is notify: Transitus tells you about a new version and installs nothing until you say so. In **Settings**, **Update mode** can be set to **Automatic: install in a daily window** (default 02:00 to 04:00, local time, every day), unless an administrator manages it. **Install window days** limits the window to the days you tick (at least one stays ticked). A window that runs past midnight belongs to the day it starts on: a Saturday 23:00 to 02:00 window also covers Sunday until 02:00 even when Sunday is not ticked. In automatic mode Transitus installs only

- inside the window on one of the ticked days, and
- while no session is open. If an update comes due while you are connected, it waits until you close your last session, even if the window has ended by then, or until the next start

Versions you skipped or postponed, and versions that failed to start before, are never installed unattended

## If the new version does not start

After a portable or AppImage update, Transitus counts the starts of the new version until its main window has stayed up for 30 seconds. On the third start without that, a dialog asks whether to go back to the previous version. **Roll back to X** restores it and starts it. The failed version is still announced later, but never installed by itself. **Keep trying** asks again after three more starts. Nothing is reverted without your answer

If no dialog can be shown (no desktop, no dialog tool), Transitus prints the command and starts anyway. Run it from a terminal, with the installed `transitus` program, to go back

```bash
transitus --rollback-update
```

It prints `transitus: rolled back from <new> to <old>; start Transitus again` and exits 0, or exits 2 when no update is waiting for a healthy start, or 3 when the files could not be moved back. The Windows MSI and the Debian package have no rollback copy: see below

## Go back to an older version by hand

Your sessions and settings stay where they are

- Windows MSI: uninstall the newer version first, then run the older MSI. Windows Installer refuses to install an older version over a newer one
- Windows portable zip, Linux tarball: close Transitus, move the contents of `.transitus-update/rollback-<version>` back into the install folder and keep `data`. The replaced files of the newer version are in `.transitus-update/failed-<version>`
- AppImage: close Transitus and rename `<file>.previous` to `<file>`
- Flatpak: install the older `.flatpak` file over the newer one, with the same scope (`--user` or `--system`)
- Other cases: download the older release from the [releases page](https://github.com/rwobig93/Transitus/releases) and install it as for a first install

## Check from the command line

`transitus --check-for-updates` runs one check and prints one line. It downloads and installs nothing, opens no window and is safe while Transitus runs. It follows the same admin policy and proxy as the app

```bash
transitus --check-for-updates
```

```text
transitus 0.90.0: update available 0.91.0 (portable)
```

Add `--json` for one JSON line with `status`, `current_version`, `latest_version`, `install_kind` and `error_class`. The exit code tells the result and is not the `transitus-cli` code. See [update check policy](../admin/update-check-policy.md#check-from-a-script) for the table

## Update by hand

For a copy Transitus cannot update itself, or when updates are turned off

1. Open the releases page at <https://github.com/rwobig93/Transitus/releases> (the same files are on <https://gitlab.wobig.tech/applications/transitus/-/releases>)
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
| Flatpak, from a downloaded file | `transitus-<version>-linux-x86_64.flatpak` | `flatpak install --user ./transitus-<version>-linux-x86_64.flatpak`, or `--system` if you installed it for all users |

A Linux tarball install of version 1.9.1 or older rejects every update up to 1.9.1 with **Update failed** and the text `The download was rejected because it could not be verified`. Nothing is wrong with your install. The first release after 1.9.1 installs from the app, so choose **Check now** once it is out

## What Transitus checks and sends

- A check asks the project's GitHub releases over https for the latest stable release, and the GitLab release server when GitHub has no release to offer, is rate limiting, failing or unreachable, and sends nothing but a `User-Agent` of `Transitus/<version>` (the GitHub request adds the standard `Accept` and `X-GitHub-Api-Version` headers). Pre-releases are ignored. The default interval is 24 hours
- Before installing, Transitus verifies the release manifest's signature against keys built into it, refuses any version that is not newer than the one running, and checks the package's size and SHA-256 against the signed manifest. If anything fails, your installed version is left alone
- Release notes come from the signed manifest. They are still treated as untrusted: nothing in them is loaded, HTML shows as text and only links to release pages of the project can be opened
- Updates use the same proxy as your connections; [Proxy and firewall](../admin/update-check-policy.md#proxy-and-firewall) lists what a network has to allow
- Downloads, the update state and Windows Installer logs are in the `updates` folder of the data folder ([where files live](settings.md#where-files-live)). Transitus logs are in `logs`

## Next steps

- [Settings](settings.md#updates) to choose notify or automatic mode
- [Update check policy](../admin/update-check-policy.md) if your administrator manages updates
