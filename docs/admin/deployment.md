# Deploy Transitus

Audience: administrators

Transitus ships as an MSI and a portable zip for Windows, and as a `.deb`, an AppImage, a Flatpak and a portable tarball for Linux. Every release is published at <https://github.com/rwobig93/Transitus/releases>. Policy is independent of the install type: the same registry key or policy directory applies to all of them ([policy-reference.md](policy-reference.md)), except the Flatpak, which reads no policy

## Choose and verify a package

| Target | Asset | Install type |
| --- | --- | --- |
| Windows, managed fleet | `transitus-<version>-windows-x86_64.msi` | MSI, per-machine |
| Windows, single user | the same MSI | MSI, per-user (default) |
| Windows, no installer | `transitus-<version>-windows-x86_64.zip` | portable |
| Debian and Ubuntu | `transitus-<version>-linux-x86_64.deb` | deb |
| Other Linux | `transitus-<version>-linux-x86_64.AppImage` or `.tar.gz` | AppImage, portable |
| Other Linux, sandboxed | `transitus-<version>-linux-x86_64.flatpak` | Flatpak |

None of the Windows binaries is Authenticode-signed, see [smartscreen-and-signing.md](smartscreen-and-signing.md). Integrity comes from the release `SHA256SUMS` and the minisign signature on `release-manifest.json`. Verify both before you stage a package (the [release process](../dev/release-process.md) shows the commands)

## Windows MSI

The MSI is one package that installs per user by default and per machine on request. Opened by double-click it runs a short wizard: install folder, shortcut and sign-in options, and a "Launch Transitus" box on the last page. The wizard has no scope choice, so scope is chosen on the command line. Silent (`/qn`) and passive (`/passive`) installs show no wizard and never start Transitus

### Silent install per machine

Run from an elevated prompt, or from a software distribution tool that runs as SYSTEM

```bat
msiexec /i transitus-<version>-windows-x86_64.msi /qn /norestart ALLUSERS=1 MSIINSTALLPERUSER="" /l*v "%TEMP%\transitus-install.log"
```

From PowerShell, keep the empty value inside one argument string

```powershell
Start-Process -FilePath msiexec.exe -Wait -ArgumentList '/i "C:\stage\transitus-<version>-windows-x86_64.msi" /qn /norestart ALLUSERS=1 MSIINSTALLPERUSER="" /l*v "C:\Windows\Temp\transitus-install.log"'
```

### Silent install per user

No elevation is needed and only the installing account gets Transitus

```bat
msiexec /i transitus-<version>-windows-x86_64.msi /qn /norestart /l*v "%TEMP%\transitus-install.log"
```

A fleet normally wants per machine: a per-user install has to be repeated for every account. Install either scope on a computer, not both for the same user. Transitus finds out which one it runs from by asking Windows Installer, and two matching installs make that ambiguous, so the update engine then refuses to touch it

### Properties

These are the properties you can set (`packaging/wix/main.wxs`). The package has no feature selection and no property that reads policy

| Property | Value | Effect |
| --- | --- | --- |
| `ALLUSERS` | `1` | Per-machine install. The package is authored as per-user-or-machine, so Windows Installer's own default of `2` applies when you omit it |
| `MSIINSTALLPERUSER` | `""` (empty) | Pair it with `ALLUSERS=1`, as above. The default is `1` (per-user) |
| `APPLICATIONFOLDER` | a folder | The install folder (`Transitus` under Program Files for the chosen scope). A folder given here is remembered and kept by upgrades, see [Upgrade and downgrade](#upgrade-and-downgrade) |
| `SC_STARTMENU` | `1` or `0`, default `1` | A Start menu shortcut, which is also what makes Transitus findable in Windows search |
| `SC_DESKTOP` | `1` or `0`, default `0` | A desktop shortcut |
| `START_AT_SIGNIN` | `1` or `0`, default `0` | Starts Transitus when a user signs in (a `Transitus` value under `Software\Microsoft\Windows\CurrentVersion\Run`, for every user on a per-machine install) |
| `LAUNCH_AFTER_INSTALL` | `1` or `0`, default `1` | Only pre-ticks "Launch Transitus" on the wizard's last page. Silent and passive installs never start Transitus |

The four choices are remembered and applied again by every later install and upgrade, including silent ones and the in-app updater's. A property on the command line wins over the remembered value, and the remembered value wins over the default. Use `0` to turn a choice off, for example a per-machine install with a desktop shortcut and no Start menu shortcut

```bat
msiexec /i transitus-<version>-windows-x86_64.msi /qn /norestart ALLUSERS=1 MSIINSTALLPERUSER="" SC_DESKTOP=1 SC_STARTMENU=0
```

Standard Windows Installer switches work as usual: `/qn` for silent, `/norestart`, `/l*v <file>` for a verbose log, and `/x <msi>` to uninstall. Exit code `0` is success and `3010` is success with a restart pending, anything else is a failure to look up in the log

### What the MSI installs

Into the install folder: `transitus.exe`, `transitus-cli.exe`, `LICENSE`, `THIRD-PARTY-NOTICES`, and the `python-runtime`, `python-client` and `builtin-scripts` folders the script runner and the Scripts panel use (see [Built-in scripts](#built-in-scripts)). It does not add the folder to `PATH`

Depending on the choices above it adds a `Transitus` shortcut to the Start menu and to the desktop (the user's own for a per-user install, the shared ones for a per-machine install) and the `Run` value for the sign-in start

Under `Software\Transitus` (`HKCU` for a per-user install, `HKLM` for a per-machine one) it writes `InstallFolder`, `StartMenuShortcut`, `DesktopShortcut` and `StartAtSignIn`, which remember the folder and the choices for upgrades. In `HKCU\Software\Transitus` it also writes `LaunchAfterInstall` and, for each shortcut it creates, `StartMenuShortcutInstalled` or `DesktopShortcutInstalled`. The uninstall removes the shortcuts, the `Run` value and these values. It does not create or touch the policy key

### Upgrade and downgrade

Installing a newer MSI replaces the installed version (a major upgrade that removes the old product first). Installing an older version over a newer one stops with "A newer version of Transitus is already installed", so uninstall first to go back

A custom install folder survives upgrades, including the ones the in-app updater runs. Install once with `APPLICATIONFOLDER`, for example `msiexec /i transitus-<version>-windows-x86_64.msi /qn /norestart APPLICATIONFOLDER="D:\Tools\Transitus"`, and every later MSI installs into the same folder without the property. The folder is read from the `InstallFolder` registry value of the same scope, and only while that folder still exists. To move to another folder, pass `APPLICATIONFOLDER` again on the next install (the command line always wins and the new folder is remembered), or uninstall and install again

The shortcut and sign-in choices survive upgrades the same way: an upgrade without the properties applies the remembered ones, and an upgrade with them changes and remembers the new choice. A manual upgrade through the wizard starts with the remembered choices ticked, "Launch Transitus" included

The in-app updater uses the same MSI and keeps the scope it was installed with. It runs the MSI without the wizard and starts Transitus again itself once the update is installed, as before. A per-user install updates without an approval prompt, and a per-machine install asks for administrator approval and is never updated without a person starting it. If you deploy the MSI centrally, turn the updater off ([update-check-policy.md](update-check-policy.md#keep-updates-off-on-centrally-managed-machines)). It records the Windows Installer result and tells the user once on the next start

## Windows portable zip

Extract the zip anywhere writable and run `transitus.exe`. The empty `portable` file next to the executable keeps settings and data under the extracted folder instead of the user profile. Policy is still read from `HKLM`, so a machine-wide policy applies to portable copies too

## Debian package

```sh
sudo apt install ./transitus-<version>-linux-x86_64.deb
```

`sudo dpkg -i` also works but does not fetch dependencies. The package installs `/usr/bin/transitus`, `/usr/bin/transitus-cli`, the notices under `/usr/share/doc/transitus/`, the application launcher entry and icon under `/usr/share/applications/` and `/usr/share/icons/hicolor/`, and the Python runner support and the built-in scripts under `/usr/lib/transitus/`. It does not create `/etc/transitus/policy.d/`

The package declares its shared-library dependencies automatically (cargo-deb `$auto`, plus `libudev1` and `libcrypt1` explicitly; the bundled Python runtime links only glibc and `libcrypt1`, everything else it needs ships inside it) and recommends `libgssapi-krb5-2`, `pcscd` and `xdg-desktop-portal | zenity` (a file-chooser provider for the open and save dialogs), which `apt install` pulls in unless recommends are disabled. Everything else is a runtime requirement you set up yourself where you use the feature

| Feature | Needs |
| --- | --- |
| Smart cards | `pcscd` running and a polkit rule, see [smartcard-linux.md](smartcard-linux.md) |
| Kerberos single sign-on | `libgssapi-krb5-2` (Debian and Ubuntu) or `krb5-libs` (Fedora). Without it the method is skipped, nothing else changes |
| FIDO keys | access to `/dev/hidraw*` (systemd 244 and later grants it to the signed-in user) |

A deb install never updates itself: a new version is announced, its package is downloaded and verified, and a person installs it with root rights ([updates](../user/updates.md)). To manage deb updates through your own tooling, turn the in-app checks off ([update-check-policy.md](update-check-policy.md#keep-updates-off-on-centrally-managed-machines))

## AppImage and Linux tarball

```sh
chmod +x transitus-<version>-linux-x86_64.AppImage
./transitus-<version>-linux-x86_64.AppImage
```

The tarball is extracted and run in place, with the same `portable` marker as the Windows zip. Both read policy from `/etc/transitus/policy.d/`, as the deb does. An AppImage that updates itself replaces the `.AppImage` file and keeps the old one next to it as `<file>.previous`

An AppImage cannot declare dependencies and the tarball is not installed by a package manager, so neither pulls in a file-chooser provider. The host needs an XDG desktop portal for file choosers (for example `xdg-desktop-portal-gtk`) or `zenity`, otherwise the open and save dialogs do not appear

Both also need the host's ALSA library (`libasound.so.2`, package `libasound2` or `libasound2t64`), which every desktop install has: Transitus links it for RDP audio output and does not start without it. AppImages never bundle it, so it matches the host's sound setup (PipeWire and PulseAudio play through its plugins)

## Flatpak

Install for all users of a computer

```sh
sudo flatpak install --system ./transitus-<version>-linux-x86_64.flatpak
```

The sandbox does not read `/etc/transitus/policy.d/`, so no policy applies: do not deploy the Flatpak where policy must hold. It never updates itself: install the next file the same way. The runtime, permissions and limits are in [Flatpak](flatpak.md)

## Built-in scripts

Every package carries a read-only `builtin-scripts` folder with the scripts the Scripts panel lists as Built-in (the `linux` scripts, run through the bundled Python runtime), plus the `transitus_sysadmin` helper they import inside `python-client`. Where the folders land:

| Package | Location |
| --- | --- |
| MSI | the install folder, next to `transitus.exe` |
| Windows zip, Linux tarball | next to the executable in the extracted folder |
| Debian package | `/usr/lib/transitus/builtin-scripts` |
| AppImage | `usr/lib/transitus/builtin-scripts` inside the image |
| Flatpak | `/app/lib/transitus/builtin-scripts` inside the sandbox |

The tests and fixtures of the scripts are not shipped. The folder is replaced with the application on every upgrade and the updater does not copy it anywhere. There is no policy for it: deleting the folder removes the built-in scripts from the panel and nothing else changes, and a per-machine install keeps it read-only for standard users

The scripts are Python scripts, so they need the local automation API: with `local_api_enabled` off ([local-api-policy.md](local-api-policy.md)) they do not run, from the Scripts panel or from `transitus-cli`. They declare the scopes `sessions:read tabs:read tabs:exec ui:prompt`, plus `tabs:write` for the scripts that can change a host, and never `tabs:any`, so a run reaches only the tab it was started from. They act on the host behind an SSH tab with that user's own rights and ask for `sudo` themselves. What each script runs is in [Built-in scripts](../user/builtin-scripts.md)

## Apply policy and check it

The steps below turn update checks off and confirm that Transitus accepted the policy. With `UpdatesEnabled` = 0 the Updates section of the Settings window shows only "Updates are turned off by your administrator". To prove the policy file is being read, the steps pair it with `Theme`, which shows as locked in the Settings window

### Windows

1. Write the values

   ```powershell
   $key = "HKLM:\Software\Policies\Transitus"
   New-Item -Path $key -Force | Out-Null
   New-ItemProperty -Path $key -Name UpdatesEnabled -PropertyType DWord -Value 0 -Force | Out-Null
   New-ItemProperty -Path $key -Name Theme -PropertyType String -Value "Dark" -Force | Out-Null
   ```

2. Read them back

   ```powershell
   Get-ItemProperty -Path "HKLM:\Software\Policies\Transitus"
   ```

   `UpdatesEnabled` must be `0` and be a DWORD, `Theme` a string

3. Start Transitus and open Settings. The Theme row must show "Locked by administrator policy". The section "Administrator policy problems" must not appear: an entry there names the value, what was found and why it was rejected

### Linux

1. Create the policy directory and file, owned by root

   ```sh
   sudo install -d -m 0755 -o root -g root /etc/transitus/policy.d
   printf 'updates_enabled = false\ntheme = "Dark"\n' | sudo tee /etc/transitus/policy.d/10-transitus.toml
   sudo chown root:root /etc/transitus/policy.d/10-transitus.toml
   sudo chmod 0644 /etc/transitus/policy.d/10-transitus.toml
   ```

2. Check the owner and mode of the directory and the file. Transitus ignores the directory unless root owns it and group and others cannot write to it, and skips a file that root does not own, that group or others can write to, or that is a symlink

   ```sh
   stat -c '%U:%G %a %n' /etc/transitus/policy.d /etc/transitus/policy.d/*.toml
   ```

3. Start Transitus and open Settings, with the same expectations as on Windows. If nothing is locked, look in the Administrator policy problems list or in the log for "admin policy: untrusted policy directory ignored", "admin policy: untrusted policy file ignored" (each names the path and the reason) or "failed to parse admin policy file". Logs are daily files named `transitus.*` in `%LOCALAPPDATA%\Transitus\logs` on Windows and in `${XDG_DATA_HOME:-~/.local/share}/Transitus/logs` on Linux

### Turn off the things you may not want

| To disable | Set | Notes |
| --- | --- | --- |
| Update checks | `UpdatesEnabled` = 0, or `updates_enabled = false` | [update-check-policy.md](update-check-policy.md) |
| Local scripting API | `LocalApiEnabled` = 0, or `local_api_enabled = false` | [local-api-policy.md](local-api-policy.md) |
| Terminal clipboard writes (OSC 52) | `Osc52Policy` = `Deny`, or `osc52_policy = "Deny"` | Prompt asks every time. The default is Allow |
| Session transcript logging | `SessionLoggingDefault` = 0, or `session_logging_default = false` | Forbids it for every session. `1` only makes logging the starting point, see [Locks and protocol profiles](policy-reference.md#locks-and-protocol-profiles) |
| Accepting changed server identities | `ForbidChangedIdentityUpdate` = 1 | [changed-identity-policy.md](changed-identity-policy.md) |
| Unattended vault unlock for headless runs | `ForbidUnattendedVaultUnlock` = 1, or `forbid_unattended_vault_unlock = true` | Refuses `transitus-cli vault unattended enable` and stops a key turned on earlier from being used, see [policy-reference.md](policy-reference.md#what-each-setting-does) |
| Scripts reading or writing script secrets | `ForbidScriptSecrets` = 1, or `forbid_script_secrets = true` | Every `secrets.get` and `secrets.set` of a script is refused; the secrets stay in the vault, see [policy-reference.md](policy-reference.md#what-each-setting-does) |
| Scripts running on their own (on app start, unlock, schedule or interval) | `ForbidScriptTriggers` = 1, or `forbid_script_triggers = true` | Manual runs, button bars and the command line are unaffected, see [policy-reference.md](policy-reference.md#what-each-setting-does) |
| RDP clipboard, drives, smart cards | `RdpClipboard`, `RdpDriveRedirection`, `RdpSmartCardRedirection` = 0 | [rdp-smartcard-sign-in.md](rdp-smartcard-sign-in.md) |
| Legacy SSH algorithms | not available | No policy key exists, see [policy-reference.md](policy-reference.md#controls-that-have-no-policy-key) |
| Diagnostic logging | not available | `LogLevel` has no off value |

## Proxy configuration

Which proxy Transitus uses is decided in this order, first match wins

1. Admin policy, when `ProxyMode` / `proxy` is set. This wins over everything, a policy of `System` included
2. The user's own custom proxy setting
3. The system default

| Where the traffic comes from | `System` means | `Custom` means |
| --- | --- | --- |
| SSH, Telnet, VNC and RDP sessions | The operating system proxy, read at every connection attempt (see below). Without one the connection is direct | Route through the configured HTTP or SOCKS proxy unless the session has its own jump host or proxy |
| Update checks and downloads | The operating system proxy: environment variables and, on Windows, the Internet Settings registry | The configured proxy (SOCKS resolves names at the proxy) |

### The system proxy

Sessions and update checks read the same sources. The first source that has a proxy wins

1. The environment variables `ALL_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`, `SOCKS_PROXY` and `NO_PROXY`. The lowercase name is read before the uppercase one. A value is `host:port` or a URL with the scheme `http://`, `socks5://`, `socks5h://`, `socks4://` or `socks4a://`
2. On Windows only, with none of those set: the Internet Settings of the current user (`ProxyEnable`, `ProxyServer`, `ProxyOverride`). `ProxyServer` is `host:port` or `http=host:port;https=host:port;socks=host:port`

For an SSH, Telnet, VNC or RDP connection the proxy is chosen in this order: the `SOCKS_PROXY` or `socks=` entry, `ALL_PROXY` or the single `host:port` entry, the HTTPS entry, the HTTP entry. An HTTP proxy is used through `CONNECT`, so it must allow `CONNECT` to the port of the target (22, 3389, 5900 and so on)

Hosts that skip the proxy: loopback addresses and `localhost` always, then everything on `NO_PROXY` or `ProxyOverride`. Entries are separated by commas or semicolons and can be `*`, a host name (which also covers its subdomains), `.example.com` (subdomains only), `*.example.com`, an IPv4 or IPv6 address, a CIDR range such as `10.0.0.0/8`, `host:port`, and on Windows `<local>` for names without a dot. With a jump host in front of the target, the check is made against the first host the connection dials

Not supported: PAC and WPAD scripts (a proxy set only through `AutoConfigURL` is ignored), the GNOME and KDE proxy settings (set the environment variables instead), `https://` proxy URLs (the setting is skipped and a warning is logged), and proxy credentials, including a user name or password inside a proxy URL (a SOCKS4 or SOCKS4a system proxy is used with an empty user id). At the Debug log level each connection logs which source and proxy host it used. Credentials are never logged

When policy manages the proxy, the per-session jump host field is locked in the session editor and for scripts using the local API, because it could route around the proxy. Proxy credentials are never part of a policy proxy, so update checks through it are unauthenticated. Update traffic has no PAC or WPAD support and needs outbound https to `api.github.com`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com` and, as the fallback, `gitlab.wobig.tech`, see [Proxy and firewall](update-check-policy.md#proxy-and-firewall)

```powershell
$key = "HKLM:\Software\Policies\Transitus"
New-ItemProperty -Path $key -Name ProxyMode -PropertyType String -Value "Custom" -Force | Out-Null
New-ItemProperty -Path $key -Name ProxyKind -PropertyType String -Value "Http" -Force | Out-Null
New-ItemProperty -Path $key -Name ProxyHost -PropertyType String -Value "proxy.example.com" -Force | Out-Null
New-ItemProperty -Path $key -Name ProxyPort -PropertyType DWord -Value 3128 -Force | Out-Null
```

## Test before you roll out

- Run the silent install commands once on a pilot machine before you stage them for a fleet
- Load the Group Policy template into a test environment first ([policy-reference.md](policy-reference.md#group-policy-templates))
- The property list comes from `packaging/wix/main.wxs` and `packaging/wix/README`
