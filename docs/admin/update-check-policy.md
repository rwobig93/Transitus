# Control update checks (admin policy)

Audience: administrators

## What it does

Transitus looks for new releases by asking the project's GitHub releases (`api.github.com`, over https only) for the latest stable release and, when it is newer than the installed version, for that release's manifest and its signature. When GitHub is rate limiting, answers with an error status (such as 404 for a missing release, or a 5xx server error) or cannot be reached, it asks the GitLab release server (`gitlab.wobig.tech`) instead, and verifies its release against the same keys. When GitLab does not answer with a release either, the check fails and is not reported as up to date. Release data that is invalid or fails its signature ends the check: GitLab is not asked. The request carries nothing but a `User-Agent` of `Transitus/<version>`; the GitHub request adds the standard `Accept: application/vnd.github+json` and `X-GitHub-Api-Version` headers. Pre-release tags are ignored. A check announces the update in the status bar and in Settings, and installs nothing by itself. Users install it from the notice, and what happens next depends on the install type and the update mode ([updates](../user/updates.md), [update mode](policy-reference.md#update-mode-values))

- Interval: a background check every 24 hours unless the policy sets another interval. Each launch also checks once, about 10 seconds after start, whatever the time since the last check
- Proxy: the system proxy settings, unless a custom proxy is configured, unless the `proxy` policy manages it, which wins over both. See [Proxy and firewall](#proxy-and-firewall)
- Manual checks: a user's **Check now** in Settings and a click on the application name in the title bar share one cooldown of 30 seconds from the start of the previous manual check. It is not configurable and applies even where the schedule is locked
- Rate limits: a server answer of 429, 502, 503 or 504 is retried a few times, honoring `Retry-After`, and is then given up until the next interval. GitHub allows 60 unauthenticated API requests per hour and address: an answer of 403 or 429 with no requests left is not retried and moves the check to the GitLab server
- Signatures: the manifest is verified against the minisign keys built into Transitus at check time, and again before an install. A release that fails is never announced. There is no setting to switch the verification off or to point Transitus at another server

## Setting it

| Setting | Windows (`HKLM\Software\Policies\Transitus`) | Linux (any `*.toml` in `/etc/transitus/policy.d/`) |
| --- | --- | --- |
| Turn checks off | `UpdatesEnabled` DWORD `0` (`1` keeps them on and locks that) | `updates_enabled = false` (`true` keeps them on and locks that) |
| Check interval | `UpdateCheckIntervalHours` DWORD `1` to `720` | `update_check_interval_hours = 1` to `720` |
| Update mode | `UpdateMode` and the install window values, see [policy-reference.md](policy-reference.md#update-mode-values) | `[update_mode]`, see [policy-reference.md](policy-reference.md#update-mode-values) |

What users see

| Policy | In Settings | Effect |
| --- | --- | --- |
| `UpdatesEnabled` = 0 | The Updates section shows only **Updates are turned off by your administrator** | No request to the update server at all, manual **Check now** included. Installs are refused. `transitus --check-for-updates` reports `disabled` |
| `UpdatesEnabled` = 1 | **Background checks** is on and locked | Users cannot turn the schedule off |
| Not set | **Background checks** is the user's choice, on by default | Checks run, and the user can also run **Check now** |
| `UpdateCheckIntervalHours`, `UpdateMode` | The row shows the value and is locked | |

Any other value (a DWORD other than 0 or 1 for the switch, an interval outside 1 to 720 hours, a wrong TOML type) is ignored: the setting stays unmanaged and the problem is reported as a policy issue

### Install only on chosen days

In `Auto` mode the install window can be limited to days of the week, in the machine's local time. On Windows `UpdateInstallWindowDays` is the sum of Monday 1, Tuesday 2, Wednesday 4, Thursday 8, Friday 16, Saturday 32 and Sunday 64 (no value means every day). On Linux `days` lists the names `mon` to `sun`. A window that crosses midnight belongs to the day it starts on. This installs on weekends from 01:00 to 05:00

```powershell
$key = "HKLM:\Software\Policies\Transitus"
New-ItemProperty -Path $key -Name UpdateMode -PropertyType String -Value "Auto" -Force | Out-Null
New-ItemProperty -Path $key -Name UpdateInstallWindowStartHour -PropertyType DWord -Value 1 -Force | Out-Null
New-ItemProperty -Path $key -Name UpdateInstallWindowEndHour -PropertyType DWord -Value 5 -Force | Out-Null
New-ItemProperty -Path $key -Name UpdateInstallWindowDays -PropertyType DWord -Value 96 -Force | Out-Null
```

```toml
[update_mode]
mode = "Auto"

[update_mode.install_window]
start_hour = 1
start_minute = 0
end_hour = 5
end_minute = 0
days = ["sat", "sun"]
```

## Keep updates off on centrally managed machines

When you deploy the MSI or the deb yourself, turn the in-app updater off and roll out new versions through your tooling

1. Set `UpdatesEnabled` = 0 (Windows) or `updates_enabled = false` (Linux). Groups of machines can be handled with the [Group Policy template](policy-reference.md#group-policy-templates)
2. Deploy each new MSI with your software distribution tool. A newer MSI replaces the installed version, see [deployment.md](deployment.md#upgrade-and-downgrade)

A per-machine MSI never installs an update on its own, but a user can start one from the notice and approve the UAC prompt, and a per-user MSI or a portable copy installs by itself in automatic mode. `UpdatesEnabled` = 0 stops all of these before anything is downloaded. Setting only `UpdateMode` = `Notify` leaves users free to start an install

## Proxy and firewall

Update traffic follows the proxy order in [deployment.md](deployment.md#proxy-configuration). What the updater can use

- With the proxy on `System`, the proxy comes from the environment (`ALL_PROXY`, `HTTPS_PROXY` or `HTTP_PROXY`, any case, with `NO_PROXY`) and, on Windows when none of these is set, from the current user's Internet Settings (`ProxyEnable`, `ProxyServer`, `ProxyOverride`)
- PAC files and WPAD auto-detection are not supported. Where a proxy is only reachable through a PAC file, set a custom proxy by policy
- A policy proxy and the system proxy carry no credentials, so a proxy that needs a user name and password blocks update traffic through them; allow the hosts below without authentication. A user's custom proxy with a vault credential (a password entry with a user name) authenticates update traffic while the vault is unlocked and connects without it while the vault is locked
- A SOCKS policy proxy resolves the server name at the proxy

Allow outbound https (TCP 443) to these hosts

| Host | Used for |
| --- | --- |
| `api.github.com` | The latest release (`/repos/rwobig93/Transitus/releases/latest`) |
| `github.com` | The release's manifest, signature and package links (`/rwobig93/Transitus/releases/download/...`) |
| `objects.githubusercontent.com`, `release-assets.githubusercontent.com` | The file storage GitHub redirects those downloads to |
| `gitlab.wobig.tech` | The fallback: the release API and the package downloads are both served from that origin (`/api/v4/projects/applications%2Ftransitus/...`) |

Transitus follows at most three redirects. A GitHub download may only be redirected between `github.com`, `objects.githubusercontent.com` and `release-assets.githubusercontent.com`, and any other target is refused, so these hosts are all that is needed. If you block GitHub, checks still work through `gitlab.wobig.tech`, after a failed attempt on each check, whether GitHub cannot be reached or a filter answers for it with an error page. The GitLab server may hand a download over to another host (for example object storage behind it), which must then be allowed too

## Check from a script

`transitus --check-for-updates [--json]` runs one check and prints one line, for deployment scripts and monitoring. It must be the first argument. It only checks: it downloads and installs nothing, writes no update state, opens no window and is safe while Transitus runs. It uses the settings the app would use, policy and proxy included, and a release build only asks the official sources. The user switch for background checks does not apply, a policy `UpdatesEnabled` = 0 does

```text
transitus 0.90.0: up to date
transitus 0.90.0: update available 0.91.0 (portable)
transitus 0.90.0: updates are turned off by policy
transitus 0.90.0: check failed (network)
```

| Exit code | Meaning |
| --- | --- |
| 0 | Up to date, or the latest release is not a stable one |
| 10 | A newer release with a valid signature is available |
| 11 | Updates are turned off by policy, no request was made |
| 12 | The check failed |
| 2 | Usage error: an unknown or repeated argument |
| 1 | Internal error: the data folder or the settings could not be read |

These are not the exit codes of `transitus-cli`. In the text line the word in brackets for an available update is the install type: `msi_per_user`, `msi_per_machine`, `portable`, `appimage`, `deb`, `flatpak` or `unknown`. The class after a failure is one of `network`, `proxy`, `rate_limited`, `server`, `invalid_release`, `untrusted` or `storage`

`--json` prints one JSON object on one line, with `latest_version` and `error_class` as `null` when they do not apply

```json
{"status":"available","current_version":"0.90.0","latest_version":"0.91.0","install_kind":"portable","error_class":null}
```

`status` is `up_to_date`, `available`, `disabled` or `failed`. Standard output never carries URLs or error text. The reason for a failure goes to standard error. On Windows `transitus.exe` is a GUI program that writes to the console it was started from, or to the file or pipe the output is redirected to, like `--run-script`. cmd.exe and PowerShell do not wait for a GUI program, so a script that needs the exit code waits explicitly:

```powershell
$check = Start-Process transitus -ArgumentList '--check-for-updates','--json' -Wait -PassThru -NoNewWindow
$check.ExitCode
```

In cmd.exe use `start /wait transitus --check-for-updates` and read `%ERRORLEVEL%`. A program that starts `transitus.exe` itself and waits for the process, with its output redirected, gets the output and the exit code directly

## Roll back a portable or AppImage update

After a portable or AppImage update that does not start well, `transitus --rollback-update` restores the previous version without asking. It works only until the new version has had a healthy start, prints `transitus: rolled back from <new> to <old>; start Transitus again` and exits 0. It exits 2 when no update is waiting for a healthy start and 3 when the files could not be moved back. The MSI and the Debian package have no such copy ([updates](../user/updates.md#if-the-new-version-does-not-start))
