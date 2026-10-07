# Control update checks (admin policy)

Audience: administrators who manage Transitus through the admin policy (Windows registry or Linux policy files)

## Status

In-app update checks and installs are not active in this build: no part of the app calls the update engine yet. The keys below are parsed, range-checked and enforced by the engine, so they take effect as soon as the app uses it, but today they change nothing a user can see. The rest of this page describes the engine's behaviour. The update mode (`UpdateMode`, notify or automatic with a daily install window) is covered in [policy-reference.md](policy-reference.md#update-mode-values) and for users in [updates](../user/updates.md)

## What it does

Transitus looks for new releases by asking the release server (`gitlab.wobig.tech`, over https only) for the latest stable release and, when it is newer than the installed version, for that release's manifest. The request carries nothing but a `User-Agent` of `Transitus/<version>`. Pre-release tags are ignored. Nothing is downloaded or installed by the check itself

- Interval: a check every 24 hours unless the policy sets another interval
- Proxy: the system proxy settings, unless a custom proxy is configured, unless the `proxy` policy manages it, which wins over both
- Rate limits: a server answer of 429 or 503 is retried a few times, honoring `Retry-After`, and is then given up until the next interval

## Setting it

| Setting | Windows (`HKLM\Software\Policies\Transitus`) | Linux (any `*.toml` in `/etc/transitus/policy.d/`) |
| --- | --- | --- |
| Turn checks off | `UpdatesEnabled` DWORD `0` (`1` keeps them on and locks that) | `updates_enabled = false` (`true` keeps them on and locks that) |
| Check interval | `UpdateCheckIntervalHours` DWORD `1` to `720` | `update_check_interval_hours = 1` to `720` |

With checks turned off Transitus makes no request to the update server at all. Any other value (a DWORD other than 0 or 1 for the switch, an interval outside 1 to 720 hours, a wrong TOML type) is ignored: the setting stays unmanaged and the problem is reported as a policy issue
