# Forbid local shell sessions (admin policy)

Audience: administrators

## What it does

A local shell session opens a command prompt of the signed-in user on the computer that runs Transitus, in a tab. On locked-down or kiosk machines that is a way out of the managed set of remote sessions, so an administrator can turn it off

With `LocalShellSessions` set to `0` (Linux: `local_shell_sessions = false`):

- No example local session is created on first run
- Typing `localhost` in the connect bar keeps its network meaning, as before local shells existed
- A saved local shell session does not open: its tab shows "Local shells are turned off by your administrator"
- The session editor does not offer the local shell kind for new sessions
- Scripts and the automation API refuse to create, open or drive a local shell

What stays:

- Saved local shell sessions stay on disk and work again when the policy is removed
- SSH and Telnet sessions to `localhost` are not affected
- Shells that already run are not touched; the policy applies from the next connect, and a policy change reaches new tabs and reconnects once a setting is saved in Settings, with no restart

Unmanaged, `1` or `true` leaves local shells available

## Setting it

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, value `LocalShellSessions` | DWORD `0` forbids, `1` allows |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, key `local_shell_sessions` | `false` forbids, `true` allows |

The Windows templates list it as **Allow local shell sessions** under **Transitus**. Any other value (a DWORD other than 0 or 1, a non-boolean TOML value) is ignored: the policy stays unmanaged and the problem is reported as a policy issue

## Check

Read the value back (`Get-ItemProperty -Path "HKLM:SoftwarePoliciesTransitus"` on Windows, `cat /etc/transitus/policy.d/*.toml` on Linux), then start Transitus and open Settings. The section "Administrator policy problems" must not list `LocalShellSessions`; an entry there names the value, what was found and why it was rejected. [Apply policy and check it](deployment.md#apply-policy-and-check-it) shows the full procedure

## Related

- [Admin policy reference](policy-reference.md#what-each-setting-does) lists every setting and how locks combine with protocol profiles
- [Deploy Transitus](deployment.md) covers installing and applying policy
