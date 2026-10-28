# Cap terminal scrollback (admin policy)

Audience: administrators who manage Transitus through the admin policy (Windows registry or Linux policy files)

## What it does

A terminal tab keeps a history of lines that scrolled off the screen, up to the **Scrollback lines** value of its session or protocol profile (10,000 unless set, never more than 100,000). The history sits in memory and can hold output a user would rather not leave behind on a shared or kiosk machine. An administrator can set a lower limit for every terminal

With `TerminalScrollbackMaxLines` set to a number from `0` to `100000` (Linux: `terminal_scrollback_max_lines = 20000`):

- A terminal keeps the smaller of its own limit and the cap; `0` keeps no history at all
- The session editor, the bulk editor and the protocol profile editor show "Limited to N lines by your administrator" on the scrollback field and refuse a larger value with that message, rather than quietly lowering it
- A value above the cap that is already stored stays on the session or profile and is used up to the cap
- Scripts and the automation API may still store a larger value, but a read of the effective value (`sessions.get_effective`) reports the capped number
- A new tab or a reconnect starts with the cap. An open tab follows when settings are saved in Settings: a cap smaller than the history it holds drops the oldest lines at once. Lines dropped that way do not come back when the policy is removed; the stored limit then applies to new output

Unmanaged, each session keeps what its own or inherited limit says

## Setting it

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, value `TerminalScrollbackMaxLines` | DWORD `0` to `100000` |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, key `terminal_scrollback_max_lines` | integer `0` to `100000` |

The Windows templates list it as **Maximum terminal scrollback lines** under **Transitus**. A value outside the range (or of the wrong type) is never clamped: the setting stays unmanaged and the problem is reported as a policy issue
