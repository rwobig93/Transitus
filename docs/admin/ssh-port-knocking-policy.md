# Forbid SSH port knocking (admin policy)

Audience: administrators

## What it does

A port knock is a short sequence of connection attempts that Transitus sends to a server before it connects, so a firewall opens the SSH port (see [Port knocking](../user/sessions.md#port-knocking)). SSH, SFTP and SCP sessions, the file manager and their protocol profiles can carry one. An administrator can forbid it on machines where the firewall rules must not be probed from the user's computer

With `SshPortKnocking` set to `0` (Linux: `ssh_port_knocking = false`):

- No knock is ever sent, by SSH, SFTP, SCP or the file manager, whatever way the session got its sequence (a protocol profile, an import, a copied or hand-edited session file, a script)
- The connection goes ahead without the knock and the status bar of the tab says "Port knocking is turned off by your administrator" while the session has a sequence. This replaces the notice about a knock that is not sent through a jump host
- The session editor, the bulk editor and the protocol profile editor show the knock field with the lock badge. Saving a new or changed sequence is refused with the usual locked message; removing a sequence stays possible
- Scripts and the automation API cannot add or change a knock: `sessions.create`, `sessions.update`, `profiles.create` and `profiles.update` that do so are refused with "SSH port knocking is locked by the administrator policy". A write that clears a knock is always accepted

What stays:

- A stored sequence stays on the session or protocol profile, unused, and is sent again when the policy is removed
- Quick connects from the connect bar never knock, with or without the policy
- Sessions that already run are not touched: a knock is only sent while connecting, so an open tab gets no extra notice. The policy applies from the next connect, and a policy change reaches new tabs and reconnects once a setting is saved in Settings, with no restart

Unmanaged, `1` or `true` leaves the choice to each session

## Setting it

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, value `SshPortKnocking` | DWORD `0` forbids, `1` allows |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, key `ssh_port_knocking` | `false` forbids, `true` allows |

The Windows templates list it as **Allow SSH port knocking** under **Transitus**. Any other value (a DWORD other than 0 or 1, a non-boolean TOML value) is ignored: the policy stays unmanaged and the problem is reported as a policy issue

## Check

Read the value back (`Get-ItemProperty -Path "HKLM:SoftwarePoliciesTransitus"` on Windows, `cat /etc/transitus/policy.d/*.toml` on Linux), then start Transitus and open Settings. The section "Administrator policy problems" must not list `SshPortKnocking`; an entry there names the value, what was found and why it was rejected. [Apply policy and check it](deployment.md#apply-policy-and-check-it) shows the full procedure

## Related

- [Admin policy reference](policy-reference.md#what-each-setting-does) lists every setting and how locks combine with protocol profiles
- [Deploy Transitus](deployment.md) covers installing and applying policy
