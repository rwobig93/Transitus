# Forbid SSH forwarding (admin policy)

Audience: administrators

## What it does

An SSH session can forward ports, forward the local SSH agent and forward X11. Each of these gives the remote host, or other machines on the network, a way back to the user's computer. Four independent switches let an administrator turn them off:

| Switch | Registry value (DWORD) | TOML key | `0` or `false` forbids |
| --- | --- | --- | --- |
| Port forwarding | `SshPortForwarding` | `ssh_port_forwarding` | every local, remote and dynamic (SOCKS) forward |
| Forwards beyond loopback | `SshNonLoopbackBinds` | `ssh_non_loopback_binds` | a forward that listens beyond loopback, even when the forward has its own opt-in. This covers a SOCKS forward on a LAN address, which would be an open proxy without SOCKS authentication |
| Agent forwarding | `SshAgentForwarding` | `ssh_agent_forwarding` | forwarding the local SSH agent |
| X11 forwarding | `SshX11Forwarding` | `ssh_x11_forwarding` | X11 forwarding, untrusted and trusted |

`1` or `true`, or no value, leaves the choice to each session (a forward beyond loopback still needs its own opt-in). An allowed agent forward lets the remote host only list the agent's keys and ask it to sign; requests to add, remove or lock keys are refused. A forbidden feature behaves the same way everywhere:

- The session editor shows the field with the lock badge and the stored value. A stored value stays on the session but is never used. Saving a session that has a forward beyond loopback is refused while `SshNonLoopbackBinds` is `0`; change the listen address to a loopback address first
- Scripts and the automation API cannot add what is forbidden: a write that adds a forward, turns agent forwarding or X11 on, or adds a forward beyond loopback is refused with "... is locked by the administrator policy". A write that removes forwards or turns a feature off is always accepted
- A connection enforces the policy whatever way the session got there (an import, a copied session file, a hand-edited file, a script). The session connects without the forbidden feature, and the status bar says so until the tab closes:
  - "Port forwarding is turned off by your administrator" (one notice, no listener is opened)
  - "Agent forwarding is turned off by your administrator"
  - "X11 forwarding is turned off by your administrator"
  - a forward beyond loopback is refused on its own with the reason, and the session's other forwards still start
- Quick connects never use forwarding
- Sessions that already run are not touched; the policy applies from the next connect, and a policy change reaches new tabs and reconnects once a setting is saved in Settings, with no restart

## Setting it

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, the registry values above | DWORD `0` forbids, `1` allows |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, the TOML keys above | `false` forbids, `true` allows |

The Windows templates group the four policies under **Transitus > SSH forwarding**. Any other value (a DWORD other than 0 or 1, a non-boolean TOML value) is ignored: that switch stays unmanaged and the problem is reported as a policy issue

## Not covered

- Per-host allow lists: a switch applies to every SSH session
- The trusted X11 confirmation, which is a separate per-connection step; with X11 forwarding turned off by the policy users are not asked
- SFTP, SCP and the rest of the SSH session are not affected

## Check

Read the value back (`Get-ItemProperty -Path "HKLM:SoftwarePoliciesTransitus"` on Windows, `cat /etc/transitus/policy.d/*.toml` on Linux), then start Transitus and open Settings. The section "Administrator policy problems" must not list `SshPortForwarding`; an entry there names the value, what was found and why it was rejected. [Apply policy and check it](deployment.md#apply-policy-and-check-it) shows the full procedure

## Related

- [Admin policy reference](policy-reference.md#what-each-setting-does) lists every setting and how locks combine with protocol profiles
- [Deploy Transitus](deployment.md) covers installing and applying policy
