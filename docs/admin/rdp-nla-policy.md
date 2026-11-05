# Forbid RDP sessions without NLA (admin policy)

Audience: administrators

## What it does

By default an RDP session uses Network Level Authentication (NLA). A user can turn NLA off for one session ("Require Network Level Authentication" on the RDP tab of the session editor) so it connects with TLS only and shows the server's own sign-in screen. Without NLA that screen is exposed to everyone who can reach the server

With `RdpAllowTlsOnly` set to `0` (Linux: `rdp_allow_tls_only = false`) no session may run without NLA:

- The session editor locks the choice to NLA and shows the lock badge. A session already stored as TLS only opens with the choice locked and a notice that it will not connect until it is saved; saving it sets NLA
- Scripts and the automation API cannot save a TLS-only session: the write is refused with "RDP without NLA is locked by the administrator policy". Saving a session with NLA is always accepted
- A TLS-only session is refused when it connects, whatever way it got there (an import, a copied session file, a hand-edited file). The tab shows "The administrator policy requires NLA for RDP" and Transitus neither connects with TLS only nor falls back to NLA. Quick connects always use NLA
- Sessions that already run are not touched; the policy applies from the next connect, and a policy change reaches new tabs and reconnects once a setting is saved in Settings, with no restart

Unmanaged, `1` or `true` leaves the choice to each session, as before

## Setting it

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, value `RdpAllowTlsOnly` | DWORD `0` forbids, `1` allows |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, key `rdp_allow_tls_only` | `false` forbids, `true` allows |

Any other value (a DWORD other than 0 or 1, a non-boolean TOML value) is ignored: the policy stays unmanaged and the problem is reported as a policy issue

## Smart card sign-in

Smart card sign-in without NLA is a separate option with its own policy (`RdpSmartCardNlaFallback`, see [rdp-smartcard-sign-in.md](rdp-smartcard-sign-in.md)). `RdpAllowTlsOnly` does not forbid it: a session that signs in with its card still turns NLA off for itself. To require NLA everywhere, set both policies to `0`

## Check

Read the value back (`Get-ItemProperty -Path "HKLM:SoftwarePoliciesTransitus"` on Windows, `cat /etc/transitus/policy.d/*.toml` on Linux), then start Transitus and open Settings. The section "Administrator policy problems" must not list `RdpAllowTlsOnly`; an entry there names the value, what was found and why it was rejected. [Apply policy and check it](deployment.md#apply-policy-and-check-it) shows the full procedure

## Related

- [Admin policy reference](policy-reference.md#what-each-setting-does) lists every setting and how locks combine with protocol profiles
- [Deploy Transitus](deployment.md) covers installing and applying policy
