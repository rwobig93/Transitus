# Forbid accepting changed server identities (admin policy)

Audience: administrators

## What it does

By default a user who connects to a server whose identity changed (a different VNC or RDP certificate or RA2 key than the pinned one, a different SSH host key than the one in known_hosts) sees a warning and may accept the new identity ("Update and connect", or the SSH "Trust the new key" flow after typing the new fingerprint)

With `forbid_changed_identity_update` turned on, the accept option is removed from all three prompts, which show "Your administrator does not allow accepting a changed server identity" and only offer Close. The refusal is enforced in the protocol layers as well, so it holds even if a prompt or an integration answers "accept". The old pin or known_hosts entry is kept. Unknown identities (first connection) are not affected and still prompt as usual

Unmanaged or `false` keeps the default behaviour (users may update)

## Setting it

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, value `ForbidChangedIdentityUpdate` | DWORD `1` forbids, `0` allows |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, key `forbid_changed_identity_update` | `true` forbids, `false` allows |

Any other value (a DWORD other than 0 or 1, a non-boolean TOML value) is ignored: the policy stays unmanaged and the problem is reported as a policy issue

## Recovering a legitimately changed server

Rotating a server certificate or host key then needs an administrator to clear the stored identity so that the user is asked about the new one. Run `transitus-cli forget-host` as the user whose data folder holds it, and let the user connect once to pin the new identity

```bash
transitus-cli forget-host --protocol ssh core-sw1.example.com            # lists the entries
transitus-cli forget-host --protocol ssh core-sw1.example.com --yes      # removes them
transitus-cli forget-host --protocol rdp 10.0.0.5 --port 3390 --yes
```

`--protocol` is `ssh`, `rdp`, `vnc` or `ftps`. Identities are stored per host and port: the command uses the protocol's standard port (22, 3389, 5900, 21) unless `--port` is given, and it does not read the user's sessions, so for a session on another port - also one it gets from a protocol profile - pass that port. It works while Transitus is running, and the next connection asks again. An entry in the user's own OpenSSH `~/.ssh/known_hosts` is only reported, with the `ssh-keygen -R` command that removes it. The options and exit codes are in [Run scripts from the command line and on a schedule](../user/cli-reference.md#forget-a-servers-stored-identity)

Briefly setting the policy to `0` and letting the user accept the new identity in the prompt also works, but needs the policy rollout twice

## Check

Read the value back (`Get-ItemProperty -Path "HKLM:SoftwarePoliciesTransitus"` on Windows, `cat /etc/transitus/policy.d/*.toml` on Linux), then start Transitus and open Settings. The section "Administrator policy problems" must not list `ForbidChangedIdentityUpdate`; an entry there names the value, what was found and why it was rejected. [Apply policy and check it](deployment.md#apply-policy-and-check-it) shows the full procedure

## Related

- [Admin policy reference](policy-reference.md#what-each-setting-does) lists every setting and how locks combine with protocol profiles
- [Deploy Transitus](deployment.md) covers installing and applying policy
