# Forbid accepting changed server identities (admin policy)

Audience: administrators who manage Transitus through the admin policy (Windows registry or Linux policy files)

## What it does

By default a user who connects to a server whose identity changed (a different VNC or RDP certificate or RA2 key than the pinned one, a different SSH host key than the one in known_hosts) sees a warning and may accept the new identity ("Update and connect", or the SSH "Trust the new key" flow after typing the new fingerprint)

With `forbid_changed_identity_update` turned on, the accept option is removed from all three prompts, which show "Your administrator does not allow accepting a changed server identity" and only offer Close. The refusal is enforced in the protocol layers as well, so it holds even if a prompt or an integration answers "accept". The old pin or known_hosts entry is kept. Unknown identities (first connection) are not affected and still prompt as usual

Unmanaged or `false` keeps today's behaviour (users may update)

## Setting it

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, value `ForbidChangedIdentityUpdate` | DWORD `1` forbids, `0` allows |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, key `forbid_changed_identity_update` | `true` forbids, `false` allows |

Any other value (a DWORD other than 0 or 1, a non-boolean TOML value) is ignored: the policy stays unmanaged and the problem is reported as a policy issue

## Recovering a legitimately changed server

Rotating a server certificate or host key then needs an administrator to update the stored identity: remove the old entry from the Transitus pin file or known_hosts store in the user's data directory, or briefly set the policy to `0`, and let the user connect once to pin the new identity
