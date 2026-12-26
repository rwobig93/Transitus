# Turn off the local automation API (admin policy)

Audience: administrators

## What it does

Transitus serves a local automation API (JSON-RPC) that scripts and command-line tools use to drive a running instance. It is on by default and reachable only by the signed-in user on the same machine:

- Windows: a named pipe `\\.\pipe\transitus-api-<user SID>` whose access list allows only that user, with remote clients refused
- Linux: a socket at `$XDG_RUNTIME_DIR/transitus/api.sock`, the directory readable only by the user (mode 0700) and the socket mode 0600. Without `XDG_RUNTIME_DIR` the API does not start; it never uses `/tmp`

Every connection must also present the owner token, which Transitus makes at each start and keeps in memory only (it removes the keyring entry `transitus-local-api` that earlier versions stored), or a short-lived token with limited scopes that Transitus issues to a script it runs. The `transitus-cli` installed next to Transitus gets owner rights without the token: Transitus checks which program connected, and refuses every other program. The scopes are `sessions:read`, `sessions:write`, `profiles:write`, `tabs:read`, `tabs:write`, `tabs:exec`, `vault:list`, `credentials:write`, `credentials:assign`, `secrets:read`, `secrets:write`, `export:write`, `import:write`, `tabs:forward`, `ui:prompt`, `tabs:any` and `tabs:local`. `import:write` imports an export file only after the user confirms it in a Transitus dialog, or in a headless run started with `--allow-import`, and never imports credentials or changes a setting the policy locks. `secrets:read` and `secrets:write` reach only the [script secrets](../user/scripting.md#script-secrets) a script lists and that allow it, and the `ForbidScriptSecrets` policy turns them off ([policy reference](policy-reference.md)). A script's token reaches only the tab its run was started from, kept with the token inside Transitus, unless it holds `tabs:any` ([tab binding](../user/scripting.md#tab-binding)); owner rights reach every tab. None of this keeps out other programs of the same user, which can run `transitus-cli`

A client with `profiles:write` can create, change and delete every kind of profile: color, highlight, keepalive, key mapping, SSH algorithm and button bar profiles and the protocol profiles (SSH, SFTP, SCP, Telnet, Serial, RDP, VNC, FTP and Local shell). It can also choose the default button bar and the default profile of each protocol. Every profile passes the checks of its editor. A protocol profile is also refused when it sets a field you lock to another value, makes sessions connect through each other in a loop, or newly allows a credential to be sent unencrypted. Your SSH algorithm policy is not applied when an SSH algorithm profile is saved, by the API or in the window: it applies when a session connects

With `local_api_enabled` set to off, the API server does not start, whatever the user chose, and anything that uses the API cannot connect. Python scripts need the API, so they do not run either: from the Scripts panel they fail with a notice, and `transitus-cli` refuses them with exit code 6 instead of starting its own temporary API. Lua and JavaScript scripts still run headless from `transitus-cli`, since they do not use the API ([command-line runs](../user/cli-reference.md))

## Setting it

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, value `LocalApiEnabled` | DWORD `0` turns the API off, `1` keeps it on and stops users from turning it off |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, key `local_api_enabled` | `false` turns the API off, `true` keeps it on and stops users from turning it off |

Any other value (a DWORD other than 0 or 1, a non-boolean TOML value) is ignored: the policy stays unmanaged and the problem is reported as a policy issue. Unmanaged leaves the choice to the user (on by default)

## Check

Read the value back (`Get-ItemProperty -Path "HKLM:\Software\Policies\Transitus"` on Windows, `cat /etc/transitus/policy.d/*.toml` on Linux), then start Transitus and open Settings. The section "Administrator policy problems" must not list `LocalApiEnabled`; an entry there names the value, what was found and why it was rejected. [Apply policy and check it](deployment.md#apply-policy-and-check-it) shows the full procedure

## Related

- [Admin policy reference](policy-reference.md#what-each-setting-does) lists every setting and how locks combine with protocol profiles
- [Deploy Transitus](deployment.md) covers installing and applying policy
