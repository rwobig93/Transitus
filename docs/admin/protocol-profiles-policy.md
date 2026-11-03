# Provide protocol profiles (admin policy)

Audience: administrators who manage Transitus through the admin policy (Windows registry or Linux policy files)

## What it does

A [protocol profile](../user/profiles.md#protocol-profiles) holds the settings that sessions of one protocol inherit: port, user name, terminal options and so on. With this policy you ship profiles to every user of a computer. Users see them next to their own profiles and can use them, but cannot change them:

- They are listed as "<name> (managed)" in the Protocols tab of the profile editor and in every protocol profile picker
- A session that names one inherits its settings like it would from a profile of the user's own, and a user can make one the default of its protocol
- The editor shows them read-only: no save, rename or delete. **Duplicate** makes an ordinary copy with a new id that the user can change
- They are never exported, and an import cannot replace one
- The other policy locks still apply: a copy cannot turn on something policy forbids

What users see is described in [Managed profiles](../user/profiles.md#managed-profiles)

If you remove a profile from the policy, nothing is rewritten: sessions that named it show "Profile not found (kept)" and fall back to the protocol default until the user picks another profile. Profiles are read when Transitus starts

## Write a profile

A provided profile is written like a saved profile file plus its protocol:

| Field | Meaning |
| --- | --- |
| `protocol` | `ssh`, `sftp`, `scp`, `telnet`, `serial`, `rdp`, `vnc`, `ftp` or `local-shell` |
| `id` | a UUID you choose; keep it the same across policy updates, because sessions and defaults name a profile by its id |
| `name` | 1 to 80 characters, unique among the provided profiles of the same protocol (ignoring case); it may repeat a user's profile name |
| `endpoint`, `login`, `terminal` and the other units | what the profile sets, as in a saved profile; a unit left out is inherited |
| `schema_version` | optional, `1` |

The `connect` unit, `connect = { timeout_secs = 10, attempts = 3 }`, sets how many seconds one connect attempt may take (1 to 300) and how many attempts are made in total (1 to 20) for SSH, SFTP, SCP, Telnet, RDP, VNC and FTP profiles. A provided RDP profile that sets `reconnect_attempts` in `rdp`, as earlier versions did, is read as `attempts` of `connect` (0 counts as 1)

The units each protocol uses are listed in [scripting.md](../user/scripting.md) (the `profiles` methods) and in the script API typings. A profile cannot name vault entries (a login credential, the credential of a jump host or of a SOCKS forward), because a vault is per user

## Linux

Add one `[[protocol_profiles]]` table per profile to any `*.toml` file in `/etc/transitus/policy.d/`. Unlike the other keys, the profiles of several files add up: they are read in file name order, and a profile whose id or name an earlier profile already uses is skipped and reported

```toml
[[protocol_profiles]]
protocol = "ssh"
id = "0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01"
name = "Jump hosts"
endpoint = { port = 2222 }
login = { username = "ops" }
terminal = { scrollback_lines = 50000 }

[[protocol_profiles]]
protocol = "sftp"
id = "1f6b2a40-3c8d-4d1e-9a57-6e2b8c0d4f11"
name = "File servers"
login = { username = "transfer" }

[[protocol_profiles]]
protocol = "scp"
id = "2a7c3b51-4d9e-4e2f-8b68-7f3c9d1e5a22"
name = "Build agents"
endpoint = { port = 2200 }

[[protocol_profiles]]
protocol = "telnet"
id = "3b8d4c62-5eaf-4f30-9c79-804dae2f6b33"
name = "Lab switches"
telnet = { terminal_type = "vt100" }

[[protocol_profiles]]
protocol = "serial"
id = "4c9e5d73-6fb0-4041-8d8a-915ebf307c44"
name = "Console cable"
serial = { baud_rate = 115200 }

[[protocol_profiles]]
protocol = "rdp"
id = "5daf6e84-70c1-4152-9e9b-a26fc0418d55"
name = "Desktops"
endpoint = { port = 3390 }
connect = { attempts = 3 }
rdp = { gateway = { host = "rdgw.example.com", credential = "same_as_session" } }

[[protocol_profiles]]
protocol = "vnc"
id = "6eb07f95-81d2-4263-afac-b370d1529e66"
name = "Kiosks"
vnc = { view_only = true }

[[protocol_profiles]]
protocol = "ftp"
id = "7fc180a6-92e3-4374-b0bd-c481e263af77"
name = "Archive"
ftp = { passive = false }

[[protocol_profiles]]
protocol = "local-shell"
id = "80d291b7-a3f4-4485-81ce-d592f374b088"
name = "Quiet shell"
terminal = { cursor_blink = false }
```

The files must pass the usual trust checks (owned by root, not writable by group or others), see [policy-reference.md](policy-reference.md#how-policy-is-applied)

## Windows

Under `HKLM\Software\Policies\Transitus`, create the subkey `ProtocolProfiles` and add one `REG_SZ` value per profile. The value name is only a label (values are read in name order); the value holds the profile as one TOML inline table:

```text
{ protocol = "ssh", id = "0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01", name = "Jump hosts", endpoint = { port = 2222 }, login = { username = "ops" } }
```

A value may also hold the profile as TOML lines (a `REG_MULTI_SZ`, one line per entry, or a `REG_SZ` with line breaks), the same text as one Linux table without its `[[protocol_profiles]]` header. In the Group Policy editor the setting is **Provide protocol profiles** under **Transitus**: enable it and add one entry per profile

## When a profile is refused

A profile is ignored, and the others still apply, when:

- its protocol is unknown, or its id or name is missing
- its id is the id of a built-in profile, or another provided profile already has it
- its name is empty, longer than 80 characters or already used by a provided profile of the same protocol
- it names a vault entry
- a unit holds a value the profile editor would refuse (for example port `0`)
- the Windows value is not a string

Each refusal is listed under **Administrator policy problems** in the Settings window and written to the log, naming the file or registry value and the reason. A key that no unit of the profile's protocol knows (a typo) is reported too, and the rest of the profile still applies
