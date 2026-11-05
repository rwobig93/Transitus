# Administrator guide

Audience: administrators who deploy Transitus on managed machines, lock down its settings, or set up the sign-in methods it supports

Start with [deployment.md](deployment.md) to install and apply a first policy, then use [policy-reference.md](policy-reference.md) for every setting an administrator can manage. Policy always overrides what a user chose and locks the matching control

## Deploy and manage

| Page | Read it to |
| --- | --- |
| [deployment.md](deployment.md) | Install the MSI, deb, AppImage or portable builds silently, apply policy, confirm it took effect, configure the proxy |
| [policy-reference.md](policy-reference.md) | Look up every registry value and TOML key, its allowed values, default and effect, and which controls have no policy key |
| [templates/transitus.admx](templates/transitus.admx), [templates/en-US/transitus.adml](templates/en-US/transitus.adml) | Manage the Windows settings from Group Policy |
| [smartscreen-and-signing.md](smartscreen-and-signing.md) | Understand what Windows shows for the unsigned binaries and how to deploy around it |

## Individual policies

| Page | Policy |
| --- | --- |
| [update-check-policy.md](update-check-policy.md) | `UpdatesEnabled`, `UpdateCheckIntervalHours`, `UpdateMode` (and `transitus --check-for-updates`, proxy and firewall needs of updates) |
| [local-api-policy.md](local-api-policy.md) | `LocalApiEnabled` |
| [changed-identity-policy.md](changed-identity-policy.md) | `ForbidChangedIdentityUpdate` |
| [rdp-smartcard-sign-in.md](rdp-smartcard-sign-in.md) | `RdpSmartCardNlaFallback` (and how smart card sign-in to RDP works) |
| [rdp-webauthn-redirection.md](rdp-webauthn-redirection.md) | `RdpWebAuthnRedirection`, `RdpWebAuthnPrompt`, `RdpWebAuthnAllowedSites` (and how security keys work in RDP sessions) |
| [rdp-nla-policy.md](rdp-nla-policy.md) | `RdpAllowTlsOnly` (forbid RDP sessions without NLA) |
| [ssh-forwarding-policy.md](ssh-forwarding-policy.md) | `SshPortForwarding`, `SshNonLoopbackBinds`, `SshAgentForwarding`, `SshX11Forwarding` (forbid SSH forwarding) |
| [local-shell-policy.md](local-shell-policy.md) | `LocalShellSessions` (forbid local shell sessions) |
| [ssh-port-knocking-policy.md](ssh-port-knocking-policy.md) | `SshPortKnocking` (forbid SSH port knocking) |
| [terminal-scrollback-policy.md](terminal-scrollback-policy.md) | `TerminalScrollbackMaxLines` (cap the terminal history) |
| [protocol-profiles-policy.md](protocol-profiles-policy.md) | `ProtocolProfiles` (provide read-only protocol profiles) |

## Remote desktop

| Page | Read it to |
| --- | --- |
| [rdp-gateway.md](rdp-gateway.md) | Hand out an RD Gateway through a provided profile; proxy, firewall, certificate and Kerberos needs of gateway sessions |

## Sign-in methods

| Page | Read it to |
| --- | --- |
| [kerberos.md](kerberos.md) | Understand and test Kerberos single sign-on for SSH |
| [smartcard-linux.md](smartcard-linux.md) | Give a Linux user or service account access to smart cards (`pcscd`, polkit) |

## Where policy lives

| Platform | Location |
| --- | --- |
| Windows | `HKLM\Software\Policies\Transitus` |
| Linux | `/etc/transitus/policy.d/*.toml`, the directory and files owned by root and not writable by group or others |

## Known gaps

- No policy key exists for legacy SSH algorithms, SSH port forwarding or turning diagnostic logging off
- The Group Policy template has not been loaded into the Group Policy editor yet, and there is no Intune or MDM mapping
- The Windows binaries are not Authenticode-signed
