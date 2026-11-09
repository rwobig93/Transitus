# RDP WebAuthn redirection

Audience: administrators

WebAuthn redirection lets a website or app inside a Remote Desktop session sign in with a security key or passkey on the computer running Transitus. It serves sign-ins inside the remote session, such as a browser on the server; it does not sign in to the Remote Desktop session itself, which still uses NLA and the session's credential. It is off by default and each session turns it on for itself

## What works where

| Client | Authenticators | Notes |
| --- | --- | --- |
| Windows | Security keys and Windows Hello | Uses Windows' own WebAuthn component, the one Remote Desktop Connection uses. Windows shows its own security dialog for PIN and touch |
| Linux | USB and NFC security keys | PIN and touch prompts appear in the tab. NFC keys need `pcscd` and a PC/SC reader, see [Linux device access](#linux-device-access). There is no platform authenticator, and Bluetooth keys are not used |

SSH, VNC, Telnet, serial and FTP sessions have no WebAuthn redirection. SSH sign-in with a security key uses the `sk-*` key support and, for agent forwarding, the system agent

## Server side

The server must allow it before the client matters:

- Windows 10 1809 or later, Windows 11 or Windows Server 2019 or later
- The server policy "Do not allow WebAuthn redirection" (Computer Configuration > Administrative Templates > Windows Components > Remote Desktop Services > Remote Desktop Session Host > Device and Resource Redirection) is not enabled
- On Azure Virtual Desktop the host pool property `redirectwebauthn` must not turn it off

The most restrictive of the client policy, the session setting, the server policy and the host pool property wins

## Client policies

| Windows value | TOML key | Effect |
| --- | --- | --- |
| `RdpWebAuthnRedirection` (DWORD) | `rdp_webauthn_redirection` | `0` or `false` turns redirection off in every session and locks the per-session option off |
| `RdpWebAuthnPrompt` (DWORD) | `rdp_webauthn_prompt` | `1` or `true` asks the user before every request and locks the per-session option on |
| `RdpWebAuthnAllowedSites` (string) | `rdp_webauthn_allowed_sites` | Limits the websites a server may ask for, see below |

The first two lock the matching session editor rows. The full value syntax is in the [policy reference](policy-reference.md#allowed-webauthn-sites). A policy change reaches new tabs and reconnects; a connected tab that still holds what the policy now forbids shows a warning in its status bar to reconnect

## The Allow prompt

While redirection is on, every request first shows a dialog in the tab with the session name, the remote host and the website, and the choices Allow and Deny. Deny has the focus, and no answer within the request timeout counts as Deny. The user can turn the prompt off in the session; `RdpWebAuthnPrompt` forces it on

## Allowed sites

The server chooses the website of every request. Without a list, a compromised server can ask the user's key to sign in to any site, limited only by the touch the user gives. `RdpWebAuthnAllowedSites` closes that gap

| Entry | Matches |
| --- | --- |
| `login.example.com` | that host only |
| `*.corp.example` | `a.corp.example` and `a.b.corp.example`, not `corp.example` itself and not `evilcorp.example` |

- Windows: `login.example.com,*.corp.example` as one string value
- Linux: `rdp_webauthn_allowed_sites = ["login.example.com", "*.corp.example"]`
- A request for any other site is refused with access denied, before the Allow prompt and before the key is touched. The tab tells the user once per site
- An invalid entry is ignored and reported under **Administrator policy problems**; a list with no valid entry allows no site
- Each refusal writes one log line, "webauthn request refused by site policy", with the site, the remote host and the command number. It never contains the challenge, credential ids, user names or other request content

## RD Gateway

A gateway that turns off all device redirection also turns WebAuthn redirection off for that connection. The tab shows a standing warning. A gateway that turns off only the clipboard or drives leaves it alone

## Security considerations

- Redirection exposes the user's keys to the server's browser. The Allow prompt, the site list and the touch the key needs are the controls
- Turn redirection on only for servers you trust, and prefer a site list for production use
- Requests are checked before they reach an authenticator: sizes, structure, the site name against the signed client data, and one request at a time per session

## Linux device access

Transitus reads and writes the key's `/dev/hidraw*` node. systemd 244 and later grants that to the signed-in user through the `70-uaccess` rule for FIDO keys. Check with `ls -l /dev/hidraw*` after plugging the key in, and see [deployment](deployment.md) for the other runtime requirements

### NFC keys

- NFC keys are used through `pcscd` and a PC/SC reader, the service the smart card redirection also needs; see [smartcard-linux.md](smartcard-linux.md). A sign-in or registration uses an NFC key only when no USB key is connected
- Put the NFC key on the reader before the request arrives. Transitus does not wait for a key to be presented, and a request that finds no key is answered as "no authenticator"
- Keep the key on the reader until the request ends. NFC has no cancel command, so a cancel takes effect between two exchanges with the key

## Listing the accounts on a key

A website can ask the server to list the passkeys the key holds for its site (GET_CREDENTIALS). On Linux the tab answers it like this:

- There is no Allow prompt for a listing. The only question is the key PIN dialog, which for a listing is titled "Security key PIN to list accounts" and names the session and the website
- Entering the PIN lets the server see the account names saved on the key for that website. Cancelling the dialog shares nothing, and the same session does not ask again for a listing
- Only keys that have a PIN and support credential management are listed. A key without a PIN answers with an empty list
- Only PIN/UV auth protocol 1 is supported for the PIN exchange
- The site list still applies: a listing for a site outside `RdpWebAuthnAllowedSites` is refused before any dialog
