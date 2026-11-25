# Smart card sign-in to RDP servers

Audience: administrators and users

Users: [Before you start](#before-you-start), [Set up a session](#set-up-a-session) and [Sign in](#sign-in). Administrators: [Forbid it](#forbid-it-admin-policy)

Transitus cannot sign in with a smart card through Network Level Authentication (NLA). A session can instead redirect the local reader and turn NLA off for itself, so you sign in with the card at the server's own Windows sign-in screen. Every other session keeps NLA

## Before you start

- The server accepts connections without NLA: in the server's Remote Desktop settings, "Allow connections only from computers running Remote Desktop with Network Level Authentication" is off (a server that requires NLA refuses the session)
- The server offers smart card sign-in (domain-joined, a smart card logon certificate on the card)
- The reader is attached to this computer and its PC/SC service runs (Linux: see [smartcard-linux.md](smartcard-linux.md))

## Set up a session

1. Open the session in the session editor and go to the RDP tab
2. Under "Smart card reader", pick the reader that holds the card
3. Turn on "Sign in with this smart card at the server's sign-in screen (turns NLA off)" and read the warning below it
4. Save the session

## Sign in

1. Connect the session. The account dialog asks for no password; the user name is optional (Windows may use it to pre-fill its sign-in screen)
2. The status bar shows two standing warnings for the life of the tab: NLA is off, and the card signs in at the server's screen. The summary line shows "TLS only (no NLA)"
3. At the Windows sign-in screen choose the smart card, then type the card's PIN into the remote screen. The PIN goes to the card through the redirected reader; Transitus does not prompt for it, store it or log it

## What changes for the session

| | Session with smart card sign-in | Any other session |
| --- | --- | --- |
| Security offered | TLS only | Its own setting (NLA by default) |
| Password sent | None, no automatic sign-in | As before |
| Reader | Redirected before sign-in | Redirected only if picked |

Without NLA the server shows its sign-in screen before anyone authenticates, which exposes that screen to everyone who can reach the server. Use it only where the server cannot be reached by untrusted networks

## Forbid it (admin policy)

| Platform | Location | Value |
| --- | --- | --- |
| Windows | `HKLM\Software\Policies\Transitus`, value `RdpSmartCardNlaFallback` | DWORD `0` forbids, any other value allows |
| Linux | any `*.toml` file in `/etc/transitus/policy.d/`, key `rdp_smartcard_nla_fallback` | `false` forbids, `true` allows |

When forbidden:

- The session editor locks the sign-in option off
- A session saved with the option on keeps NLA and redirects its reader after an NLA sign-in only
- A session that turned NLA off by itself (the "Require Network Level Authentication" option) keeps its smart card reader; the policy only blocks the sign-in option above

Smart card redirection as a whole is controlled separately by `RdpSmartCardRedirection` / `rdp_smartcard_redirection`

## Limitations

- Smart card sign-in through NLA (PKINIT) is not available: IronRDP needs the card's private key in software, which a real card never releases
- PIN pad readers take the PIN on the pad when the reader's PC/SC driver offers the PIN pad features (verify and modify PIN, PC/SC part 10); other reader control codes are refused, and a reader without those features needs the PIN typed into the remote sign-in screen
- Smart card sign-in through the redirected reader is untested against a Windows Server; xrdp servers have no Windows smart card sign-in
