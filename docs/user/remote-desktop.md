# Remote desktop: RDP and VNC

Audience: users

RDP and VNC sessions open as a tab that shows the remote desktop. They use the same session tree, tabs and tiles as terminal sessions, but they are not terminals: the SFTP panel does not reach them, and the [multi-session send panel](broadcast.md) and [button bars](button-bars.md) reach both VNC and RDP tabs, except for script buttons that act on their own tab, which do not reach RDP tabs

## Quickstart: connect with RDP

1. Create an RDP session (**New session**, protocol **RDP**, host, port 3389) or use quick connect with **RDP**
2. Double-click the session. A dialog asks for the account in the form `user`, `DOMAIN\user` or `user@domain`, and the password
3. Choose where the desktop goes: the tab (default), full screen on your monitors, or spanned across them. The dialog starts from the choice saved in the session, and what you change there is remembered for this run only
4. If the server's certificate is not trusted by your computer, compare its fingerprint with the one the server's administrator gives you, then choose **Trust and remember**
5. The desktop appears in the tab. Click into it, or press Ctrl+Shift+K while its tile has focus, to give it the keyboard

## Keyboard

A remote desktop only receives keys while it holds the keyboard. The status bar says which it is with a pill at its left, in words and color: a **Success** colored **Input Captured** pill, or a **Failure** colored **Input Ignored** pill, followed by the shortcut Ctrl+Shift+K. Hover the pill for what it means. Standing warnings are counted in the warnings pill at the right of the status bar, which opens a window listing all of them in full, the same as for terminal sessions (see [Warnings you may see](sessions.md#warnings-you-may-see))

- Take it: click into the desktop, or move to its tile with Alt+Shift+Arrow keys and press Ctrl+Shift+K
- Give it back: press Ctrl+Shift+K again, press F6 to move to a panel, switch tile or tab (Alt+Shift+Arrow keys, Ctrl+Tab), or click outside the desktop. Keys the remote side holds are released
- The workspace, toolbar and panel shortcuts (Ctrl+Shift+T, W, E, O, X, L, K, P, B, A, R, D, F, the connect bar chord (Alt+R unless changed in Settings), Ctrl+Tab, Alt+Shift+Arrows, Ctrl+Alt+arrows, F6) keep working while the desktop has the keyboard, and are not sent to the remote side. Ctrl+Alt+Enter toggles full screen and is not sent either. Every other key is sent, Ctrl+Shift+C and Ctrl+Shift+V included
- The remote side still sees the Ctrl, Shift and Alt key presses of a shortcut, but not the letter. After the connect bar chord the remote application may react to the Alt key alone, for example by highlighting its menu bar
- A Right Alt that your system reports as AltGr (AltGraph) reaches a VNC server as ISO_Level3_Shift on Windows and Linux, so layouts that expect AltGr keep working. On Windows it also types the character you see on the key: `@`, `{`, `\` and `€` on a German keyboard reach the server as that character, not as Ctrl+Alt. A Ctrl pressed alone reaches the server with the next key or mouse event
- The full-screen monitor windows have no shortcuts of their own, so they send everything except Ctrl+Alt+Enter, which leaves full screen. **Exit full screen** on their action bar does the same, see [Leave full screen](#leave-full-screen)

While a dialog is open in the main window (a password prompt, a host key or server identity question, the session editor), the full-screen monitor windows send nothing to the remote desktop and show "A dialog is open in the main window". Keys they held are released when the dialog opens, and clicking a window after the dialog closes resumes its input

After a dialog closes, click the desktop or press Ctrl+Shift+K to give it the keyboard again

### Send Ctrl+Alt+Del and other keys Windows keeps

Windows never passes Ctrl+Alt+Del to an application, so pressing it cannot unlock or sign in to a remote Windows desktop. Use the remote action bar or the tab menu instead; both work for RDP and VNC

- **Remote action bar**: point at the thin handle on the left edge of a connected desktop (an RDP session can put it on the top, right or bottom edge instead, see [below](#move-the-remote-action-bar)). It opens into buttons for Ctrl+Alt+Del, Ctrl+Alt+End, Ctrl+Shift+Esc, Alt+Tab, Win, Win+L and Esc, and folds again when the pointer leaves. A click sends the keys to the remote side without taking the keyboard from the desktop, and the desktop under the bar keeps its size
- **Tab menu**: right-click the tab (or press the Menu key or Shift+F10 on it) and choose **Send action**, then the keys. From the keyboard, Right or Enter opens the list, Up and Down move in it, Left or Escape goes back
- Ctrl+Alt+End is what a remote desktop opened inside this one needs for its own Ctrl+Alt+Del
- The keys go only to a connected session; a view-only VNC session shows no bar in its tab and offers no **Send action**
- Turn the bar off with the **Remote action bar** row, on a session or on a [protocol profile](profiles.md#protocol-profiles). Turn it off in the default profile of RDP or VNC to cover every session of that protocol that does not set the row itself. A change in a profile applies to open tabs at once. **Send action** stays in the tab menu, and full-screen windows keep a bar with **Exit full screen** alone

### Move the remote action bar

An RDP session chooses the edge of the desktop its action bar sits on with the **Remote action bar position** row: Left (the default), Top, Right or Bottom. On the left and right edges the bar opens into a column of buttons, on the top and bottom into a row, and the button tips appear on the side away from the bar. The bar covers a part of the desktop only while it is open, and the desktop keeps its full size and its pointer positions on every edge

- Set the row on a session, or on an [RDP protocol profile](profiles.md#protocol-profiles) to cover every RDP session that does not set it itself. **Reset to inherited** takes it off a session again. The bulk properties window sets it on several RDP sessions at once
- Saving a profile moves the bar of open tabs that inherit the row at once, without reconnecting. The full-screen bar and the bar of full-screen monitor windows use the same edge
- VNC has no such row: its bar stays on the left edge

### Leave full screen

Ctrl+Alt+Enter in a desktop puts its window in full screen, and in full screen the action bar gets an **Exit full screen** button above the keys. The same bar is on every full-screen monitor window, including the screen windows of a VNC **Split screens**

- The bar is open for 3 seconds when full screen starts, then folds to the thin handle on its edge (the left one unless an RDP session [moved it](#move-the-remote-action-bar)). Point at the handle to open it again; it folds 3 seconds after the pointer leaves
- **Exit full screen**, like Ctrl+Alt+Enter, returns a tab's window to its normal size. In the monitor windows it closes all of them: an RDP session on monitors disconnects, and a split VNC tab shows its whole desktop again
- In a full-screen window the bar stays over the tab while it reconnects or shows a failure, with **Exit full screen** alone

## RDP

### Settings

A session inherits each of these from its [protocol profile](profiles.md#protocol-profiles) until you set the row on the session. The defaults below are the built-in ones, and **Reset to inherited** takes a row back

| Setting | Default | Notes |
| --- | --- | --- |
| Require Network Level Authentication | On | The server must support NLA, or the connection fails. Turning it off connects with TLS only and the server's own logon screen, and shows a warning for the whole session |
| Desktop scale (%) | Follow the screen | 100 to 500. Overrides the OS scale for the remote desktop |
| Connect timeout (seconds) | 30 | 1 to 300. How long one attempt to connect may take |
| Connect attempts | 5 | 1 to 20. How many attempts are made to connect, and at most how many tries a lost connection gets once the desktop was shown. See [Connect attempts and reconnects](#connect-attempts-and-reconnects). Saved sessions and profiles that had **Reconnect attempts** keep their number, and 0 (auto-reconnect off) becomes 1 |
| Clipboard | Both | Off, to the server only, from the server only, or both. Text only. Sessions saved without a choice and imported sessions share both ways |
| Display | Tab | The tab, or full screen on the monitors you tick, optionally spanned. Saved with the session; see [Several monitors](#several-monitors) |
| Shared folder | None | One local folder, shared with the server as a drive. See below |
| Read-only (the server cannot change files) | Off | On lets the server read the folder but change nothing. Needs a shared folder |
| Smart card reader | None | One local reader, redirected to the server. **Refresh readers** lists the readers again without closing the editor. See below |
| Security keys and Windows Hello (WebAuthn) | Off | Lets websites and apps in the remote session use this computer's security keys and Windows Hello. See [Security keys and Windows Hello](#security-keys-and-windows-hello) |
| Ask me before each request | On | Shows an Allow prompt before each security key request reaches your key. Only used while the row above is on. An administrator can force it on |
| Play remote audio | Off | Plays the remote computer's sound on this computer's default output device. Formats: PCM, ADPCM and G.711 (no Opus or AAC). An administrator can turn it off for every session |
| Use H.264 graphics | Off | Lets the server draw through the graphics pipeline with H.264 video, smoother for video and moving content. Needs Cisco's OpenH264 library, which Transitus does not include: see [H.264 graphics](#h264-graphics). Without the library the session draws as before and the tab warns why. An administrator can turn it off for every session |
| Use the graphics pipeline | Off | Lets the server draw through the graphics pipeline with the codecs Windows prefers (progressive and ClearCodec) even without H.264. Servers without the pipeline keep drawing as before |
| Remote action bar | On | The key buttons on an edge of the desktop, see [above](#send-ctrlaltdel-and-other-keys-windows-keeps) |
| Remote action bar position | Left | Which edge of the desktop the bar sits on: Left, Top, Right or Bottom. Inherited from the RDP profile until you set it |
| RD Gateway | None | Connect through an RD Gateway: **Custom** takes the gateway host, its port (443 by default), **Ask at connect**, a vault entry or the session's own credential as the gateway sign-in, when to use the gateway and its transport (HTTP, or RPC over HTTP for legacy gateways). The gateway and a jump host or proxy cannot be combined |

The desktop resolution follows the size of the tab or window, not which tab has focus: switching tabs or tiles does not resize it, and the status bar is always one line high, so a remote desktop is never resized by it. A tab opened behind another connects when you first show it, so it starts at the right size. A session whose vault credential has a username and a password connects straight away, also on a manual reconnect, with no connect dialog (the certificate question still appears for a server you have not trusted yet). It uses the display choice saved with the session, so the monitor picker is not offered. Otherwise the connect dialog opens: its user name starts with the username of the credential while the vault is unlocked, else the name you typed for the session earlier in this run, else empty. The dialog appears when the session has no vault credential, the credential has no username, the vault is locked or the credential is not a password. The name you type is used for that connect and remembered for this run of Transitus only, never saved to the credential; the password comes from the session's vault credential or from the dialog

### Connect attempts and reconnects

A first connect makes the **Connect attempts** of the session, each limited to its **Connect timeout**, with a 2 second pause between attempts:

- While the tab connects, its middle shows the attempt and how long it has taken against the limit of that attempt, for example `Attempt 2 of 5 - 4.1s / 30s`. The time starts over with each attempt. With one attempt only the time is shown
- A failed attempt is tried again only when another attempt may help: the server refused or did not answer, or the connection broke off while connecting. A refused sign-in, an untrusted certificate or identity, a cancelled question and a server that answered in a way Transitus does not support are not tried again, so a wrong password cannot lock the account. A connection that broke off after the sign-in, before the desktop showed, is not tried again either
- When every attempt failed the tab says so, for example `Could not connect after 5 attempts (30s each, 158s in total): the server did not answer in time`. The total includes the pauses. **Details** shows the complete error of the last attempt

A connection that was up and is lost is reconnected with the same number of attempts, each limited to the connect timeout. Between those tries the delay grows from 1 second up to 30 seconds instead of the fixed 2 second pause, and the tab shows `reconnect attempt n of N` with **Cancel**

### When the connection fails

Until the desktop appears, the tab shows the connection state. When the session cannot connect, ends or is disconnected, the tab shows why with two buttons:

- **Retry** reconnects with the credential and the vault password, without a dialog when the credential has a username; after a refused sign-in it opens the connect dialog and asks for the password
- **Edit credentials** opens the connect dialog and always asks for the password. A password typed there is used for this connection only; the vault entry does not change. After an [RD Gateway](#rd-gateway) refused its sign-in, both buttons ask for the gateway account instead

While Transitus reconnects after a lost connection, the tab shows the attempt number and **Cancel**, which stops reconnecting. Each attempt reads the saved session again, so edits made while disconnected apply. When an edit needs your input (a changed credential, a locked vault, a password to type, a setting the policy forbids, another host or port, another RD Gateway) or the session was deleted or changed protocol, the tab stops and offers **Reconnect**, which is the only way to move the tab to another host or port. A changed jump route to the same host and port is followed, and its jump host questions or the certificate or identity question can still be asked. Tab moves between the buttons and Enter or Space presses the focused one

Transitus never retries a refused sign-in on its own, so a wrong password cannot lock your account through repeated attempts:

- The server refused the user name or password, the account's access, or the license: the tab says **Sign-in failed**, and every retry asks for the password again until a connection succeeds
- The RD Gateway refused its account, or its connection or resource policy refused you: the tab says **Sign-in failed** and asks you to check the gateway account, and every retry asks for it again until a connection succeeds
- The server closed the connection before it showed a desktop: some servers do this after a wrong password, so the tab asks you to check the user name and password and does not reconnect

### Server certificates

Transitus checks the server certificate against certificates you chose to trust before (`rdp/certificates` in the data folder, one SHA-256 fingerprint per server), and for a server without one against your operating system's trust store. RDP servers usually present a self-signed certificate, so the first connection asks. The dialog shows who it was issued to and by, its expiry and its SHA-256 fingerprint. **Reject** does not connect. **Trust for this session** trusts it for this tab, its reconnects included, and another tab to the same server asks again. **Trust and remember** pins it. **Reject** has focus when the dialog opens: Enter presses the focused button, Escape rejects from anywhere, and Enter does nothing while no button has focus, so trusting takes Tab to a trust button and Enter or Space on it

If a pinned server presents a different certificate later, you get a changed-certificate prompt with both fingerprints, even when your operating system trusts the new certificate. **Close** (the default) does not connect and keeps the old pin, and **Update and connect** replaces the pin. A changed certificate is never trusted for one session only. An administrator can remove the option to accept a changed identity ([policy](../admin/changed-identity-policy.md))

### Clipboard, shared folder, smart card and security keys

The clipboard is shared both ways unless the session turns it off; the folder, the reader and security keys are shared only when the session says so. An administrator can turn each of them off for every session

- **Clipboard** exchanges plain text only, in the directions you pick. Files are never copied through the clipboard. Text is limited to 16 MiB. A paste shortcut (Ctrl+V, Ctrl+Shift+V or Shift+Insert) in the remote desktop waits a moment for what you copied locally to reach the server, so it pastes the current text
- **Shared folder** makes one folder visible to the server as a drive. The server, and anyone signed in on it, can read, change and delete every file in that folder and its subfolders while the session is connected, so share a folder made for this. A whole disk cannot be shared, links inside the folder are refused (on Windows and Linux no symbolic link, junction or mount point inside the folder is followed, even one that stays inside it; a folder on a network share follows the file server's own link rules, so share a local folder), and you must confirm the share in the dialog. A standing warning shows while a folder is shared. With **Read-only** the drive is shown to the server as a read-only volume and Transitus refuses every request that would create, write, overwrite, rename, delete or change the attributes of a file there, while reading and listing work as usual; changing a read-only share back to read and write asks you to confirm it again. The drive shows the server the real size and free space of the disk that holds the folder (the space available to you, so quotas count), refreshed every few seconds; where that cannot be read, it shows a fixed 1 TiB disk with 512 GiB free
- **Smart card reader** lets the server use the card in that reader. A reader plugged in after you opened the session editor appears after **Refresh readers**; a saved reader that is not attached stays selectable and is marked as not attached. The server asks for the PIN itself, and a server that tries wrong PINs can block the card. Redirect a reader only to a server you trust. Smart card sign-in through NLA is not supported; the session can instead turn NLA off for itself to sign in at the server's own screen, which shows a warning. See [RDP smart card sign-in](../admin/rdp-smartcard-sign-in.md) for the administrator's view

#### Security keys and Windows Hello

With **Security keys and Windows Hello (WebAuthn)** on, a website or app inside the remote session, such as the browser on the server, can sign in or register a passkey with a security key or, on Windows, Windows Hello on this computer. It serves the sign-ins inside the session, not the Remote Desktop sign-in itself, which still uses NLA and the session's credential

| This computer | What the server can use |
| --- | --- |
| Windows | Security keys and Windows Hello, through Windows' own WebAuthn component, the one Remote Desktop Connection uses. Windows shows its own security dialog for PIN and touch |
| Linux | USB security keys. PIN and touch prompts appear in the tab. The key's `/dev/hidraw` node must be readable by you, which systemd's uaccess rule grants to the signed-in user |

- **The server must allow it.** It needs Windows 10 1809 or later, or Windows Server 2019 or later, and its policy "Do not allow WebAuthn redirection" must not be enabled
- **The server picks the website.** A server you do not trust could ask your key to sign in to any site; only your touch limits it. Turn the row on only for servers you trust. An administrator can limit the sites with an allowlist
- **Allow prompt.** While **Ask me before each request** is on, each request first shows a dialog in the tab with the session, the remote host and the full website name, and the registration or sign-in it is for. **Deny** has the focus, so pressing Enter does not allow it, and no answer within the request timeout counts as Deny. Keep the prompt on: without it, a request reaches your key as soon as the server sends it, and the editor warns about it. An administrator can force the prompt on
- While a request runs, the status bar says which website asked for your key. On Linux it then asks for the key's PIN when the key needs one and, when it waits for a touch, shows a dialog with the time left and a **Cancel** button that stops the request
- A request for a site your administrator does not allow is refused without asking, and the tab says so once per site
- A gateway that turns off all device redirection turns this off too, with a warning in the tab

SSH, VNC, Telnet, serial and FTP sessions have no WebAuthn redirection. See [RDP WebAuthn redirection](../admin/rdp-webauthn-redirection.md) for the administrator's view

### Several monitors

In the **Display** setting of the session editor, or for one run in the connect dialog, choose **Show the desktop full screen on monitors** and tick the local monitors to use, or **Span the selected monitors as one remote monitor**. The session remembers monitors by their system name, so one you plug in later starts ticked, and a monitor you left out that is not connected now stays listed as not connected in the editor. The connect dialog starts from the saved choice; what you change there applies to that run of Transitus only and is not saved. The tab then stays as the session's handle with its status bar, disconnect and reconnect, and the desktop appears in one full-screen window per monitor. Closing any of those windows, pressing Ctrl+Alt+Enter in one or choosing **Exit full screen** on its [action bar](#leave-full-screen) closes the group and disconnects the session

The server is told about all your monitors while connecting, so each window shows its own monitor from the start. If the combined desktop is wider or taller than 8192 pixels, or the server does not accept this extra connection data, the session connects with the primary monitor alone and switches to the full layout once the server supports it, which makes the desktop resize once

### Jump hosts and proxies

An RDP session with a [jump host or proxy](sessions.md#jump-hosts-and-proxies), and every RDP session while an app-wide custom proxy is set or the [system proxy](settings.md#proxy) applies to the server, connects through that chain. The status bar shows the route as **via hop -> server**, and every reconnect opens the chain again. The SSH hops log in with your local user name and ask for what they need in the usual SSH dialogs. The server's certificate, NLA and Kerberos still refer to the RDP server, not to the last hop. A session whose chain cannot be opened does not connect directly. A session with an [RD Gateway](#rd-gateway) uses no jump host or proxy

### RD Gateway

An RD Gateway (Remote Desktop Gateway) lets you reach RDP servers inside a network from outside it, over HTTPS to the gateway. Set it in the session's **RD Gateway** row, or let the session inherit it from its [RDP profile](profiles.md#protocol-profiles): the gateway host, its port (443 unless you change it), who signs in to the gateway, when it is used and its transport

| Gateway sign-in | What it uses |
| --- | --- |
| The session's own credential | The session's user name and password sign in to the gateway too, so one answer in the connect dialog serves both. A session that signs in with its smart card at the server's screen has no password, so the connect dialog asks for the gateway account |
| A vault entry | The entry's user name and password. When the vault is locked or the entry lacks either, the connect dialog asks for the gateway account |
| Ask at connect | The connect dialog asks for the gateway user name and password every time |

**Use the gateway** sets when the session goes through it:

| Use the gateway | What happens |
| --- | --- |
| Always | Every connection goes through the gateway. The default |
| Only when a direct connection fails | Each connection attempt first dials the server directly for at most half the attempt timeout, then goes through the gateway once. The connect attempts and timeout of the session still apply |
| Not for local addresses | Servers at a local address are dialed directly, all others go through the gateway |

**Gateway transport** sets how Transitus speaks to the gateway. It is never chosen for you, and a failed connection never switches to the other one:

| Gateway transport | When to use it |
| --- | --- |
| HTTP | A WebSocket tunnel, else the two HTTP channels. Every gateway from Windows Server 2012 on offers it. The default |
| RPC over HTTP (experimental, legacy gateways) | For a gateway without the HTTP transport (Windows Server 2008 R2 and older, or one where it is turned off). The gateway account signs in to the HTTP channels as with HTTP and also signs the RPC calls inside them with NTLM. It cannot sign in with a smart card: a session that signs in at the server's screen with its card and leaves the gateway sign-in at the session's own credential is not saved or connected, so choose **Ask at connect** or a vault entry for the gateway |

A local address is an IP address in 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (shared address space, used by overlay networks), 169.254.0.0/16 or 127.0.0.0/8, an IPv6 address in fc00::/7, fe80::/10 or ::1, or a name without a dot. Names are judged as typed and never looked up for this. A server redirect is routed again by its new host

The connect dialog shows the gateway fields below the server's account when it needs them. A gateway account typed there is used for that connection and its automatic reconnects only, and the gateway user name is remembered for this run of Transitus. The status bar shows the route as **via RD Gateway gateway:443 -> server:3389**

- **Certificates**: the gateway's certificate is checked against your operating system's trust store, then against the gateway certificates you chose to trust before (`rdp/gateway-certificates` in the data folder, kept apart from the servers'), before any password goes to the gateway. An untrusted one opens the **Unknown RD Gateway certificate** question, with the same buttons and keys as the [server question](#server-certificates); a changed one shows both fingerprints. Once you chose **Trust and remember** for a gateway, each connect first checks its certificate on a short connection of its own: a different certificate asks again even when your operating system trusts it, and a check that fails ends the connect. That check catches a replaced certificate, not an attacker who shows the trusted certificate to the check only. After the gateway, the RDP server's own certificate is checked as usual and may ask its own question
- **Sign-in**: Transitus signs in to the gateway with Negotiate (Kerberos when it finds a domain controller through DNS or the `SSPI_KDC_URL` environment variable, else NTLM), NTLM or Basic, whichever the gateway offers. With Basic the password is sent inside the TLS connection whose certificate was checked. A refused gateway sign-in is never retried on its own, see [When the connection fails](#when-the-connection-fails)
- **What the gateway may turn off**: an administrator can make the gateway turn off device redirection. When it turns off the clipboard or drives, the clipboard and the shared folder stay off for that session and the warnings pill says so. Smart card redirection is not affected
- **Reconnects and redirects**: automatic reconnects and [server redirects](#server-redirection) go through the same gateway with the same account and transport. When you change the gateway, its port, who signs in to it or its transport while the tab is disconnected, the tab stops reconnecting and offers **Reconnect**
- **Administrator policy**: `rdp_gateway_required` refuses a session without a gateway and uses the gateway for every connection whatever **Use the gateway** says; `rdp_gateway_host_locked` keeps the gateway host and port as stored. See the [policy reference](../admin/policy-reference.md)
- **No jump host or proxy**: the gateway is connected to directly. A session with a gateway and its own jump host or proxy, and every gateway session while an app-wide custom proxy is set or the [system proxy](settings.md#proxy) applies to the gateway's host, does not connect and says "An RD Gateway cannot be combined with a jump host or proxy". It never connects around them. When the gateway is reachable without the system proxy, add its host to `NO_PROXY` or the Windows proxy exceptions. With a use other than **Always**, the server's host must be reachable without the proxy too, because the direct attempt does not go through it

### H.264 graphics

With **Use H.264 graphics** on, a Windows server can send the desktop as H.264 video (the RDP graphics pipeline), which looks smoother for video and moving content. Transitus decodes it with Cisco's OpenH264 library, which you download from Cisco yourself so that Cisco's patent licence covers it:

1. Download the file for your computer from Cisco: `https://ciscobinary.openh264.org/openh264-2.7.0-win64.dll.bz2` on Windows, `https://ciscobinary.openh264.org/libopenh264-2.7.0-linux64.8.so.bz2` on Linux (other platforms are listed on the [administrator page](../admin/rdp-h264.md#get-ciscos-library))
2. Unpack it and keep its name (7-Zip on Windows, `bzip2 -d` on Linux)
3. Put it in a folder named `openh264` in the [data folder](settings.md#where-files-live): `%LOCALAPPDATA%\Transitus\openh264\` on Windows, `~/.local/share/Transitus/openh264/` on Linux
4. Turn on **Use H.264 graphics** in the session and connect

Transitus checks the file against the SHA-256 Cisco publishes before loading it, at each connect; any other file or version is refused. When H.264 cannot be used the session still connects and draws with RemoteFX or bitmaps, and the tab shows a warning with the reason. An administrator may provide the library in another folder or turn H.264 off, see [RDP H.264 graphics](../admin/rdp-h264.md)

"OpenH264 Video Codec provided by Cisco Systems, Inc." Cisco's licence for the library is in `THIRD-PARTY-NOTICES` in the application folder

### Server redirection

A server behind a Remote Desktop Connection Broker can answer the connection by sending you to the session host that holds your session, while connecting or later. Transitus follows up to 3 such redirects in a row, through the same jump host, proxy or RD Gateway, and the status bar shows **redirected to host:port** next to the server you saved. The session host's certificate is checked like any server's, and the certificate question names that host, so your password goes to it only after you trust it; the certificate the broker sends along is not trusted. After a lost connection the reconnect starts at the saved server again, which sends you back to your session

### Limits

- Only the clipboard, one shared folder, one smart card reader and security keys can be configured for redirection
- An [RD Gateway](#rd-gateway) cannot be combined with a jump host, a proxy or an app-wide custom proxy
- RPC over HTTP for legacy RD Gateways is experimental and not tested against a live gateway in CI; it is never chosen automatically
- Smart card and pluggable (PAA) sign-in to an RD Gateway are not supported
- A consent message the gateway sends is accepted without being shown, and the gateway's idle timeout is left to the gateway
- Kerberos during NLA needs a domain controller (KDC) that Transitus can reach directly; a KDC proxy (HTTPS) is not supported
- H.264 graphics work only with Cisco's OpenH264 2.7.0 library; with H.264 off the server draws with RemoteFX or plain bitmaps
- Sound plays on the default output device only, in PCM, ADPCM or G.711; a server that offers only Opus or AAC plays nothing, and the remote microphone is not redirected
- A smart card reader with a PIN pad takes the PIN on the pad only when its driver offers the PC/SC PIN pad features; otherwise type the PIN into the remote sign-in screen
- Security keys on Linux are USB only: no NFC or Bluetooth keys, no keys that speak only the older U2F protocol, and no Windows Hello
- Servers that send only a hash of the request to sign depend on Windows' own component on Windows; if it cannot answer, the tab warns that this Windows version cannot answer the request
- Files cannot be copied through the clipboard (see [Clipboard](#clipboard-shared-folder-smart-card-and-security-keys))

## VNC

### Quickstart

1. Create a VNC session (protocol **VNC**, port 5900) or use quick connect with **VNC**
2. Double-click it. If the server needs a password, Transitus uses the session's vault credential, or a dialog asks for it
3. If the server presents an unknown TLS certificate or RA2 key, a dialog shows its fingerprint: compare it, then choose **Trust and remember**

### Settings

A session inherits each of these from its [protocol profile](profiles.md#protocol-profiles) until you set the row on the session, as RDP does. The defaults below are the built-in ones

| Setting | Default | Notes |
| --- | --- | --- |
| Security type | Strongest available | Or pin one: None, VNC password (DES), VeNCrypt (TLS), Tight, RealVNC RA2, Apple Remote Desktop. A pinned type that the server does not offer fails the connection. UltraVNC MS-Logon II is used only with Strongest available, when the server offers it and the session has a username and a password. It protects the login with a 64-bit key exchange and DES, so it counts as weak and shows the unencrypted-connection warning; prefer VeNCrypt or an SSH tunnel. With Strongest available, a server whose TLS certificate or RA2 key is saved must offer VeNCrypt or RA2, and Transitus asks before it sends a password over a type that does not prove the server's identity (see [Server identities](#server-identities)) |
| Username | none | For VeNCrypt Plain, Apple Remote Desktop, UltraVNC MS-Logon II, RA2 and the jump hosts on the way. When empty, the username of the session's vault credential is used while the vault is unlocked; the jump hosts then fall back to your local user name |
| VeNCrypt Plain (no TLS) | Off | Sends the password in clear text; stays off unless you opt in |
| Connect timeout (seconds) | 30 | 1 to 300. How long one attempt to connect may take |
| Connect attempts | 5 | 1 to 20. How many attempts are made to connect, and at most how many tries a lost connection gets. See [Connect attempts and reconnects](#connect-attempts-and-reconnects-1) |
| Open view only | Off | No keyboard, pointer or clipboard is sent |
| Scaling | Fit to tab | Or **Sharp (whole factors)**, or **Actual size** |
| Clipboard | Off | Off, to the server only, from the server only, or both |
| Remote action bar | On | The key buttons on the left edge of the desktop, see [above](#send-ctrlaltdel-and-other-keys-windows-keeps) |

The tab's bar shows the connection state, the negotiated security and a **View only / Interactive** switch (a connected tab has no Disconnect button: use the tab menu or Ctrl+Shift+D), and it reconnects with backoff after a transient loss, each attempt using the session as saved at that moment (see [Connect attempts and reconnects](#connect-attempts-and-reconnects-1)). The tab stops and offers **Reconnect** when an edit needs your input, when the session was deleted or when the saved host or port changed; a changed jump route to the same host and port is followed. Sessions with no authentication, classic VNC password authentication or Plain VeNCrypt show a standing warning, listed by the warnings pill of the status bar, that the screen, keystrokes and clipboard can be read on the network, and password exchanges using DES or MD5 get a legacy-cryptography warning. Prefer VeNCrypt with TLS or a [jump host](sessions.md#jump-hosts-and-proxies)

### Connect attempts and reconnects

A first connect makes the **Connect attempts** of the session, each limited to its **Connect timeout**, with a 2 second pause between attempts:

- While the tab connects, its middle shows the attempt and how long it has taken against the limit of that attempt, for example `Attempt 2 of 5 - 4.1s / 30s`. The time starts over with each attempt. With one attempt only the time is shown
- A failed attempt is tried again only when the server refused or did not answer, or the connection broke off while connecting. A refused password, a rejected server identity, a cancelled question and a server that answered in a way Transitus does not support are not tried again
- When every attempt failed the tab says so, for example `Could not connect after 5 attempts (30s each, 158s in total)`, followed by a short sentence on why. The total includes the pauses. **Details** shows the complete error of the last attempt

A connection that was up and is lost is reconnected with the same number of attempts, each limited to the connect timeout. Between those tries the delay grows from 1 second up to 30 seconds instead of the fixed 2 second pause

### Server identities

The password and server identity questions are dialogs, like the RDP and SSH ones: each opens over the window that holds its tab, and while one is open the desktops get no keys. The password dialog opens when the server needs a password that the session's vault credential does not supply, or refused the one you typed. **Connect** uses the typed password for that connection only, including the automatic reconnects of the same live connection, and never saves it; a Reconnect or Retry that you press asks again, first to unlock a locked vault when the session has a stored credential; **Cancel** leaves the tab with its failure and **Retry**, which asks again when the server still needs a password

Trusted TLS certificates and RA2 keys are pinned in `vnc/known_servers` in the data folder. A server that later presents a different identity gets a dialog with both fingerprints side by side. Only **Update and connect** replaces the pin; closing the dialog keeps the old pin and does not reconnect. The dialog starts with focus on **Reject** (**Close** for a changed identity): Enter presses the focused button, Escape rejects from anywhere, and trusting takes Tab to a trust button and Enter or Space on it. An administrator can remove the update option ([policy](../admin/changed-identity-policy.md)). **Forget saved server identity** in the tab's bar removes the saved certificate and RA2 key of that server and port, so the next connection asks about its identity again; the open connection stays

With **Strongest available** the server's offer decides the security type, so someone on the network could offer only a type that does not prove the server's identity (VNC password, Tight, Apple Remote Desktop or MS-Logon II). Once a certificate or RA2 key of that server and port is saved, such an offer fails with "the server no longer offers secure authentication" and no password is sent. Without a saved identity a dialog asks before the password goes out: **Do not send** (the default, also Escape) ends the connection, **Send this time** sends it for this connection, and **Send for this tab** also covers the later connections of the tab to that server. A security type you choose in the session is used as chosen and is not asked about

### Several screens

For a server with several screens, **Split screens** shows one screen per window on your monitors, **Span** returns to the single view, and **Fit remote to monitors** asks the server to resize its screens to your monitors' sizes. Servers that do not report screens are split into side-by-side columns. Ctrl+Alt+Enter or **Exit full screen** in a screen window returns to the tab

### Limits

- A restored tab layout reconnects VNC tabs in place. A tab that was split splits again once it is shown and connected, when the same local monitors are present (same number, positions and sizes); on other monitors it shows the whole desktop and you use **Split screens**. **Span**, **Exit full screen** and closing the screen windows by hand end the saved split, quitting the app does not. A restored tab that is not shown connects when you first show it. A tab whose saved session no longer exists stays a placeholder
- The remote desktop is not resized when you resize the tab, except through **Fit remote to monitors**
- VeNCrypt with TLS (TLSNone, TLSVnc, TLSPlain) needs a server that presents a certificate, because anonymous TLS is not supported; use an X509 subtype on the server
- Not supported: RealVNC RA2r (security types 13 and 133), VeNCrypt version 0.1, VeNCrypt with SASL, Tight Unix login and External authentication, and any security type not named under Security type in Settings

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| RDP connection fails at once | The server does not offer NLA | Enable NLA on the server. Turning it off in the session is a last resort and exposes the logon screen |
| An RDP or VNC failure shows only a short sentence | The tab keeps to one plain sentence | Choose **Details** on the failure for the complete error, and **Copy** to keep it |
| RDP tab shows **Sign-in failed** | The server refused the user name, the password or the account's access | Choose **Edit credentials** and type the correct password. Update the vault entry in the credential manager if it is wrong there |
| Pasting into the remote desktop does nothing | Clipboard is Off, or an administrator turned it off | Enable a direction in the session, if policy allows |
| Shared folder is not shared, with a notice | The folder is gone, is not a folder, or is a whole disk | Pick another folder |
| No security key prompt appears in the remote session | The row is off in the session, an administrator turned it off, or the server does not allow WebAuthn redirection | Turn on **Security keys and Windows Hello (WebAuthn)** in the session, check the warnings pill, and ask the server administrator to allow redirection (the policy "Do not allow WebAuthn redirection" must not be enabled) |
| Linux: the key is not detected | The key is not plugged in, or its `/dev/hidraw` node is not readable by you | Replug the key and check `ls -l /dev/hidraw*`; systemd 244 and later grants the signed-in user access |
| Windows: the tab warns that this Windows version cannot answer a security key request | The server sends only a hash of the request and this Windows version cannot answer that kind | Update Windows, or use a server that sends the full request |
| The tab warns that H.264 graphics are off for this connection | The OpenH264 library is missing, is not Cisco's 2.7.0 file for this computer, or did not load; the warning names which | Follow [H.264 graphics](#h264-graphics) and keep the file name Cisco gives it |
| VNC says the server does not offer the security type | The session pins a type the server lacks | Set **Strongest available**, or the type the server offers |
| VNC says the server no longer offers secure authentication | The server's certificate or RA2 key is saved, but it offered only types that do not prove its identity, which someone on the network can cause | Check the server's security settings. When it really dropped VeNCrypt and RA2, choose **Forget saved server identity** in the tab's bar and connect again |

## Next steps

- [Sessions](sessions.md) for jump hosts, proxies and the other protocols
- [Tabs and tiles](tiling.md) to arrange desktops beside terminals
- [Credential vault](vault.md) to store the account you sign in with
