# Sessions

Audience: end users who save connections and open them as terminal tabs

A session is a saved connection: a name, a protocol (SSH, Telnet, serial, RDP, VNC, SFTP, SCP or FTP), the address and the protocol's options. Sessions live in folders or at the root of the [session tree](folders.md) and open as tabs in the workspace. This page covers creating and editing sessions, the terminal protocols and [file sessions](#file-sessions); RDP and VNC are in [Remote desktop](remote-desktop.md)

## Quickstart: connect over SSH

1. In the Sessions panel on the left, choose the **New session** icon button (the plus) in the button row at the top. With a folder selected the session goes into it, otherwise it goes to the root
2. Enter a name, a host and choose **SSH** as the protocol. The port starts at 22
3. Choose **Save**
4. Double-click the session in the tree. A tab opens and asks for your user name
5. Accept the host key if it is the first connection to that host (see [Host keys](#host-keys)), then answer the password or passphrase prompt

The tab shows the session's status bar with the connection state. The session is connected when it reads **Connected**

For a one-off connection without saving anything, use the [connect bar](#connect-bar) at the top of the window

![The Sessions panel with folders and saved SSH, Telnet, RDP and VNC sessions, next to an open SSH terminal tab](../assets/screenshots/main-dark.png)

## Connect bar

The connect bar sits in the toolbar at the top of the window, in both window modes. It has a protocol list (SSH, Telnet, RDP, VNC, SFTP or FTP), one input and **Connect**. Press the connect bar chord (Alt+R unless changed in **Settings**, **Connect bar shortcut**) to jump to it from anywhere, also from a terminal. The chord is not sent to the host, so with Alt+R a terminal program's Alt+R binding (nano Replace, readline revert-line) and a remote Windows Alt+R accelerator cannot be used from a Transitus tab, and a window manager that claims Alt (stock i3) may swallow it. Choose Ctrl+Shift+G to keep Alt+R for the host, or Off to reserve no chord at all; the bar in the toolbar stays usable with the pointer

- Type part of a saved session's name, host or tag: the matching sessions are listed under the bar, best first (the exact name, then names that start with what you typed, names that contain it, hosts, tags), at most 20. The highlighted one is marked with `>` and bold text
- Down and Up move the highlight. Enter or a click opens the highlighted session the same way as a double-click in the Sessions panel
- With no match highlighted, Enter or **Connect** connects to what you typed, without saving anything: `host`, `host:port`, `user@host` or `user@host:port`. `[2001:db8::1]:2222` and a bare IPv6 address work too. Press Up from the first match to leave the list when a saved session matches but you want the typed host
- What is not a valid entry, for example a URL or a space in the user or host, is refused with a reason that starts with `[!]`
- Escape empties the bar and gives the keyboard back to the terminal
- Drag the thin handle on the bar's right edge to make it wider or narrower (320 to 2000 pixels, 900 by default). With the keyboard in the bar, Ctrl+Alt+Shift+Right widens it and Ctrl+Alt+Shift+Left narrows it by one step. On a narrow window the bar shrinks to the room left beside the **Profiles** and **Vault** buttons. The width is remembered in `panel-layout.toml`

The user before `@` is used like this:

| Protocol | `user@` |
| --- | --- |
| SSH | Logs in as that user, without asking for a user name |
| RDP | Fills the user field of the sign-in dialog |
| VNC | Is the user name for the security types that take one, and for jump hosts |
| Telnet | Only names the tab; the device asks for its login in the terminal |

A password or passphrase is still asked for whenever one is needed. A name you type into a prompt is remembered per host and user until you close Transitus, so two users of one host never share it

A new tab shows the same bar inside its tile, see [Tabs and tiles](tiling.md#tabs)

## Create and edit a session

Choose **New session** in the Sessions panel (or **New session here...** in a folder's menu), or **Properties...** in a session's menu. The session's properties open in a window of their own, with a **General** tab and one tab for the session's protocol. Fields that fail validation are marked, and **Save** is refused until they are fixed

![The properties window of an SSH session with the General and SSH tabs, showing name, folder, host, port and credential](../assets/screenshots/session-properties.png)

- The rest of Transitus keeps working while the window is open, and you can have several open at once
- Each saved session has one properties window: choosing **Properties...** again brings it to the front. Every **New session** opens a new window
- **Save** and **Cancel** close the window. Closing it with unsaved changes, with **Cancel**, Esc or the window's close button, first asks whether to discard them
- Edits apply the next time the session connects. Tabs that are already open keep the settings they connected with until they reconnect, and the window says so while the session has open tabs. Every reconnect, manual or automatic, uses the session as it is saved at that moment, except that a quick connection keeps its target
- If the session is deleted while its window is open, the window closes and a notice says why

| Field | Applies to | Notes |
| --- | --- | --- |
| Name | all | Shown in the tree. At most 128 characters, no control characters |
| Description | all | One line about the session. Hovering the session in the Sessions panel shows its name and host on the first line and the description on a second one. Line breaks are turned into spaces |
| Folder | all | **/ (Root)** or a folder that exists, shown by its path such as `/Lab/Core` |
| Protocol | all | SSH, Telnet, Serial, RDP, VNC, SFTP, SCP or FTP |
| Host, Port | all but Serial | Defaults: SSH, SFTP and SCP 22, Telnet 23, RDP 3389, VNC 5900, FTP 21 (990 with implicit TLS) |
| Credential | all | A vault credential, or none. Listed by name while the vault is unlocked, as `Credential` plus the start of its id while it is locked. **Manage credentials...** below the list opens the credential manager to add or change one. See [Vault](vault.md#manage-credentials) |
| Connect through | all but Serial | **Nothing** (direct), **Another session** (a jump host), **HTTP proxy** or **SOCKS proxy**. See [Jump hosts and proxies](#jump-hosts-and-proxies) |
| User name | SSH, SFTP, SCP | The name to sign in with, at most 255 bytes. Empty uses the credential's name or asks when you connect. See [User name](#user-name) |
| Authentication | SSH, SFTP, SCP | Password, Public key, SSH agent or Keyboard interactive. This is the method tried first when no credential is chosen. While a credential is chosen the row is inactive and shows "Set by the credential": the credential decides the method (see [Authentication](#authentication)). The stored choice is kept and applies again when you clear the credential |
| Algorithm profile | SSH, SFTP, SCP | **Use default** or a saved [SSH algorithm profile](profiles.md) |
| Custom algorithms | SSH, SFTP, SCP | An algorithm set stored on the session that replaces the profile. See [Algorithms and legacy equipment](#algorithms-and-legacy-equipment) |
| Kerberos delegation | SSH, SFTP, SCP | Lets the server use your Kerberos ticket. Off by default; turn it on only for hosts you trust. The ticket goes to the destination server only, never to jump hosts |
| File transfer | SSH | **SFTP** (default), **SCP**, or **SFTP, SCP when there is no SFTP**. See [SFTP](sftp.md#scp) |
| Terminal type | Telnet | Defaults to `xterm` |
| Color profile | SSH, Telnet, Serial | **Use default** or a saved [color profile](profiles.md#color-profiles) for this session's terminal colors. Without a profile the terminal follows the app theme |
| Show in tab | all | What the session's tab shows: **App default** (the entry names the current app choice), **Session name**, **Name + host title** and **Host title** (SSH, Telnet and Serial), or **Template**. See [Tab text](#tab-text) |
| Notes | all | Free-form text of any length, kept with the session, at the bottom of the **General** tab. Enter starts a new line and Tab moves on to the next field. It is not shown in the tree or on tabs and is not searched |
| Device, Baud rate, Data bits, Parity, Stop bits, Flow control | Serial | For example `COM3` or `/dev/ttyUSB0`, 115200 |
| Encryption | FTP | **FTPS, explicit TLS (AUTH TLS)** (default), **FTPS, implicit TLS** or **None (plain FTP)**, which the FTP tab warns about. A port still at the default follows the choice (21 or 990) |
| Username | FTP | The sign-in name. Empty uses the user name of the credential |
| Passive mode | FTP | On by default; works through NAT and most firewalls |

Tags exist on sessions and are searched by the tree, but the dialog has no field for them yet. Scripts can set them through the [automation API](scripting.md)

An administrator policy can lock the connect-through choice (when it manages the app-wide proxy) and the RDP sharing fields. Locked fields are shown read-only. While the proxy is locked, a session's own jump host is ignored when it connects and only the administrator's proxy applies

## Bulk properties

Select several sessions, right-click inside the selection and choose **Bulk properties...** to change the same setting in all of them at once. The window is titled **Properties of N sessions** and has the same tabs and fields as a session's properties window, except **Name**, **Notes** and **Protocol**, which are never changed in bulk

- Every field starts as `<unchanged>`: text fields are empty with that placeholder, pick lists read `<unchanged>` and on/off settings are a three-way box (a dash for unchanged, then on, then off; click or press Space to cycle). Only the fields you change are saved, to every selected session. A session keeps its own value for every field you leave as `<unchanged>`
- A changed field shows what you entered and a **Leave unchanged** button that puts it back to `<unchanged>`. A setting made of several parts (the port forwards, the display choice) shows **Change** first, which starts replacing the whole setting in every session
- A setting that sessions can inherit from their protocol profile (the port, credential, connect through, the terminal profiles and logging, the tab text and the options of the protocol tab) also has a **Reset to inherited** button. It removes the value from every selected session so each inherits it again, and the row then reads `<reset to inherited>`. A session that already inherits the setting is left untouched. A reset is refused for a session when what it would inherit turns on a feature the administrator policy locks
- **Protocol profile** is offered when all selected sessions use one protocol: **Default** or one of that protocol's profiles is set on every session. A choice that would make a session connect through itself is refused for that session only
- Fields not every selected session has are not shown: with sessions of different protocols the **General** tab shows only what they all have (for example no host or port when a serial session is selected), the tab text offers only the modes all of them support, and the protocol's own tab appears only when all selected sessions use that one protocol
- **Save** checks the values against every session first and writes nothing when one is refused. Each session is then saved on its own: if one cannot be saved, the window stays open and lists it, and the sessions that were saved keep the change. A session that already has the new values is left untouched
- Making a read-only RDP shared folder writable asks you to accept the warning, as it does for a single session
- **Cancel**, Esc or the window's close button asks before discarding when you changed a field. Enter saves
- Asking again for the same set of sessions brings its window to the front. A session deleted while the window is open leaves the selection and a notice says so; the window closes when none are left
- Locked fields (see above) are shown read-only as `<unchanged>` and are never changed

## Open, reconnect and close

- Double-click a session, choose **Connect** in its menu, or select several sessions and press Enter
- Each connection opens in its own tab. In [Session list mode](window-modes.md) it opens in its own window
- **Disconnect** ends the connection and keeps the tab and its scrollback. **Reconnect** starts a new connection in the same tab and reads the saved session again, so edits made in its properties window apply on Reconnect. Both are also in the [tab menu](tiling.md#tab-menu). In a disconnected terminal tab, pressing Enter reconnects too (the status bar says so)
- RDP, VNC and serial tabs also reconnect by themselves, and each automatic attempt reads the saved session again like **Reconnect** does. The retry stops, shows the reason and leaves **Reconnect** when the session was deleted or changed its protocol, no longer validates, or an edit needs you (a changed credential, a locked vault, a password to type). Unlike a manual **Reconnect** on a deleted session, which reconnects with the settings the tab had, an automatic retry does not continue
- SSH and Telnet do not reconnect by themselves, so a changed host key cannot be hidden by a silent retry. Serial sessions reconnect when the device comes back after being unplugged
- Closing a tab ends its connection and frees its scrollback
- When a connection fails, the tab shows the reason and **Retry**. **Show detail** opens a window with the session, protocol, server, time and the complete error, which can be selected and copied with **Copy**. Each tab has one such window; asking again brings it forward

When you close and reopen Transitus, a saved tab layout is offered for restore: **Restore** reconnects the terminal, RDP and VNC tabs, **Start fresh** discards it

## SSH

### User name

An SSH, SFTP or SCP session can store a user name (the **User name** row of its SSH tab). Transitus signs in with it and does not ask. Without one, a vault credential with a username (see [Vault](vault.md#manage-credentials)) is used. Otherwise Transitus asks when you connect and remembers the name until you close Transitus. A session used as a jump host signs in to its own hop with its saved name; hops without one use the name of the connection. A Telnet session's jump hosts always use the remembered or typed name, not the Telnet credential

Transitus uses the first of these:

1. The user name saved in the session (or the `user@` typed in the connect bar)
2. The username of the session's vault credential, read at every connect, so a changed username applies to the next connect
3. The name you typed for this session earlier in this run
4. The user name prompt

If the credential is in a locked vault, Transitus first asks you to unlock it. If you skip, it goes on with 3 or 4. Connections started by a script never ask to unlock. A name you type is never saved to the credential or the session; change the credential in the credential manager instead

### Authentication

Transitus first asks the server which methods it accepts, then tries the method that comes first, then the others in this order: public key, Kerberos (`gssapi-with-mic`), keyboard interactive, password. Which method comes first:

- With a vault credential chosen, the credential decides, whatever **Authentication** says: an SSH key or key file reference tries public key first, a password tries password first, then keyboard interactive, where the stored password answers the server's password question. Further questions, such as a one-time code, still appear as dialogs
- Without a credential, or when the credential cannot be read (it was deleted, or you skip unlocking the vault), the session's **Authentication** method comes first
- A jump host follows the same rules with its own saved session's credential and **Authentication**

Every source available on your machine is used:

| Method | Sources, in order |
| --- | --- |
| Public key | The vault credential's key (so many agent keys cannot use up the server's attempts first), the SSH agent and the default key files `~/.ssh/id_ed25519`, `id_ecdsa` and `id_rsa`, security keys (`~/.ssh/id_ed25519_sk`, `id_ecdsa_sk`), smart cards (Windows CNG, or PKCS#11 when a module path is set under [Settings](settings.md)) |
| Kerberos | The system ticket (SSPI on Windows, the system GSSAPI library on Linux) |
| Keyboard interactive | The vault credential's password for the server's password question, then dialogs |
| Password | The vault credential's password, then a password prompt |

Passphrases, PINs, security key touches and keyboard-interactive questions appear as dialogs over the window. Without an unlocked vault, saved credentials cannot be read and Transitus asks for the password instead (see [Vault](vault.md)). For the platform setup of Kerberos and smart cards see the admin pages [Kerberos](../admin/kerberos.md) and [Smart card on Linux](../admin/smartcard-linux.md)

#### Choosing a smart card key

By default every key on every connected card is tried in turn. To sign in with one key, open the SSH tab of the session editor and press **Choose key...** next to **Smart card key (optional)**. Transitus reads the keys on the cards (never asking for a PIN) and lists them as token, key label and the start of the SHA256 fingerprint. **Any key** goes back to trying every key. **Refresh keys** reads the cards again after you plug one in

With a key chosen, only that key is offered and Transitus never falls back to another card key. If the card is not connected, or the key is gone, the connection report says "the chosen smart card key was not found" and the other sign-in methods go on. A stored choice whose card is absent stays in the list marked "not present", so you can see and keep it. Listing keys on Linux needs the PKCS#11 module path under [Settings](settings.md); the same module is used when connecting. A key is chosen by its token label, key label and fingerprint together, so a card re-issued with a new key under the same labels is not used until you choose it again. A jump host signs in with the key chosen in its own saved session

Some cards show their keys only after the PIN is entered, so **Choose key...** cannot list them. For such a card type the key id (the PKCS#11 `CKA_ID` in hex, such as `01` as shown by `pkcs11-tool --list-objects` after login) or the key label, or both, in **Key id (hex) or label** under the picker, and the card's token label when several cards are connected; the editor marks an id that is not hex. Typing replaces the fingerprint of a picked key. When connecting, if no key listed without the PIN matches, Transitus asks for the card's PIN right away, before the server is offered any key, and uses the key only when exactly one key on the card matches. No match, several matches, a wrong PIN or several connected cards without a token label end the smart card attempt with a message naming the key, never a guess. The public half of the key must also be readable after login, from a public key object or certificate on the card, or from the key itself (RSA keys always qualify); an EC key with neither cannot be used this way. In the picker such a key shows as "looked up after the PIN". This applies to PKCS#11 modules; keys in the Windows certificate store are always listed without a PIN

Transitus remembers the signature counter of every security key in `ssh/fido-counters` in the data folder. A key whose counter does not increase between uses (a cloned key or a replayed signature) is refused, also after a restart. Delete a line from that file only after you knowingly reset or replaced a key. If the file ever fills up (10,000 keys), signing with keys it has not seen yet is refused rather than forgetting older ones

### Host keys

Transitus keeps its own known hosts file (`ssh/known_hosts` in the data folder) and also reads your OpenSSH `~/.ssh/known_hosts`, which it never writes to

| Situation | What happens |
| --- | --- |
| Unknown host | A dialog shows the key type and SHA256 fingerprint. **Reject**, **Accept once** or **Accept and remember**. Compare the fingerprint with one from the server's administrator first |
| Host certificate from a trusted `@cert-authority` | Accepted if the certificate is valid for the host |
| Changed host key | The connection is refused. To trust the new key, verify it out of band and type its SHA256 fingerprint into the dialog. A host that now offers a key of a different type than before is treated as changed |
| Revoked key (`@revoked`) | Refused, no override |

An administrator can remove the option to accept a changed key altogether ([policy](../admin/changed-identity-policy.md)). Administrator policy can also refuse unknown host keys without a prompt, refuse servers that lack strict key exchange, and forbid legacy host key algorithms (DSA, short RSA keys, SHA-1 `ssh-rsa`). Changed policy and your own choices apply to the sessions that start after you save in Settings, new tabs and reconnects, with no restart; a tab that is already connected keeps what it connected with ([settings](../admin/policy-reference.md)). You can set the same three choices yourself under **SSH host keys** in [Settings](settings.md#settings-window); a value the administrator sets is shown there as locked and wins

The host key dialog works from the keyboard. **Reject** has focus when it opens, Enter presses whichever button has focus, and Escape rejects from anywhere. Enter does nothing while no button has focus. To accept, press Tab to **Accept once** or **Accept and remember** and press Enter or Space on it. On a changed host key **Close** has focus when it opens, Escape closes the dialog, and Tab moves to **Override** (Shift+Tab to the fingerprint field, where Enter does nothing). Replacing the stored key takes typing the new fingerprint, Tab to the **Override** button and a press on it. The same keys work in the other dialogs: Escape cancels (a session or profile editor with unsaved changes asks first), Enter runs the default action such as Save or Connect, and Tab and Shift+Tab move between fields and buttons

### Algorithms and legacy equipment

New sessions use the **Modern** algorithm set. Old network gear that only offers legacy algorithms needs an [algorithm profile](profiles.md) that explicitly allows them. A connection never falls back to a weaker set on its own, and a session that negotiates a legacy algorithm shows a warning in its status bar. If an administrator forbids legacy profiles or lists the allowed ones, a session with any other profile (jump hosts included) fails to start and the tab says which policy refused it

To give one session its own algorithms without creating a profile, tick **Custom algorithms** on the SSH tab. The four lists (key exchange, host key, ciphers, MACs) start as a copy of the profile that applies to the session, one name per line in order of preference, a **Compression** choice (**None**, **Zlib** for plain `zlib`, or **Both** for `zlib@openssh.com` first and then `zlib`; uncompressed always stays acceptable) and the **Allow legacy algorithms** opt-in. **None** and **Both** are saved as the old on/off value, so an older Transitus still reads the file; a session saved with **Zlib** cannot be read by a build that predates the choice. The custom set wins over the profile; unticking it applies the profile again. Each problem is shown under its list in the same words as the profile editor, and the session cannot be saved until they are fixed. Administrator policy on algorithms is checked when the session connects, not in this dialog: a custom set that allows legacy algorithms is refused like a legacy profile, and when the administrator lists the allowed profiles a custom set is refused unless the list names it. A session used as a jump host connects to it with its own custom set too. **Kerberos delegation** applies when the session connects, to that server only (never to a jump host, even when the jump host's own session has it on)

### Warnings you may see

The status bar keeps these until the session ends: unencrypted Telnet, a profile that allows legacy algorithms, a server without strict key exchange (exposed to the Terrapin attack, CVE-2023-48795), a stopped session log, agent forwarding, problems with X11 forwarding, and port forwards that could not start or that listen beyond loopback (see [Forwarding](forwarding.md))

### Keepalive

Sessions use the default [keepalive profile](profiles.md) if one is set, unless the **Keepalive profile** row in the terminal settings of the session editor (SSH and Telnet) picks another

### Jump hosts and proxies

**Connect through** chooses the hop a session reaches its host by:

- **Another session** connects through that saved session first, like OpenSSH `ProxyJump`. A filter box narrows the list by name or host. The jump host can itself have a jump host, so a chain can have several hops, and each hop verifies its own host key. A loop is refused
- **HTTP proxy** and **SOCKS proxy** connect through a proxy server. Enter its host and port (defaults 8080 and 1080), an optional user name, and an optional vault credential holding the password. The password is never stored in the session; only the credential is referenced. An HTTP proxy is sent Basic authentication only: a proxy that requires NTLM or Negotiate (Kerberos) is not supported, and the connection fails as authentication required. A SOCKS proxy has a version: **SOCKS 5** (default), **SOCKS 4a** or **SOCKS 4**. SOCKS 4 and 4a send a user name but no password, so a credential is refused for them. The user name is at most 255 bytes without control characters

A proxy stored by an earlier version opens in these fields and saves unchanged. Switching between the two proxy kinds keeps the host, port and user name

## Telnet

Telnet sends everything, including passwords, unencrypted. A warning that cannot be dismissed stays in the status bar. Transitus negotiates echo, suppress-go-ahead, binary, window size and terminal type. The status bar shows whether the server echoes your input. Use Telnet only on trusted networks, or through a jump host

## Serial

Pick the device, baud rate and line settings. If the device is unplugged the tab shows **Reconnecting** and resumes when it returns, with the serial settings saved at that moment. If the session was deleted, changed its protocol or lost its port, the retry stops and the tab shows why

## File sessions

SFTP, SCP and FTP sessions are saved for file transfers rather than a terminal. The Sessions panel and the tab text show their type: SFTP, SCP, FTP, or FTPS for an FTP session that uses TLS

- SFTP and SCP sessions connect over SSH with the same settings as an SSH session: authentication, algorithm profile, Kerberos delegation, smart card key, jump host or proxy, host keys and the administrator's locks. Their tab has no transfer mode or forwarding. Another session can use an SFTP or SCP session as its jump host
- FTP sessions choose their encryption, user name and passive mode on the FTP tab. Plain FTP sends the password and the files unencrypted
- Opening an SFTP, SCP or FTP session opens a file-manager tab with this computer and the server side by side ([File-manager sessions](sftp.md#file-manager-sessions), [FTP and FTPS sessions](sftp.md#ftp-and-ftps-sessions))

## Terminal behaviour

### Keys and clipboard

| Action | Keys |
| --- | --- |
| Copy the selection | Ctrl+Shift+C or Ctrl+Insert |
| Paste | Ctrl+Shift+V or Shift+Insert, or middle click |
| Scroll history by page | Shift+PageUp and Shift+PageDown |
| Select cells, a block, a word, a line | Drag, Alt+drag, double click, triple click |
| Open a link | Ctrl+click, then confirm |
| Context menu | Right-click, or the Menu key (at the cursor) |
| Cancel a running paste | Escape |

A paste that is still being sent when a dialog opens pauses ("Paused while a dialog is open") and carries on when the dialog closes, so nothing is typed into a session behind a dialog. Selecting text also sets the primary selection on Linux. Copy on select to the normal clipboard is off until you turn on **Copy on select** in [Settings](settings.md#settings-window). A paste that contains a line break opens a review popup over the window first, because without bracketed paste each line runs as it is pasted. The popup shows the text in a scrollable field you can edit before it is sent. **Cancel** is selected, so Enter and Escape send nothing; choose **Paste** with the mouse, or Tab to it and press Enter or Space. Enter inside the field is a line break. The checkbox **Ask before pasting text with line breaks** turns the question off (or back on) at once, whether you then paste or cancel, and the same switch is **Confirm multiline paste** in Settings. Text that holds invisible or direction-control characters says how many and offers **Remove them**, since the field shows them as they are. Text over 256 KiB is shown, not edited, and is pasted as it is. The popup appears over the window that holds the tab, and RDP and VNC tabs do not use it. Pasted control characters are removed again from whatever you send, so pasted or typed text cannot end bracketed paste early. Pastes over 16 MiB are refused. Scrollback keeps up to 10,000 lines or 32 MiB per tab, whichever is reached first

The context menu offers **Copy** (disabled while nothing is selected), **Paste**, **Select all**, **Clear scrollback** (disabled while there is none) and, over a link, **Open link**. **Paste** opens the same review as the keys do, and **Open link** asks the same question as Ctrl+click, showing the real address. **Select all** takes the whole history and screen up to the last line with text; **Clear scrollback** drops the history and keeps the screen. When the program in the terminal has turned on mouse reporting (an editor or a multiplexer, for example), right-click goes to that program as before: hold Shift and right-click to open the menu. Shift+F10 is also sent to the program; the Menu key is not, so it opens the menu below the cursor. Remote desktop tabs (RDP and VNC) keep sending right-click to the remote desktop

Dragging a selection above or below the terminal scrolls the history, faster the further the pointer is from the edge, and stops when you release or move back inside

On the alternate screen (full-screen programs such as `less` or `vim`) the mouse wheel sends cursor keys unless the program tracks the mouse. A program can turn this off or on itself (xterm alternate scroll, mode 1007); until it does, Transitus sends them unless you turned off **Wheel as arrows** in Settings. A sideways wheel or touchpad swipe reaches only programs that track the mouse

### What the remote host may do to your terminal

Programs on the remote side can send escape sequences. Transitus gates the ones that touch your machine:

| Action | Default | Configurable |
| --- | --- | --- |
| Write to your clipboard (OSC 52) | Allowed. Text that is not UTF-8 or holds control characters other than tab and line breaks asks first | Yes: Settings, Allow / Ask / Deny |
| Read your clipboard (OSC 52) | Denied | No |
| Report the window title (`CSI 20 t`, `CSI 21 t`) | Denied | No |
| Replies to terminal queries (DECRQSS, color queries) | Only validated, length-limited replies | No |
| Open a hyperlink (OSC 8) | Asks first, shows the real target, only `http`, `https` and `mailto` | No |

Clipboard write is allowed by default so remote editors can copy to your clipboard. If you work on hosts you do not trust, set it to **Ask** or **Deny** under [Settings](settings.md). An administrator can lock this setting

### Session logging

Transcript logging is off by default. Each session chooses under **Logging** in the Terminal group of the session editor: **App default**, **Off for this session** or **On for this session**. **App default** follows `session_logging_default` in `settings.toml` (see [Settings](settings.md)), which is `false` unless you set it. A session set to **Off** never logs, even when the default is on, and a session set to **On** logs even when the default is off. Logs are written to `session-logs` in the data folder as plain text, one file per connection named `{host}_{session}_{date}_{time}.log`, rotated at 16 MiB. A transcript is not redacted: it contains everything the host printed, including anything echoed. Old transcripts are kept until you delete them, unless you set **Delete logs older than** under **File system** in [Settings](settings.md#file-system), which permanently removes `.log` files older than that many days each time Transitus starts. An administrator can force logging off for every session, whatever the session chooses

### Tab text

Each session chooses what its tab shows, under **Tab text** on the General tab. The app-wide choice that **App default** follows is under **Session tab text** in [Settings](settings.md); it starts as **Name + host title**

| Choice | The tab shows |
| --- | --- |
| Session name | The session's saved name |
| Name + host title | The name, then the title the remote host set, in a quieter style (the name alone until the host sets one) |
| Host title | The title the remote host set, usually the prompt such as `admin@core:~`; the session name until the host sets one |
| Template | Your own text, filled from the session's properties |

RDP, VNC and file sessions have no host title, so they offer the app setting, **Session name** and **Template** only

A template is up to 200 characters. These placeholders are replaced with the session's values

| Placeholder | Value |
| --- | --- |
| `{session}` | The saved session name |
| `{host}` | The host or device as saved in the session (an IP address if you typed one; the device for a serial session) |
| `{port}` | The port, empty for a serial session |
| `{user}` | The user name the connection uses, empty when none is known |
| `{protocol}` | `ssh`, `telnet`, `serial`, `rdp`, `vnc`, `sftp`, `scp`, `ftp` or `ftps` |
| `{folder}` | The name of the folder that holds the session, empty at the root |
| `{title}` | The title the remote host set |

- Write `{{` and `}}` for a literal brace
- A value that is not known is shown empty, and a template that ends up empty shows the session name
- Examples: `{user}@{host}:{port}` shows `admin@10.0.0.1:22`, and `{session} ({title})` shows the name followed by the host title in brackets
- Control characters and text direction marks are removed from every value, and the tab shows at most 100 characters
- A tab title never contains a secret and never asks a question, so `{vault:..}`, `{prompt:..}`, `{key:..}`, `{date}`, `{time}` and any other name are refused. **Save** is refused while the template is empty or invalid, and the row names the placeholder or position that is wrong
- The choice is applied when a tab connects or reconnects. Changing it does not relabel tabs that are already open. The window title, the send panel, button bar `{session}` and scripts keep using the session name
- No administrator policy governs the tab text

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Tab shows "Disconnected: could not connect" | The host or port is wrong, or unreachable | Check the address, then **Reconnect** |
| The error on the failed tab is cut short | The tab shows one line of at most 300 characters | Choose **Show detail** for the complete error, then **Copy** to paste it into a ticket. The text holds no passwords |
| "HOST KEY CHANGED" | The server was reinstalled, or the connection is intercepted | Verify the new fingerprint out of band before using the override |
| Password asked although a credential is chosen | No vault exists, or its unlock was skipped | Type the password, or unlock the vault first with **Vault: locked** in the toolbar. See [Vault](vault.md#unlocking) |
| "SFTP needs a connected SSH session" | The tab is not connected, or is not SSH | Connect first. See [SFTP](sftp.md) |
| Warning "does not support strict key exchange" | The server is vulnerable to Terrapin | Update the server's SSH software |
