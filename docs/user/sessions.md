# Sessions

Audience: end users who save connections and open them as terminal tabs

A session is a saved connection: a name, a protocol (SSH, Telnet, serial, local shell, RDP, VNC, SFTP, SCP or FTP), the address and the protocol's options. Sessions live in folders or at the root of the [session tree](folders.md) and open as tabs in the workspace. This page covers creating and editing sessions, the terminal protocols, [local shells](#local-shell) and [file sessions](#file-sessions); RDP and VNC are in [Remote desktop](remote-desktop.md)

## Quickstart: connect over SSH

1. In the Sessions panel on the left, choose the **New session** icon button (the plus) in the button row at the top. With a folder selected the session goes into it, otherwise it goes to the root
2. Enter a name, a host and choose **SSH** as the protocol. The port starts at 22
3. Choose **Save**
4. Double-click the session in the tree. A tab opens and asks for your user name
5. Accept the host key if it is the first connection to that host (see [Host keys](#host-keys)), then answer the password or passphrase prompt

The status bar at the bottom of the window shows the active tab's session on one line, with the connection state, a **Details** button when there are port forwards or a server banner to read, and, at the far right, a warning-colored pill such as **2 Warnings for this session** when the session has warnings (see [Warnings you may see](#warnings-you-may-see)). The session is connected when it reads **Connected**

For a one-off connection without saving anything, use the [connect bar](#connect-bar) at the top of the window

![The Sessions panel with folders and saved SSH, Telnet, RDP and VNC sessions, next to an open SSH terminal tab](../assets/screenshots/main-dark.png)

## Connect bar

The connect bar sits in the toolbar at the top of the window, in both window modes. It has a protocol list (SSH, Telnet, RDP, VNC, SFTP or FTP), one input and **Connect**. Press the connect bar chord (Alt+R unless changed in **Settings**, **Connect bar shortcut**) to jump to it from anywhere, also from a terminal. The chord is not sent to the host, so with Alt+R a terminal program's Alt+R binding (nano Replace, readline revert-line) and a remote Windows Alt+R accelerator cannot be used from a Transitus tab, and a window manager that claims Alt (stock i3) may swallow it. Choose Ctrl+Shift+G to keep Alt+R for the host, or Off to reserve no chord at all; the bar in the toolbar stays usable with the pointer

- Type part of a saved session's name, host or tag: the matching sessions are listed under the bar, best first (the exact name, then names that start with what you typed, names that contain it, hosts, tags), at most 20. The highlighted one is marked with `>` and bold text. Each match shows the protocol, then the session's own folder and name as `folder/name` (`/name` at the top level; a folder name over 24 characters is cut) and the host. The folder and the protocol are shown, not searched
- Down and Up move the highlight. Enter or a click opens the highlighted session the same way as a double-click in the Sessions panel
- With no match highlighted, Enter or **Connect** connects to what you typed, without saving anything: `host`, `host:port`, `user@host` or `user@host:port`. `[2001:db8::1]:2222` and a bare IPv6 address work too. Press Up from the first match to leave the list when a saved session matches but you want the typed host
- Bare `localhost` (any letter case, no user and no port) that matches no saved session opens a [local shell](#local-shell) tab, whatever protocol the list shows. `user@localhost`, `localhost:22`, `127.0.0.1` and `::1` keep their network meaning, so they are the way to reach this computer over SSH from the bar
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
| Tags | all | Comma-separated labels the Sessions panel search and the connect bar match. Spaces around a tag are dropped, a repeat that differs only in case is dropped, at most 32 tags of up to 64 characters, no control characters. Scripts follow the same rules through the [automation API](scripting.md) |
| Color | all | **None** or one of Red, Orange, Yellow, Green, Teal, Blue, Purple, Pink and Gray, chosen from the buttons of the row. The color is saved with the session, exported and imported with it, and set through the [automation API](scripting.md) as `accent`. A tab of a session with a color has a bar of that color along its top edge, and the session has a dot of it before its protocol label in the Sessions panel. Hovering the tab or the session names the color. Changing the color updates open tabs at once. In a high-contrast theme the bar and the dot are drawn in the text color instead, and only the name tells the color. Tabs opened by the connect bar for a host that is not a saved session have no color |
| Folder | all | **/ (Root)** or a folder that exists, shown by its path such as `/Lab/Core` |
| Protocol | all | SSH, Telnet, Serial, RDP, VNC, SFTP, SCP or FTP |
| Protocol profile | all | **Default** or a profile of the session's protocol. The session inherits every setting it does not set itself from it. See [Inherited settings](#inherited-settings) |
| Host, Port | all but Serial | The port is inherited unless you type one: SSH, SFTP and SCP 22, Telnet 23, RDP 3389, VNC 5900, FTP 21 (990 with implicit TLS) unless the protocol profile sets another |
| Credential | all | A vault credential, **None**, or inherited from the protocol profile. Listed by name while the vault is unlocked, as `Credential` plus the start of its id while it is locked. **Manage credentials...** below the list opens the credential manager to add or change one. See [Vault](vault.md#manage-credentials) and [Inherited credentials](#inherited-credentials) |
| Allow sending this credential over an unencrypted connection | FTP, VNC | Off unless the protocol profile turns it on. Only decides about a credential that comes from a profile. See [Inherited credentials](#inherited-credentials) |
| Connect through | all but Serial | **Nothing (connect directly)**, **Another session** (a jump host), **HTTP proxy** or **SOCKS proxy**, or inherited from the protocol profile. See [Jump hosts and proxies](#jump-hosts-and-proxies) |
| Connect timeout (seconds), Connect attempts | all but Serial and Local shell | How long one attempt to connect may take (1 to 300 seconds) and how many attempts are made in total (1 to 20), with a 2 second pause between attempts. The built-in values are 10 seconds and 3 attempts for SSH, SFTP and SCP, 15 and 3 for Telnet and FTP, 30 and 5 for RDP and VNC. For RDP and VNC the attempts also limit how often a lost connection is reconnected. Both are inherited from the protocol profile until you set them, and **Reset to inherited** takes a value off the session again. An RDP session saved with the earlier **Reconnect attempts** keeps that number as its connect attempts, and 0 (reconnecting off) becomes 1 |
| User name | SSH, SFTP, SCP | The name to sign in with, at most 255 bytes. Empty uses the credential's name or asks when you connect. Can be inherited from the protocol profile. See [User name](#user-name) |
| Authentication | SSH, SFTP, SCP | Password, Public key, SSH agent or Keyboard interactive. This is the method tried first when no credential is chosen. While a credential is chosen the row is inactive and shows "Set by the credential": the credential decides the method (see [Authentication](#authentication)). The stored choice is kept and applies again when you clear the credential |
| Algorithm profile | SSH, SFTP, SCP | A saved [SSH algorithm profile](profiles.md), inherited from the protocol profile until you choose one. With none set anywhere the session uses the built-in **Modern** set |
| Custom algorithms | SSH, SFTP, SCP | An algorithm set stored on the session that replaces the profile. See [Algorithms and legacy equipment](#algorithms-and-legacy-equipment) |
| Kerberos delegation | SSH, SFTP, SCP | Lets the server use your Kerberos ticket. Off by default; turn it on only for hosts you trust. The ticket goes to the destination server only, never to jump hosts |
| Port knocking | SSH, SFTP, SCP | **Inherit**, **No knock** or **Custom sequence**: the connection attempts sent to the server before the connection starts. Inherited from the protocol profile until you set it, and **Reset to inherited** takes the value off the session again. See [Port knocking](#port-knocking) |
| File transfer | SSH | **SFTP** (default), **SCP**, or **SFTP, SCP when there is no SFTP**. See [SFTP](sftp.md#scp) |
| Terminal type | Telnet | Defaults to `xterm-256color` unless the protocol profile sets another |
| Color profile | SSH, Telnet, Serial | A saved [color profile](profiles.md#color-profiles) for this session's terminal colors, or **No profile** to follow the app theme. Inherited from the protocol profile until you choose |
| Highlight profile | SSH, Telnet, Serial | A saved or built-in [highlight profile](highlighting.md), or **No profile**. Inherited from the protocol profile until you choose |
| Keepalive profile | SSH, Telnet | A saved [keepalive profile](profiles.md#keepalive-profiles), or **No profile**. Inherited from the protocol profile until you choose |
| Logging | SSH, Telnet, Serial | **Off for this session** or **On for this session**, or inherited. See [Session logging](#session-logging) |
| Cursor blinks | SSH, Telnet, Serial | On by default. Whether the cursor blinks while the program in the terminal has not chosen a cursor of its own. Inherited from the protocol profile until you set it, and **Reset to inherited** takes the value off the session again. See [Cursor and scrollback](#cursor-and-scrollback) |
| Blinking text | SSH, Telnet, Serial | On by default. Whether text a program marks as blinking (SGR 5 and 6) and highlight rules that blink are shown and hidden about twice a second, or drawn steadily. Also steady while the operating system asks for reduced motion. Inherited from the protocol profile until you set it, and **Reset to inherited** takes the value off the session again. See [Blinking text](#blinking-text) |
| Scrollback lines | SSH, Telnet, Serial | How many lines of history a tab keeps: 10,000 by default, at most 100,000 (or less when the administrator [caps it](../admin/terminal-scrollback-policy.md)), and 0 keeps none. Inherited from the protocol profile until you set it, and **Reset to inherited** takes the value off the session again. See [Cursor and scrollback](#cursor-and-scrollback) |
| Copy on select, Confirm multiline paste, Wheel as arrows | SSH, Telnet, Serial | The terminal input options, inherited from the protocol profile until you set them. See [Keys and clipboard](#keys-and-clipboard) |
| Scripts may read this tab | SSH, Telnet, Serial, Local shell | On by default. Off keeps this session's screen, history and command output from scripts, the command line and the automation API, whatever their scopes; sending input, your own panels and copying still work. The session's own choice: never inherited, and protocol profiles do not have it. See [Sessions scripts may not read](scripting.md#sessions-scripts-may-not-read) |
| Remote action bar | RDP, VNC | Shows the key buttons on the left edge of the desktop. See [Remote desktop](remote-desktop.md#send-ctrlaltdel-and-other-keys-windows-keeps) |
| Remote action bar position | RDP | Left (default), Top, Right or Bottom edge of the desktop. Inherited from the RDP profile until you set it, and **Reset to inherited** takes it off the session again. See [Move the remote action bar](remote-desktop.md#move-the-remote-action-bar) |
| RD Gateway | RDP | **None**, or **Custom** with a gateway host, port (443 by default) and who signs in to it: the session's own credential, **Ask at connect** or a vault entry. A custom gateway cannot be combined with the session's own jump host or proxy. Inherited from the RDP profile until you set it. |
| Show in tab | all | What the session's tab shows: **Session name**, **Name + host title** and **Host title** (SSH, Telnet and Serial), or **Template**, or inherited from the protocol profile. See [Tab text](#tab-text) |
| Notes | all | Free-form text of any length, kept with the session, at the bottom of the **General** tab. Enter starts a new line and Tab moves on to the next field. It is not shown in the tree or on tabs and is not searched |
| Device, Baud rate, Data bits, Parity, Stop bits, Flow control | Serial | For example `COM3` or `/dev/ttyUSB0`, 115200 |
| Encryption | FTP | **FTPS, explicit TLS (AUTH TLS)** (default), **FTPS, implicit TLS** or **None (plain FTP)**, which the FTP tab warns about. A port still at the default follows the choice (21 or 990) |
| Username | FTP | The sign-in name. Empty uses the user name of the credential |
| Passive mode | FTP | On by default; works through NAT and most firewalls |

An administrator policy can lock the connect-through choice (when it manages the app-wide proxy) and the RDP sharing fields. Locked fields are shown read-only. While the proxy is locked, a session's own jump host, and one its protocol profile provides, is ignored when it connects and only the administrator's proxy applies. A lock judges the value a session ends up with, so a setting a protocol profile turns on that the administrator forbids does not reach the session, see [Locks and protocol profiles](../admin/policy-reference.md#locks-and-protocol-profiles)

## Inherited settings

A session leaves most of its settings to its [protocol profile](profiles.md#protocol-profiles), so one change in a profile reaches every session that does not choose its own value. The profiles, and the order in which a value is looked up, are explained in [Protocol profiles](profiles.md#protocol-profiles)

- The profiles are made and edited in the **Profiles** window, which **Open protocol profiles** under **Protocol defaults** in [Settings](settings.md#protocol-defaults) also opens
- **Protocol profile** on the General tab chooses the profile. **Default (name)** is the default profile of the protocol, and follows it when you make another profile the default. Changing the protocol clears the choice. A profile that no longer exists shows "The protocol profile was not found, using the default"
- A row that is not set shows the value the session will use, with a line under it that says where it comes from, for example `Inherited: 22 (from Default (Default))`. The source is the name of a profile, `Default (name)` for a default profile, **Built-in** or **Administrator policy**
- Changing a row sets it on the session. A row that is set has a **Reset to inherited** button, which takes the value off the session again. A row that an administrator locks cannot be changed or reset
- **Port**. Leave it to inherit, or type one. An FTP session without a port of its own follows its encryption, 21 or 990
- **Credential**. **None** connects without a credential even when the profile gives one. The cleartext opt-in is explained under [Inherited credentials](#inherited-credentials)
- **Connect through**. While it is inherited the row shows the hop of the profile, if there is one. **Nothing (connect directly)** connects directly even where the profile gives a hop. **Another session**, **HTTP proxy** and **SOCKS proxy** set the session's own hop. A loop is refused when you save, including one made by what sessions inherit, and the message names the path. For a session that would connect through itself, **Set S to connect directly** (S is its name) saves it with **Nothing (connect directly)**
- **Port forwards**. The list is inherited as a whole, never merged. While the session sets none, the row shows `inherited (N)` with the forwards read-only and an **Override** button that copies them into a list of the session's own. A session with any forward of its own shows `overridden - N port forwards`, with none of the profile's, and `overridden - no forwards` when the list is empty. **Reset to inherited** goes back to the profile's list
- **Logging**, **Show in tab** and the terminal rows work the same way

A quick connection from the [connect bar](#connect-bar) has no session, so it starts from the default profile of its protocol: its behaviour settings (colors, input options, tab text, remote desktop options) and its port unless you type one. It never takes the profile's jump host or proxy, port forwards or credential, and only the app-wide proxy applies. The one exception is an FTP or VNC default profile with a credential and the opt-in to send it unencrypted, which a quick connection may use

### Inherited credentials

A credential or user name that you set on the session is your choice for that server and is used as always. One that a protocol profile gives was chosen for many servers, so Transitus only uses it where the server has proved who it is before anything is sent:

| Connection | When an inherited credential is used |
| --- | --- |
| SSH, SFTP, SCP | After the host key is verified. The question about an unknown or changed host key names the login, for example `This connection will sign in with a stored credential inherited from Servers`, so you can decide knowing what it will use. A jump host that inherits its login from a profile gets the same line in its own host key question |
| RDP | After the server certificate is checked, which asks the same way. An inherited user name is also kept out of the first request, which is sent before the certificate check |
| FTP with TLS (explicit or implicit) | After the certificate is checked |
| Plain FTP | Only with the opt-in below |
| VNC | When the security type checks the server (VeNCrypt with TLS, RealVNC RA2). **Strongest available** and the other types do not, so they need the opt-in |
| Telnet | Never. A Telnet connection sends no credential, the device asks for its login in the terminal |

The opt-in is **Allow sending this credential over an unencrypted connection** on FTP and VNC sessions and profiles. It is off unless a profile or the session turns it on, can be inherited like any row, and asks for confirmation when you turn it on. It never relaxes the rule where the server can be checked. Without it, a connection that cannot check the server behaves as if the session had no such credential, and a notice says that the inherited credential was not used. With it, the connection uses the credential and a notice says that it was sent unencrypted and who allowed it. A quick connection uses a credential of its default profile only for FTP and VNC, and only through a profile with the opt-in on

## Bulk properties

Select several sessions, right-click inside the selection and choose **Bulk properties...** to change the same setting in all of them at once. Right-click a folder and choose **Bulk edit properties...** to do the same for every session in the folder and its sub folders. The window is titled **Properties of N sessions** and has the same tabs and fields as a session's properties window, except **Name**, **Notes** and **Protocol**, which are never changed in bulk

- Every field starts as `<unchanged>`: text fields are empty with that placeholder, pick lists read `<unchanged>` and on/off settings are a three-way box (a dash for unchanged, then on, then off; click or press Space to cycle). Only the fields you change are saved, to every selected session. A session keeps its own value for every field you leave as `<unchanged>`
- A changed field shows what you entered and a **Leave unchanged** button that puts it back to `<unchanged>`. A setting made of several parts (the port forwards, the display choice) shows **Change** first, which starts replacing the whole setting in every session
- A setting that sessions can inherit from their protocol profile (the port, credential, connect through, the terminal profiles, logging, cursor blink and scrollback lines, the tab text and the options of the protocol tab, the port knock included) also has a **Reset to inherited** button. It removes the value from every selected session so each inherits it again, and the row then reads `<reset to inherited>`. A session that already inherits the setting is left untouched. A reset is refused for a session when what it would inherit turns on a feature the administrator policy locks
- **Scripts may read this tab** is offered when every selected session has a terminal: leave it unchanged, check it to let scripts read every selected session, or uncheck it to block them. It has no **Reset to inherited**, since sessions never inherit it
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
- **Disconnect** ends the connection and keeps the tab and its scrollback; choose it in the [tab menu](tiling.md#tab-menu) or press Ctrl+Shift+D. **Reconnect** starts a new connection in the same tab and reads the saved session again, so edits made in its properties window apply on Reconnect; the status bar shows a **Reconnect** button once the tab is disconnected, and the tab menu and Ctrl+Shift+R do the same. In a disconnected terminal tab, pressing Enter reconnects too (the status bar says so)
- RDP, VNC and serial tabs also reconnect by themselves, and each automatic attempt reads the saved session again like **Reconnect** does. The retry stops, shows the reason and leaves **Reconnect** when the session was deleted or changed its protocol, no longer validates, or an edit needs you (a changed credential, a locked vault, a password to type, another host or port for an RDP or VNC session). Unlike a manual **Reconnect** on a deleted session, which reconnects with the settings the tab had, an automatic retry does not continue
- SSH, Telnet and FTP do not reconnect by themselves once connected, so a changed host key cannot be hidden by a silent retry. Serial sessions reconnect when the device comes back after being unplugged
- Closing a tab ends its connection and frees its scrollback
- When a connection fails or is lost, the tab says in plain words what happened and what to do, with **Retry**. The error as the system reported it stays on the panel as a quieter `Details:` line, for example `Details: connection lost: early eof`. **Show detail** opens a window with the session, protocol, server, time, the plain words and the complete error, which can be selected and copied with **Copy**. Each tab has one such window; asking again brings it forward. See [Why did my session close?](#why-did-my-session-close)

### Connecting

SSH, SFTP, SCP, Telnet and FTP sessions make the **Connect attempts** of the session, each limited to its **Connect timeout** (see [Create and edit a session](#create-and-edit-a-session)):

- While a terminal tab connects, the middle of the tab shows the attempt and how long it has taken against the limit that can end it, for example `Attempt 2 of 3 - 4.1s / 10s`. With one attempt only the time is shown. The limit is left out once the time has passed it
- The connect timeout covers opening the connection and the server's greeting. Signing in to an SSH server has its own limit of 20 seconds: once it starts the tab shows `Signing in - 3.2s / 20s`
- Time spent waiting for you (a host key question, a password, the vault unlock) does not count
- Through a jump host or proxy every hop gets the connect timeout, and the next attempt opens the whole chain again. The tab then shows the attempt and the time without a limit
- A failed attempt is tried again after a 2 second pause only when another attempt may help: the server refused or did not answer, or the connection broke off before signing in. A refused password or key, a rejected host key or certificate, a cancelled question and a sign-in that ran out of time are not tried again, so a wrong password cannot lock the account
- Disconnect during the pause stops at once
- When every attempt failed the tab says so, for example `Could not connect after 3 attempts (10s each, 34s in total): connecting to 10.100.0.144:22 timed out after 10s`. The total includes the pauses. **Show detail** shows the complete error of the last attempt
- File-manager tabs show the attempt in their top line instead ([File-manager sessions](sftp.md#file-manager-sessions))

When you close and reopen Transitus, a saved tab layout is offered for restore: **Restore** reconnects the terminal, RDP and VNC tabs, **Start fresh** discards it

## SSH

### User name

An SSH, SFTP or SCP session can store a user name (the **User name** row of its SSH tab). Transitus signs in with it and does not ask. Without one, a vault credential with a username (see [Vault](vault.md#manage-credentials)) is used. Otherwise Transitus asks when you connect and remembers the name until you close Transitus. A session used as a jump host signs in to its own hop with its saved name; hops without one use the name of the connection. A Telnet session's jump hosts always use the remembered or typed name, not the Telnet credential

Transitus uses the first of these:

1. The user name saved in the session or inherited from its protocol profile (or the `user@` typed in the connect bar)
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

WebAuthn redirection, which lets a website inside a session use your security key, exists for RDP only (see [Security keys and Windows Hello](remote-desktop.md#security-keys-and-windows-hello)); SSH sign-in with a security key uses the `sk-*` keys above and works over agent forwarding through the system agent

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

New sessions use the **Modern** algorithm set. Old network gear that only offers legacy algorithms needs an [algorithm profile](profiles.md) that explicitly allows them. A connection never falls back to a weaker set on its own, and a session that negotiates a legacy algorithm shows a warning in its warnings pill. If an administrator forbids legacy profiles or lists the allowed ones, a session with any other profile (jump hosts included) fails to start and the tab says which policy refused it

To give one session its own algorithms without creating a profile, tick **Custom algorithms** on the SSH tab. The four lists (key exchange, host key, ciphers, MACs) start as a copy of the profile that applies to the session, one name per line in order of preference, a **Compression** choice (**None**, **Zlib** for plain `zlib`, or **Both** for `zlib@openssh.com` first and then `zlib`; uncompressed always stays acceptable) and the **Allow legacy algorithms** opt-in. **None** and **Both** are saved as the old on/off value, so an older Transitus still reads the file; a session saved with **Zlib** cannot be read by a build that predates the choice. The custom set wins over the profile; unticking it applies the profile again. Each problem is shown under its list in the same words as the profile editor, and the session cannot be saved until they are fixed. Administrator policy on algorithms is checked when the session connects, not in this dialog: a custom set that allows legacy algorithms is refused like a legacy profile, and when the administrator lists the allowed profiles a custom set is refused unless the list names it. A session used as a jump host connects to it with its own custom set too. **Kerberos delegation** applies when the session connects, to that server only (never to a jump host, even when the jump host's own session has it on)

### Warnings you may see

The warnings pill counts the session's warnings; click it, or Tab to it and press Enter or Space, to open a separate window titled **Warnings for this session** that lists every one. The window is not a dialog: you can keep working in the main window, and it follows the session, so it closes when the tab does or when the last warning is gone. **Close**, Esc or the title bar closes it. **Details** opens a popup titled **Session details** with the full summary, every warning, the running port forwards and the server banner; **Close** or Esc closes it and the keyboard goes back to the **Details** button. The pill keeps these until the session ends: unencrypted Telnet, a profile that allows legacy algorithms, a server without strict key exchange (exposed to the Terrapin attack, CVE-2023-48795), a stopped session log, agent forwarding, a port knock that is not sent through a jump host or proxy (see [Port knocking](#port-knocking)), problems with X11 forwarding, and port forwards that could not start or that listen beyond loopback (see [Forwarding](forwarding.md))

### Keepalive

Sessions use the [keepalive profile](profiles.md#keepalive-profiles) their protocol profile sets, if there is one, unless the **Keepalive profile** row in the terminal settings of the session editor (SSH and Telnet) picks another. With **No profile** the session sends no keepalive

### Jump hosts and proxies

**Connect through** chooses the hop a session reaches its host by:

- **Another session** connects through that saved session first, like OpenSSH `ProxyJump`. A filter box narrows the list by name or host. The jump host can itself have a jump host, so a chain can have several hops, and each hop verifies its own host key. A loop is refused
- **HTTP proxy** and **SOCKS proxy** connect through a proxy server. Enter its host and port (defaults 8080 and 1080), an optional user name, and an optional vault credential holding the password. The password is never stored in the session; only the credential is referenced. An HTTP proxy is sent Basic authentication only: a proxy that requires NTLM or Negotiate (Kerberos) is not supported, and the connection fails as authentication required. A SOCKS proxy has a version: **SOCKS 5** (default), **SOCKS 4a** or **SOCKS 4**. SOCKS 4 and 4a send a user name but no password, so a credential is refused for them. The user name is at most 255 bytes without control characters

A hop can also come from the [protocol profile](profiles.md#connection-settings), and **Nothing (connect directly)** on the session overrides it. An RDP session uses either a jump host or proxy or an [RD Gateway](remote-desktop.md#rd-gateway), never both. A chain of more than 16 hops is refused. A proxy stored by an earlier version opens in these fields and saves unchanged. Switching between the two proxy kinds keeps the host, port and user name

### Port knocking

Some firewalls keep the SSH port closed until they see a short sequence of connection attempts to other ports. A port knock sends that sequence before Transitus connects. It is the **Port knocking** group on the SSH tab of SSH, SFTP and SCP sessions and of their protocol profiles. Choose one of:

- **Inherit**. The session takes the sequence of its protocol profile, and the group shows it read-only with where it comes from
- **No knock**. The session sends no knock, whatever its protocol profile sets
- **Custom sequence**. The session sends its own steps, which replace the inherited ones entirely. **Add step** adds a step, and a step can be moved up or down or removed

Each step has:

| Part | Meaning |
| --- | --- |
| Port | 1 to 65535 |
| TCP or UDP | How the step is sent, TCP unless you change it |
| Pause after, in ms | How long to wait after the step, 0 to 10,000. A new step starts at 100. The pause after the last step is the settle time before Transitus connects |

A sequence has at most 16 steps and its pauses add up to at most 60 seconds. The editor shows a problem under the step it belongs to and **Save** is refused until it is fixed

What is sent:

- A TCP step is one connection attempt (a single SYN). Transitus gives up on it after 250 ms, and a port that refuses the connection counts as sent
- A UDP step is one datagram holding a single `0x00` byte
- The host name is looked up once. The first address it resolves to receives every step and is then the address Transitus connects to, so the knock opens the address that is used
- The sequence is sent again on every connect, a Reconnect included, before the connection starts

Only the host this computer connects to is knocked:

- A direct connection knocks the destination
- A connection through a jump host knocks the first jump host, with the sequence of that jump host's own session (its own or the one its protocol profile gives). Later jump hosts and the destination are reached through the SSH connection and are never knocked
- A destination behind an HTTP or SOCKS proxy, including the app-wide proxy from [Settings](settings.md), is not knocked either
- While the destination has a sequence that is not sent for one of these reasons, the warnings of the tab list the notice "The port knock is not sent: only the first host this computer connects to is knocked". A firewall in front of the first jump host is opened by a sequence on the session of that jump host
- A quick connection from the [connect bar](#connect-bar) never knocks, even when the default profile of the protocol has a sequence

An administrator can [forbid port knocking](../admin/ssh-port-knocking-policy.md). The group then shows the **Locked** badge and the stored sequence read-only, saving a new or changed sequence is refused, scripts cannot add or change one, and no knock is sent: the warnings of the tab say "Port knocking is turned off by your administrator". A stored sequence stays on the session and is sent again when the policy is removed

The sequence is stored in clear text in the session or profile file, like the host name, and is not a vault secret. A [native export](import-export.md) is sealed by its passphrase. Transitus never writes the ports to its logs. The bulk editor changes the sequence as a whole and offers it when every selected session has the same protocol, SSH, SFTP or SCP

## Telnet

Telnet sends everything, including passwords, unencrypted. A warning that cannot be dismissed stays in the warnings pill. Transitus negotiates echo, suppress-go-ahead, binary, window size and terminal type. The status bar shows whether the server echoes your input. Use Telnet only on trusted networks, or through a jump host

## Serial

Pick the device, baud rate and line settings. If the device is unplugged the tab shows **Reconnecting** and resumes when it returns, with the serial settings saved at that moment. If the session was deleted, changed its protocol or lost its port, the retry stops and the tab shows why

## Local shell

A local shell session opens a terminal tab with a shell on this computer, with no network connection and no login. The shell is your default one: your login shell (`$SHELL`, else the one in your account, else `/bin/sh`) on Linux and macOS; on Windows PowerShell 7 (`pwsh`) if it is installed, else Windows PowerShell, else Command Prompt. It starts in your home folder. The properties window shows the shell it found next to **Target**, which is always `localhost (this computer)`; there is no host, port, credential or connect-through row and no protocol tab, only the Terminal and Tab text settings. A tab shows "Disconnected: the shell exited (code N)" when the shell ends; Enter starts a new one

- Choose **Local shell** under **Protocol** when you create a session. Finishing `localhost` as the host of a new session (Enter in the Host field, or Save) switches it to Local shell, but only until you pick a protocol yourself; a line under the picker says so, and Save then waits for a second press. Typing alone never switches, so hosts such as `localhost2` or `localhost.example.com` can be typed. To save an SSH session to this computer instead, choose **SSH** in **Protocol**: the host `localhost` stays in place. Existing sessions are never converted, so a saved or imported SSH session to `localhost` stays SSH
- In the [connect bar](#connect-bar), bare `localhost` opens a local shell; use `127.0.0.1` or `user@localhost` to reach this computer over SSH
- When the Sessions panel is empty at start, Transitus adds a session named `localhost` as an example. Delete it if you do not want it; it comes back at the next start only while the panel holds no sessions
- An administrator can turn local shells off ([policy](../admin/local-shell-policy.md)): then the protocol list does not offer Local shell, a saved local shell session shows read-only and does not open, and bare `localhost` in the connect bar is an ordinary host again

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
| Scrollbar | Appears at the right edge once output has scrolled off the top; drag the thumb, or click the track to jump the thumb there. The wheel and Shift+PageUp and Shift+PageDown still work, and it is hidden on the alternate screen, for example in `vim` |
| Cancel a running paste | Escape |

A paste that is still being sent when a dialog opens pauses ("Paused while a dialog is open") and carries on when the dialog closes, so nothing is typed into a session behind a dialog. Selecting text also sets the primary selection on Linux. Copy on select to the normal clipboard is off until you turn on **Copy on select** on the session or in its [protocol profile](profiles.md#protocol-profiles). A paste that contains a line break opens a review popup over the window first, because without bracketed paste each line runs as it is pasted. The popup shows the text in a scrollable field you can edit before it is sent. **Cancel** is selected, so Enter and Escape send nothing; choose **Paste** with the mouse, or Tab to it and press Enter or Space. Enter inside the field is a line break. The checkbox **Ask before pasting text with line breaks** turns the question off (or back on) at once, whether you then paste or cancel, and the same switch is the **Confirm multiline paste** row. The checkbox saves its answer on the session when the session sets that row, and otherwise on its protocol profile (the default profile of the protocol unless the session names another), so the other tabs on that profile follow it at once. With no stored profile to save it in, it changes that tab only. Text that holds invisible or direction-control characters says how many and offers **Remove them**, since the field shows them as they are. Text over 256 KiB is shown, not edited, and is pasted as it is. The popup appears over the window that holds the tab, and RDP and VNC tabs do not use it. Pasted control characters are removed again from whatever you send, so pasted or typed text cannot end bracketed paste early. Pastes over 16 MiB are refused. How much history a tab keeps is set by **Scrollback lines**, see [Cursor and scrollback](#cursor-and-scrollback)

The context menu offers **Copy** (disabled while nothing is selected), **Paste**, **Select all**, **Clear scrollback** (disabled while there is none) and, over a link, **Open link**. **Paste** opens the same review as the keys do, and **Open link** asks the same question as Ctrl+click, showing the real address. **Select all** takes the whole history and screen up to the last line with text; **Clear scrollback** drops the history and keeps the screen. When the program in the terminal has turned on mouse reporting (an editor or a multiplexer, for example), right-click goes to that program as before: hold Shift and right-click to open the menu. Shift+F10 is also sent to the program; the Menu key is not, so it opens the menu below the cursor. Remote desktop tabs (RDP and VNC) keep sending right-click to the remote desktop

Dragging a selection above or below the terminal scrolls the history, faster the further the pointer is from the edge, and stops when you release or move back inside

On the alternate screen (full-screen programs such as `less` or `vim`) the mouse wheel sends cursor keys unless the program tracks the mouse. A program can turn this off or on itself (xterm alternate scroll, mode 1007); until it does, Transitus sends them unless **Wheel as arrows** is off for the session or its protocol profile. A sideways wheel or touchpad swipe reaches only programs that track the mouse

### Cursor and scrollback

The **Cursor blinks**, **Blinking text** and **Scrollback lines** rows are in the Terminal group of the session editor (SSH, Telnet and Serial sessions), next to **Logging**. Like those rows they inherit from the [protocol profile](profiles.md#protocol-profiles) of the session until you set them, and a row that is set has a **Reset to inherited** button. The bulk editor offers them when every selected session is an SSH, Telnet or Serial session

| Setting | Built-in value | Range |
| --- | --- | --- |
| Cursor blinks | On | On or off |
| Blinking text | On | On or off |
| Scrollback lines | 10,000 | 0 to 100,000 |

- **Cursor blinks**. A program in the terminal can still choose its own cursor style (an editor does, for example) and that choice wins while the program runs. `CSI 0 SP q` returns to the setting. The blinking redraws the terminal about twice a second while it has the focus and the cursor is visible, so switch it off where you want the window to stay idle. A session or profile that never set the row now blinks. To keep a steady cursor everywhere, turn **Cursor blinks** off in the default profile of each protocol
- **Blinking text**. See [Blinking text](#blinking-text)
- **Scrollback lines**. The number of lines of history a tab keeps above the screen. A line that wraps counts once. 0 keeps no history. The editor refuses a number above 100,000, and a value above it that comes from a file or a script is used as 100,000. A tab also keeps its history within a memory cap that grows with the line count: 32 MiB up to 10,000 lines, then more, up to 256 MiB at 100,000 lines. Whichever limit is reached first drops the oldest lines. An administrator can [cap the history](../admin/terminal-scrollback-policy.md) of every tab: the row then says "Limited to N lines by your administrator", the editors refuse a larger number (a larger value already stored stays and is used up to the cap), and open tabs follow when settings are saved, dropping the oldest lines at once when the cap is below what they hold
- **When a change applies**. A value the session sets applies when its tab connects or reconnects. A value saved in a protocol profile in the Profiles window also reaches the open tabs that inherit it at once; a change a script makes to a profile applies when a tab connects or reconnects. A smaller limit removes the oldest history, scrolls the view to the newest output and clears the selection

### Blinking text

Text a program marks as blinking (SGR 5 and 6, for example `printf '\e[5mblink\e[0m'`) is shown and hidden on the rhythm of the blinking cursor, about twice a second. Only the letters disappear: the cell background and an underline or strike-through stay. A highlight rule that sets the blink style blinks the same way, see [Highlighting](highlighting.md#rules). The terminal redraws on that rhythm only while a blinking cell is on screen; a terminal with none requests no extra redraws

Text is drawn steadily when **Blinking text** is off for the session (or its [protocol profile](profiles.md#protocol-profiles)), and while the operating system asks for reduced motion. The cursor blink is a separate setting and does not follow the system motion setting. A change to **Blinking text** applies like the other terminal rows: when the tab connects or reconnects, and at once for a value saved in a profile

Reduced motion is read when Transitus starts and whenever the system light or dark mode changes, never while drawing, so a change to the system setting shows up at the next of those events:

| System | Where it is read | Reduced motion means |
| --- | --- | --- |
| Windows | The client area animations setting (Settings > Accessibility > Visual effects > Animation effects) | Animation effects are off |
| Linux | The desktop portal key `org.freedesktop.appearance reduced-motion`, else GNOME `org.gnome.desktop.interface enable-animations` through `gdbus` and `gsettings` | The portal reports reduced motion, or GNOME animations are off. A missing tool, a missing session bus or an unreadable answer counts as motion allowed |

Other systems are not detected; turn **Blinking text** off there

### What the remote host may do to your terminal

Programs on the remote side can send escape sequences. Transitus gates the ones that touch your machine:

| Action | Default | Configurable |
| --- | --- | --- |
| Write to your clipboard (OSC 52) | Allowed. Text that is not UTF-8 or holds control characters other than tab and line breaks asks first | Yes: Settings, Allow / Ask / Deny |
| Read your clipboard (OSC 52) | Denied | No |
| Report the window title (`CSI 20 t`, `CSI 21 t`) | Denied | No |
| Replies to terminal queries (DECRQSS, color queries) | Only validated, length-limited replies | No |
| Open a hyperlink (OSC 8) | Asks first, shows the real target, only `http`, `https` and `mailto` | No |

Clipboard write is allowed by default so remote editors can copy to your clipboard. If you work on hosts you do not trust, set **Clipboard write** to **Ask** or **Deny** under **Terminal escape sequences** in [Settings](settings.md#settings-window). An administrator can lock this setting

### Session logging

Transcript logging is off by default. Each session chooses under **Logging** in the Terminal group of the session editor: **Off for this session** or **On for this session**. Until it chooses, the session inherits the **Logging** row of its [protocol profile](profiles.md#protocol-profiles), which is off unless you turn it on, for example in the default profile of SSH, Telnet or Serial to log every session of that protocol. A session set to **Off** never logs, even when its profile has logging on, and a session set to **On** logs even when its profile has it off. Logs are written to `session-logs` in the data folder as plain text, one file per session and local day named `{date}_{session}.log` (for example `2026-10-30_core-sw1.log`), rotated at 16 MiB. Every connection to the session on the same day appends to that file, and each connection begins with a separator line such as `--- 2026-10-30T14:02:11+01:00 | core-sw1 | ssh admin@10.0.0.1:22 ---` (a reconnect writes another one, and a session still connected at local midnight continues in the next day's file after one). A number like `-2` is added to a name only while another open log holds it, for example the same session open in two tabs at once. The name is built from the session's own values (name, host, port, protocol, user, folder) and the local date and time; text that is not safe in a file name becomes `_`, and `.log` is always the ending. [Log file names](#log-file-names) lists the tokens and how to choose another name. A transcript is not redacted: it contains everything the host printed, including anything echoed. Old transcripts are kept until you delete them, unless you set **Delete logs older than** under **File system** in [Settings](settings.md#file-system), which permanently removes `.log` files older than that many days each time Transitus starts. An administrator can force logging off for every session, whatever the session or its profile chooses, or make logging the starting value that profiles and sessions may still change ([policy](../admin/policy-reference.md#what-each-setting-does))

#### Log file names

**Log file name** under **File system** in [Settings](settings.md#file-system) replaces the default `{date}_{session}.log` with a format of your own; its **i** button opens a window with common formats to copy. A format is text with tokens in braces:

| Token | Becomes |
| --- | --- |
| `{date}` | The local date, `YYYY-MM-DD` |
| `{time}` | The local time, `HHMMSS` |
| `{year}`, `{month}`, `{day}` | Parts of the local date: four digits, then two each |
| `{hour}`, `{minute}`, `{second}` | Parts of the local time, two digits each, 00 to 23 for the hour |
| `{session}` | The session name |
| `{host}` | The host name or address |
| `{protocol}` | `ssh`, `sftp`, `scp`, `ftp`, `ftps`, `telnet`, `serial` or `local` |
| `{folder}` | The folder holding the saved session; empty for a session at the top level or one not saved |
| `{user}` | The login name; empty when it is asked for after connecting, and always for Telnet |
| `{port}` | The port number; empty for serial and local sessions |

- `.log` is added when the format does not end in it, and slashes, `:` and the other characters a file name cannot hold are refused
- A token with no value is left out together with the `_` next to it, so `{session}_{user}.log` gives `core-sw1.log` when no login is known
- Connections whose names come out the same append to one file. A format with `{time}` therefore makes one file per connection, and one without a date keeps a single file per session across days
- A session still connected when the local day changes moves on to the next day's file only when the format has `{date}`, `{year}`, `{month}` or `{day}`
- A format that cannot make a name for a session, such as `{user}.log` for a session without a known login, gives that session the default name

### Tab text

Each session chooses what its tab shows, with **Show in tab** in the **Tab text** group of the General tab. Until it chooses, it inherits the choice of its [protocol profile](profiles.md#protocol-profiles), which starts as **Name + host title**; **Reset to inherited** returns to it

| Choice | The tab shows |
| --- | --- |
| Session name | The session's saved name |
| Name + host title | The name, then the title the remote host set, in a quieter style (the name alone until the host sets one) |
| Host title | The title the remote host set, usually the prompt such as `admin@core:~`; the session name until the host sets one |
| Template | Your own text, filled from the session's properties |

RDP, VNC and file sessions have no host title, so they offer **Session name** and **Template** only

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
- A choice made on a session is applied when a tab connects or reconnects, and does not relabel tabs that are already open. A tab text saved in a protocol profile also updates the open tabs that inherit it. The window title, the send panel, button bar `{session}` and scripts keep using the session name
- No administrator policy governs the tab text

## Why did my session close?

SSH, Telnet and FTP tabs, and the status line of SFTP, SCP and FTP file-manager tabs, put the cause in plain words first and the error as the system reported it after it. RDP and VNC tabs word their own failures

| The tab says | What happened | What to do |
| --- | --- | --- |
| The server closed the connection | The server ended the stream without a goodbye (`early eof`), usually because it restarted, crashed or lost its network | Wait for the server to come back, then **Retry** |
| The connection was reset | The server or a device on the network cut the connection (`connection reset`, `broken pipe`) | **Retry**. If it repeats, look at firewalls and VPNs between you and the server |
| The server refused the connection | Nothing listens on that port (`connection refused`) | Check that the service runs and that the port in the session is right |
| The host name could not be found | The name has no address | Check the spelling, your network and your DNS settings |
| The server could not be reached | There is no route to the address (`host unreachable`, `network unreachable`) | Check your network connection and the address |
| The server did not answer in time | The connect timeout passed (`timed out after`) | Check that the server is online and that a firewall does not drop the traffic. Raise the connect timeout for a slow link |
| The server refused the sign-in | The user name, password or key was refused | Check the credentials. A refused sign-in is not tried again by itself |
| The server's host key was not accepted | The key differs from the stored one, or you rejected it | Check that it is the right server before connecting again. See [Host keys](#host-keys) |
| The server ended the session: *reason* | The server sent a disconnect with its own words | Follow the reason, for example a maintenance notice |
| The server stopped answering | A file session's keepalive got no reply for too many tries | Check the network. **Reconnect** in the status line |

When none of these fits, the tab shows the error as it came. The log and the status bar keep the error as it came too, and **Show detail** has the plain words under `Summary:` and the whole error under `Error:`

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Tab shows "Disconnected: could not connect" | The host or port is wrong, or unreachable | Check the address, then **Reconnect** |
| The `Details:` line on the failed tab is cut short | The tab shows one line of at most 300 characters | Choose **Show detail** for the complete error, then **Copy** to paste it into a ticket. The text holds no passwords |
| The tab says why in plain words but I need the exact error | The plain words are chosen from the error | Read the `Details:` line, or choose **Show detail**. See [Why did my session close?](#why-did-my-session-close) |
| "HOST KEY CHANGED" | The server was reinstalled, or the connection is intercepted | Verify the new fingerprint out of band before using the override |
| Password asked although a credential is chosen | No vault exists, or its unlock was skipped | Type the password, or unlock the vault first with **Vault: locked** in the toolbar. See [Vault](vault.md#unlocking) |
| "SFTP needs a connected SSH session" | The tab is not connected, or is not SSH | Connect first. See [SFTP](sftp.md) |
| The connection times out after a port knock | The server did not open the port: a step has the wrong port, order or protocol, or the pause after the last step is too short for the firewall | Check each step against the firewall's rule, then lengthen the pause after the last step |
| The tab fails with "The port knock is not valid" | The stored sequence breaks a limit, for example after the session file was edited or a script wrote it | Open the session and fix the sequence in the **Port knocking** group; the message names the step |
| Warning "does not support strict key exchange" | The server is vulnerable to Terrapin | Update the server's SSH software |
