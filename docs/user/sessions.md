# Sessions

Audience: users

A session is a saved connection: a name, a protocol (SSH, Telnet, serial, local shell, RDP, VNC, SFTP, SCP or FTP), the address and the protocol's options. Sessions live in folders or at the root of the [session tree](folders.md) and open as tabs in the workspace. This page covers creating and editing sessions, the terminal protocols, [local shells](#local-shell) and [file sessions](#file-sessions); RDP and VNC are in [Remote desktop](remote-desktop.md)

## Quickstart: connect over SSH

1. In the Sessions panel on the left, choose the **New session** icon button (the plus) in the button row at the top. With a folder selected the session goes into it, otherwise it goes to the root
2. Enter a name, a host and choose **SSH** as the protocol. The port starts at 22
3. Choose **Save**
4. Double-click the session in the tree. A tab opens and asks for your user name
5. Accept the host key if it is the first connection to that host (see [Host keys](ssh-authentication.md#host-keys)), then answer the password or passphrase prompt

The status bar at the bottom of the window shows the active tab's session on one line, with the connection state. At the right end, a warning-colored pill such as **2 Warnings for this session** appears when the session has warnings (see [Warnings you may see](#warnings-you-may-see)), and the **Details** button is the rightmost control whenever the tab has port forwards, a server banner or a failure to read. The pills sit left of **Details** and may cover the end of a long status text. Right-click a pill to [dismiss it](updates.md#what-the-status-bar-says). The session is connected when it reads **Connected**

**Details** opens the **Session details** window, one window per tab. Each section has a heading and its own **Copy** button that copies that section; the text can be selected. Long values wrap to the window's width, and a tall section scrolls

For a one-off connection without saving anything, use the [connect bar](#connect-bar) at the top of the window

![The Sessions panel with the Lab and Production folders and saved SSH, Telnet, RDP and VNC sessions, next to an open SSH terminal tab](../assets/screenshots/main-dark.png)

## Connect bar

The connect bar sits in the toolbar at the top of the window, in both window modes. It has a protocol list (SSH, Telnet, RDP, VNC, SFTP or FTP), one input and **Connect**. Press the connect bar chord (Alt+R unless changed in **Settings**, **Connect bar shortcut**) to jump to it from anywhere, also from a terminal. The chord is not sent to the host, so with Alt+R a terminal program's Alt+R binding (nano Replace, readline revert-line) and a remote Windows Alt+R accelerator cannot be used from a Transitus tab, and a window manager that claims Alt (stock i3) may swallow it. Choose Ctrl+Shift+G to keep Alt+R for the host, or Off to reserve no chord at all; the bar in the toolbar stays usable with the pointer

- Type part of a saved session's name, host or tag: the matching sessions are listed under the bar, best first (the exact name, then names that start with what you typed, names that contain it, hosts, tags), at most 20. The highlighted one is marked with `>` and bold text. Each match shows the protocol tag (SSH, TELNT, SERL, RDP, VNC, SFTP, SCP, FTPS, FTP or SHELL), then the session's own folder and name as `folder/name` (`/name` at the top level; a folder name over 24 characters is cut) and the host. The folder and the protocol are shown, not searched
- Down and Up move the highlight. Enter or a click opens the highlighted session the same way as a double-click in the Sessions panel
- With no match highlighted, Enter or **Connect** connects to what you typed, without saving anything: `host`, `host:port`, `user@host` or `user@host:port`. `[2001:db8::1]:2222` and a bare IPv6 address work too. Press Up from the first match to leave the list when a saved session matches but you want the typed host
- Start the entry with `protocol>` to pick the protocol without the list: `rdp>host`, `ssh>user@host:2222`, `vnc>host:5901`, `telnet>host`, `sftp>host`, `ftp>host`, `ftps>host` or `local>`. The prefix is not case sensitive, wins over the list and moves the list to that protocol when you connect. `ftps` is FTP with TLS, the same as `ftp`: quick FTP connects with explicit TLS unless the default FTP profile says otherwise. `local>` opens a [local shell](#local-shell) like bare `localhost`, and is refused while an administrator turns local shells off. A prefix with nothing after it (`ssh>`), a second `>` (`ssh>a>b`) or a name that is not one of these protocols (`foo>host`) is refused with a reason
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

Choose **New session** in the Sessions panel (or **New session here...** in a folder's menu), or **Properties...** in a session's menu. The session's properties open in a window of their own, with a **General** tab, one tab for the session's protocol (local shells have none) and a **Tags** tab. Fields that fail validation are marked, and **Save** is refused until they are fixed

![The properties window of an SSH session with a Search fields box above the General, SSH and Tags tabs, showing name, description, color, folder, protocol, host, port and credential](../assets/screenshots/session-properties.png)

- The rest of Transitus keeps working while the window is open, and you can have several open at once
- Each saved session has one properties window: choosing **Properties...** again brings it to the front. Every **New session** opens a new window
- **Save** and **Cancel** close the window. Closing it with unsaved changes, with **Cancel**, Esc or the window's close button, first asks whether to discard them
- Edits apply the next time the session connects. Tabs that are already open keep the settings they connected with until they reconnect, and the window says so while the session has open tabs. Every reconnect, manual or automatic, uses the session as it is saved at that moment, except that a quick connection keeps its target
- The search box above the tabs (Ctrl+F) narrows the fields by label, description and value, including what you typed. Each tab label shows how many fields match, the window switches to the first tab with a match when the current one has none, the **Tags** tab matches on tag text, and Esc clears the search. The search is not saved and is not a change; the same box is in the protocol profile editor and in bulk properties
- A tab that holds a field with an error says how many it has, so a blocked save shows where to look
- Every tab groups its fields into collapsible sections (click a heading to open or close it). Only **General** is open at first, or every section when **Collapse editor sections** is off in [Settings](settings.md); opening or closing a section is not a change. **Collapse all sections** and **Expand all sections** (the chevron buttons right of the search box) close or open every section. While a search is active, sections without a match are hidden and, with **Expand sections that match a search** on, the ones with a match open; clearing the search puts the sections back as they were before it. The sections and buttons are the same in the protocol profile editor and in bulk properties
- If the session is deleted while its window is open, the window closes and a notice says why
- **Protocol** can be changed on a saved session, and Transitus asks first. The name, host, color, folder, tags, notes, tab title and the choice to keep the session from scripts stay. The credential stays too, except when the new protocol is Local shell, which has none. The port, protocol profile, **Connect through**, the protocol tab and the terminal settings start over as in a new session of the new protocol, and nothing changes until you choose **Save**. Tabs already open keep running with the protocol they started with; a reconnect that finds the saved session on another protocol stops. A protocol profile's own protocol cannot be changed, and [bulk properties](#bulk-properties) never change the protocol: the protocol list there only picks which sessions are edited

| Field | Applies to | Notes |
| --- | --- | --- |
| Name | all | Shown in the tree. At most 128 characters, no control characters |
| Description | all | One line about the session. Hovering the session in the Sessions panel shows its name and host on the first line and the description on a second one. Line breaks are turned into spaces |
| Tags | all | On the **Tags** tab: a list sorted alphabetically (ignoring case, `Core` before `core`), with an input and **Add**, **Update** and **Remove**. Click a tag to select it, change the text and choose **Update**, or choose **Remove**. Tags are case-sensitive: `Core` and `core` are two tags and only an exact repeat is refused, while the Sessions panel search and the connect bar ignore case. Spaces around a tag are dropped, at most 32 tags of up to 256 characters, no commas or control characters. Scripts follow the same rules through the [automation API](scripting.md). A session that names no protocol profile uses a profile of its protocol that carries one of its tags, matched exactly with case, see [Profiles applied by tag](profiles.md#profiles-applied-by-tag) |
| Color | all | **None** or one of Red, Orange, Yellow, Green, Teal, Blue, Purple, Pink and Gray, chosen from the buttons of the row, or **Custom** with a `#rrggbb` or `#rgb` hex typed or picked in the field under the row. A theme with little contrast draws a custom color lighter or darker so it stays visible, and the row shows the color as drawn. The color is saved with the session, exported and imported with it, and set through the [automation API](scripting.md) as `accent`. A tab of a session with a color has a bar of that color along its top edge, and the session has a dot of it before its protocol tag in the Sessions panel. Hovering the tab or the session names the color. Changing the color updates open tabs at once. In a high-contrast theme the bar and the dot are drawn in the text color instead, and only the name tells the color. Tabs opened by the connect bar for a host that is not a saved session have no color |
| Folder | all | **/ (Root)** or a folder that exists, shown by its path such as `/Lab/Core` |
| Protocol | all | SSH, Telnet, Serial, RDP, VNC, SFTP, SCP or FTP |
| Protocol profile | all | **Default** or a profile of the session's protocol. The session inherits every setting it does not set itself from it. See [Inherited settings](#inherited-settings) |
| Host, Port | all but Serial | The port is inherited unless you type one: SSH, SFTP and SCP 22, Telnet 23, RDP 3389, VNC 5900, FTP 21 (990 with implicit TLS) unless the protocol profile sets another |
| Credential | all | A vault credential, **None**, or inherited: from a vault credential one of its tags applies, else from the protocol profile. Listed by name while the vault is unlocked, as `Credential` plus the start of its id while it is locked. **Manage credentials...** below the list opens the credential manager to add or change one. See [Vault](vault.md#manage-credentials) and [Inherited credentials](#inherited-credentials) |
| Allow sending this credential over an unencrypted connection | FTP, VNC | Off unless the protocol profile turns it on. Only decides about a credential that comes from a profile. See [Inherited credentials](#inherited-credentials) |
| Connect through | all but Serial | **Nothing (connect directly)**, **Another session** (a jump host), **HTTP proxy** or **SOCKS proxy**, or inherited from the protocol profile. See [Jump hosts and proxies](#jump-hosts-and-proxies) |
| Connect timeout (seconds), Connect attempts | all but Serial and Local shell | How long one attempt to connect may take (1 to 300 seconds) and how many attempts are made in total (1 to 20), with a 2 second pause between attempts. The built-in values are 5 seconds and 3 attempts for SSH, SFTP, SCP, Telnet and FTP, 30 and 5 for RDP and VNC. For RDP and VNC the attempts also limit how often a lost connection is reconnected. Both are inherited from the protocol profile until you set them, and **Reset to inherited** takes a value off the session again. |
| User name | SSH, SFTP, SCP | The name to sign in with, at most 255 bytes. Empty uses the credential's name or asks when you connect. Can be inherited from the protocol profile. See [User name](ssh-authentication.md#user-name) |
| Authentication | SSH, SFTP, SCP | Password, Public key, SSH agent or Keyboard interactive. This is the method tried first when no credential is chosen. While a credential is chosen the row is inactive and shows "Set by the credential": the credential decides the method (see [Authentication](ssh-authentication.md#authentication)). The stored choice is kept and applies again when you clear the credential |
| Algorithm profile | SSH, SFTP, SCP | A saved [SSH algorithm profile](profiles.md), inherited from the protocol profile until you choose one. With none set anywhere the session uses the built-in **Modern** set |
| Custom algorithms | SSH, SFTP, SCP | An algorithm set stored on the session that replaces the profile. See [Algorithms and legacy equipment](ssh-authentication.md#algorithms-and-legacy-equipment) |
| Kerberos delegation | SSH, SFTP, SCP | Lets the server use your Kerberos ticket. Off by default; turn it on only for hosts you trust. The ticket goes to the destination server only, never to jump hosts |
| Port knocking | SSH, SFTP, SCP | **Inherit**, **No knock** or **Custom sequence**: the connection attempts sent to the server before the connection starts. Inherited from the protocol profile until you set it, and **Reset to inherited** takes the value off the session again. See [Port knocking](#port-knocking) |
| File transfer | SSH | **SFTP** (default), **SCP**, or **SFTP, SCP when there is no SFTP**. See [SFTP](sftp.md#scp) |
| Transfers at once | SSH, SFTP, SCP, FTP | How many file transfers run at the same time, uploads and downloads together: 1 to 64, or **Unlimited**. Defaults to 5, inherited from the protocol profile until you choose. See [The transfer queue](sftp.md#the-transfer-queue) |
| Terminal type | Telnet | Defaults to `xterm-256color` unless the protocol profile sets another |
| Color profile | SSH, Telnet, Serial | A saved [color profile](profiles.md#color-profiles) for this session's terminal colors, or **No profile** to follow the app theme. Inherited from the protocol profile until you choose |
| Highlight profile | SSH, Telnet, Serial | A saved or built-in [highlight profile](highlighting.md), or **No profile**. Inherited from the protocol profile until you choose |
| Keepalive profile | SSH, Telnet | A saved [keepalive profile](profiles.md#keepalive-profiles), or **No profile**. Inherited from the protocol profile until you choose |
| Key mapping | SSH, Telnet, Serial, Local shell | A saved or built-in [key mapping profile](profiles.md#key-mapping-profiles), or **No profile** for the usual key encodings. Inherited from the protocol profile until you choose |
| Logging | SSH, Telnet, Serial | **Off for this session** or **On for this session**, or inherited. See [Session logging](terminal-behaviour.md#session-logging) |
| Cursor blinks | SSH, Telnet, Serial | On by default. Whether the cursor blinks while the program in the terminal has not chosen a cursor of its own. Inherited from the protocol profile until you set it, and **Reset to inherited** takes the value off the session again. See [Cursor and scrollback](terminal-behaviour.md#cursor-and-scrollback) |
| Blinking text | SSH, Telnet, Serial | On by default. Whether text a program marks as blinking (SGR 5 and 6) and highlight rules that blink are shown and hidden about twice a second, or drawn steadily. Also steady while the operating system asks for reduced motion. Inherited from the protocol profile until you set it, and **Reset to inherited** takes the value off the session again. See [Blinking text](terminal-behaviour.md#blinking-text) |
| Scrollback lines | SSH, Telnet, Serial | How many lines of history a tab keeps: 10,000 by default, at most 100,000 (or less when the administrator [caps it](../admin/terminal-scrollback-policy.md)), and 0 keeps none. Inherited from the protocol profile until you set it, and **Reset to inherited** takes the value off the session again. See [Cursor and scrollback](terminal-behaviour.md#cursor-and-scrollback) |
| Copy on select, Confirm multiline paste, Wheel as arrows | SSH, Telnet, Serial | The terminal input options, inherited from the protocol profile until you set them. See [Keys and clipboard](terminal-behaviour.md#keys-and-clipboard) |
| Word delimiters | SSH, Telnet | The characters that end a word when you double-click in the terminal; whitespace always does. The default is `` ~!@#$%^&*()+=:;>,[]{}\|'"`< `` plus the space, so `host:port` and `user@host` select in parts while `-`, `.`, `/` and `_` stay inside a word. Inherited from the protocol profile until you set it; a blank field inherits too, and **Reset to inherited** takes the value off the session again. Serial and Local shell tabs keep their fixed set, in which `:` and `@` belong to the word |
| Scripts may read this tab | SSH, Telnet, Serial, Local shell | On by default. Off keeps this session's screen, history and command output from scripts, the command line and the automation API, whatever their scopes; sending input, your own panels and copying still work. The session's own choice: never inherited, and protocol profiles do not have it. See [Sessions scripts may not read](scripting.md#sessions-scripts-may-not-read) |
| Remote action bar | RDP, VNC | Shows the key buttons on the left edge of the desktop. See [Remote desktop](remote-desktop.md#send-ctrlaltdel-and-other-keys-windows-keeps) |
| Remote action bar position | RDP | Left (default), Top, Right or Bottom edge of the desktop. Inherited from the RDP profile until you set it, and **Reset to inherited** takes it off the session again. See [Move the remote action bar](remote-desktop.md#move-the-remote-action-bar) |
| RD Gateway | RDP | **None**, or **Custom** with a gateway host, port (443 by default) and who signs in to it: the session's own credential, **Ask at connect** or a vault entry. A custom gateway cannot be combined with the session's own jump host or proxy. Inherited from the RDP profile until you set it. |
| Show in tab | all | What the session's tab shows: **Session name**, **Name + host title** and **Host title** (SSH, Telnet and Serial), or **Template**, or inherited from the protocol profile. See [Tab text](terminal-behaviour.md#tab-text) |
| Notes | all | Free-form text of any length, kept with the session, at the bottom of the **General** tab. Enter starts a new line and Tab moves on to the next field. It is not shown in the tree or on tabs and is not searched |
| Device, Baud rate, Data bits, Parity, Stop bits, Flow control | Serial | For example `COM3` or `/dev/ttyUSB0`, 115200 |
| Encryption | FTP | **FTPS, explicit TLS (AUTH TLS)** (default), **FTPS, implicit TLS** or **None (plain FTP)**, which the FTP tab warns about. A port still at the default follows the choice (21 or 990) |
| Username | FTP | The sign-in name. Empty uses the user name of the credential |
| Passive mode | FTP | On by default; works through NAT and most firewalls |

![The main window with a color on the db-01 and web-01 tabs, as a bar along the top edge of each tab, and a matching dot before the protocol tag of the two sessions in the Sessions panel](../assets/screenshots/session-color.png)

The **Script parameters** section at the bottom of the **General** tab sets the default values that scripts' parameters take for runs on this session. **Add script** lists the scripts that have parameters, and **Clear** gives a value up. The values are saved with your other script choices when you save the session; see [Defaults for one session or protocol profile](scripting.md#defaults-for-one-session-or-protocol-profile)

An administrator policy can lock the connect-through choice (when it manages the app-wide proxy) and the RDP sharing fields. Locked fields are shown read-only. While the proxy is locked, a session's own jump host, and one its protocol profile provides, is ignored when it connects and only the administrator's proxy applies. A lock judges the value a session ends up with, so a setting a protocol profile turns on that the administrator forbids does not reach the session, see [Locks and protocol profiles](../admin/policy-reference.md#locks-and-protocol-profiles)

## Inherited settings

A session leaves most of its settings to its [protocol profile](profiles.md#protocol-profiles), so one change in a profile reaches every session that does not choose its own value. The profiles, and the order in which a value is looked up, are explained in [Protocol profiles](profiles.md#protocol-profiles)

- The profiles are made and edited in the **Profiles** window, which **Open protocol profiles** under **Protocols**, **Protocol defaults** in [Settings](settings.md#protocol-defaults) also opens
- **Protocol profile** on the General tab chooses the profile. **Default (name)** is the default profile of the protocol, and follows it when you make another profile the default. Changing the protocol clears the choice. A profile that no longer exists shows "The protocol profile was not found, using the default"
- A row that is not set shows the value the session will use, with a line under it that says where it comes from, for example `Inherited: 22 (from Default (Default))`. The source is the name of a profile, `Default (name)` for a default profile, **Built-in** or **Administrator policy**
- Changing a row sets it on the session. A row that is set has a **Reset to inherited** button, which takes the value off the session again. A row that an administrator locks cannot be changed or reset
- **Port**. Leave it to inherit, or type one. An FTP session without a port of its own follows its encryption, 21 or 990
- **Credential**. **None** connects without a credential even when the profile or a tag gives one. A session that sets no credential and has a tag that a vault credential carries signs in with that credential before the profile's, and the row says `(from tag lab)`, see [Credentials applied by tag](vault.md#credentials-applied-by-tag). The cleartext opt-in is explained under [Inherited credentials](#inherited-credentials)
- **Connect through**. While it is inherited the row shows the hop of the profile, if there is one. **Nothing (connect directly)** connects directly even where the profile gives a hop. **Another session**, **HTTP proxy** and **SOCKS proxy** set the session's own hop. A loop is refused when you save, including one made by what sessions inherit, and the message names the path. For a session that would connect through itself, **Set S to connect directly** (S is its name) saves it with **Nothing (connect directly)**
- **Port forwards**. The list is inherited as a whole, never merged. While the session sets none, the row shows `inherited (N)` with the forwards read-only and an **Override** button that copies them into a list of the session's own. A session with any forward of its own shows `overridden - N port forwards`, with none of the profile's, and `overridden - no forwards` when the list is empty. **Reset to inherited** goes back to the profile's list
- **Logging**, **Show in tab** and the terminal rows work the same way

A quick connection from the [connect bar](#connect-bar) has no session, so it starts from the default profile of its protocol: its behaviour settings (colors, input options, tab text, remote desktop options) and its port unless you type one. It never takes the profile's jump host or proxy, port forwards or credential, and only the app-wide proxy applies. The one exception is an FTP or VNC default profile with a credential and the opt-in to send it unencrypted, which a quick connection may use

### Inherited credentials

A credential or user name that you set on the session is your choice for that server and is used as always. One that a protocol profile or a tag gives was chosen for many servers, so Transitus only uses it where the server has proved who it is before anything is sent:

| Connection | When an inherited credential is used |
| --- | --- |
| SSH, SFTP, SCP | After the host key is verified. The question about an unknown or changed host key names the login, for example `This connection will sign in with a stored credential inherited from Servers`, so you can decide knowing what it will use. A jump host that inherits its login from a profile gets the same line in its own host key question |
| RDP | After the server certificate is checked, which asks the same way. An inherited user name is also kept out of the first request, which is sent before the certificate check |
| FTP with TLS (explicit or implicit) | After the certificate is checked |
| Plain FTP | Only with the opt-in below |
| VNC | When the security type checks the server (VeNCrypt with TLS, RealVNC RA2). **Strongest available** and the other types do not, so they need the opt-in |
| Telnet | Never. A Telnet connection sends no credential, the device asks for its login in the terminal |

The check proves that the certificate or key belongs to the name or address Transitus connected to. It does not prove that you chose that server. A script that may create sessions and open tabs can save a session that inherits your default login, point it at a server of its own and receive the login there. So do not put a login in the default profile of a protocol when scripts you do not trust must not use it. Set the login on single sessions or in a protocol profile that those sessions name

The opt-in is **Allow sending this credential over an unencrypted connection** on FTP and VNC sessions and profiles. It is off unless a profile or the session turns it on, can be inherited like any row, and asks for confirmation when you turn it on. It never relaxes the rule where the server can be checked. Without it, a connection that cannot check the server behaves as if the session had no such credential, and a notice says that the inherited credential was not used. With it, the connection uses the credential and a notice says that it was sent unencrypted and who allowed it. A quick connection uses a credential of its default profile only for FTP and VNC, and only through a profile with the opt-in on. In a default profile that holds a credential the opt-in also covers sessions a script saves, for a server the script picks, see [Scripts that assign credentials](scripting-capabilities.md#scripts-that-assign-credentials)

## Bulk properties

Select several sessions, right-click inside the selection and choose **Bulk properties...** to change the same setting in all of them at once. Folders in the selection count too: every session in a selected folder and its sub folders is included, once even when it is also selected itself, and the window says how many sessions came from how many folders. If only one session ends up in the selection, its own properties window opens instead. Right-click a single folder and choose **Bulk edit properties...** to do the same for every session in that folder and its sub folders. The window is titled **Properties of N sessions** and has the same tabs and fields as a session's properties window, except **Name**, **Notes** and **Protocol**, which are never changed in bulk. The **Tags** tab has two lists: **Add tags** puts the listed tags on every selected session and **Remove tags** takes them off, and the other tags of each session are kept

While there are changes, a line above the buttons says how many sessions they go to and names each changed setting, without its value. When a save is blocked, one line per problem names the field and up to three of the sessions it applies to, and nothing is written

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
- When a connection fails or is lost, the tab shows one short sentence in plain words about what happened and what to do, with **Retry** and **Details**. **Retry** reads the saved session and its credential again, so a password you changed in the vault is used. An RDP tab that was refused a sign-in asks again while the credential is unchanged, see [Remote desktop](remote-desktop.md#when-the-connection-fails). **Details** opens a window with the session, protocol, server, time, the plain words and the complete error as the system reported it, which can be selected and copied with **Copy**. Each tab has one such window; asking again brings it forward. See [Why did my session close?](#why-did-my-session-close)

### Connecting

SSH, SFTP, SCP, Telnet and FTP sessions make the **Connect attempts** of the session, each limited to its **Connect timeout** (see [Create and edit a session](#create-and-edit-a-session)):

- While a terminal tab connects, the middle of the tab shows the attempt and how long it has taken against the limit that can end it, for example `Attempt 2 of 3 - 4.1s / 5s`. With one attempt only the time is shown. The limit is left out once the time has passed it
- The connect timeout covers opening the connection and the server's greeting. Signing in to an SSH server has its own limit of 20 seconds: once it starts the tab shows `Signing in - 3.2s / 20s`
- `Cancel` under the attempt ends it, as Disconnect does
- Time spent waiting for you (a host key question, a password, the vault unlock) does not count
- Through a jump host or proxy every hop gets the connect timeout, and the next attempt opens the whole chain again. The tab then shows the attempt and the time without a limit
- A failed attempt is tried again after a 2 second pause only when another attempt may help: the server refused or did not answer, or the connection broke off before signing in. A refused password or key, a rejected host key or certificate, a cancelled question and a sign-in that ran out of time are not tried again, so a wrong password cannot lock the account
- Disconnect during the pause stops at once
- When every attempt failed the tab says so, for example `Could not connect after 3 attempts (5s each, 19s in total): the server did not answer in time`. The total includes the pauses. **Details** shows the complete error of the last attempt
- File-manager tabs show the attempt in their top line instead ([File-manager sessions](sftp.md#file-manager-sessions))

When you close and reopen Transitus, a saved tab layout is offered for restore: **Restore** reconnects the terminal, RDP and VNC tabs, **Start fresh** discards it

## SSH

Signing in, host keys and algorithms for legacy equipment are in [SSH sign-in and host keys](ssh-authentication.md). The connection options that apply before and while an SSH, SFTP or SCP session is open follow

### Warnings you may see

The warnings pill counts the session's warnings; click it, or Tab to it and press Enter or Space, to open a separate window titled **Warnings for this session** that lists every one. The window is not a dialog: you can keep working in the main window, and it follows the session, so it closes when the tab does or when the last warning is gone. **Close**, Esc or the title bar closes it. **Details** opens a popup titled **Session details** with the full summary, every warning, the running port forwards and the server banner; **Close** or Esc closes it and the keyboard goes back to the **Details** button. The pill keeps these until the session ends: unencrypted Telnet, a profile that allows legacy algorithms, a server without strict key exchange (exposed to the Terrapin attack, CVE-2023-48795), a stopped session log, agent forwarding, a port knock that is not sent through a jump host or proxy (see [Port knocking](#port-knocking)), problems with X11 forwarding, and port forwards that could not start or that listen beyond loopback (see [Forwarding](forwarding.md))

### Keepalive

Sessions use the [keepalive profile](profiles.md#keepalive-profiles) their protocol profile sets, if there is one, unless the **Keepalive profile** row in the terminal settings of the session editor (SSH and Telnet) picks another. With **No profile** the session sends no keepalive. An SSH or Telnet session ends when the profile's protocol keepalive goes unanswered for its missed-probe limit (3 by default), see [Keepalive profiles](profiles.md#keepalive-profiles)

### Jump hosts and proxies

**Connect through** chooses the hop a session reaches its host by:

- **Another session** connects through that saved session first, like OpenSSH `ProxyJump`. A filter box narrows the list by name or host. The jump host can itself have a jump host, so a chain can have several hops, and each hop verifies its own host key. A loop is refused
- **HTTP proxy** and **SOCKS proxy** connect through a proxy server. Enter its host and port (defaults 8080 and 1080), an optional user name, and an optional vault credential holding the password. The password is never stored in the session; only the credential is referenced. An HTTP proxy is sent Basic authentication only: a proxy that requires NTLM or Negotiate (Kerberos) is not supported, and the connection fails as authentication required. A SOCKS proxy has a version: **SOCKS 5** (default), **SOCKS 4a** or **SOCKS 4**. SOCKS 4 and 4a send a user name but no password, so a credential is refused for them. The user name is at most 255 bytes without control characters

A hop can also come from the [protocol profile](profiles.md#connection-settings), and **Nothing (connect directly)** on the session overrides it. An RDP session uses either a jump host or proxy or an [RD Gateway](remote-desktop.md#rd-gateway), never both. A chain of more than 16 hops is refused. Switching between the two proxy kinds keeps the host, port and user name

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

## Other session types

Telnet, serial and local shell sessions open a terminal tab like SSH; file sessions open a file manager

### Telnet

Telnet sends everything, including passwords, unencrypted. A warning that cannot be dismissed stays in the warnings pill. Transitus negotiates echo, suppress-go-ahead, binary, window size and terminal type. The status bar shows whether the server echoes your input. Use Telnet only on trusted networks, or through a jump host. A one-time connect can answer the login prompt of the device with a credential, but only with a user name and password: Telnet has no sign-in with a key

### Serial

Pick the device, baud rate and line settings. If the device is unplugged the tab shows **Reconnecting** and resumes when it returns, with the serial settings saved at that moment. If the session was deleted, changed its protocol or lost its port, the retry stops and the tab shows why

### Local shell

A local shell session opens a terminal tab with a shell on this computer, with no network connection and no login. The shell is your default one: your login shell (`$SHELL`, else the one in your account, else `/bin/sh`) on Linux and macOS; on Windows PowerShell 7 (`pwsh`) if it is installed, else Windows PowerShell, else Command Prompt. It starts in your home folder. The properties window shows the shell it found next to **Target**, which is always `localhost (this computer)`; there is no host, port, credential or connect-through row and no protocol tab, only the Terminal and Tab text settings. A tab shows "Disconnected: the shell exited (code N)" when the shell ends; Enter starts a new one

- Choose **Local shell** under **Protocol** when you create a session. Finishing `localhost` as the host of a new session (Enter in the Host field, or Save) switches it to Local shell, but only until you pick a protocol yourself; a line under the picker says so, and Save then waits for a second press. Typing alone never switches, so hosts such as `localhost2` or `localhost.example.com` can be typed. To save an SSH session to this computer instead, choose **SSH** in **Protocol**: the host `localhost` stays in place. Existing sessions are never converted, so a saved or imported SSH session to `localhost` stays SSH
- In the [connect bar](#connect-bar), bare `localhost` opens a local shell; use `127.0.0.1` or `user@localhost` to reach this computer over SSH
- When the Sessions panel is empty at start, Transitus adds a session named `localhost` as an example. Delete it if you do not want it; it comes back at the next start only while the panel holds no sessions
- An administrator can turn local shells off ([policy](../admin/local-shell-policy.md)): then the protocol list does not offer Local shell, a saved local shell session shows read-only and does not open, and bare `localhost` in the connect bar is an ordinary host again

### File sessions

SFTP, SCP and FTP sessions are saved for file transfers rather than a terminal. The Sessions panel and the connect bar tag them SFTP, SCP, FTP, or FTPS for an FTP session that uses TLS, and the tab text shows the same type

- SFTP and SCP sessions connect over SSH with the same settings as an SSH session: authentication, algorithm profile, Kerberos delegation, smart card key, jump host or proxy, host keys and the administrator's locks. Their tab has no transfer mode or forwarding. Another session can use an SFTP or SCP session as its jump host
- FTP sessions choose their encryption, user name and passive mode on the FTP tab. Plain FTP sends the password and the files unencrypted
- Opening an SFTP, SCP or FTP session opens a file-manager tab with this computer and the server side by side ([File-manager sessions](sftp.md#file-manager-sessions), [FTP and FTPS sessions](sftp.md#ftp-and-ftps-sessions))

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
| The server's host key was not accepted | The key differs from the stored one, or you rejected it | Check that it is the right server before connecting again. See [Host keys](ssh-authentication.md#host-keys) |
| The server ended the session: *reason* | The server sent a disconnect with its own words | Follow the reason, for example a maintenance notice |
| The server stopped answering | The keepalive got no reply for as many probes in a row as the limit allows; the details name the limit | Check the network. **Reconnect** in the status line. Raise the limit in the keepalive profile or in Settings if the link is only slow |

When none of these fits, the tab shows a general sentence for the kind of failure. The log and the status bar keep the error as it came, and **Details** has the plain words under `Summary:` and the whole error under `Error:`

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Tab shows "Disconnected: could not connect" | The host or port is wrong, or unreachable | Check the address, then **Reconnect** |
| The tab shows only a short sentence, not the exact error | The tab keeps to one plain sentence | Choose **Details** for the complete error, then **Copy** to paste it into a ticket. The text holds no passwords |
| The tab says why in plain words but I need the exact error | The plain words are chosen from the error | Choose **Details**. See [Why did my session close?](#why-did-my-session-close) |
| "HOST KEY CHANGED" | The server was reinstalled, or the connection is intercepted | Verify the new fingerprint out of band before using the override |
| Password asked although a credential is chosen | No vault exists, or its unlock was skipped | Type the password, or unlock the vault first with **Vault: locked** in the toolbar. See [Vault](vault.md#unlocking) |
| "SFTP needs a connected SSH session" | The tab is not connected, or is not SSH | Connect first. See [SFTP](sftp.md) |
| The connection times out after a port knock | The server did not open the port: a step has the wrong port, order or protocol, or the pause after the last step is too short for the firewall | Check each step against the firewall's rule, then lengthen the pause after the last step |
| The tab fails with "The port knock is not valid" | The stored sequence breaks a limit, for example after the session file was edited or a script wrote it | Open the session and fix the sequence in the **Port knocking** group; the message names the step |
| Warning "does not support strict key exchange" | The server is vulnerable to Terrapin | Update the server's SSH software |

## Next steps

- [SSH sign-in and host keys](ssh-authentication.md) for authentication, smart cards and host key questions
- [Terminal behaviour](terminal-behaviour.md) for keys, scrollback, logging and tab text
- [Protocol profiles](profiles.md#protocol-profiles) to share settings across sessions
- [SFTP file browser](sftp.md) and [Remote desktop](remote-desktop.md) for the other session types
