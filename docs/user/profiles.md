# Profiles

Audience: users

A profile is a named, reusable set of options. Transitus has seven kinds: color, highlight, keepalive, key mapping, SSH algorithms, button bar and protocol. You create them in the **Profiles** window. A protocol profile holds the defaults of everything a session of one protocol can leave unset, including which color, highlight, keepalive, key mapping and SSH algorithm profile it uses. See [Protocol profiles](#protocol-profiles)

## What each profile does

| Profile | Can be created and edited | Used when a session connects |
| --- | --- | --- |
| Protocol | Yes, on the **Protocols** tab. See [Protocol profiles](#protocol-profiles) | Yes. A session takes every setting it does not set itself from its protocol profile, or from the default profile of its protocol when it names none |
| SSH algorithms | Yes | Yes. A session picks one, or inherits the one its protocol profile sets, or uses the built-in **Modern** set |
| Keepalive | Yes | Yes for SSH (also through a jump host) and Telnet. A session picks one, or inherits the one its protocol profile sets. Serial sessions have no keepalive |
| Key mapping | Yes | Yes for terminal sessions (SSH, Telnet, Serial, local shell). A session picks one, or inherits the one its protocol profile sets, or uses the built-in **Default**, which changes no key. Built-in profiles are included and are read-only. See [Key mapping profiles](#key-mapping-profiles) |
| Color | Yes | Yes for terminal sessions (SSH, Telnet, Serial). A session picks one, or inherits the one its protocol profile sets, or follows the app theme. See [Color profiles](#color-profiles) |
| Highlight | Yes | Yes for terminal sessions (SSH, Telnet, Serial). A session picks one, or inherits the one its protocol profile sets, or highlights nothing. Built-in profiles are included and are read-only. See [Highlighting](highlighting.md) |
| Button bar | Yes | Yes. A saved session shows the bar you chose for it in the **Button bars** panel, or the default bar. See [Button bars](button-bars.md#which-bar-shows) |

## Quickstart: make a keepalive profile the default for SSH

1. Choose **Profiles** (the sliders icon) in the toolbar. It opens in a window of its own (Ctrl+Shift+A also opens it) with one tab per kind, and the main window stays usable behind it. The window remembers its size
2. Open the **Keepalive** tab and choose **New profile**
3. Enter a name, tick **Protocol keepalive** and enter `30` seconds
4. Choose **Save**
5. Open the **Protocols** tab, choose **SSH** in the **Protocol** list and select the profile marked `(default)`. A new install has one called **Default** for every protocol
6. On its **General** tab, in the **Terminal** group, set **Keepalive profile** to the profile you made, then choose **Save**

Every SSH session that does not choose its own keepalive profile now sends keepalive probes the next time it connects. Sessions already open keep what they started with. Repeat steps 5 and 6 on **Telnet** to cover Telnet sessions too

## Work with profiles

| Task | How |
| --- | --- |
| Create | **New profile** on the tab of the kind you want |
| Edit and save | Pick the profile in the list, change it, **Save**. Names are required, at most 80 characters and unique within a kind |
| Default | Button bars and protocol profiles have a default: **Set as default** marks one profile, **Remove default** clears it, and the default is listed as `name (default)`. Color, highlight, keepalive and SSH algorithm profiles have no default of their own: a protocol takes its default from the **Default** profile of that protocol, see [Protocol profiles](#protocol-profiles) |
| Delete | **Delete**, then confirm. A profile that sessions or protocol profiles still use cannot be deleted until you choose what they use instead (**Reassign and delete**): **Inherit** or another profile for a color, highlight, keepalive or SSH algorithm profile, **Use default** or another profile of the protocol for a protocol profile |
| Unsaved changes | Closing or switching asks **Discard your changes?** |
| Open tabs | Saving or deleting a color, highlight or protocol profile, or changing the default of a protocol, in the editors, from a script or the local API, or by an import that adds, overwrites or renames a profile, updates the colors, highlight rules, input options, remote action bar and tab titles of open tabs at once. Ports, credentials, connect through, forwards and keepalive apply the next time the session connects. Profile files edited on disk are not noticed: reconnect the tab or restart Transitus |

Each profile is one TOML file in the data folder under `profiles/color`, `profiles/highlight`, `profiles/keepalive`, `profiles/ssh-config` or `profiles/protocol/<protocol>` (`ssh`, `sftp`, `scp`, `telnet`, `serial`, `rdp`, `vnc` or `ftp`), with the same atomic writes and backups as [sessions](folders.md#where-sessions-are-stored). The default of each protocol is `profiles/protocol/defaults.toml`. `profiles/defaults.toml` is what versions before protocol profiles used; this version only reads it once, when it upgrades

### Built-in profiles

The **Highlight** tab also lists the built-in highlight profiles, marked "(built-in)". See [Built-in profiles](highlighting.md#built-in-profiles) for what each one colors

- A built-in profile cannot be edited or deleted. **Duplicate** copies it into a profile you can change, and is offered for highlight profiles as well as button bars
- Each protocol also lists a **Built-in (protocol)** profile in its **Protocols** tab. It is shown with every row disabled; **Duplicate** copies it into a profile you can edit, and you can still make it the default of its protocol
- A built-in highlight profile can be used by a protocol profile like any other: pick it in the **Highlight profile** row. Nothing is highlighted until you do
- The **Keepalive** tab lists the built-in **Network Gear** profile, marked "(built-in)". It sends Ctrl+E (0x05) after 250 seconds without traffic and then every 250 seconds, which keeps switch and router logins from timing out. It is not used until you pick it in a session or protocol profile
- Built-in profiles are part of Transitus, not of the data folder, so they are not in exports, and an import file that holds a profile with the id of a built-in one is refused. A session keeps only the profile id
- A session that names a built-in profile this version does not know shows **Profile not found (kept)** and highlights nothing

### Managed profiles

On a managed computer an administrator can provide protocol profiles. They are listed as "<name> (managed)" in the **Protocols** tab and in every protocol profile picker, and they work like your own profiles: a session can name one and inherits its settings, and you can make one the default of its protocol

- A managed profile is shown with every row disabled and the line "Provided by your administrator. Duplicate it to change it". It cannot be saved, renamed or deleted, by you or by a script
- **Duplicate** copies it into an ordinary profile with a new id that you can change. The administrator's locks still apply to the copy
- Your own profile may use the same name as a managed one
- Managed profiles are not part of your data folder, so they are not in exports, and an imported profile with the id of a managed one is ignored
- Transitus reads them when it starts. When the administrator removes one, a session that named it shows **Profile not found (kept)** and uses the default profile of its protocol until you pick another one

## Protocol profiles

A protocol profile is the place where the settings of one protocol are chosen once for many sessions. A session sets only what is special about it and inherits the rest. Transitus has a profile type for each of eight protocols, and FTP and FTPS share one:

| Protocol | What its profile can set |
| --- | --- |
| SSH | Port, connect timeout and attempts, credential and user name, connect through, authentication, algorithms, Kerberos delegation, smart card key, port knock, file transfer mode, transfers at once, port forwards, agent and X11 forwarding, color, highlight and keepalive profiles, logging, cursor blink, blinking text, scrollback lines, copy on select, confirm multiline paste, wheel as arrows, word delimiters, tab text |
| SFTP, SCP | Port, connect timeout and attempts, credential and user name, connect through, authentication, algorithms, Kerberos delegation, smart card key, port knock, transfers at once, tab text. They are independent of the SSH profiles |
| Telnet | Port, connect timeout and attempts, connect through, terminal type, color, highlight and keepalive profiles, logging, cursor blink, blinking text, scrollback lines, copy on select, confirm multiline paste, wheel as arrows, word delimiters, tab text |
| Serial | The line settings, color and highlight profiles, logging, cursor blink, blinking text, scrollback lines, copy on select, confirm multiline paste, wheel as arrows, tab text |
| RDP | Port, connect timeout and attempts, credential, connect through, security, scale, display, clipboard, shared folder and smart card, remote action bar and its position, tab text |
| VNC | Port, connect timeout and attempts, credential and user name, connect through, security type, view only, scaling, clipboard, the opt-in to send a credential unencrypted, remote action bar, tab text |
| FTP, FTPS | Port, connect timeout and attempts, credential and user name, connect through, encryption, passive mode, transfers at once, the opt-in to send a credential unencrypted, tab text |

Host, name, description, notes and the serial device are never inherited, they always belong to the session

The search box above the tabs of a protocol profile (Ctrl+F) narrows the fields the same way as in a session's properties window: by label, description and value, with a match count on each tab, and Esc clears it. The fields are grouped into the same collapsible sections as in a session, with **Collapse all sections** and **Expand all sections** buttons beside the search box, see [Create and edit a session](sessions.md#create-and-edit-a-session)

### Where a session gets a value

For every setting, in this order, the first layer that sets it wins:

1. The session itself
2. Its protocol profile: the one named in the **Protocol profile** row of the session; when the row says **Default**, a profile of the protocol that carries one of the session's tags (see [Profiles applied by tag](#profiles-applied-by-tag)); else the **Default** profile of the protocol
3. The value an administrator manages by [policy](../admin/policy-reference.md), which today is only the transcript logging default
4. The built-in value of Transitus

Only one profile is read. A session that names a profile does not also read the default profile of its protocol, a session that a tag gives a profile does not read the default profile either, and a profile never reads another profile, so what a session inherits is always visible in one place. The built-in profile of each protocol (**Built-in (SSH)** and so on) holds nothing: choosing it gives the built-in values

In the session editor, the bulk editor and the profile editor a row that is not set shows what it resolves to, with a line under it that says where the value comes from: `Inherited: 22 (from Default (Default))`, `Inherited: 2222 (from tag lab, profile Lab)`, `Inherited: Off (from Built-in)` or `Inherited: On (from Administrator policy)`. Changing the row sets it on the session, and a row that is set has a **Reset to inherited** button that takes it back, so the session follows the profile again. A value that is set equal to the inherited one stays set and does not follow later changes of the profile

### Profiles applied by tag

A protocol profile has a **Tags** tab. A session of the same protocol whose **Protocol profile** row says **Default** and that carries one of those tags uses that profile instead of the default profile of its protocol. A profile only applies to sessions of its own protocol, so the tag `lab` on an SSH profile and on an RDP profile gives SSH sessions the first and RDP sessions the second

- A session that names a profile keeps it: its own choice wins over a tag
- Tags match exactly, with case: the tag `Core` on a profile does not apply to a session tagged `core`
- When several profiles of the protocol carry one of the session's tags, the first by name is used and the **Protocol profile** row of the session says which ones were passed over. The row also names the tag and the profile it applies
- A quick connect has no tags, so it starts from the default profile
- A profile with tags is saved in a newer file format that older versions of Transitus refuse to read instead of dropping its tags; a profile without tags is saved as before

### Tasks

| Task | How |
| --- | --- |
| Open | The **Protocols** tab of the **Profiles** window, or **Open protocol profiles** under **Protocols**, **Protocol defaults** in [Settings](settings.md#protocol-defaults). Choose the protocol in the **Protocol** list; each protocol has its own list, default and profiles |
| New | **New profile** starts with nothing set: every row shows the built-in value, and you set only the rows that should differ |
| Duplicate | **Duplicate** copies the values the profile sets, not what it inherits, into a new profile |
| Default | **Set as default** makes a profile the default of its protocol, **Remove default** leaves the protocol on the built-in values. The default is what sessions inherit from while they name no profile, and what a quick connect starts from |
| Delete | **Delete**. Sessions that named the profile choose another profile or **Use default**. Deleting the default profile leaves its protocol on the built-in values |
| Choose for a session | **Protocol profile** on the General tab of the session, or in the bulk editor for sessions of one protocol |

Each protocol starts with an empty profile called **Default**, which is the default. A default profile shows a banner with what it applies to, how many sessions use it, and a warning for every setting that reaches those sessions in a way they notice: a port, credential, the opt-in to send it unencrypted, connect through, port forwards, a port knock

### Connection settings

A profile can hold the settings that identify where and how a session connects. They are shared by every session that inherits them, so they are worth a second look:

- **Port**. Host keys and certificate pins are stored for a host and port, so a session that inherits a changed port asks about the server's identity again on its first connect. A session without a port of its own on FTP follows the encryption: 21, or 990 with implicit TLS
- **Credential** and **User name**. Every session that inherits them signs in with them, so a password reaches every server those sessions connect to. Choose **None** on a session to opt out of an inherited credential. A credential from a profile is only used when the server has proved who it is, see [Inherited credentials](sessions.md#inherited-credentials)
- **Connect through**. A profile can send its sessions through a jump host session, an HTTP proxy or a SOCKS proxy. A choice that makes sessions connect through each other, directly or by what they inherit, or makes a chain of more than 16 jump hosts, is refused when you save, and the message names the path, for example `A -> S -> S`. For a session that would loop through what it inherits, **Set S to connect directly** (S is its name) saves it with **Nothing (connect directly)**
- **Transfers at once**. SSH, SFTP, SCP and FTP profiles can set how many file transfers run at the same time, uploads and downloads together (1 to 64, or Unlimited). Sessions that set nothing inherit it; a profile that sets nothing leaves them at five
- **Port forwards**. The list is inherited as a whole: a session that sets any forward replaces the profile's list, and never adds to it. Sessions of the profile that are open at the same time listen on the same ports, so only the first gets them. The profile's banner says so
- **Port knock**. SSH, SFTP and SCP profiles can hold a [port knock](sessions.md#port-knocking), the sequence of connection attempts sent before a session connects. It is inherited as a whole, never merged: a session that sets **Custom sequence** or **No knock** replaces the profile's sequence. A sequence that a profile gives is sent to every session that inherits it, so the profile's banner warns about it. The sequence is stored in clear text in the profile file, and a quick connect never knocks
- **RD Gateway**. An RDP profile can send its sessions through an RD Gateway. It is inherited as one unit, like the jump host: a session that sets **None** or its own gateway replaces the profile's, and a profile's gateway cannot be combined with a jump host or proxy of the session

Saving a change to a port, credential, the unencrypted opt-in, connect through, port forwards or port knock of a profile that sessions inherit asks first, naming what changes and for how many sessions: `The port and credential of this profile change for 3 sessions that inherit them. Save anyway?`. An FTP or VNC default profile that sets a credential and the opt-in to send it unencrypted also says in its banner that quick connects use that credential

An [administrator's locks](../admin/policy-reference.md#locks-and-protocol-profiles) apply to what a profile sets: a profile that turns on something that is locked off is refused, and a session that inherits it connects without it

### Terminal settings

An SSH, Telnet or Serial profile sets **Cursor blinks** and **Blinking text** (both on unless a profile or session turns them off) and **Scrollback lines** (10,000, at most 100,000, 0 keeps no history) for its sessions, next to the color, highlight and keepalive profiles and **Logging**. A session that sets neither inherits them, and the default profile of a protocol decides for every session that names no other profile. A change saved in a profile reaches the open tabs that inherit it at once, and a smaller scrollback removes the oldest history of those tabs. While a session is disconnected its cursor is drawn as a hollow box and does not blink; after a reconnect it is solid again and blinks as configured. The settings are explained in [Cursor and scrollback](terminal-behaviour.md#cursor-and-scrollback) and [Blinking text](terminal-behaviour.md#blinking-text)

## After upgrading

The first start of a version with protocol profiles on an install that already has sessions moves the install over once. A notice names the folder with a copy of what was there. The move changes how settings are stored, not how any session connects

- The copy is `pre-protocol-profiles-<date>T<time>Z`, in the backups folder of Settings under **File system**. It holds the `sessions` and `profiles` folders and `settings.toml` as they were
- Every protocol gets an empty profile called **Default**. A session setting that equals the built-in value, such as port 22, becomes unset so it inherits; a setting that could change how the session connects, such as a user name, stays on the session
- The default color, highlight, keepalive and SSH algorithm profiles, and the per-protocol options that used to be under **Settings** (copy on select, confirm multiline paste, wheel as arrows, tab text, remote action bar, transcript logging), move into the **Default** profiles. A logging default an administrator manages stays with the administrator
- If a step fails, the notice says so and sessions work as before; Transitus tries again at the next start
- A fresh install gets only the empty **Default** profiles, with no copy and no notice

After the move:

- A downgrade is not supported. To go back, close Transitus, replace the `sessions` and `profiles` folders in the data folder (and `settings.toml` in the configuration folder) with the ones in the copy, then start the older version
- A session's own **Logging** choice is honoured: **On** logs even where logging is off by default, **Off** stops logging even where it is on by default
- Scripts and API clients that create a session with no credential, no connect through or no port forwards leave them unset, so they inherit from the default profile. To keep a session on its own, say `"none"` for the credential, `"direct"` for the proxy or `[]` for the forwards, see [Scripting](scripting.md#session-settings)
- Sessions imported from SecureCRT, PuTTY, Remmina or an OpenSSH config leave the settings that equal the built-in values unset, so they inherit as well

## SSH algorithm profiles

An SSH algorithm profile fixes which key exchange, host key, cipher and MAC algorithms Transitus offers, in order of preference: the server uses the first one it supports. Compression is a list too, with `none` as an entry. The lists only offer algorithms Transitus can actually negotiate

New sessions use the built-in **Modern** set. Old network gear sometimes offers only weak algorithms. For those devices use the built-in **Legacy network gear** profile, or create a profile that adds them and turn on **Allow legacy algorithms**. **Legacy network gear** is Modern plus, after every modern entry, the SHA-1 key exchanges, `ssh-rsa`, the CBC ciphers (`aes256-cbc`, `aes192-cbc`, `aes128-cbc`, `3des-cbc`) and the SHA-1 MACs. `3des-cbc` is offered last, and only by this profile:

- A legacy algorithm is flagged where it is listed, and the profile cannot be saved with one unless **Allow legacy algorithms** is on
- While it is on, a banner says so, whether or not a legacy algorithm is currently listed
- A session shows a warning in its warnings pill only while the connection actually uses a legacy algorithm; a re-key onto modern algorithms clears it
- Transitus never falls back from a strict profile to a weaker one. A connection that fails stays failed
- Key exchange extension markers (`ext-info`, strict key exchange) are always added by Transitus and cannot be listed
- The legacy host key algorithm `ssh-rsa` (SHA-1) is only offered to a server while the SSH host key setting allows legacy host key algorithms (refused by default). Otherwise it is left out of the offer, and a profile that lists nothing else fails with a message naming the profile
- **Modern** offers the OpenSSH host certificate algorithms (`ssh-ed25519-cert-v01@openssh.com`, the three `ecdsa-sha2-nistp*-cert-v01@openssh.com` forms and `rsa-sha2-512-cert-v01@openssh.com` and `rsa-sha2-256-cert-v01@openssh.com`) ahead of the plain host key algorithms, like OpenSSH. A server with a certified host key is accepted when a trusted `@cert-authority` line signed it ([host keys](ssh-authentication.md#host-keys)); without such a line you get the usual unknown host dialog for its key
- An administrator can forbid every profile that allows legacy algorithms, or limit sessions to a list of profiles ([policy](../admin/policy-reference.md#allowed-ssh-profiles)). A session whose profile is not allowed does not connect and says so; it never switches to another profile

Pick a profile per session on the SSH tab (**Algorithm profile**). While the row is inherited it shows the profile the session's protocol profile sets, and **Reset to inherited** takes a chosen one back. Each problem the editor finds is shown next to the entry it is about: an unknown name, one that cannot be negotiated, a duplicate, or an empty list

## Keepalive profiles

Keepalive stops idle connections from being dropped by firewalls and NAT. A profile can combine three probes:

| Probe | What it does | Range |
| --- | --- | --- |
| Protocol keepalive | The connection's own probe, for example SSH keepalive requests, every N seconds. Optional **End the session after missed probes** | 1 to 86,400 seconds, 0 to 100 probes |
| TCP keepalive | The operating system's probe, starting after N idle seconds | 1 to 86,400 seconds |
| Custom keepalive | Text or key names (up to 256 bytes of text, up to 16 keys, names made of letters, digits and `+ - _`) to send every N seconds once the connection has been idle for M seconds | Repeat 1 to 86,400 seconds, idle 0 to 86,400 seconds |

SSH sessions use the protocol probe (`keepalive@openssh.com`) and the TCP probe. Telnet sessions use the TCP probe and a Telnet NOP as the protocol probe

An SSH or Telnet session ends when the server leaves that many protocol probes in a row unanswered; any answer starts the count again. The count is the profile's **End the session after missed probes**. While that is empty the **Disconnect after missed keepalives** under [Network in Settings](settings.md#network) applies, 3 by default, and `0` in either place never ends the session. A profile saved by an earlier version without a count now follows Settings, so it ends the session after 3 missed probes where it used to wait for ever. The tab then says "The server stopped answering" and its details name the limit that was reached. Open sessions keep the limit they connected with. A file session (SFTP or SCP) ends only when its profile sets a count

The custom keepalive is written to the session like typed input, only while you are not typing and the host is not sending. SSH sends it through the session channel. Telnet escapes it like typed input, so a carriage return is followed by a NUL unless the connection is in binary mode. A key name the app does not know sends nothing and leaves the connection open

## Key mapping profiles

A key mapping profile changes what some keys send to a terminal session. Network equipment often reads Emacs-style line editing, so Backspace, Home and the arrow keys with Ctrl do not do what they do in a shell until they are remapped. A key with no binding keeps its usual encoding, so an empty profile changes nothing

Each binding has a key, optional Ctrl, Alt and Shift, and an action:

| Action | What the terminal gets |
| --- | --- |
| Send | The text you write, in the send syntax of button bars: `{key:ctrl-h}` is Ctrl+H, `{key:esc}b` is Escape then `b`. Up to 64 bytes, and not empty |
| Ignore | Nothing. The key does nothing |

The keys are Backspace, Delete, Insert, Home, End, PageUp, PageDown, the four arrows and F1 to F24. A profile holds up to 128 bindings and binds each key and modifier combination once. The editor lists a problem as you type, and a profile with a problem cannot be saved

Create profiles on the **Key mapping** tab of the **Profiles** window: **Add a binding** for each key, **Remove** to drop one. A session picks one in the **Key mapping** row of the **Terminal** group on its **General** tab, or inherits the one its protocol profile sets. **No profile** uses the usual encoding for every key. The row is offered for SSH, Telnet, Serial and local shell sessions. A session that is already open keeps its mapping until it connects again

The **Key mapping** tab lists two built-in profiles, marked "(built-in)". They cannot be edited or deleted, and **Duplicate** copies one into a profile you can change

- **Default** binds nothing. It is what every terminal protocol uses until you pick another
- **Network Gear** is for Cisco IOS, IOS XE, NX-OS and Junos command lines. It binds only keys that mean the same on both families:

| Key | Sends | Does |
| --- | --- | --- |
| Backspace | Ctrl+H | Delete the character before the cursor |
| Delete | Ctrl+D | Delete the character under the cursor |
| Home | Ctrl+A | Move to the start of the line |
| End | Ctrl+E | Move to the end of the line |
| Ctrl+Left | Esc, `b` | Move back one word |
| Ctrl+Right | Esc, `f` | Move forward one word |
| Ctrl+Up | Ctrl+P | Previous command in the history |
| Ctrl+Down | Ctrl+N | Next command in the history |
| Ctrl+Backspace | Ctrl+W | Delete the word before the cursor |
| Ctrl+Delete | Esc, `d` | Delete the word after the cursor |
| Ctrl+End | Ctrl+K | Delete from the cursor to the end of the line |

Key mapping profiles are exported and imported with the other profiles, and scripts can read and write them, see [Scripting API](scripting-api.md)

## Color profiles

A color profile holds the 16 ANSI colors plus background, foreground and cursor. Type each as `#rrggbb`, or choose **Import** and give the path of a scheme file, typed or picked with **Browse**: iTerm2 `.itermcolors`, Windows Terminal JSON or base16 YAML, up to 256 KiB. The preview below the colors is a small terminal showing the result, and an import fills the fields but is only kept when you **Save**

A terminal session uses the profile chosen in its **Color profile** row. While the row is inherited it uses the one its protocol profile sets. With no profile (the row says **No profile** or the protocol profile sets none), the terminal follows the [app theme](settings.md#theme). If the chosen profile has been deleted, which only happens when its file is removed outside Transitus, the terminal takes the color profile of the protocol's default profile instead, or the app theme when that sets none or is gone as well. Highlight and keepalive profiles fall back the same way. The profile colors only apply to that terminal, the rest of the window keeps the theme. A color profile you save reaches tabs that are already open at once, and so does a change of the color profile in a protocol profile. Programs can still change colors with escape sequences while a session runs, and a terminal reset returns to the profile colors

A profile is drawn exactly as you set it, even when its text is hard to read. If the foreground is under 4.5:1 contrast with the background, the selection and cursor colors are chosen for visibility instead of taken from the profile. A high-contrast theme, including the OS high-contrast mode, ignores color profiles so that text stays readable

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "Sessions still use that profile" | Deleting a profile that sessions reference | Choose the replacement under **Those sessions will use**, then **Reassign and delete** |
| "A session file cannot be read, so it is not known whether a session uses that profile" | A damaged session file blocks the safety check | Repair or remove the file, then retry |
| "The profile could not be deleted: a protocol profile file could not be read" | A damaged protocol profile file blocks the safety check that looks for profiles using the one you delete | Repair or remove the damaged file in `profiles/protocol/<protocol>` in the data folder (the log names the profile that could not be read), then retry |
| "Another profile already has that name" | Names are unique per kind | Rename |
| Legacy algorithm cannot be saved | **Allow legacy algorithms** is off | Turn it on only for the equipment that needs it |
| "Saving would make sessions connect through each other: ..." | A jump host or a profile's connect through leads back to a session | Choose another hop, or **Set S to connect directly** on the session the message names |
| A profile save is refused and names a lock | The profile turns on something the administrator forbids, such as agent forwarding | Leave that setting off, or ask your administrator |
| A session does not use what its profile sets | It sets that row itself, or it names another profile | Choose **Reset to inherited** on the row, or check the **Protocol profile** row |
| "The protocol profile was not found, using the default" | The session names a profile that no longer exists | Choose another profile or **Default** on the session |

## Next steps

- [Sessions](sessions.md#inherited-settings) to see how a session inherits from a profile
- [Highlighting](highlighting.md) to build the rules a highlight profile holds
- [Settings](settings.md#protocol-defaults) for the protocol defaults
