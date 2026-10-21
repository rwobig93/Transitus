# Profiles

Audience: end users who reuse terminal colors, highlight rules, keepalive behaviour, SSH algorithm choices and button bars across sessions

A profile is a named, reusable set of options. Transitus has five kinds: color, highlight, keepalive, SSH algorithms and button bar. You create them in the **Profiles** window and mark one of each kind as the default. A session that says **Use default** gets that default when it connects

## Status

| Profile | Can be created and edited | Used when a session connects |
| --- | --- | --- |
| SSH algorithms | Yes | Yes. A session picks one, or uses the default, or the built-in **Modern** set |
| Keepalive | Yes | Yes for SSH (also through a jump host) and Telnet. A session picks one, or uses the default. Serial sessions have no keepalive |
| Color | Yes | Yes for terminal sessions (SSH, Telnet, Serial). A session picks one, or uses the default, or follows the app theme. See [Color profiles](#color-profiles) |
| Highlight | Yes | Yes for terminal sessions (SSH, Telnet, Serial). A session picks one, or uses the default, or highlights nothing. Built-in profiles are included and are read-only. See [Highlighting](highlighting.md) |
| Button bar | Yes | Yes. A saved session shows the bar you chose for it in the **Button bars** panel, or the default bar. See [Button bars](button-bars.md#which-bar-shows) |

## Quickstart: make a keepalive profile the default

1. Choose **Profiles** (the sliders icon) in the toolbar. It opens in a window of its own (Ctrl+Shift+A also opens it) with one tab per kind, and the main window stays usable behind it. The window remembers its size
2. Open the **Keepalive** tab and choose **New profile**
3. Enter a name, tick **Protocol keepalive** and enter `30` seconds
4. Choose **Save**, then **Set as default**

New SSH and Telnet connections now send keepalive probes. Sessions already open keep what they started with

## Work with profiles

| Task | How |
| --- | --- |
| Create | **New profile** on the tab of the kind you want |
| Edit and save | Pick the profile in the list, change it, **Save**. Names are required, at most 80 characters and unique within a kind |
| Default | **Set as default** marks one profile of the kind. **Remove default** clears it. The default is listed as `name (default)`. The default is stored in `profiles/defaults.toml` |
| Delete | **Delete**, then confirm. A profile that sessions still use cannot be deleted until you choose what they use instead (**Reassign and delete**) |
| Unsaved changes | Closing or switching asks **Discard your changes?** |
| Open tabs | Saving, deleting or changing the default of a color, highlight or protocol profile updates the colors, highlight rules, input options, remote action bar and tab titles of open tabs at once. Ports, credentials, connect through, forwards and keepalive apply the next time the session connects |

Each profile is one TOML file in the data folder under `profiles/color`, `profiles/highlight`, `profiles/keepalive` or `profiles/ssh-config`, with the same atomic writes and backups as [sessions](folders.md#where-sessions-are-stored)

### Built-in profiles

The **Highlight** tab also lists the built-in highlight profiles, marked "(built-in)". See [Built-in profiles](highlighting.md#built-in-profiles) for what each one colors

- A built-in profile cannot be edited or deleted. **Duplicate** copies it into a profile you can change, and is offered for highlight profiles as well as button bars
- A built-in profile can be the default: select it and choose **Set as default**. The default stays empty until you do
- Built-in profiles are part of Transitus, not of the data folder, so they are not in exports. A session keeps only the profile id
- A session that names a built-in profile this version does not know shows **Profile not found (kept)** and falls back to the default

## SSH algorithm profiles

An SSH algorithm profile fixes which key exchange, host key, cipher and MAC algorithms Transitus offers, in order of preference: the server uses the first one it supports. Compression is a list too, with `none` as an entry. The lists only offer algorithms Transitus can actually negotiate

New sessions use the built-in **Modern** set. Old network gear sometimes offers only weak algorithms. For those devices use the built-in **Legacy network gear** profile, or create a profile that adds them and turn on **Allow legacy algorithms**. **Legacy network gear** is Modern plus, after every modern entry, the SHA-1 key exchanges, `ssh-rsa`, the CBC ciphers (`aes256-cbc`, `aes192-cbc`, `aes128-cbc`, `3des-cbc`) and the SHA-1 MACs. `3des-cbc` is offered last, and only by this profile:

- A legacy algorithm is flagged where it is listed, and the profile cannot be saved with one unless **Allow legacy algorithms** is on
- While it is on, a banner says so, whether or not a legacy algorithm is currently listed
- Sessions using the profile show a warning in their status bar while open, and again when a legacy algorithm is actually negotiated
- Transitus never falls back from a strict profile to a weaker one. A connection that fails stays failed
- Key exchange extension markers (`ext-info`, strict key exchange) are always added by Transitus and cannot be listed
- The legacy host key algorithm `ssh-rsa` (SHA-1) is only offered to a server while the SSH host key setting allows legacy host key algorithms (refused by default). Otherwise it is left out of the offer, and a profile that lists nothing else fails with a message naming the profile
- **Modern** offers the OpenSSH host certificate algorithms (`ssh-ed25519-cert-v01@openssh.com`, the three `ecdsa-sha2-nistp*-cert-v01@openssh.com` forms and `rsa-sha2-512-cert-v01@openssh.com` and `rsa-sha2-256-cert-v01@openssh.com`) ahead of the plain host key algorithms, like OpenSSH. A server with a certified host key is accepted when a trusted `@cert-authority` line signed it ([host keys](sessions.md#host-keys)); without such a line you get the usual unknown host dialog for its key
- An administrator can forbid every profile that allows legacy algorithms, or limit sessions to a list of profiles ([policy](../admin/policy-reference.md#allowed-ssh-profiles)). A session whose profile is not allowed does not connect and says so; it never switches to another profile

Pick a profile per session on the SSH tab (**Algorithm profile**), or leave **Use default**. Each problem the editor finds is shown next to the entry it is about: an unknown name, one that cannot be negotiated, a duplicate, or an empty list

## Keepalive profiles

Keepalive stops idle connections from being dropped by firewalls and NAT. A profile can combine three probes:

| Probe | What it does | Range |
| --- | --- | --- |
| Protocol keepalive | The connection's own probe, for example SSH keepalive requests, every N seconds. Optional **Give up after missed probes** | 1 to 86,400 seconds, 1 to 100 probes |
| TCP keepalive | The operating system's probe, starting after N idle seconds | 1 to 86,400 seconds |
| Custom keepalive | Text or key names (up to 256 bytes of text, up to 16 keys, names made of letters, digits and `+ - _`) to send every N seconds once the connection has been idle for M seconds | Repeat 1 to 86,400 seconds, idle 0 to 86,400 seconds |

SSH sessions use the protocol probe (`keepalive@openssh.com`) and the TCP probe, and give up when the server stops answering. Telnet sessions use the TCP probe and a Telnet NOP as the protocol probe. If the connection ends because the server stopped answering, the tab says so

The custom keepalive is written to the session like typed input, only while you are not typing and the host is not sending. SSH sends it through the session channel. Telnet escapes it like typed input, so a carriage return is followed by a NUL unless the connection is in binary mode. A key name the app does not know sends nothing and leaves the connection open

## Color profiles

A color profile holds the 16 ANSI colors plus background, foreground and cursor. Type each as `#rrggbb`, or choose **Import** and give the path of a scheme file, typed or picked with **Browse**: iTerm2 `.itermcolors`, Windows Terminal JSON or base16 YAML, up to 256 KiB. The preview below the colors is a small terminal showing the result, and an import fills the fields but is only kept when you **Save**

A terminal session uses the profile chosen in its **Color profile** field, or the default color profile when it says **Use default**. With neither, or when the chosen profile has been deleted and there is no default, the terminal follows the [app theme](settings.md#theme). The profile colors only apply to that terminal, the rest of the window keeps the theme. The profile is read when the tab opens, so a profile you save later reaches tabs opened afterwards, not the ones already showing. Programs can still change colors with escape sequences while a session runs, and a terminal reset returns to the profile colors

A profile is drawn exactly as you set it, even when its text is hard to read. If the foreground is under 4.5:1 contrast with the background, the selection and cursor colors are chosen for visibility instead of taken from the profile. A high-contrast theme, including the OS high-contrast mode, ignores color profiles so that text stays readable

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "Sessions still use that profile" | Deleting a profile that sessions reference | Choose the replacement under **Those sessions will use**, then **Reassign and delete** |
| "A session file cannot be read, so it is not known whether a session uses that profile" | A damaged session file blocks the safety check | Repair or remove the file, then retry |
| "Another profile already has that name" | Names are unique per kind | Rename |
| Legacy algorithm cannot be saved | **Allow legacy algorithms** is off | Turn it on only for the equipment that needs it |
