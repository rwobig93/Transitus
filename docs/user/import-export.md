# Import and export

Audience: users

## Overview

Export and import work from **Settings > Import and export**, in one window with an **Export** and an **Import** tab. The Transitus-to-Transitus file also has a [command-line form](#command-line) for backups and moves from a script or a scheduler, with credentials only through [unattended unlock](vault.md#unattended-unlock). There is no script API call for either direction

| Goal | How |
| --- | --- |
| Back up everything | [Export](#export-to-a-file) everything, or copy the [config and data folders](settings.md#where-files-live) while Transitus is not running |
| Move sessions to another install | Export them, then [import](#import) the file on the other install |
| Bring sessions over from another program | [Import](#import) from SecureCRT, PuTTY, Remmina or an OpenSSH config |
| Share a button bar | **Export** and **Import** in the [Button bars](button-bars.md) panel, through the clipboard |
| Bring in many sessions from a spreadsheet | A [script](script-examples.md) that calls `transitus.sessions.create`; the examples include a CSV import |

## Export to a file

1. Open **Settings**, select **Import and export** and press **Export...**. The Import and export window opens; pressing the button again brings it to the front
2. Under **What to export**, untick what you want to leave out. Everything is ticked at first: **Folders and sessions**, **Color profiles**, **Highlight profiles**, **Keepalive profiles**, **SSH config profiles**, **Protocol profiles**, **Button bars**, **Broadcast groups**, **Button bar assignments**, **Settings**, **Script settings** and **Credentials**
3. Check **In the file**. It lists, per kind, how many items the file will hold; press a line to show or hide their names. The list is worked out again after every change
4. Type a passphrase twice under **Passphrase**. Hold **Show** to display it (up to 20 seconds)
5. Press **Export...** (or Enter in a passphrase field), choose where to save in your system's save dialog and confirm. A name without an extension gets `.txexport`
6. When the file is written, the window shows its path and the counts. **Export again** goes back to the choices with the passphrase cleared

Good to know:

- **Credentials** go in only while the [vault](vault.md) is unlocked. With a locked vault the box is unticked and offers **Unlock**, which opens the vault unlock dialog on the main window. Without a vault the box is unavailable and says so. Only the credentials the exported sessions, proxies, SOCKS forward logins and button strings use are included, not the whole vault. Each included entry also carries its [allowed scripts](vault.md#allowed-scripts); on import they replace the list the matching entry has here, and an entry the file lists none for keeps its own
- An unticked category can still appear in **In the file**: sessions bring the protocol profile they name and the color, highlight, keepalive, key mapping and SSH config profiles they use, and a protocol profile brings the same, marked "Unticked, but included because exported sessions use them"
- A ticked **Broadcast group** brings every session it lists, marked as included because the group uses them, with the folders and profiles those sessions need. **Button bar assignments** bring the default button bar (with its bar) and the bar overrides of sessions that are in the file; an override whose session or bar is not in the file is left out, so the file never points at something it does not hold
- **Settings** exports a few preferences, listed under [Settings in the file](#settings-in-the-file). They are your own saved values, never a value an administrator sets. With **Credentials** ticked, the proxy login (a vault credential) the settings refer to is included with the other credentials; without it the file holds the reference only
- **Script settings** exports what you chose for each library and built-in script in the [script settings](scripting.md): when to ask, where the result shows, the parameter defaults and the [automatic-run triggers](script-triggers.md). Secret bindings are never in the file: a binding is only the name of a [script secret](scripting-secrets.md) in the vault, and importing it on another computer would hand a different secret of the same name to the script, so the parameter stays unbound there. Scripts outside the library (chosen by file path) are left out too. A command-line export carries them when no `--category` is given
- With **Protocol profiles** unticked, a session that names no profile of its own takes the default profile of the computer that imports the file, which may use another credential or jump host. The window says so under the box
- Cancelling the save dialog changes nothing
- The file is written to a temporary file first and renamed, so an existing file is replaced only by a complete export
- Closing the window while the file is being written asks first. **Close and stop** stops the export before it writes anything; **Keep waiting** (also Escape and Enter) keeps the window open
- The passphrase cannot be recovered. Without it the file cannot be opened
- When the file includes credentials, the passphrase needs at least 12 characters, like a vault master password. Without credentials any passphrase is accepted. Files saved earlier under a shorter passphrase still open

## Import

1. Open **Settings**, select **Import and export** and press **Import...**. The Import and export window opens on its **Import** tab; with the window already open, the button switches it to that tab unless an export or import is running
2. Under **Import from**, choose the source: **Transitus export file**, **SecureCRT**, **PuTTY**, **Remmina** or **OpenSSH config**. Where a source can be read in more than one way, **Read** picks it (see the table below)
3. Type the path or press **Browse...** to choose it in your system's dialog. A default location that exists on this computer is filled in for you
4. For a Transitus export file, type the passphrase it was saved with. For Remmina, tick **Import saved passwords** to bring the passwords along (see [Remmina](#remmina))
5. Press **Preview** (or Enter in a field). Nothing is written yet. A source that cannot be read, such as a wrong passphrase or a missing folder, stays on this step with the reason
6. Check the preview:
   - the first line counts new, identical and conflicting items. **New** and **Identical, skipped** open to list them
   - **Conflicts** lists every item that exists here with other content. Choose **Skip**, **Rename** or **Overwrite** for each, or one choice in **Apply to all**. A choice on an item wins over **Apply to all**. Credentials offer only **Skip** and **Overwrite**, so **Apply to all: Rename** leaves them to choose one by one
   - **Not imported** lists the names of the fields Transitus has no place for, with how often each occurs
   - a local shell session is marked "Local shells are turned off by your administrator; it is imported but will not open" when an administrator has [turned local shells off](../admin/local-shell-policy.md) on this computer. It is still imported, so it opens once they are allowed again
   - **PuTTY host keys** lists the host keys PuTTY trusts. Tick **Trust these host keys** to add them to the host keys Transitus trusts (`ssh/known_hosts` in the data folder), so those hosts connect without the question about an unknown host key. It is off at first: without it nothing is added and Transitus asks about each host the first time you connect. Only tick it when you trust the computer the keys come from. Keys of a type that cannot be converted (DSA) or with a host name `known_hosts` cannot hold are left out
   - **Default profiles** appears when the file names the profile that was the default of a protocol where it was exported. Tick **Make the imported default profiles the defaults on this computer** to adopt them. It is off at first: without it the profiles are imported like any other, and the defaults on this computer stay as they are
   - **Check before importing** appears when a new or changed item would do something on its own or reach somewhere else once used: port forwards (marked when open to other computers), jump hosts and proxies, RD Gateways, SSH agent and X11 forwarding, a Kerberos ticket handed to the server, drive shares, port knocking, an inherited password allowed over an unencrypted connection, what button bar and key mapping strings send, script hooks on buttons, the text a keepalive profile types into idle sessions and script triggers. With **Apply imported settings** ticked it also lists a proxy for the whole app and changed SSH host key checks. Line breaks and hidden characters are written out. Button strings and the like are imported with their items, so read them here before pressing one. The list is cut at 100 entries, with each kind represented, and says how many more there are
   - **Settings** appears when the file holds settings. It lists each setting that differs from this computer with its old and new value, and marks the ones an administrator manages, which are never changed. Tick **Apply imported settings** to change the others. It is off at first: without it the settings on this computer stay as they are. A running Transitus applies them at once, as if you had changed them in **Settings**
   - **Script settings and triggers** appears when the file holds them. Tick **Apply script settings and triggers** to apply them. It is off at first and separate from **Apply imported settings**, because triggers start scripts on their own. Each script is matched by its library path or built-in name. A script that is not installed here is skipped and listed as such in the result. For an installed script the choices in the file replace its ask, result window, parameter defaults and triggers; secret bindings made here stay. Triggers of the file that do not read are not taken, triggers here that do not read are [kept](script-triggers.md#triggers-this-version-cannot-read), and a set that breaks the trigger limits, or a file whose triggers all do not read, leaves the triggers here as they are. So does a script whose triggers here cannot be used, such as a cron expression that cannot be read, unless the file has the same triggers. The command-line import previews them too and applies them, together with the settings, under `--apply-settings`
   - **Credentials** appears when the source holds credentials and the vault is not unlocked. **Unlock** opens the vault unlock dialog on the main window, and the preview is worked out again with the credentials once the vault unlocks. **Import without credentials** leaves them out; sessions, proxies and SOCKS forward logins that used them have that credential removed and are listed under not imported fields, and a button bar string that reads one is listed there too but fails when sent (the credential does not exist)
7. Press **Import**. It is available once every conflict has a choice and no credentials wait for a decision. The window shows how many items were added, overwritten, imported as copies and skipped, and how many fields were not imported, and with **Trust these host keys** ticked how many host keys were added, were already trusted or could not be converted. Imported sessions show in the session tree. If the host keys cannot be stored the window says so; the sessions are imported all the same
8. **Import more** goes back to the source; **Close** closes the window. **Back** in the preview goes back to the source too

| Source | Read | What to choose |
| --- | --- | --- |
| Transitus export file | A file | A `.txexport` file saved by [Export](#export-to-a-file), and its passphrase |
| SecureCRT | The Config or Sessions folder (default) | `%APPDATA%\VanDyke\Config` on Windows, `~/.vandyke/SecureCRT/Config` on Linux; filled in when it exists |
| SecureCRT | An Export Settings XML file or one session file | The XML file of **Tools > Export Settings**, or one session `.ini` |
| PuTTY | The Windows registry (default on Windows) | Nothing to choose: PuTTY's sessions for your Windows user |
| PuTTY | A .reg export | A file saved with regedit's **Export** of `HKEY_CURRENT_USER\Software\SimonTatham\PuTTY` |
| PuTTY | A PuTTY folder (default on Linux) | The folder that holds PuTTY's `sessions` folder, `~/.putty`; filled in when it exists |
| Remmina | A folder of profiles (default) | Every `.remmina` file in the folder, normally `~/.local/share/remmina`; filled in when it exists |
| Remmina | One .remmina profile | One profile file |
| OpenSSH config | A file | `~/.ssh/config` is filled in when it exists. Its `Include` files are read too |

An import leaves out key files and remote desktop drive shares on a network path (`\\server\share` or `//server/share`), because opening one sends your Windows user name and password hash to that server. This also applies to your own export. **Not imported** lists each case without the path, and an `Include` of a network path in an OpenSSH config is not read. What this computer already holds stays as it is. To use such a path, set it by hand afterwards in the Credentials window or the session properties. A mapped drive letter cannot be told apart and is imported

Good to know:

- Keyboard: Tab walks the controls, the drop-down lists change with the arrow keys and open with Enter or Space, and Escape closes the window
- Closing the window while the import writes asks first. **Close and stop** stops the import if it has not started writing; once it writes, it finishes, all or nothing. **Keep waiting** (also Escape and Enter) keeps the window open
- If the data changed between the preview and **Import** so that an item, or a setting you apply, would be treated differently from what the preview showed, nothing is written and the window says why. **Back** and **Preview** show the new state
- Button bars whose buttons run a script import only when that script is in your [script library](scripting.md); otherwise the preview says which hook is missing

## Native export file

- Always encrypted. There is no plaintext export. The file is protected with a passphrase you choose for that file, which is unrelated to a vault master password. It is stretched with Argon2id and the data is sealed with XChaCha20-Poly1305. The file header is authenticated with the data, so a changed header fails to open. The same format and cost settings as the [vault](vault.md) apply
- Credentials are left out unless you opt in. When you do, every credential that the exported sessions, protocol profiles, proxies, SOCKS forward logins and button strings refer to is included, with its name and username, still only inside the encrypted file. Versions of Transitus from before credential usernames existed refuse a file that carries one instead of importing it without the username
- A selection is closed over what it needs. A folder brings its whole subtree, and every session brings its parent folders, its jump-host sessions, its protocol profile and the color, highlight, keepalive, key mapping and SSH algorithm profiles it uses, so the result imports into an empty store intact. A protocol profile brings the same, its credential, the credentials of its HTTP or SOCKS hop and its jump-host session with that session's own closure. A built-in profile is never exported, since every install has it. Color, highlight, keepalive, key mapping and protocol profiles and button bars can be selected too. A full backup selects everything, without credentials, except protocol profiles that set nothing and that no session names (such as the empty **Default** profile of each protocol), which are left out together with their default pointers
- Protocol profiles travel in the file, and so does the profile that was the default of each protocol when that profile is in the file. When a conflicting item is imported as a copy with **Rename**, the other imported items point at the copy: the protocol profile of a session, the color, highlight, keepalive and key mapping references of sessions and profiles, the algorithm profile of a session or profile and the jump host of a session or profile. Default profiles become the defaults of this computer only when you tick the option in the import preview. Versions of Transitus from before protocol profiles refuse a file that contains a protocol profile, and also a file with sessions, which are saved in a newer format now
- Broadcast groups, button bar assignments and settings travel in the file too. A group is imported like any other item (a conflict needs a choice). The assignments are merged into the ones here instead of replacing them: the default button bar of this computer stays when it has one, an imported override applies to a session the import writes, and a session the import leaves as it is keeps its own override. When a conflicting item is imported as a copy with **Rename**, the group's sessions and the assignments' sessions and bars point at the copies. Versions of Transitus from before these kinds refuse a file that contains one. Script settings are one more such kind: the file keeps its format version, and a version from before them refuses a file that has them
- A file saved by a version from before protocol profiles imports unchanged. Its sessions are brought to the current format with every value they hold kept as written, so they connect as before whatever the protocol profiles on this computer set. Nothing is reset to "inherit" on import
- A session carries its description and notes. Versions of Transitus from before those fields existed import the session without them
- A session carries its color. Versions of Transitus from before colors existed import the session without it
- SFTP, SCP and FTP sessions are exported like the others. Versions of Transitus from before these session types existed refuse a file that contains one
- Local shell sessions, Local shell protocol profiles and the Local shell default profile are exported like the others. Importing never opens a session. Versions of Transitus from before local shells refuse a file that contains a local shell session or profile
- Files larger than 64 MiB are refused when written or read

### Command line

`transitus-cli export` and `transitus-cli import` write and read the same file without the window, so a backup can run from cron or Task Scheduler. The passphrase is the first line of standard input (`--passphrase-stdin`, required): it is never an argument or an environment variable

```bash
transitus-cli export backup.txexport --passphrase-stdin < passphrase-file
transitus-cli import backup.txexport --passphrase-stdin < passphrase-file
transitus-cli import backup.txexport --passphrase-stdin --apply --make-defaults < passphrase-file
```

- `export` writes everything, or only the categories you name with `--category` (repeatable: `folders-and-sessions`, `color-profiles`, `highlight-profiles`, `keepalive-profiles`, `key-mapping-profiles`, `ssh-config-profiles`, `button-bars`, `protocol-profiles`, `broadcast-groups`, `bar-assignments`, `settings`). An existing file is only replaced with `--force`
- `import` only shows the preview - counts per kind, the conflicts, the settings that would change - until you add `--apply`. `--on-conflict skip` (the default) keeps the item here, `rename` imports the file's item as a copy. `--make-defaults` makes the default protocol profiles of the file the defaults here. `--apply-settings` also applies the settings, script settings and triggers of the file, except the settings an administrator manages. The preview lists what **Check before importing** lists in the window, without the items that stay as they are here and, unless `--apply-settings` is given, without the settings
- Credentials are exported by the command line only with `--with-credentials`, which needs [unattended unlock](vault.md#unattended-unlock) turned on for the account, and never imported by it. A file that holds credentials imports without them, the sessions that used them lose the reference, and the output lists them as not imported: import that file from the window to get them
- `--apply-settings` is refused (exit code `6`) while Transitus is running, because Transitus would overwrite the settings file from its memory; use the window then, or close Transitus. Everything else can run beside a running Transitus
- Exit codes: `0` success (a preview and skipped conflicts too), `2` bad arguments, an unreadable or foreign file, a wrong or empty passphrase or an invalid file, `4` the store stayed busy longer than `--lock-wait`, `6` settings asked for while Transitus runs, `7` a store that cannot be read or written

See [Export and import from the command line](cli-reference.md#export-and-import-from-the-command-line) for every option and a cron example

### From a script

A script with the `export:write` scope writes the same file with `export.write`, see [Write an export](scripting-api.md#write-an-export). It never includes credentials

A script with the `import:write` scope reads the file with `import.apply`, see [Import an export file](scripting-api.md#import-an-export-file). By default it only previews, like `transitus-cli import` without `--apply`. An import it applies asks you to confirm it in a dialog first, which lists the same risks, the first few of them (a headless `transitus-cli run-script` needs `--allow-import` instead), never brings credentials, credential links or credential sources, changes the settings and script settings only when the script asks, and never changes a setting your administrator manages

### Script settings in the file

Per script, the file holds the ask setting, the result window, the parameter defaults and the triggers, nothing else. A trigger that cannot be read is not exported, and an import keeps the ones here. A parameter that only has a secret binding is not carried, and the file has no field for a binding. A default [read from a vault entry](scripting.md#read-a-default-from-a-vault-entry) is carried as the entry's label and the field's name, never its id or a value, and only from an export made while the vault is unlocked; an import reads the entry here with that label, and when no entry or several have it, the parameter is imported without it, uses its next default and is listed in the result. [Defaults for one session or protocol profile](scripting.md#defaults-for-one-session-or-protocol-profile) travel with the session's or profile's id, which an import of that session or profile keeps: an import replaces the defaults of each session or profile the file names and keeps the others here. The section is left out of the file when no script has such choices. A file without it, written by an earlier version, imports as before

### Settings in the file

The file carries these settings, from **Settings**: the theme, the connect bar shortcut, the tooltip delay, the confirm-connect threshold, the update mode and background update checks, the vault idle lock and the lock on screen lock or sleep switch, the session and app log retention and the log file name, the OSC 52 policy, the app-wide proxy (kind, host, port, user name, SOCKS version and the vault credential it refers to) and the three SSH host key choices. The terminal input options, tab text and remote action bar are not settings any more: they are in the [protocol default profiles](profiles.md), which travel with the **Protocol profiles**

These are never in the file: the custom theme (it names a local theme file), the window mode and title bar, the log level, the graphics backend, the Use X11 on Linux switch, the PKCS#11 module path, the script library folder (paths and start-up behavior of this computer), the local automation API switch (a security setting) and any value an administrator sets. A setting an administrator manages is not changed by an import, and the import result lists it as left alone

## Importing

Every import, native or third-party, goes through the same three steps:

1. **Parse** the file into a bundle of folders, sessions and profiles. Nothing is written. Input is treated as untrusted and bounded
2. **Preview** each item against your existing data: `New`, `Identical` (an equal item exists and is skipped without asking) or `Conflict` (a different item with the same id exists)
3. **Apply** with one choice per conflict, or a fallback for all of them: **Skip** keeps the existing item, **Rename** imports a copy with a ` (imported)` style suffix and points the import's own references at it, **Overwrite** replaces the existing item. Credentials cannot be renamed, because button strings refer to their id. A conflict with no choice fails the import before anything is written

Applying is all or nothing: if a write fails, everything written so far is rolled back. A crash in the middle can leave some items written, but never a truncated or corrupt file. Importing credentials needs an unlocked vault. A credential's [name](vault.md) travels with it and is shown in the preview in place of its type; the name does not take part in the comparison, so an incoming credential that differs only in its name is `Identical` and skipped. A credential whose stored content equals the incoming one (same type, secret, key and passphrase or key file path) is `Identical` and skipped, so importing the same file again asks nothing; a credential with the same id and other content, or one that cannot be read, is a `Conflict`. Fields the importer cannot map are reported by name, never with their values

### SecureCRT

Reads the session `.ini` files under `Config/Sessions`, in the same folders as the session manager, and builds SSH2, Telnet, serial and local shell sessions, and SFTP and FTP sessions where SecureFX shares them. A SecureCRT **Local Shell** session becomes a Transitus local shell, which runs this computer's default shell: SecureCRT's shell program, its arguments and its other local shell settings are reported as not imported. An SSH2 session to `localhost` stays an SSH session. It also reads the single XML file of SecureCRT's **Tools > Export Settings**: every session below its `Sessions` key is imported with its folders, and the rest of the export (global options, button bars, host keys) is ignored. Both formats give the same sessions and the same report. Passwords are never decrypted: password and login-script fields are reported as not imported and their values are dropped. An FTP session's user name is always imported. The user name of an SSH or SFTP session is imported only when you tick **Import user names** (a name that is too long or has control characters is reported instead), and is reported as not imported otherwise. Port-forward tables are reported too, because Transitus sessions do not store them. SecureCRT's scrollback size and cursor blink are not imported, because the names of those keys were not confirmed against a real export, so an imported session inherits both from the protocol default profile. A session's multi-line `Description` becomes its notes, and the first non-empty line of it also its description. An FTP session's TLS settings are not read, so it is imported with explicit TLS (FTPS); change it to plain FTP in its properties if the server has no TLS. The `RDP`, `SFTP`, `FTP` and `Local Shell` protocol keys and a few authentication and parity values are assumptions that were not checked against real files. The XML layout was also not checked against an export from a real SecureCRT: numbers are read as plain decimal, and a number written as eight hex digits is refused rather than guessed. A protocol template named `Default_*` (for example `Default_RDP`) that has no `Hostname` is skipped and reported instead of failing the import; any other session without a host still fails it. A file that looks cut off, has a document type declaration or is malformed is refused. Settings equal to the Transitus defaults are imported as inherit, so the protocol default profile decides them; the port (even the standard one), the user name and the credential are always stored on the session

Importing the same source again finds the earlier items: unchanged ones are skipped as identical, and one edited here since is a conflict with **Skip**, **Rename** and **Overwrite**. Items are recognised by their SecureCRT folder and name, so a session or folder renamed or moved in SecureCRT is imported as a new one. The folder and the XML file give the same result; a single session `.ini` file has no folder, so it matches only an earlier import of that single file. Sessions imported by an earlier version of Transitus are not recognised: the next import adds the tree once more, so delete the old **SecureCRT** folder first

### PuTTY

Reads saved sessions from the Windows registry, a `.reg` export, or `~/.putty/sessions` on Linux. SSH, Telnet and serial sessions go into a `PuTTY` folder, with a reference to each private key file (the path only, the key is never opened), HTTP, SOCKS5 and SOCKS4 proxies with their user name, and the keepalive interval, which is linked to the keepalive profile created for the session (SSH and Telnet only). The cursor blink (`BlinkCur`) and scrollback size (`ScrollbackLines`, at most 100,000) of SSH, Telnet and serial sessions are imported; a session that does not store them, or stores the Transitus defaults (blink on, 10,000 lines), inherits them from the protocol default profile, and PuTTY's own default of 2,000 lines is kept as written. The cursor shape (`CurType`) is reported as not imported. A SOCKS4 proxy becomes SOCKS4a only when PuTTY's "do DNS lookup at proxy end" is set to Yes; Auto and No give SOCKS4. Local, remote and dynamic port forwards that listen on loopback only are imported. A forward that listens beyond loopback (a bind address other than loopback, or PuTTY's "local ports accept connections from other hosts" and "remote ports do the same" options with no bind address) or names its destination port by service name is left out and `PortForwardings` is reported. The `UserName` of an SSH session is imported only when you tick **Import user names** (a name that is too long or has control characters is reported instead), and is reported as not imported otherwise. Proxy passwords are reported as not imported. Sessions that Transitus cannot express without connecting around a proxy (raw and rlogin, Telnet, command and SSH proxies) are left out and reported. Host keys PuTTY trusted are listed in the preview. They are added to the host keys Transitus trusts only when you tick **Trust these host keys**; otherwise Transitus asks about each host the first time you connect. Settings equal to the Transitus defaults are imported as inherit, so the protocol default profile decides them; the port (even the standard one), user name, credential, proxy and forwards are always stored on the session

### Remmina

Reads `*.remmina` profiles (normally in `~/.local/share/remmina/`). RDP, VNC, SSH and SFTP profiles become sessions (an SFTP profile with the same settings as an SSH one), and a profile's group becomes nested folders under one root folder. An RDP profile with a `gateway_server` imports with that RD Gateway: the session connects through it, and separate gateway credentials become a vault entry when you tick **Import saved passwords** and **Import user names** and the password decrypts, otherwise the gateway asks for them at connect and the keys are reported (`gateway_username`, `gateway_domain`, `gateway_password`). `gateway_usage=1` imports as "only when direct fails", `gwtransp=rpc` as the RPC over HTTP transport and `gwtransp=auto` as HTTP (Transitus never switches transports on its own). Gateway settings Transitus cannot express (another `gwtransp`, such as `arm`, and `gatewayaccesstoken`) are reported. Profiles that go through an SSH tunnel or a VNC repeater, or whose gateway cannot be read, are left out and reported, since importing them would connect around that hop. Passwords are imported only when you tick **Import saved passwords** and choose Remmina's `remmina.pref` (normally `~/.config/remmina/remmina.pref`, filled in when it exists): it holds the secret that decrypts them in memory straight into the vault, which must be unlocked. Without it they are reported as not imported. A password kept in the system keyring cannot be read and is reported as not imported. Values are read the way Remmina writes them, so an escaped space (`\s`) or line break (`\n`) in a name or key path comes through as the character, and a profile's `notes_text` becomes the session notes. An RDP profile with `disableclipboard=1` imports with the clipboard off; otherwise it shares the clipboard both ways like a new RDP session. SSH profiles map Remmina's authentication types password, identity file, agent, automatic public key and keyboard-interactive; Kerberos (GSSAPI) has no equivalent, so it is imported as password authentication and reported. An SSH or SFTP profile's `username` is imported only when you tick **Import user names** (a name that is too long or has control characters is reported instead), and is reported as not imported otherwise; the user name of an RDP profile is always reported. Importing the same directory again finds its earlier items as identical instead of duplicating them. Settings equal to the Transitus defaults are imported as inherit, so the protocol default profile decides them; the port (even the standard one), user name and credential are always stored on the session

### OpenSSH config

Reads an OpenSSH client configuration, normally `~/.ssh/config`. Every host name a `Host` line spells out becomes an SSH session named after it, in an `SSH config` folder. Patterns (`Host *`, `*.example.com`, `!name`) never become sessions; they apply to the hosts they match the way `ssh` applies them: every matching block counts, in file order, and the first value found for a setting wins, so a `Host *` block at the end only fills in what a host leaves unset. Host names ignore case. Importing the same file again finds its earlier items as identical instead of duplicating them

| In the file | In Transitus |
| --- | --- |
| `HostName`, `Port` | Host and port. `HostName` may use `%h` (the alias) and `%%`; the host name defaults to the alias |
| `IdentityFile` | A key file reference holding the path only; the key is never opened. `~/`, `%d` (home folder) and `%h` are expanded, and the path must be absolute afterwards. Only the first file is used; extra ones are reported. Without one, the session uses password authentication |
| `ProxyJump` | The session's jump host. Each host in the list must itself be an imported host. A list such as `a,b` needs `b` to be configured to jump through `a` alone, because a session has one proxy and each jump host keeps its own |
| `LocalForward`, `RemoteForward`, `DynamicForward` | Port forwards that listen on loopback only. A bind address that is missing or `localhost` means loopback. A forward that listens on other interfaces, uses a Unix socket or cannot be read is reported and not imported; turning that on is a choice you make in the session editor |
| `ForwardAgent yes` | Agent forwarding |
| `ForwardX11 yes`, `ForwardX11Trusted yes` | X11 forwarding, untrusted unless trusted is also set |
| `Ciphers`, `MACs`, `KexAlgorithms`, `HostKeyAlgorithms`, `Compression yes` | The session's own algorithm lists. `+`, `-` and `^` edit the Modern profile's lists. Names Transitus does not offer, and legacy ones (`ssh-rsa`, CBC ciphers, SHA-1), are left out and the keyword is reported, so an import never turns legacy algorithms on. Lists the file does not set come from the Modern profile |
| `GSSAPIDelegateCredentials yes` | Kerberos credential delegation |

`User` becomes the session's user name only when you tick **Import user names**: the first value found wins like any other setting, and a value with a `%` token or one that is too long or has control characters is reported and not imported. Everything else, and `User` when it is not imported, is reported by keyword, never with its value: `CertificateFile`, `IdentitiesOnly`, `ServerAliveInterval`, `GSSAPIAuthentication` and the rest. `LocalCommand` is never run or imported

Settings equal to the Transitus defaults are imported as inherit, so the protocol default profile decides them; the port (even the standard one), user name, key file, jump host and forwards are always stored on the session. A host without a key file keeps password authentication on the session, since public key is the default

A host is left out, and reported, when importing it would connect around something the file asks for:

- `ProxyCommand` other than `none`. It is a program to run on your computer, and an import never runs or reads one
- a `ProxyJump` through a host that is not itself in the file, through a loop, or in a chain a session cannot express
- a `HostName` that uses a token other than `%h` and `%%`, or a `Port` that is not 1 to 65535

`Match` blocks are not evaluated: the block and the settings under it are skipped and reported once. `Include` is followed only when you import a file (not when text is pasted), at most 8 levels deep and 64 files in all, and only to files inside the folder that holds the main file; relative paths start in that folder, as `ssh` starts in `~/.ssh`. A file already being read is not read again, and environment variables and tokens in an `Include` are not expanded. An `Include` that cannot be followed is reported

The file is refused when it is not text, has a line that does not start with a keyword or a quote that never closes, is larger than 1 MiB, has a line over 16 KiB, more than 50,000 settings or 5,000 hosts, or needs an unreasonable amount of pattern matching

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| **Import** stays unavailable in the preview | A conflict has no choice yet, or credentials wait for the vault | Choose for every conflict (or **Apply to all**), then **Unlock** or **Import without credentials** (the sessions that used them then have no credential) |
| Preview says the source could not be read: decryption failed | The passphrase is wrong, or the export file was changed | Type the passphrase the file was saved with |
| Preview says the import cannot go ahead because a script hook is not registered | A button bar in the source runs a script your library does not have | Put the script in the [script library](scripting.md) and press **Preview** again |
| The PuTTY folder or Remmina folder is empty | The program keeps its data elsewhere on this computer | **Browse...** to the folder it uses |
| The **Credentials** box cannot be ticked | The vault is locked, or there is no vault | Press **Unlock** next to it, or [create a vault](vault.md) |
| Export says the vault is locked | The vault locked (idle time, screen lock or sleep) after the window opened | Unlock it, or untick **Credentials**, and export again |
| No save dialog appears on Linux | The desktop has no XDG desktop portal for file choosers, and `zenity` is not installed either | Install your desktop's portal package (for example `xdg-desktop-portal-gtk` or `xdg-desktop-portal-kde`) or `zenity`. The Debian package recommends one of them, so `apt install` normally pulls it in |
| Imported sessions ask for a user name | **Import user names** was not ticked, or the source holds no name (or a refused one, which the preview reports) | Import again with **Import user names** ticked, or enter it when you connect |

## Next steps

- [Credential vault](vault.md) for the credentials an export can carry
- [Settings](settings.md#where-files-live) for the folders to back up
- [Command line reference](cli-reference.md) for exports from a script or scheduler
