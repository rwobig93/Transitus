# Script capabilities and tab binding

Audience: users

A script can touch only what its manifest asks for, and acts on one tab only. This page covers the manifest, the grants you are asked to allow, the tab a run is bound to, the lock a running script puts on its tab and the grants file for scripts without a manifest

## Capabilities: what a script may touch

A script gets nothing but `transitus.api.version` unless its manifest asks for more. The manifest is a comment block at the top of the script, right after a `transitus:capabilities` line, written in TOML:

```lua
-- transitus:capabilities
-- api = ["sessions:read", "tabs:write"]
-- filesystem = ["reports"]
-- exec = ["/usr/bin/ping"]
-- network = ["intranet.example:8080"]
-- vault = ["6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10"]
```

| Key | Grants | Through |
| --- | --- | --- |
| `api` | The listed API scopes: `sessions:read`, `sessions:write`, `profiles:write`, `tabs:read`, `tabs:write`, `tabs:exec`, `vault:list`, `credentials:write`, `credentials:assign`, `secrets:read`, `secrets:write`, `export:write`, `import:write`, `tabs:forward`, `ui:prompt`, `tabs:any`, `tabs:local` | The [API](scripting-api.md#the-api) groups |
| `secrets` | Name the listed [script secrets](scripting-secrets.md#script-secrets), exactly; each secret must also allow the script, and reading or writing needs `secrets:read` or `secrets:write` | `transitus.secrets.get`, `set` |
| `filesystem` | Read and write below the listed folders or files. Relative entries start at the script's folder. Script files in the script's folder, the script library and the built-in scripts cannot be written | `transitus.fs.read`, `write`, `list`, and the file of `export.write` and `import.apply` |
| `exec` | Run exactly the listed programs | `transitus.process.exec` |
| `network` | Open TCP connections to the listed `host:port` endpoints. `timeout_ms` covers the name lookup, the connect, the send and the reply together | `transitus.net.tcp_exchange` |
| `vault` | Read the secret of the listed vault entries, use them in the sessions, profiles, buttons, tags and port forwards the script sets up (see [Scripts that assign credentials](#scripts-that-assign-credentials)), see their user names in `transitus.vault.list`, and have a button type them: `button_bars.invoke` refuses a button whose text has a `{vault:...}` or `{vault-user:...}` token for an entry not listed here with `permission_denied`, before anything is sent | `transitus.vault.resolve`, `transitus.button_bars.invoke` |

Everything is denied unless listed, and asking for anything else is an error rather than a prompt. An unknown key in the manifest is an error, so a typo cannot widen what a script may do. Paths are resolved before the check, so `..` and symbolic links cannot reach outside the granted folders. Reads, command output and network replies are capped at 4 MiB. A program started with `transitus.process.exec` is ended together with every process it started when the run is cancelled or out of time, and anything it leaves running after it exits is ended too, so a command cannot start a background job that outlives the call (a process that deliberately leaves its process group or job, such as one started with `setsid`, is not caught). A vault secret reaches the script as an opaque value that prints as `<secret>` and never reaches the log, the run's result or what the run reads back from a tab (a typed and echoed secret reads back as `<secret>`). Resolving one needs an unlocked vault (see [Vault](vault.md))

The API scopes are reach, so grant them as carefully as `network` or `filesystem`. `tabs:write` types into the run's tab, which can be an SSH session you are logged in to, and connects saved sessions; with `sessions:write` as well, a script can save a session to any host and connect it. `tabs:exec` is the strongest tab scope: it runs commands on the run's terminal tab and reads what they print, and in exec mode nothing shows in the tab. `tabs:any` widens every tab scope from the run's own tab to every open tab (see [Tab binding](#tab-binding)), so `tabs:write` with `tabs:any` types into every open tab. A local shell runs commands on this computer as you, outside the sandbox, so saving, opening, typing into or running commands in a local shell session also needs `tabs:local`; reading one needs only `tabs:read`. An SSH session to `localhost` is an ordinary SSH session and needs no `tabs:local`. A script that shares a folder in an RDP session or RDP profile it saves needs that folder in its `filesystem` grant, as an absolute path. A share the server may write is also refused when it lies in or contains the script's folder, the script library or the built-in scripts, so set `read_only` or use a folder outside them. The file `export.write` writes or `import.apply` reads must lie in the grant too. `import:write` lets a script read your export files and, once you confirm each import in a dialog, change your sessions, profiles and, when it asks, settings and script triggers ([Import an export file](scripting-api.md#import-an-export-file)). What each scope allows and what the sandbox does not contain is in [API scopes and the sandbox](script-examples.md#api-scopes-and-the-sandbox)

Python scripts cannot be held to `filesystem`, `exec`, `network` or `vault` grants, so their manifest lists only API scopes and script secret names, for example `# api = ["sessions:read"]`. See [Script examples and the Python client](script-examples.md#the-python-client). A Python script runs with the full rights of your user, so its operating system limits guard against accidents, not against a script out to do harm; on Linux a program it starts that calls `setsid` also escapes the kill at the end of the run (its CPU limit still ends it eventually)

## Grants that need your consent

A manifest is part of the script, so it says what the script asks for, not what you allowed. It keeps an honest script to least privilege, so a mistake does little harm. For the grants that reach beyond the script's folder and tab, Transitus asks you:

- `exec`, `network` and `vault`, whatever they list
- `filesystem` entries that name the script's whole folder (such as `"."`) or anything outside it. Naming a subfolder such as `reports` needs no consent
- the API scopes `tabs:exec`, `tabs:any`, `tabs:local`, `tabs:forward`, `credentials:assign`, `secrets:read`, `secrets:write` and `import:write`

The first time you run such a script from the Scripts panel or a button bar, a dialog lists what it asks for. **Allow** runs it and remembers your answer for exactly that manifest; **Don't allow** stops the run before the script starts. Any change to the manifest, even one more entry, asks again. In the Scripts panel a script that has not been allowed yet is marked **Asks on first run** and one you allowed is marked **Allowed**; a script with no such grants has no marker, and neither has a Python script, because a Python run never asks. The marker and the script's **Properties** window offer **Review and allow**, which lists the same grants and records your answer without running the script. Once a script is allowed, its **Properties** window shows **Revoke**, which takes the consent back at once without asking and returns the script to **Asks on first run**; Settings lists every allowed script with the same button under **Automation**, see [Revoke an allowed script](settings.md#revoke-an-allowed-script). A grant from `script-grants.toml` is asked for the same way

A run nobody attends, such as one started by a [trigger](script-triggers.md), never asks: without your consent to the manifest it has now it fails before the script starts, and the failure is listed with the other failed automatic runs. Run the script once by hand or use **Review and allow** to allow it, or for a script that only `transitus-cli` runs, approve it with `transitus-cli script approve`, see [Approve a script for unattended runs](cli-reference.md#approve-a-script-for-unattended-runs). Answers are kept per script in `script-consent.toml` in the config folder (see [Where files live](settings.md#where-files-live)); deleting the file makes every such script ask again, and `transitus-cli script revoke` takes back the consent of one script, see [Approve a script for unattended runs](cli-reference.md#approve-a-script-for-unattended-runs). A script whose file cannot be found cannot be given consent, so it cannot use these grants

Your answer covers the manifest, not the code below it, so a Lua or JavaScript script cannot write script files (`.lua`, `.luau`, `.js`, `.mjs`, `.py`, `.pyw`, `.pyc`, `.pyd`, `.so`) in its own folder and the folders below it, in the script library or among the built-in scripts, whether with `transitus.fs.write` or `export.write`. It fails with `permission_denied`. On Windows a path naming a file stream, such as `tool.py::$DATA`, is refused everywhere. A script that generates scripts can write them to a folder outside these, listed in `filesystem` with your consent. Other files in these folders stay writable, so a program or helper file that another allowed script runs with `exec` (a `.ps1`, `.bat` or binary), or a data file another script reads, can still be replaced

Python scripts are not asked: they run with your full rights anyway. `transitus-cli run-script` asks the same way: against the running Transitus the window asks, headless from a terminal the terminal asks, and a run nobody attends fails until you approve the script

### Limit which scripts read a vault entry

A `vault` grant names entries by id, and with your consent a script reads them. To keep an entry for a few scripts only, open it in the vault manager, go to its **Scripts** page and add those scripts. From then on `transitus.vault.resolve` refuses the entry to every other script with `permission_denied`, whatever its manifest says, also in a headless run, and so does `button_bars.invoke` for a button that types the entry. An entry with no scripts listed can be read by every script whose manifest names it. The list is stored encrypted with the entry, stays when you change the entry's secret or details and travels with the entry in an export that includes credentials. A script is named as the vault manager shows it, so a script outside the script library and the built-in scripts is named by its full path and matches only on a computer where the file has that path. It also covers a script that makes the entry the login of a session, profile or port forward, tags it or writes it into a button, see below. It does not affect sessions or buttons you press

### Scripts that assign credentials

A session sends its login to the host it names, so a script that could attach any saved credential to a session could send that credential to a server of its choice. `sessions:write` and `profiles:write` alone therefore do not allow it. `sessions.create`, `sessions.update`, `profiles.create`, `profiles.update`, `profiles.delete` and `profiles.set_default` fail with `permission_denied`, and change nothing, when the change would make a session or profile use a vault entry it did not use before, or send one to another host, port, protocol or RD Gateway. Over a connection that does not check the server, another proxy or jump host counts too, because it can read the login; an SSH session can be put behind a jump host without a grant. That includes a session pointed at a profile with a login, by name or by tag, a tag that picks a vault entry, a profile with a login made the default, and an RD Gateway added to a profile

The same rule covers the other ways to put an entry to use:

- a button text with `{vault:...}` or `{vault-user:...}` in `profiles.create` or `profiles.update`, unless the bar already has a button with that text. Moving, renaming or removing such a button needs nothing
- `vault.set_tags`, for the entry when it gets a new tag, and `vault.set_tags` and `vault.clear_tags` for any other entry a session would sign in with after the change
- `tabs.add_forward`, for the login of a SOCKS forward

A script needs one of these, and with both the scripts the entry allows must include it, see [Limit which scripts read a vault entry](#limit-which-scripts-read-a-vault-entry):

- the entry listed under `vault` in its manifest. This also allows a connection that does not check the server, such as plain FTP or most VNC security types
- the scope `credentials:assign`, for a script that picks credentials by label. It covers every entry, but only for connections that check the server before the login is sent

An RD Gateway or proxy written to a profile that has no login yet needs the scope, because a login you add later would go there

A login that a session only inherits from the default profile of its protocol needs neither and is never checked. That default is your own choice for every server of the protocol, and a script that creates plain sessions under it works without a change. Edits that keep the login, host, port and protocol, such as a new name or note, need nothing either and work while the vault is locked. The one exception is a change that makes the connection less protected, such as turning TLS off for an FTP session: it counts as a new use

A default FTP or VNC profile that holds a login and also allows sending it unencrypted gives that login to every script that may save sessions: the script can save a session to a server it picks, and connecting it sends the login there unencrypted, without a grant. Turn **Allow sending this credential over an unencrypted connection** on in the sessions that need it, not in a default profile with a login

| Who runs the change | What is checked |
| --- | --- |
| A Lua or JavaScript script, by hand, from a button or by a trigger | `vault` list or scope, both with [your consent](#grants-that-need-your-consent), and the scripts the entry allows |
| A Python script | The scope, and the scripts the entry allows. It guards against mistakes only: Python runs with your full rights |
| `transitus-cli run-script` against the running Transitus | As above. The run has no script identity unless **Script secrets for forwarded runs** is on, so an entry that lists scripts is refused: run the script from the Scripts panel or with `--headless` |
| `transitus-cli run-script --headless` | As above. It needs [unattended unlock](vault.md#unattended-unlock) to read which scripts the entry allows, and to learn which login the tags of a session pick. With a vault and no unattended unlock, a script without `credentials:assign` cannot save a new or moved tagged session that sets no credential; without a vault it can |
| A program with a scoped token of the local API | The scope |
| The other `transitus-cli` commands and a program with the owner token | Nothing: they have your full rights |

The scripts an entry allows can only be read from the unlocked vault. A run you attend asks you to unlock it, any other fails with `unavailable`. The same happens for a tagged session without a login of its own while Transitus has not unlocked the vault since it started, because the tags may pick an entry. A script with `credentials:assign` continues in that case, and any script can continue by giving the session `credential = "none"`. Without a vault there are no tags to ask for, so a tagged session is saved like any other. A vault that is there but cannot be opened counts as locked

A profile or defaults file written by a newer version of Transitus is not read, so nobody can say which login it gives. When such a file decides the login of a session, a change of the session's host, port, protocol, profile, tags or proxy fails with `storage`, whatever the script is granted, and so does a change of a profile or default of that protocol. Names, notes and folders can still be changed

A session in which you turned on **Allow sending this credential over an unencrypted connection** stays where it is: no script can change its host, port, protocol or proxy, whatever it is granted. Change it in the session editor. This covers the setting of the session itself, not one it takes from a profile

`import.apply` is not checked this way. It never brings a login into the vault, and it clears references to the logins in the file, but a session or profile in the file can refer to a login you already have, also with another host. The dialog says how many items use a login already in your vault. Once you confirm the import they use it, so confirm only files you trust

To update a script that fails with this message, add the scope to the `api` line it already has, or list the entry:

```lua
-- transitus:capabilities
-- api = ["sessions:write", "credentials:assign"]
```

```lua
-- transitus:capabilities
-- api = ["sessions:write"]
-- vault = ["6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10"]
```

JavaScript uses the same lines after `//`. A Python script cannot list entries, so it takes the scope:

```python
# transitus:capabilities
# api = ["sessions:write", "credentials:assign"]
```

A script that changes many sessions should catch `permission_denied` and `unavailable` for each one, count them and go on

## Tab binding

A run acts on one tab only: the tab it was started from. Transitus enforces this for every language: a Python run's binding is kept with its token inside Transitus, and no API call widens it. A Python script is still not sandboxed, so like any program you run it is trusted not to go around the API: it can run `transitus-cli`, which reaches every tab

| How the run starts | The tab it is bound to |
| --- | --- |
| **Run (Defaults)** or **Run (Prompt All)** in the Scripts panel | The active tab of the window you used last |
| A [button bar](button-bars.md) button that runs a script | The tab the button was pressed in, also when it is not the active one. The bar acts on the active tab of the window you used last, whatever it shows, and greys out the button of a script that acts on its own tab (`tabs:read`, `tabs:write` or `tabs:exec` without `tabs:any`) when that tab is an RDP desktop, a file manager, not connected, or a local shell and the script lacks `tabs:local` |
| `transitus-cli run-script --tab TAB` | The tab `TAB` names, see [Bind a run to a tab](cli-reference.md#bind-a-run-to-a-tab) |
| `transitus-cli run-script` without `--tab`, or with no tab open | No tab |

- A call on another tab fails with `tab_out_of_scope`, and a run bound to no tab fails every tab call with `tab_not_bound`. The calls that act on a tab are `tabs.disconnect`, `tabs.forwards`, `tabs.add_forward`, `tabs.remove_forward`, `send_text`, `send_keys`, `read_screen`, `read_scrollback`, `read_text`, `wait_for`, `run_command`, `button_bars.invoke`, `broadcast.send` and a `ui` question that names a `tab`
- `broadcast.send` must name the run's tab with `target = { kind = "tabs", tabs = { TAB } }`; the other targets (`current_tab`, `all_tabs_in_window`, `all_tiles_in_view`, `group`) can reach other tabs and are refused
- `tabs.list`, the `sessions`, `folders` and `profiles` groups, `vault.list`, `vault.find`, `vault.set_tags`, `vault.clear_tags`, `secrets.get` and `secrets.set` work on any tab, and a `ui` question without a `tab` opens in the window of the run's tab
- A tab the script opens itself with `sessions.connect` is another tab: acting on it needs `tabs:any`
- A local shell tab also needs `tabs:local` for `send_text`, `send_keys`, `run_command` (shell mode only: exec mode needs an SSH tab) and `button_bars.invoke`, and a `broadcast.send` whose target includes a local shell tab fails with `tab_out_of_scope` without sending anything. `tabs.list` marks such a tab with `local_shell: true`
- Once the run's tab is closed, or when it is a restored tab that has not connected yet (connect it, then start the script again), its next tab call fails with `tab_gone`
- A script learns its tab with `transitus.run.info()`, which needs no scope and returns `tab` (the tab id, or null), `any_tab` (true with `tabs:any`), `attended` (whether you can answer a dialog) and `label` (the script's name). Pass `tab` on to the tab calls: nothing fills it in for you. A script that works from the Scripts panel, a button or `transitus-cli run-script --tab` needs no tab argument of its own

To let a script act on every tab, add `tabs:any` to its manifest. The script's **Properties** window shows it as `tabs:any (can act on any tab)`:

```lua
-- transitus:capabilities
-- api = ["tabs:read", "tabs:write", "tabs:any"]
```

### While a script runs

A run that Transitus starts from the Scripts panel or a button holds the tab it is bound to until it ends, so nobody types into the tab while the script does. Only terminal and VNC tabs are held (SSH, Telnet, serial, local shell and VNC); RDP and file tabs are not, and a run bound to no tab holds nothing. A run started by `transitus-cli` never holds a tab

A held tab shows a card over its terminal: `Running <script>`, a ring with the percentage and the message from [`run.set_progress`](scripting-api.md#show-progress-and-a-result) (`In progress` while the script reports none), the time elapsed and **Cancel script**. The card also covers the tab in a detached window and in a tile. **Cancel script** only asks the run to stop: the button reads `Cancelling...` and the tab stays locked until the run has ended

- Blocked in a held tab: typing, paste (Ctrl+Shift+V and the menu), the mouse reaching a program in the terminal, focus reports, **Send to sessions**, a button of a [button bar](button-bars.md) that sends text or runs a script (a second script cannot start there; the notice names the running one), **Disconnect**, **Reconnect** and **Send keys** in the tab menu, **Disconnect** and **Reconnect** in the status bar, and Enter to reconnect. The send panel and the bars say that a script is running in the tab
- Still usable: the wheel to scroll back, every dialog (host key and password prompts, questions of the script), the other tabs and the rest of the window. The card takes every click over the tab, so you cannot select text with the mouse in a held terminal; copy it after the run, or read it from the run's output
- Closing the tab asks first: the tab's close button, middle click, Ctrl+Shift+W, **Close other tabs** and the two tab menu entries that close the tabs to one side, closing a tile and closing all tabs show `Cancel the running script?` and name the script. **Cancel script and close** cancels the run and closes the tab or tabs; **Cancel** leaves everything open. Several held tabs are asked about in one question. Closing the window of a detached tab with the window's own close button cancels the script and closes its tabs without this question. A remote end that closes the session releases the tab as before
- Detaching a held tab to its own window keeps the lock and the card; a VNC tab's monitor window shows a banner instead
- A tab is held by one run: starting another script on it from the Scripts panel or a button is refused with a notice that names the running script. The tab is free again when the run ends, however it ends
- Another program that writes to the held tab through the API (`send_text`, `send_keys`, `run_command`, `button_bars.invoke`, `disconnect`) fails with `tab_busy`; reads such as `read_screen` and `read_text` still work. The run that holds the tab is not affected. `broadcast.send` and the send panel leave a held tab out and say how many tabs they skipped, for example `1 tab skipped: a script is running in it`
- A run bound to a tab with `tabs:any` still holds only that one tab, not the tabs it opens or acts on
## Sessions scripts may not read

Uncheck **Scripts may read this tab** in a session's properties (see [Sessions](sessions.md)) to keep the text of its tabs from every script, from `transitus-cli` and from the local API, whatever scopes they hold. The API shows the choice as `scripts_read_blocked: true`:

- `tabs.read_screen`, `read_scrollback`, `read_text`, `wait_for` and `run_command` on its tabs fail with `permission_denied` ("this session does not let scripts read its tab"), and `run_command` types nothing
- Sending input (`send_text`, `send_keys`, `broadcast.send`, `button_bars.invoke`) still works, and so do your own panels, the send panel and copying from the tab
- Each call reads the saved session, so blocking or allowing applies to tabs that are already open. A quick-connect tab has no saved session and is always readable. A `wait_for` that was already waiting when the block was set keeps waiting until it matches or times out
- `sessions.get` shows `scripts_read_blocked: true` while it is set. `sessions.create` and `sessions.update` take it, and an update without it keeps what is stored. Setting it to `false` needs an attended run (one you can answer a dialog in), so a scheduled or other unattended script cannot lift a block you set

## Grant capabilities to a script without a manifest

To give capabilities to a library script you do not want to edit, list it in `script-grants.toml` in the config folder (see [Where files live](settings.md#where-files-live)). Each `[[grant]]` names the script by its path below the [script folder](settings.md), with `/` between folders, pins the SHA-256 of the script file and lists capabilities with the manifest's keys:

```toml
[[grant]]
script = "network/backup.lua"
sha256 = "9f2c0e5b1d7a4c3e8b6f0a2d4c6e8f0a1b3d5f7092a4c6e8f0b2d4f6a8c0e2f4"
api = ["sessions:read"]
filesystem = ["reports"]
```

The keys mean what they mean in a manifest, and relative `filesystem` entries start at the script's folder. The **Properties** window of a script without a manifest shows its SHA-256 with a **Copy SHA-256** button, which is the value to copy. You can also compute it yourself; it must be written in lowercase:

```bash
sha256sum network/backup.lua
```

```powershell
(Get-FileHash network\backup.lua -Algorithm SHA256).Hash.ToLower()
```

The rules are strict because the file widens what a script may do:

- Any edit to the script, even one character, voids its grant: the script then runs with no capabilities, the panel shows `Grant void: the script changed since it was granted` and the run's log says so. Copy the new SHA-256 after you have checked the change
- A manifest in the script always wins. The file is only consulted for a script that has no `transitus:capabilities` block
- The grant applies only to that file inside the script folder. A copy elsewhere, or a symbolic link in the script folder that points outside it, gets nothing
- One mistake anywhere in the file makes the whole file grant nothing: an unknown key, a hash that is not 64 lowercase hex digits, a path that starts with `/`, contains `\` or `:` or has a `.` or `..` folder, the same script listed twice, more than 256 grants or a file over 256 KiB. The Scripts panel shows a notice with the problem
- For a Python script only `api` and `secrets` apply. A grant for a `.py` script that lists `filesystem`, `exec`, `network` or `vault` is refused like such a manifest: the run fails with an error
- The file is read when a run starts, so a change applies to the next run without a restart. Runs from the Scripts panel, button bars and `transitus-cli run-script` (for a script inside the script folder) all use it

An administrator policy that turns the [local automation API](scripting.md#the-local-automation-api) off still stops Python runs, granted or not. The grants file cannot turn on anything a manifest could not

## Next steps

- [Script API reference](scripting-api.md): the calls each scope opens
- [Secrets in scripts](scripting-secrets.md): the `secrets` manifest key
- [Script examples and the Python client](script-examples.md#api-scopes-and-the-sandbox): what the sandbox does not contain
