# Scripting

Audience: end users who automate Transitus with Lua, JavaScript or Python scripts

Scripts create and organise sessions, open connections, type into terminals and wait for output. You run them from the **Scripts** panel, from a [button bar](button-bars.md) button, or from the [command line and a scheduler](cli-and-scheduler.md). Worked examples are in [Script examples and the Python client](../scripting-examples.md)

## Quickstart: run your first script

1. Open the **Scripts** panel by clicking the **Scripts** tab at the bottom of the window (the tab is part of the Extensibility drawer: the panel floats over the sessions, and Esc closes it; with **Extensibility opens on** set to **Hover** in [Settings](settings.md), pointing at the tab opens it too). It shows the scripts folder, which is `scripts` in the data folder
2. Save this as `hello.lua` in that folder

   ```lua
   -- transitus:capabilities
   -- api = ["sessions:read"]
   print("sessions: " .. #transitus.sessions.list())
   ```

   The first two lines are its [manifest](#capabilities-what-a-script-may-touch): they let it read the saved sessions

3. Choose **Refresh** in the panel header. `hello.lua` appears in the list
4. Choose **Run (Defaults)** under its name. A row such as `#1  14:02:11  hello.lua` appears in **Script Run History** with a pill that reads **Running**, then **Finished**. Choose the row to open the run's window, where the output `sessions: 12` is shown
5. **Cancel** on a running row stops the script. The history keeps the last 20 runs of the session. **Dismiss** only closes the notice the panel can show above the list

While the **Scripts** tab is active, the bar beside the tabs has a **Search scripts** box that finds your scripts and the [built-in ones](builtin-scripts.md). Choose a script from the list it shows and **Run (Defaults)**, **Run (Prompt All)** and **Properties** appear beside the box. The text also filters the list in the panel, and clicking a script in the panel list selects it too (its row is marked), so its buttons appear in the bar. Editing the text clears the selection

The panel has three buttons per script. **Run (Defaults)** starts the script, asking first only when it needs values (see [Script parameters](#script-parameters)). **Run (Prompt All)** always asks first; it is disabled for a script that declares no parameters. **Properties** opens a window with the script's name, location, path and language, the permissions its manifest asks for and the parameters it declares, and lets you choose how the script behaves for you (see [Change how a script behaves](#change-how-a-script-behaves)); for a script without a manifest it also shows the SHA-256 to copy into the [grants file](#grant-capabilities-to-a-script-without-a-manifest). A built-in script has a **Copy to my library** button too. The result window of a run opens from its row in **Script Run History**. Its **Summary** shows the verdict, the summary and the rows the script reported with [`run.set_result`](#show-progress-and-a-result), then when the run started and ended, how long it took, its progress while it runs and why it failed if it did. Below are one collapsible section per section the script reported and the **Output** (with **Copy output**); a header opens with a click or Enter, and a section has its own **Copy** button. The **Output** is open only when the script reported no summary, and **Copy summary** copies the Summary (never the sections or the output)

Switch on **Close on action** in the panel header to close the drawer once a script was started from the panel or the bar, see [Button bars](button-bars.md)

An empty library shows `No scripts yet: put .lua, .js, .mjs or .py files in the scripts folder and press Refresh`. Sub-folders are listed too, up to eight levels, and a script is named by its path below the folder, for example `network/backup.lua`. Symbolic links are not followed. A `.mjs` script can import other `.mjs` files from the folder by relative path, for example `import { host } from "./lib/hosts.mjs"`; nothing outside the folder can be imported

The library is the `scripts` folder inside the data folder unless you choose another one in **Settings > Automation > Script folder**: type an absolute path or choose **Browse...**, then **Apply**. A relative path is not used; the default folder stays in effect and the settings problems list names the value. Empty or `Default` restores the default. The change applies after Transitus restarts, and the Scripts panel, the script buttons of [button bars](button-bars.md), the credential delete check and the import check all use the folder in effect. Transitus does not move scripts for you; copy the existing ones to the new folder yourself. On Linux a warning appears in the settings problems list when other users can write to the folder (group or other write permission), because scripts there run with your permissions; the folder is still used. Windows folder permissions are not checked

Transitus also ships ready-made sysadmin scripts for SSH tabs (disks, domain join, cleanup, updates, audits): see [Built-in scripts](builtin-scripts.md)

## Languages

| Extension | Engine | Notes |
| --- | --- | --- |
| `.lua`, `.luau` | Luau, in its sandbox mode | No `io`, `package`, `debug`, `require` or `loadstring`. `os` has only clock and date functions. `print` writes to the run's log |
| `.js` | QuickJS | Every API call returns a Promise, so use `async` functions and `await`. `console.log` writes to the run's log. Calls under `Promise.all` run at the same time, up to 4 at once, also when `transitus-cli` forwards the run to a running Transitus. The order in which calls you do not await one by one finish is not defined, so await writes that depend on each other one after the other |
| `.mjs` | QuickJS, as an ES module | Like `.js`, with top-level `await` and `import` of other `.mjs` files by relative path (`./` or `../`). Imports stay inside the scripts folder, or the script's own folder when it runs from outside the library; URLs, package names, absolute paths and other file types are refused. A script's capability manifest, in its first comment lines, covers the modules it imports |
| `.py` | Python, in a separate process | Needs Python 3.11 or newer: the interpreter bundled in the package, or one on your system. It reaches Transitus only through the local automation API. Not sandboxed. The [built-in scripts](builtin-scripts.md) are Python scripts |

Lua and JavaScript run inside Transitus under limits the same for both: 64 MiB of memory, one billion interpreter steps, and one hour of wall-clock time including waits. A script that passes a limit is stopped with an error. Python runs in its own process with an operating system limit on it instead

Python scripts need the local automation API. If it is off, the Scripts panel says `Python scripts reach Transitus only through the local automation API, which is not running: turn it on under Settings - Automation`

## The API

The global `transitus` object has these groups. Every call takes a table (Lua) or an object (JavaScript) of named parameters:

| Group | Calls |
| --- | --- |
| `transitus.api` | `version`: `{ major, minor }`, currently 1.5. A new minor number only adds calls, parameters or events, or fields to a result that used to be null; a removal or change bumps the major number |
| `transitus.run` | `info`: the run's own binding, see [Tab binding](#tab-binding); `set_progress` and `set_result`: how far the run is and what it found, see [Show progress and a result](#show-progress-and-a-result) |
| `transitus.sessions` | `list`, `get` (what the session stores), `get_effective` (what a connect resolves, with where each value comes from, see [Profiles](#profiles)), `create`, `update`, `move`, `delete`, `connect` |
| `transitus.folders` | `list`, `create`, `rename`, `move`, `delete` (empty folders only) |
| `transitus.profiles` | `list`, `get`, `get_default`, `create`, `update`, `delete`, `set_default`, each for one `kind`: `color`, `highlight`, `keepalive`, `ssh_config`, `button_bar` or one of the eight protocol profile kinds `protocol_ssh`, `protocol_sftp`, `protocol_scp`, `protocol_telnet`, `protocol_serial`, `protocol_rdp`, `protocol_vnc` and `protocol_ftp` |
| `transitus.tabs` | `list`, `disconnect`, `send_text`, `send_keys`, `read_screen`, `read_scrollback`, `read_text` (read history in pages that continue where the last read ended, see [Read terminal text](#read-terminal-text)), `wait_for`, `run_command` (run a command and get what it printed, see [Run a command on a tab](#run-a-command-on-a-tab)) |
| `transitus.broadcast` | `send`, the same as [Send to several sessions](broadcast.md); `send` takes `keys: true` to read `{key:NAME}` tokens as the send panel does (not together with `line_ending`) |
| `transitus.button_bars` | `list`, `invoke` (`tab`, `bar`, `button`; `answers` gives the values of the button's `{prompt:Label}` questions by label and `use_defaults = true` lets the rest take their defaults, see [Button bars](button-bars.md)) |
| `transitus.vault` | `list` entry ids, plus the user name of the entries the manifest `vault` key lists while the vault is unlocked (a locked vault gives ids only); `find` maps entry labels to ids, see [Find a vault entry by label](#find-a-vault-entry-by-label). Credential secrets are never returned by the API |
| `transitus.secrets` | `get` the value of a script secret, `set` (create or replace) one, see [Script secrets](#script-secrets) |
| `transitus.export` | `write` an encrypted export file of the saved configuration, see [Write an export](#write-an-export) |
| `transitus.ui` | `confirm`, `select`, `choose`, `checklist`, `input`, `form`, `secret`: ask the user a question in a dialog, see [Ask the user](#ask-the-user) |

`tabs.list` reports each open tab with a `kind` of `terminal` (SSH, Telnet and serial), `remote_display` (RDP and VNC) or `files` (SFTP, SCP and FTP file managers), and its connection state. Only terminal tabs take `send_text`, `send_keys`, `read_screen`, `read_scrollback`, `read_text`, `wait_for` and `run_command`, except that a VNC tab also takes `send_text` and `send_keys` as key presses; on the other kinds they fail with `invalid_request`. `send_text` and `send_keys` return `{ skipped }`, the number of characters a VNC desktop has no key for and that were left out (0 for a terminal tab). `tabs.disconnect` works on every kind. A script that switches on `kind` should handle values it does not know

`tabs.wait_for` always needs `timeout_ms`; a call without it is rejected. A write that changes a field an administrator locks is rejected with an error that names the field, instead of being ignored. Scripts receive their arguments as `transitus.args`. Arguments come from the [parameter form](#script-parameters) of the Scripts panel, from `transitus-cli run-script --arg KEY=VALUE` or from a [button bar](button-bars.md#script-arguments) button that runs the script, which sets up to 8 fixed `name=value` pairs (names of letters, digits, `_` and `-`, values of at most 256 bytes). `--arg` and a button refuse a name that looks like a credential; secrets belong in the vault and are read with `transitus.vault.resolve` or, for a token a script sends itself, as a [script secret](#script-secrets), not passed as arguments. A password you type for one run, such as the one `sudo` asks for, goes through `ui.secret` instead, see [Scrollback and secrets](#scrollback-and-secrets)

The exact names and types are generated from the API model: `crates/transitus-script/typings/api.d.ts` for JavaScript, `api.luals.lua` for Lua language servers and `api.pyi` for Python, in the same folder, and `crates/transitus-script/schema/api.v1.json` as JSON Schema. The JavaScript and Lua typings also describe what only those two engines provide: the [capability-gated](#capabilities-what-a-script-may-touch) `transitus.fs`, `transitus.process.exec`, `transitus.net.tcp_exchange` and `transitus.vault.resolve`, `transitus.args` and `console` (JavaScript) or `print` (Lua), each with the manifest entry it needs

### Session settings

The `protocol` of a session is an object with a `protocol` field (`Ssh`, `Telnet`, `Serial`, `Rdp`, `Vnc`, `Sftp`, `Scp` or `Ftp`) and that protocol's settings, and the typings describe every one of them: for SSH the `username`, auth method, jump host or proxy, file transfer mode and the `options` (port forwards, port knock, agent and X11 forwarding, inline algorithms, Kerberos delegation, smart card key), for SFTP and SCP the same settings as SSH (the terminal-only ones are not used), for FTP the `security` (`Plain`, `ExplicitTls` or `ImplicitTls`), `username`, `passive` and proxy (a port left out follows the resolved security: 21, or 990 for implicit TLS), for RDP the security mode, monitors, display scale and channels (clipboard, shared folder with its read-only switch, smart card), for VNC the security type, view-only, scale and clipboard, and the port settings for serial. Editors complete and check these names. A setting the typings mark optional (`?`) can be left out: the session then inherits it from the protocol profile it names (`protocol_profile`, the id of a profile of the session's own protocol; a profile of another protocol or one that does not exist is refused with `invalid_request`) or, naming none, from the default profile of its protocol, and below that from the built-in value. That holds for the port, the credential, the user name, the jump host or proxy and the port forwards too: a `sessions.create` or `sessions.update` without `port`, `credential`, `proxy` or `forwards` now inherits them instead of meaning none. To override a value to nothing, say so: `"direct"` for `proxy`, `"none"` for `credential`, `[]` for the forwards and an empty string for the user name. `sessions.get` returns only what the session stores, so an inherited setting is absent there and an explicit `"direct"`, `"none"` or `[]` is still shown; `sessions.get_effective` returns what a connect would use. `sessions.update` replaces `protocol_profile` like every other field, so pass back what `sessions.get` returned to keep it (without one the session follows the default profile of its protocol). A session also has a one-line `description` (a line break in it becomes a space when saved) and free-form multi-line `notes`; both are optional on `sessions.create`, and `sessions.update` replaces them like every other field, so pass back what `sessions.get` returned to keep them. The `tags` follow the rules of the Tags field in the dialog (at most 32, each 1 to 64 characters without control characters or commas, a repeat that differs only in case dropped): `sessions.create` and `sessions.update` refuse others with `invalid_request`, but an update that leaves the stored tags as they are is not checked again. A session also has an optional `accent`, one of `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `pink` or `gray` (any other name is refused with `invalid_request`); `sessions.update` replaces it like every other field, so a session passed back without `accent` loses its color. The terminal choices of a session (color, highlight and keepalive profiles, logging, copy on select, cursor blink, scrollback lines, tab title) and its position in the session tree are not part of the API, apart from `scripts_read_blocked` (see [Sessions scripts may not read](#sessions-scripts-may-not-read)): `sessions.update` leaves what the GUI stored for them untouched, and `sessions.get_effective` shows the terminal values the session resolves to

The port knock of an SSH, SFTP or SCP session is `options.knock`, a list of steps `{ port, protocol, delay_ms }`: `port` is 1 to 65535, `protocol` is `"tcp"` (the default) or `"udp"`, and `delay_ms` is the pause after the step in milliseconds, 0 (the default) to 10,000. A list has at most 16 steps and its pauses add up to at most 60,000 ms. A session without `knock` inherits the sequence of its protocol profile, and `[]` sends no knock whatever the profile sets, like `[]` for the forwards. `sessions.create` and `sessions.update` check the sequence like a profile write: one that breaks a limit is refused with `invalid_request` and a `port knock:` problem that names the step (never a port). `sessions.get` returns the ports in clear text, so a script that holds `sessions:read` can read the sequence. See [Port knocking](sessions.md#port-knocking) for what is sent and to which host

### Profiles

`profiles.get` returns a profile in full, and `profiles.create` and `profiles.update` take one: an object with the same `kind` as the call, holding the fields the profile has when stored (see the typings for each kind). `profiles.create` may leave out `id` and `schema_version`: the API gives a new profile its own id and sets the schema version, and whatever a script sends for them is ignored (`update` still takes a full profile); `update` replaces the profile named by its `id` parameter. Reading profiles needs `sessions:read`; creating, changing, deleting and setting defaults need `profiles:write`

A profile is checked as in the profile editors before it is saved: its name must be unused among the profiles of its kind (ignoring case) and at most 80 characters, keepalive intervals and payloads must be within the editor's limits, highlight rules must compile, and an SSH algorithm profile may list only algorithms Transitus supports and legacy ones only when it allows them. A rejected write changes nothing and fails with `invalid_request` naming each problem. A color with a channel outside 0 to 255 or a button with an invalid string is rejected the same way. A highlight rule color (`fg`, `bg`) is an RGB object `{ "r": 255, "g": 0, "b": 0 }`, an ANSI palette color `{ "palette": 9 }` (0 to 15, a higher number is refused naming the rule) or a theme role `{ "role": "danger" }` (`success`, `warning`, `danger` or `info`); palette and role colors follow the tab's color profile and high-contrast palette (API 1.2, see [palette and role colors](highlighting.md#palette-and-role-colors)). A highlight rule may also set `group` (a capture group number, 1 to 32) to color only that group of each match instead of the whole match (see [capture groups](highlighting.md#capture-groups)); 0, a group the pattern does not have and a number above 32 are refused naming the rule. A highlight profile reads back with `schema_version` 1 while it uses only RGB colors and no group, and 2 once it uses a palette or role color or a group

`profiles.delete` refuses a profile that saved sessions use, naming some of them, unless the call says what they use instead: `replacement` is the id of another profile of the same kind, or `use_default = true` points them at the default. It returns how many sessions were reassigned. `profiles.set_default` makes a profile the default of its kind, and without an `id` it leaves the kind with no default; deleting the default profile clears it. `profiles.get_default` takes a `kind` and returns the default profile as `{ id, name }`, or nothing (`nil` in Lua, `null` in JavaScript and `None` in Python) while the kind has none. A button bar's default is the default bar. Terminals that are already open are not updated when a profile changes

The eight protocol kinds (`protocol_ssh`, `protocol_sftp`, `protocol_scp`, `protocol_telnet`, `protocol_serial`, `protocol_rdp`, `protocol_vnc` and `protocol_ftp`) hold what sessions of one protocol inherit. A profile has a `name` and the groups its protocol uses (`endpoint`, `login`, `connect_through`, `ssh`, `ssh_extras`, `cleartext`, `telnet`, `serial`, `rdp`, `vnc`, `remote_desktop`, `ftp`, `terminal`, `keepalive` and `tab_title`; the typings list them per kind), and each group holds only the units the profile sets: a unit left out inherits from the layer below, and `"direct"`, `"none"` and `[]` set a unit to nothing. An SSH, SFTP or SCP profile holds the port knock as `ssh.knock`, with the same steps and the same absent and `[]` meanings as on a session. An SSH, Telnet or Serial profile holds `terminal.cursor_blink` (a boolean, built-in `true`) and `terminal.scrollback_lines` (a whole number, built-in 10,000, `0` keeps no history). A knock that breaks a limit is refused with `invalid_request` and a `port knock:` problem that names the step. A `scrollback_lines` above 100,000 is stored as written and the terminal uses 100,000, and `sessions.get_effective` reports the stored number, unless the administrator [caps the history](../admin/terminal-scrollback-policy.md): a larger stored value is still accepted, and `get_effective` then reports the cap with the source `policy` (the API reads the cap when Transitus or the CLI run starts). Each protocol also has a read-only built-in profile (`Built-in (SSH)` and so on) that holds the built-in values. It is listed and read like any profile, and `profiles.update` and `profiles.delete` refuse it with `invalid_request`: create a profile of your own instead. The [managed profiles](profiles.md#managed-profiles) an administrator provides are listed, read and refused the same way. In `profiles.list` and `profiles.get_default` a built-in summary carries `builtin: true` and a managed one `managed: true`

For the protocol kinds `profiles.set_default` and `profiles.get_default` work on the default profile of the protocol, the one sessions of that protocol inherit from while they name none (the built-in profile may be the default, and no default leaves sessions on the built-in values); the default of one protocol never changes another, and `use_default = true` of `profiles.delete` points sessions at it. The `color`, `highlight`, `keepalive` and `ssh_config` kinds no longer have a default of their own: it is a unit of the protocol profiles (`terminal.color_profile`, `terminal.highlight_profile`, `keepalive.keepalive_profile` and `ssh.algorithms`), so `profiles.set_default` and `profiles.get_default` fail for those four with `invalid_request` naming the protocol kinds, and a script sets the unit on a `protocol_*` profile instead

Writes to protocol profiles obey the administrator's locks and the connect-through chain check as the session editor does. A profile that turns on something a lock forbids (SSH forwarding, agent or X11 forwarding, RDP clipboard, drive or smart card redirection, RDP without NLA, a jump host or proxy) is refused with `permission_denied` naming the lock, and so is making such a profile the default, pointing sessions at it (`protocol_profile` of a session, or `replacement` of `profiles.delete`), and a session that inherits the value; a write that makes a saved session connect through itself is refused with `invalid_request` naming the chain. A refused write changes nothing. A script may not turn `allow_cleartext_credential` on for a session or a profile: that is refused with `permission_denied` and a message that says to enable it in the session or profile editor, where the risk is confirmed. Setting it to `false` or removing it works, and a value already stored stays when other settings are edited

`sessions.get_effective` takes a session `id` and needs `sessions:read`. It returns the `id`, `name`, `protocol` (`ssh`, `sftp`, `scp`, `telnet`, `serial`, `rdp`, `vnc` or `ftp`), `host` or `device`, the `parent` profile the values come from (`{ kind: "profile" | "default_profile", id, name }`, or `{ kind: "none" }`), `notices` (such as a named profile that is gone, in which case the default profile of the protocol is used), `settings` with every unit resolved, grouped as above (a group the protocol does not use is absent; the terminal choices are under `terminal`, `keepalive` and `tab_title`), and `sources`. `sources` is flat: the key is `<group>.<unit>`, such as `endpoint.port` or `login.credential`, and the value says where the unit came from, `{ source: "session" }`, `{ source: "profile", id, name }`, `{ source: "default_profile", id, name }`, `{ source: "policy" }` (the session logging default when the administrator locks it, applied to `terminal.logging` of a session that sets nothing; the headless CLI loads no administrator settings and reports none) or `{ source: "built_in" }`. Credentials appear only as vault entry ids, never as secrets, here and in every profile: the API shows no more of a credential than the stored session or profile does

### Events

The API's event stream carries `session_created`, `session_updated`, `session_deleted` and the same three for folders, with ids only. They are sent for every change to the session tree, whoever made it: a script or RPC client, an edit in the window (create, rename, move, delete, duplicate, saving in the session editor) or another program writing the data folder. Each change is reported once, and a write that leaves a session or folder unchanged reports nothing. Changes made by another program are noticed by polling and arrive within about two seconds

Profile writes made through the API send `profile_changed` (for a create, an update and a delete) with the kind and id, and `profile_default_changed` with the kind. Edits made in the profile editors are not announced. Open tabs follow a profile write made through the API at once, as after a save in the profile editors

### Ask the user

The `transitus.ui` calls ask the user a question and return the answer. They need the `ui:prompt` scope, which reaches nothing else

| Call | Takes | Returns |
| --- | --- | --- |
| `confirm` | `yes_label`, `no_label`, `danger` (Yes is destructive, No gets the focus), `default` (`true` or `false`) | `{ confirmed }`; No, Esc and closing the dialog are `false` |
| `select` | `options`: 1 to 200 `{ value, label, description, disabled }`, `default` (a value), `filter` (show a filter box) | `{ submitted: true, value }` or `{ submitted: false }` |
| `choose` | `buttons`: 2 to 6 `{ value, label, danger }`, `default` (a value) | `{ submitted: true, value }` or `{ submitted: false }` |
| `checklist` | `options`: 1 to 200 `{ value, label, description, checked, disabled }`, `min`, `max` | `{ submitted: true, values }` in option order, or `{ submitted: false }` |
| `input` | `label`, `default`, `placeholder`, `multiline`, `pattern` (a regex a non-empty answer must match), `max_length` (1 to 4096) | `{ submitted: true, value }` or `{ submitted: false }` |
| `form` | `fields`: 1 to 32 fields with `name`, `type` (`string`, `integer`, `number`, `boolean`, `choice`, `multichoice`, `secret`), `label`, `description`, `default`, `required`, `choices`, `min`, `max`, `pattern`, `max_length`, `multiline`; `submit_label`. A `secret` field takes only `label`, `description`, `required` and `max_length` (1 to 1024, default 256) | `{ submitted: true, values }` with one typed value per field that has one, or `{ submitted: false }`. The value of a `secret` field is a [secret handle](#scrollback-and-secrets) |
| `secret` | `label`, `confirm` (ask twice and accept only the same text), `min_length` (default 1), `max_length` (1 to 1024, default 256) | `{ submitted: true, handle }` or `{ submitted: false }`; `handle` stands for what you typed, see [Scrollback and secrets](#scrollback-and-secrets) |

Every call also takes `title` (at most 120 characters), `message` (at most 4000), `tab` (open the dialog in the window that shows this tab) and `timeout_ms` (1 to 86400000). All text is shown as plain text. Only `value` is required in an option or button; the dialog shows the value when `label` is missing, and values must be unique

- Closing a dialog without answering is not an error: the result says `submitted: false`, or `confirmed: false` for `confirm`
- A call with `timeout_ms` fails with `timeout` when nobody answers in time; without it the wait counts towards the run's one-hour limit like any other wait. Cancelling the run closes the dialog
- An invalid question fails with `invalid_request` before anything is shown: no options, a value used twice, a `default` that is not one of the enabled options, `min` above `max`, or `min` or `max` above the number of options
- When nobody can answer, Transitus does not show the dialog and uses the defaults instead: `default` for `confirm`, `select`, `choose` and `input`, the `checked` options for `checklist` and each field's `default` for `form`. Without one the call fails with `unavailable` and a message saying the run is unattended. A secret never has a default, so `secret` and a form with a required `secret` field always fail there
- A JavaScript script's `ui` calls run one at a time in the order it made them, even under `Promise.all`, and wait for the API calls it started before them

#### What the dialogs look like

Each question is one modal dialog in one window: the window that shows the request's `tab`, or the window you used last when there is none or the tab is not open. The rest of that window is dimmed and cannot be used until you answer. If the window is not the one in use, Transitus asks the system to flag it

- The top of every dialog is a banner reading "Script <name> asks", with the name of the script that is running, or "A script asks" for a caller that has no name (a command-line tool or a Python client). The name comes from Transitus, never from the request, and no dialog of Transitus itself, such as the host key or vault dialogs, has this banner. A `title` or `message` that claims to be something else stays below it
- All text from the script is plain text. Control characters and text direction marks are removed, and nothing is interpreted as markup
- `confirm` has Yes and No; with `danger` Yes is red and No has the focus. `select` is a list you move through with the arrow keys, with a filter box when `filter` is set or there are more than 12 options, and OK. `choose` is a row of buttons and Cancel. `checklist` has a box per option, Select all and Select none, and a count that says how many are allowed; OK stays off until the count fits `min` and `max`. `input` and `form` check what you type against `pattern`, `max_length`, `min`, `max` and `required` as you type and keep OK off until every field is valid. `secret` and a form's `secret` fields are always masked, with no way to show what you typed, and say that the script cannot read it; with `confirm` OK stays off until both typings match
- Escape and Cancel answer `submitted: false` (No and Escape on `confirm` answer `confirmed: false`)
- Enter presses only the button that has the focus, and never accepts on its own, not even in a text field; use Tab to reach OK. Choosing and accepting are ignored for the first 400 ms after a dialog appears, so a key you were pressing elsewhere cannot answer it
- While a dialog is open, keys do not reach the terminals behind it and timed button sends wait
- A run may have 4 dialogs open and Transitus 16 in all; a call beyond that fails with `unavailable`. Dialogs wait their turn and show how many are behind the one on screen

Lua:

```lua
-- transitus:capabilities
-- api = ["ui:prompt"]
local answer = transitus.ui.select{
  title = "Deploy",
  options = { { value = "lab", label = "Lab" }, { value = "prod", label = "Production" } },
  default = "lab",
}
if answer.submitted then print("deploying to " .. answer.value) end
```

JavaScript:

```js
// transitus:capabilities
// api = ["ui:prompt"]
const { confirmed } = await transitus.ui.confirm({ message: "Reboot core-sw1?", danger: true, default: false });
console.log(confirmed ? "rebooting" : "skipped");
```

Python:

```python
# transitus:capabilities
# api = ["ui:prompt"]
from transitus import TransitusClient

with TransitusClient.connect() as transitus:
    answer = transitus.ui.form(fields=[
        {"name": "folder", "type": "string", "required": True},
        {"name": "dry_run", "type": "boolean", "default": True},
    ])
    if answer["submitted"]:
        print(answer["values"]["folder"])
```

### Show progress and a result

A run can tell Transitus how far it is and what it found (API 1.3). Both calls need no scope and are shown with the run: the progress on the card over the tab (see [While a script runs](#while-a-script-runs)) and as a percentage in the **Script Run History** row, and the result in the run's window, where it replaces the plain output as the first thing you read

| Call | Takes | Shows |
| --- | --- | --- |
| `run.set_progress` | `fraction` (0 to 1; leave it out when the script cannot tell how far it is, and the card shows it as working), `message` (what the script is doing now, one line of up to 200 characters) | A ring with the percentage and the message on the card; the percentage and the elapsed time in the history row |
| `run.set_result` | `status` (`success`, `warning`, `error` or `info`; leave it out to follow how the run ends), `summary` (up to 4000 characters, line breaks kept), `rows` (up to 40 `{ label, value }` lines, a label of up to 80 characters and a value of up to 1000), `sections` (up to 16 `{ title, text, rows, monospace }`; a title of up to 120 characters, a text of up to 65,536, up to 40 rows, `monospace` for command output) | The run window's **Summary**, with a pill for `success`, `warning` or `error`, and one collapsible section per entry |

- The last call wins: each call replaces the one before it as a whole, so repeat the `fraction` when you only change the `message`, and send the whole result again when it changes. A script may call `set_result` at any time, also before it ends, and the window follows
- The texts are plain text: control characters and text direction marks are removed and nothing is interpreted as markup. All texts of one result together may hold up to 262,144 characters. A `fraction` outside 0 to 1, a text over its limit and more rows or sections than allowed fail with `invalid_request` naming the limit, and the previous progress or result stays
- Text that holds a [secret handle](#scrollback-and-secrets) and the values typed for the run through `ui.secret` are replaced by `<secret>` before they are shown or kept in the history. Over the local API the connection's own bearer token is replaced too. Only the whole value is matched, so do not print a part of a secret
- Only a run Transitus started shows them: a run from the Scripts panel, a button or the Scripts search bar. A run started by `transitus-cli`, a scheduled job or another program through the local API is accepted without an error and shows nothing, so the same script runs everywhere
- A script that sets no result still gets a window: the outcome and run facts on top and its output expanded below

Lua:

```lua
for i, host in ipairs(hosts) do
  transitus.run.set_progress{ fraction = (i - 1) / #hosts, message = host }
  -- work on the host
end
transitus.run.set_result{
  status = "success",
  summary = #hosts .. " hosts checked",
  rows = { { label = "Hosts", value = tostring(#hosts) } },
}
```

JavaScript:

```js
await transitus.run.set_progress({ message: "reading the inventory" });
await transitus.run.set_result({
  status: "warning",
  summary: "2 hosts did not answer",
  sections: [{ title: "Failures", text: "web01\nweb02", monospace: true }],
});
```

Python:

```python
from transitus import TransitusClient

with TransitusClient.connect() as transitus:
    transitus.run.set_progress(fraction=0.5, message="half way")
    transitus.run.set_result(status="success", rows=[{"label": "Hosts", "value": "12"}])
```

[Bulk-create sessions from a CSV file](../scripting-examples.md#bulk-create-sessions-from-a-csv-file) shows both calls in a loop. The [built-in scripts](builtin-scripts.md) report their steps this way

### Run a command on a tab

`tabs.run_command` runs a command on an open terminal tab and returns what it printed. It needs the `tabs:exec` scope, which `tabs:write` does not include

| Parameter | Default | Meaning |
| --- | --- | --- |
| `tab` | Required | A terminal tab |
| `command` | Required | 1 to 16384 bytes, no NUL character; a single line in shell mode |
| `timeout_ms` | Required | 1 to 86400000. When it runs out the call fails with `timeout` and returns no output; read the scrollback to see what was printed |
| `mode` | `auto` | `exec`, `shell`, or `auto`: exec on SSH tabs, shell on Telnet and serial tabs. Giving `shell` settings picks shell mode |
| `max_output_bytes` | 1048576 | 1 to 8388608, per output stream; `truncated` tells when more came |
| `strip_ansi` | `true` | Remove terminal escape sequences (colors, cursor movement) from the output |
| `shell.completion` | `prompt` | How shell mode tells the command finished: `prompt` (the prompt comes back), `marker` (a status line printed after the command) or `idle` (no output for `idle_ms`) |
| `shell.prompt` | The prompt on screen | With `prompt` only: a regex for the last output line, instead of the prompt shown when the command was typed |
| `shell.idle_ms` | 1000 | With `idle` only: 200 to 60000 |
| `secret_input` | None | `{ handle, prompt }`: in shell mode the [secret](#scrollback-and-secrets) behind `handle` is typed once, with Enter, when the last output line matches the regex `prompt` and is not the echo of the command line itself. A program that asks the same question again on a later line has refused the secret: the call then fails at once with `permission_denied`, the program gets Ctrl-C and the secret is not typed a second time. In exec mode it is the command's input, with a line break after it |

The result is `{ mode, stdout, stderr, exit_status, signal, truncated, completed_by }`:

- Exec mode: `{ "mode": "exec", "stdout": "...", "stderr": "...", "exit_status": 0, "signal": null, "truncated": false, "completed_by": "exit" }`. `signal` names the signal that ended the command, such as `TERM`
- Shell mode: `{ "mode": "shell", "stdout": "...", "stderr": "", "exit_status": null, "signal": null, "truncated": false, "completed_by": "prompt" }`. The terminal has one stream, so everything is in `stdout`; `exit_status` is set only when `completed_by` is `marker`
- `completed_by` is `exit`, `marker`, `prompt` or `idle`

The two modes behave differently:

- Exec mode runs the command as its own shell invocation on the tab's SSH connection, not in the shell you see. It does not share that shell's working folder, environment or `sudo` state, a `cd` does not carry over to the next call, and nothing appears in the tab. A server may refuse it, and network devices often have no exec at all: use `mode = "shell"` for them. Up to 4 exec commands run on one tab at once; a fifth fails with `unavailable`
- Shell mode types the command into the tab, where you see it run, and reads the answer from the terminal. Anything typed into the tab at the same time ends up in the output. The prompt is learned from the line the cursor is on when the command is typed, so a prompt that changes from command to command (for example one showing the folder) needs `shell.prompt`. When the cursor row holds no prompt (for example right after a command that ended by `idle`) the call fails with `unavailable` ("no prompt to learn on the cursor row"): give `shell.prompt` or another completion. A remote line editor that redraws a long command with carriage returns can leave a garbled echo, which is then kept as output. One shell-mode command runs on a tab at a time: a second fails with `unavailable`, and a disconnect or reconnect of the tab while it runs fails it with `unavailable` ("the connection was lost")
- The `marker` completion adds `; printf ...` after the command to print a status line with the exit status, so it needs a POSIX shell (not network devices or Windows `cmd`). A command with a `#` comment or an open quote, or one that ends in `&`, `|`, `;` or `\`, is refused with `invalid_request` because the status line would not run. The remote side can print the same line itself, so do not rely on the exit status of a host you do not trust
- Remote display and file manager tabs are refused. Telnet and serial tabs have no exec, so `auto` uses shell mode there and `exec` fails with `invalid_request`
- A JavaScript script's `run_command` calls run one at a time in the order it made them, like the `ui` calls

```lua
-- transitus:capabilities
-- api = ["tabs:read", "tabs:exec", "tabs:any"]
for _, tab in ipairs(transitus.tabs.list()) do
  if tab.kind == "terminal" then
    local out = transitus.tabs.run_command{ tab = tab.id, command = "uptime", timeout_ms = 30000 }
    print(tab.title .. ": " .. out.stdout)
  end
end
```

### Read terminal text

`tabs.read_text` reads a terminal tab's history in bounded pages. Each page tells where the next one starts, so a script reads only what is new since its last call, and it learns when rows were dropped in between. It needs the `tabs:read` scope; `read_scrollback` still returns just the newest lines

| Parameter | Default | Meaning |
| --- | --- | --- |
| `tab` | Required | A terminal tab |
| `from_line` | The newest `max_lines` rows | The absolute row index to start at, normally the `next_line` of the last read |
| `max_lines` | 1000 | 1 to 10000 |
| `max_bytes` | 1048576 | 1 to 4194304 |
| `include_screen` | `false` | Add the rows of the visible screen after the last history row |
| `join_wrapped` | `false` | Return a line the terminal wrapped over several rows as one string |

The result is `{ lines, first_line, next_line, oldest_line, lost_lines, truncated }`:

- Rows are numbered from the first row the tab ever scrolled out of the screen, and the number of a row stays the same while it is in the history (a resize is the exception, see below). `first_line` is the number of the first row returned and `next_line` of the first row not returned, so passing `next_line` as `from_line` continues exactly there. Both count terminal rows, even with `join_wrapped`, where `lines` has one entry for several rows
- `oldest_line` is the oldest row still held. A `from_line` below it starts there and `lost_lines` says how many of the rows you asked for were already gone; it is 0 otherwise. A `from_line` at or past the end returns no lines and `next_line` is the end
- A page stops before the row that would pass `max_lines` or `max_bytes` and sets `truncated`; `next_line` points at that row. One row longer than `max_bytes` is cut at a character boundary
- A resize that changes the width of the terminal re-wraps the history into more or fewer rows. The oldest row keeps its number and nothing is dropped, but the numbers of the other rows change, so a `next_line` saved before a resize points at different text afterwards. Treat numbers across a resize as best effort and read again from `oldest_line` when exactness matters
- Programs that take over the whole screen, such as `vim` or `less`, add nothing to the history while they run; with `include_screen` you read what they show

```lua
-- transitus:capabilities
-- api = ["tabs:read"]
local tab = tonumber(transitus.args.tab)
local next_line
while true do
  local page = transitus.tabs.read_text{ tab = tab, from_line = next_line, max_lines = 200 }
  if page.lost_lines > 0 then print("missed " .. page.lost_lines .. " rows") end
  for _, line in ipairs(page.lines) do print(line) end
  next_line = page.next_line
  if not page.truncated then break end
end
```

### Scrollback and secrets

A script can ask you for a password and use it in a command on a tab without ever seeing it. `ui.secret` (or a `secret` field of `ui.form`) shows a masked field; what you type stays in Transitus, in memory, and the script gets a secret handle that stands for it. The only things a script can do with a handle are pass it as the `secret_input` of `tabs.run_command`, which types the secret into the command when the command asks for it, and pass it as the `passphrase` of [`export.write`](#write-an-export)

- The secret lives for the run only. When the run ends, fails, is cancelled or runs out of time it is wiped, and its handle stops working. It is never written to disk, a log, the run's output or an error message. Asking again in another run is a new question
- A handle is opaque in every language: it prints as `<secret>` in Lua (`tostring`), JavaScript (`String`, `JSON.stringify`, `console.log`) and Python (`str`, `repr`, f-strings), has no field that shows it, and cannot be joined to text or used as a number. Python gets it as a `transitus.SecretHandle`, which cannot be pickled
- A handle works only in the run that created it, and only as `secret_input` or the `passphrase` of `export.write`: `tabs.send_text`, `broadcast.send` and every other call refuse it. A handle of another run, one that has ended or a malformed one all fail with the same `invalid_request` ("unknown secret handle")
- A run holds at most 16 secrets of at most 1024 bytes each
- Nobody can type a secret into an unattended run (a scheduled run, `--non-interactive`, `--detach` or headless), so `ui.secret` fails there with `unavailable`
- A script can also declare a parameter with `type = "secret"` (see [Script parameters](../cli-scheduling.md#script-parameters)): it is asked in the parameter form of `transitus-cli run-script --ask` and reaches the script in `transitus.args` as a handle, never as the text. In `transitus.args` the handle is a plain `sec_` text that is valid only in this run, so printing `args` shows the id (not the secret). It is never given with `--arg`
- Scrollback holds whatever the remote printed: a password typed where echo is on, the output of `cat` on a secrets file, a token an earlier command showed. `tabs.read_screen`, `read_scrollback`, `read_text`, `wait_for` and the output of `run_command` all return it, so the `tabs:read` scope means "can read everything the terminal printed". Grant it like `tabs:write`, and do not log or print what a script reads from a tab you do not trust the destination of. There is no per-session switch that hides a tab from scripts
- The secret is typed into the tab like keyboard input. Programs that ask for a password, such as `sudo`, switch echo off, so it appears neither on screen nor in the scrollback. A program that asks again (a wrong `sudo` password) fails the call at once and gets Ctrl-C instead of waiting for the timeout. Use `secret_input` only to answer a password question: a program that echoes its input would show the secret. If the remote prints the secret back, `stdout` and `stderr` show `<secret>` in its place. The remote's own echo of a secret is also kept in the tab's scrollback and session log: only the returned output is scrubbed
- A run that `transitus-cli` forwards to a running Transitus keeps its secrets in that Transitus for as long as the CLI stays connected to it. If a connection drops and the CLI reconnects during the run, the secrets are forgotten and their handles fail with `invalid_request` ("unknown secret handle"): run the script again

To run one command as root, ask once, let `sudo` read the password with a prompt you choose, and drop `sudo`'s cached credentials at the end:

```lua
-- transitus:capabilities
-- api = ["ui:prompt", "tabs:exec"]

-- Restarts nginx as root on the tab the run is bound to.
local function restart_nginx()
  local tab = transitus.run.info().tab
  local answer = transitus.ui.secret{ title = "Restart nginx", label = "sudo password" }
  if not answer.submitted then return end
  local out = transitus.tabs.run_command{
    tab = tab, mode = "shell", timeout_ms = 60000,
    command = "sudo -S -p 'sudo password: ' systemctl restart nginx",
    secret_input = { handle = answer.handle, prompt = "^sudo password: $" },
  }
  print(out.stdout)
  transitus.tabs.run_command{ tab = tab, mode = "shell", timeout_ms = 10000, command = "sudo -k" }
end
```

When `sudo` still has cached credentials it does not ask, the prompt never appears and nothing is typed. With `-S` on a terminal tab `sudo` still switches echo off, so the password does not show. The command line holds the question's text too: anchor `prompt` with `^` so only the line `sudo` prints matches

### Find a vault entry by label

`vault.find` turns vault entry labels into ids, for a script that names the credential of a session by its label (for example from an inventory). It needs the `vault:list` scope and takes `labels`, 1 to 256 labels of at most 128 characters each. The labels are matched exactly and case-sensitively after trimming. The result holds one match per label, in the order asked: `{ label, id }` with the id of the one entry that has the label, or `id` null with a `reason`

- `missing`: no entry has the label
- `ambiguous`: several entries share the label (labels need not be unique), so none is picked
- `unavailable`: the vault was not unlocked since Transitus started, or there is none. A headless run (`transitus-cli run-script` without a window) unlocks the vault with its [unattended key](vault.md#unattended-unlock) and gets `unavailable` without one. Leave the credential of the session unchanged and report it

Only the labels asked for are answered: there is no way to list labels, and no user name or secret comes back. Labels stay encrypted on disk; Transitus reads them when you unlock the vault and keeps them in memory, also after the vault locks, until it exits. A rename made by another process shows after the next unlock, and an entry deleted by another process is never returned.

```lua
-- transitus:capabilities
-- api = ["vault:list"]

local found = transitus.vault.find{ labels = { "netops-ro" } }
local match = found.matches[1]
if match.id then
  print("credential", match.id)
else
  print("no credential: " .. match.reason)
end
```

### Change the forwards of a tab

`tabs.forwards`, `tabs.add_forward` and `tabs.remove_forward` list, start and stop the port forwards of a connected SSH tab, as the **Forwards** window does. They need the `tabs:forward` scope, which no other scope includes because a forward opens a listener

| Call | Parameters | Result |
| --- | --- | --- |
| `tabs.forwards` | `tab` | The running forwards, oldest first |
| `tabs.add_forward` | `tab`, `forward` | The forward that started |
| `tabs.remove_forward` | `tab`, `id` | Nothing |

`forward` has the shape a session stores a forward in: `kind` is `local`, `remote` or `dynamic`, with `bind_addr`, `bind_port`, `remote_host`, `remote_port` (or `remote_bind_addr`, `remote_bind_port`, `local_host`, `local_port` for a remote forward) and `allow_non_loopback_bind`. A SOCKS forward that asks for a login sets `socks_auth_required` and names the vault password entry with `credential`; a login is never typed into the call. Each forward in the result has an `id`, its `kind`, the `listen` address, the `port` it got (a listen port of 0 is resolved) and its `destination` as `host:port`, null for a SOCKS proxy

- A change applies to the current connection only. It is not saved to the session, and a reconnect starts the saved forwards again under new ids
- The administrator policy applies as for a saved forward: with port forwarding off or binds beyond loopback forbidden the call fails with `permission_denied` and nothing listens. A session carries at most 32 forwards
- A tab that is not a connected SSH tab fails with `invalid_request`. A tab held by another run refuses `tabs.add_forward` and `tabs.remove_forward` with `tab_busy`, and a run without `tabs:any` reaches only its own tab
- A headless run has no windows and fails these calls with `unavailable`

```lua
-- transitus:capabilities
-- api = ["tabs:forward"]

local forward = transitus.tabs.add_forward{
  tab = transitus.run.info().tab,
  forward = { kind = "local", remote_host = "db.internal", remote_port = 5432 },
}
print("listening on " .. forward.listen .. ":" .. forward.port)
```

### Write an export

`export.write` writes the encrypted file that **Export...** in the window and `transitus-cli export` write, so a script can take a backup of the saved configuration. It needs the `export:write` scope and takes

| Parameter | Meaning |
| --- | --- |
| `path` | The file to write, an absolute path in an existing folder (conventionally ending in `.txexport`). A Lua or JavaScript script needs the path inside its `filesystem` grant. A relative path is refused, because Transitus writes the file and not the script |
| `passphrase` | A [secret handle](#scrollback-and-secrets) from `ui.secret`, a `secret` form field or a secret script parameter, never text. The script does not see the passphrase, and run output that would show it shows `<secret>` |
| `categories` | Optional list of `folders_and_sessions`, `color_profiles`, `highlight_profiles`, `keepalive_profiles`, `ssh_config_profiles`, `protocol_profiles`, `button_bars`, `broadcast_groups`, `bar_assignments` and `settings`. Left out or empty, everything is exported. Items an exported item uses come along, as in the window |
| `force` | Replace the file when it exists. Without it an existing file is an error |

The result is `{ path, counts }`, with one `{ kind, count }` per kind of item in the file. Credentials are never in a file a script writes, whatever the state of the vault, and the file is written to a temporary file first and renamed, so an existing file is replaced only by a complete export. A script cannot import a file: there is no import call, so importing stays with the window and `transitus-cli import`

```lua
-- transitus:capabilities
-- api = ["export:write", "ui:prompt"]
-- filesystem = ['C:\backups']

local answer = transitus.ui.secret{ label = "Passphrase for the backup" }
if answer.submitted then
  local written = transitus.export.write{
    path = "C:\\backups\\nightly.txexport",
    passphrase = answer.handle,
    force = true,
  }
  print(written.path)
end
```

The passphrase protects a copy of your whole configuration, so give `export:write` only to scripts you trust with it and keep the folder in `filesystem` narrow

### Script secrets

A script secret is a named value kept in the [vault](vault.md) for scripts to read, such as the API token of an inventory system. It is a separate kind of vault item: credential lists and pickers, `vault.list` and `vault.find` never show one, and no session can sign in with one. Each script secret has a name (lowercase letters, digits, `.`, `_` and `-`, starting with a letter or digit, at most 64 characters), a value (1 to 4096 bytes) and a list of the scripts allowed to use it. Name, value and list are all encrypted in the vault

Credentials still never reach a script as text. A script secret does: `secrets.get` returns its value to the script, so give a script secret only to scripts you trust with it

| Call | Scope | Takes | Returns |
| --- | --- | --- | --- |
| `secrets.get` | `secrets:read` | `name` | `{ value }` |
| `secrets.set` | `secrets:write` | `name`, `value` | `{ created }`: `true` when the call created the secret, `false` when it replaced the value |

Scripts cannot list, rename or delete script secrets or change which scripts a secret allows; that stays with you in the vault. A script cannot ask which script secrets exist

#### Which script may use a secret

A call succeeds only when all of these agree, checked in this order. The first one that fails ends the call with its error:

| Step | Condition | Error |
| --- | --- | --- |
| 1 | The manifest's `api` key has `secrets:read` (`secrets:write` for `secrets.set`) | `permission_denied` naming the scope only, so a script without it learns nothing about which secrets exist |
| 2 | The administrator does not forbid script secrets (`ForbidScriptSecrets`, see the [policy reference](../admin/policy-reference.md)) | `permission_denied`: `your administrator does not allow scripts to use script secrets` |
| 3 | The call comes from a script run | `permission_denied`: `only a script run can read script secrets`, for example a program using the per-install token |
| 4 | The manifest's `secrets` key lists the name, exactly (no wildcards) | `permission_denied`: ``script secret `NAME` is not listed in this script's manifest (`secrets` key)`` |
| 5 | The vault exists and is unlocked | `unavailable`, see below |
| 6 | A script secret has the name | `not_found`: ``no script secret `NAME` `` |
| 7 | The secret's allowed scripts name this script | `permission_denied`: ``script `SCRIPT` is not allowed to use script secret `NAME`; allow it in Credentials > Script secrets`` |

Steps 1 to 4 never look at the vault. A script that passes them can tell a missing secret (step 6) from one that does not allow it (step 7), so you know which of the two to fix

`secrets.set` with a name that does not exist yet creates the secret and allows only the script that wrote it, so it can read back what it stored. Replacing the value of an existing secret needs step 7: a script the secret does not allow cannot overwrite it. A write never changes the allowed scripts

#### The script's identity

The allowed scripts of a secret name scripts by where the script file is, worked out by Transitus from the file it runs, never from anything the script says. Lua, JavaScript and Python get the same identity for the same file, and so do the window, a headless `transitus-cli run-script` and a run `transitus-cli` forwards to the window:

| Where the file is | Identity | Example |
| --- | --- | --- |
| In your [script folder](settings.md) | Its path below the folder, with `/` between folders | `network/netbox_sync.py` |
| In the [built-in scripts](#built-in-scripts) | `builtin:` and its path inside that folder | `builtin:linux/inventory.py` |
| Anywhere else | `file:` and its full path, as the file system spells it | `file:C:\jobs\sync.lua` |

- Symbolic links are followed first: a link in the script folder that points outside it has the `file:` identity of its target, and a script in the folder given by its full path keeps its folder identity
- Renaming or moving a script changes its identity, so the secret refuses it until you allow the new name. A copy of a built-in script in your folder is a new script too. Moving the whole script folder together with the **Script folder** setting keeps every identity
- Editing a script keeps its identity. Unlike the [grants file](#grant-capabilities-to-a-script-without-a-manifest), no hash of the file is pinned: the manifest listing and the allowed scripts are both your explicit choice, and a hash would revoke access on every edit
- A run that `transitus-cli` forwards to the window works out the identity in `transitus-cli`, with its own view of the script folder. When `transitus-cli` and the window use different data folders, a script in the folder can get a different identity than in the window

#### Locked vault

- A run you can answer (from the Scripts panel or a button, or `transitus-cli run-script` from a terminal against the running window) opens the unlock dialog and waits for it. **Skip** ends the call with `unavailable` ("the vault is locked"), and for a minute after a Skip nothing asks again
- A run nobody can answer (`--non-interactive`, `--detach`, or a run without a terminal such as a scheduled one, forwarded to the window) gets `unavailable` at once, without a dialog
- Without a vault the call fails with `unavailable`
- A headless `transitus-cli run-script` opens the vault only with [unattended unlock](vault.md#unattended-unlock) turned on for the account it runs as, and not when the administrator forbids that. Otherwise the call fails with `unavailable`, naming `transitus-cli vault unattended enable`. A headless run writes every script secret it reads or writes, and every refusal at step 4 or 7, to `vault-audit.log` (see [Audit log](vault.md#audit-log)); the window writes the same to its log. Neither ever records the value

#### Values in output

A value a run reads or writes is replaced by `<secret>` in what the run reports with `run.set_progress` and `run.set_result`, in the run's output lines from `print`, `console.log` or a Python script's output in the window and in a headless run, and in its errors. Only the whole value is matched: do not print part of it. A Python script that `transitus-cli` forwards to a running Transitus writes its output to the terminal or `--log` without passing it through Transitus, so nothing can hide a value it prints there. Never print a script secret

```lua
-- transitus:capabilities
-- api = ["secrets:read"]
-- secrets = ["netbox"]

local token = transitus.secrets.get{ name = "netbox" }.value
```

```python
# transitus:capabilities
# api = ["secrets:read"]
# secrets = ["netbox"]
from transitus import TransitusClient

with TransitusClient.connect() as transitus:
    token = transitus.secrets.get(name="netbox")["value"]
```

Take the secret's name from a parameter whose name does not look like a credential, such as `auth_name`: parameters named `token` or `secret` are refused by `--arg` and buttons

### Script parameters

A script can declare the values it takes in a `transitus:parameters` block at the top, next to its [manifest](#capabilities-what-a-script-may-touch). Transitus checks the values before the script starts, fills in the defaults and asks for the ones that are missing in a form: in the Scripts panel, or on the command line with `transitus-cli run-script --ask`. The Scripts panel lists the declared names under the script. The block is TOML in comment lines, started by a `transitus:parameters` line, with one `[[parameter]]` table per value:

```lua
-- transitus:capabilities
-- api = ["sessions:read"]
-- transitus:parameters
-- [[parameter]]
-- name = "folder"
-- type = "string"
-- label = "Folder"
-- required = true
-- [[parameter]]
-- name = "mode"
-- type = "choice"
-- choices = ["fast", "safe"]
-- default = "safe"
-- [[parameter]]
-- name = "retries"
-- type = "integer"
-- default = 2
-- min = 0
-- max = 10

print(transitus.args.folder, transitus.args.mode, transitus.args.retries)
```

The same block in a Python script uses `#`, and the values arrive as `name=value` entries of `sys.argv`:

```python
# transitus:capabilities
# api = ["sessions:read"]
# transitus:parameters
# [[parameter]]
# name = "folder"
# type = "string"
# required = true
# [[parameter]]
# name = "dry_run"
# type = "boolean"
# default = false

import sys

args = dict(arg.split("=", 1) for arg in sys.argv[1:])
print(args["folder"], args["dry_run"])
```

- The comment prefix is `--` in Lua, `//` in JavaScript and `#` in Python, as for the manifest. The block ends at the first line that is not a comment, which includes a blank line, or where the manifest starts. The manifest and the parameters can come in either order, each once, and both must stand before any code. `/* */` comments are not read
- `name` is required: 1 to 64 letters, digits, `_` or `-`, starting with a letter or `_`. `type` is required: `string`, `integer`, `number`, `boolean`, `choice`, `multichoice` or `secret`
- The other keys are `label` and `description` (shown in the form), `default`, `required`, `choices` (texts, or tables with `value` and `label`), `min`, `max`, `pattern` (a regular expression a text value must match), `max_length` and `multiline`. They mean what they mean in a [`ui.form` field](#ask-the-user). A secret takes only `label`, `description`, `required` and `max_length`
- An `ask = "..."` line before the first `[[parameter]]` says when the form opens for **Run (Defaults)** in the Scripts panel and for `--ask`: `"missing"` (the default) when a required value has neither a value nor a default, `"always"` on every run, with the defaults filled in, or `"never"`, never. With `"missing"` and every value defaulted, **Run** starts the script at once. With `"never"` a required value that is missing fails the run; in the Scripts panel nothing starts and the notice names the parameter. A script's **Properties** window can replace the `ask` line for you
- A `result_window = "..."` line next to `ask` says whether the Scripts panel opens the run's result window by itself when the run ends: `"auto"`, or `"never"` (the default, so a script that says nothing never opens it). **Settings > Automation > Open result window** overrides it: `Use the script's setting` (the default), `Always open` or `Never open`. A script's **Properties** window can replace the script's own choice for you, which `Use the script's setting` then follows. Clicking a run in the history always opens or focuses the window. The new window may take keyboard focus for a moment before Transitus hands it back to the window that had it, so a few keystrokes can land in the result window
- The values reach the script in `transitus.args` (`sys.argv` for Python) as text: `true` or `false` for a boolean, the digits of a number, the choices joined with `,` for a `multichoice`. A script converts them itself, for example with `tonumber(transitus.args.retries)`. A value from `--arg` or from a button's arguments wins over the form's answer, which wins over your default from **Properties**, which wins over the script's `default`. An argument the script does not declare passes through unchanged
- A value that does not fit its declaration (not a number, not one of the `choices`, too long, not matching `pattern`) ends a `transitus-cli` run with exit code 2 and names the parameter, before the script starts. A mistake in the block itself, such as an unknown `type` or key, does the same
- A name that looks like a credential (`password`, `token`, `pin` and so on) is refused for every type but `secret`. A `secret` parameter is typed into the form and reaches the script as a [secret handle](#scrollback-and-secrets), never as text, and is never given with `--arg`

#### In the Scripts panel

Every script has **Run (Defaults)** and **Run (Prompt All)**, and **Properties** lists the parameters a script declares:

- **Run (Defaults)** opens the form when the script needs values (see `ask` above), and starts the script at once when it does not. A script without a `transitus:parameters` block starts at once, as before
- **Run (Prompt All)** always opens the form, with the defaults filled in, even when every value has one. Scripts with `ask = "never"` open it only this way
- The form is named for the script, shows each parameter's `label` and `description`, marks required values with `*` and refuses a value that does not fit before it enables **Run**. **Cancel**, Esc or closing the window starts nothing and adds no row to the history. Transitus does not remember answers between runs: the form starts from the defaults each time, your own where you set one in **Properties**
- A `secret` parameter is typed into a field that is always masked. The script gets a [secret handle](#scrollback-and-secrets) in `transitus.args`, never the text; the text is kept in memory for that run only
- The run is bound to the tab that was active when you pressed the button, as for [Tab binding](#tab-binding). With no tab open the panel says so once and the script still starts, but its tab calls fail with `tab_not_bound`
- A [button bar](button-bars.md#script-arguments) button opens the form only when it is marked **Ask for values when pressed**, with its arguments filled in as the defaults to change; any other button never opens it: its arguments are checked against the declarations, and a required value it does not give stops the run with a notice in the bar that names it

See [Script parameters](../cli-scheduling.md#script-parameters) for the exit codes and `--ask`. The scripts in [Script examples and the Python client](../scripting-examples.md) declare their parameters this way

### Change how a script behaves

A script's **Properties** window keeps your own choices for the script, apart from the script file, so they stay when you edit or update the script. Nothing changes until you choose **Save**. **Reset** goes back to what was saved, and **Close** or Esc drops what you did not save

**Behaviors** has two rows. Each has a selector with two lines below it: **Script setting**, what the script declares, and **In use**, what runs use now

| Row | Choices | Replaces |
| --- | --- | --- |
| **Ask for parameters** | `Use script setting`, `When a value is missing`, `Every run`, `Never`. Off for a script that declares no parameters | the script's `ask` line |
| **Open result window** | `Use script setting`, `When a run ends`, `Only when I ask`. **Settings > Automation > Open result window** still decides when it is not `Use the script's setting` | the script's `result_window` line |

Under **Parameters**, each parameter that is not a `secret` has a **Default value** control of its type: a text field, a number field checked against the declared `min` and `max`, a check box, or the declared choices. A value that does not fit the declaration is shown in red with the reason and **Save** stays off until you fix it. **Clear** goes back to the script's own `default`, shown as **Declared default**. A required parameter without any default says what a run does without a value

Values come from, first to last: `--arg` or a button's arguments, the form's answer, your default, the script's `default`

#### Bind a secret parameter to a script secret

A `secret` parameter takes no default. Under **Vault secret** you can bind it to a [script secret](#script-secrets) instead: pick the name from the list, which needs the vault unlocked (**Unlock vault to choose** opens the unlock dialog), or type the name. Only the name is saved, never the value, and the window never shows a value. A run then reads the secret from the vault before the script starts and gives the script a [secret handle](#scrollback-and-secrets), as for a typed secret

- The binding applies only to this script and only to a `secret` parameter. The script is named by its [identity](#the-scripts-identity), which Transitus works out from the file, so a copy of the script or another script gets nothing from it. The script needs no `secrets:read` scope or `secrets` key for a binding, but the secret must allow it
- The secret must list the script in **Credentials > Script secrets** ([Allowed scripts](vault.md#allowed-scripts)). When it does not, the window says so and offers **Allow this script to use NAME**. That asks first, naming the script and the secret, then adds this script and no other to the secret's allowed scripts. It never changes the value. It is not offered while the vault is locked, when the secret does not exist, when the script is already listed or under the policy below
- A bound parameter counts as given, so the form does not open for it. When the form shows every value (`Every run` or **Run (Prompt All)**), it shows the binding, and a value you type there is used for that run only. It is never saved, and the next run uses the binding again
- With the vault locked, a run from the window opens the unlock dialog. **Skip** stops the run, naming the parameter and the secret. A headless `transitus-cli run-script` never asks: it reads the secret with [unattended unlock](vault.md#unattended-unlock) or fails before the script starts. A run that `transitus-cli` forwards to the window cannot read a binding, so a required bound parameter fails it and an optional one is left without a value
- A secret that does not exist or does not allow the script fails the run before it starts, naming the parameter and the secret
- Under the administrator's `ForbidScriptSecrets` policy ([policy reference](../admin/policy-reference.md)) the **Vault secret** control is off with the reason, and no binding is read: a required bound parameter fails the run and an optional one is left without a value

#### Where the choices are kept

The choices of every script are in `script-settings.toml` in the config folder (see [Where files live](settings.md#where-files-live)), under each script's [identity](#the-scripts-identity). **Properties** writes it and every run reads it when it starts, in the window and in `transitus-cli run-script`. You can also edit it by hand:

```toml
version = 1

[[script]]
id = "network/backup.lua"
ask = "always"
result_window = "auto"

[[script.parameter]]
name = "folder"
default = "/srv"

[[script.parameter]]
name = "token"
secret = "netbox-token"
```

- `ask` is `missing`, `always` or `never`, and `result_window` is `auto` or `never`. Leave a key out to use the script's own
- `default` is a text, a whole number, a number, `true` or `false`, or a list of texts for a `multichoice`. `secret` is the name of a script secret
- A file with any mistake (a TOML error, an unknown key, a bad `id` or secret name, a script listed twice, too many scripts or too large) is ignored as a whole and every script runs with its own settings. The **Properties** window and `transitus-cli` say why, and **Save** fails rather than write over the file, so fix it by hand
- A choice that no longer fits after the script changed (the parameter is gone, the default no longer fits its type or range, a binding sits on a parameter that is not a `secret`) is ignored and reported: **Properties** lists it with **Remove stale settings**, and the log and `transitus-cli` warn about it. The rest of the script's choices still apply
- Moving or renaming a script changes its identity, so its saved choices no longer apply to it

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
| `api` | The listed API scopes: `sessions:read`, `sessions:write`, `profiles:write`, `tabs:read`, `tabs:write`, `tabs:exec`, `vault:list`, `secrets:read`, `secrets:write`, `export:write`, `tabs:forward`, `ui:prompt`, `tabs:any`, `tabs:local` | The [API](#the-api) groups |
| `secrets` | Name the listed [script secrets](#script-secrets), exactly; each secret must also allow the script, and reading or writing needs `secrets:read` or `secrets:write` | `transitus.secrets.get`, `set` |
| `filesystem` | Read and write below the listed folders or files. Relative entries start at the script's folder | `transitus.fs.read`, `write`, `list` |
| `exec` | Run exactly the listed programs | `transitus.process.exec` |
| `network` | Open TCP connections to the listed `host:port` endpoints | `transitus.net.tcp_exchange` |
| `vault` | Read the secret of the listed vault entries, and see their user names in `transitus.vault.list` | `transitus.vault.resolve` |

Everything is denied unless listed, and asking for anything else is an error rather than a prompt. An unknown key in the manifest is an error, so a typo cannot widen what a script may do. Paths are resolved before the check, so `..` and symbolic links cannot reach outside the granted folders. Reads, command output and network replies are capped at 4 MiB. A program started with `transitus.process.exec` is ended together with every process it started when the run is cancelled or out of time, and anything it leaves running after it exits is ended too, so a command cannot start a background job that outlives the call (a process that deliberately leaves its process group or job, such as one started with `setsid`, is not caught). A vault secret reaches the script as an opaque value that prints as `<secret>` and never reaches the log. Resolving one needs an unlocked vault (see [Vault](vault.md))

The API scopes are reach, so grant them as carefully as `network` or `filesystem`. `tabs:write` types into the run's tab, which can be an SSH session you are logged in to, and connects saved sessions; with `sessions:write` as well, a script can save a session to any host and connect it. `tabs:exec` is the strongest tab scope: it runs commands on the run's terminal tab and reads what they print, and in exec mode nothing shows in the tab. `tabs:any` widens every tab scope from the run's own tab to every open tab (see [Tab binding](#tab-binding)), so `tabs:write` with `tabs:any` types into every open tab. A local shell runs commands on this computer as you, outside the sandbox, so saving, opening, typing into or running commands in a local shell session also needs `tabs:local`; reading one needs only `tabs:read`. An SSH session to `localhost` is an ordinary SSH session and needs no `tabs:local`. A script that shares a folder in an RDP session it saves needs that folder in its `filesystem` grant, as an absolute path. What each scope allows and what the sandbox does not contain is in [API scopes and the sandbox](../scripting-examples.md#api-scopes-and-the-sandbox)

Python scripts cannot be held to `filesystem`, `exec`, `network` or `vault` grants, so their manifest lists only API scopes and script secret names, for example `# api = ["sessions:read"]`. See [Script examples and the Python client](../scripting-examples.md#the-python-client). A Python script runs with the full rights of your user, so its operating system limits guard against accidents, not against a script out to do harm; on Linux a program it starts that calls `setsid` also escapes the kill at the end of the run (its CPU limit still ends it eventually)

### Tab binding

A run acts on one tab only: the tab it was started from. Transitus enforces this for every language: a Python run's binding is kept with its token inside Transitus, and no API call widens it. A Python script is still not sandboxed, so like any program you run it is trusted not to go around the API

| How the run starts | The tab it is bound to |
| --- | --- |
| **Run (Defaults)** or **Run (Prompt All)** in the Scripts panel | The active tab of the window you used last |
| A [button bar](button-bars.md) button that runs a script | The tab the button was pressed in, also when it is not the active one. The bar acts on the active tab of the window you used last, whatever it shows, and greys out the button of a script that acts on its own tab (`tabs:read`, `tabs:write` or `tabs:exec` without `tabs:any`) when that tab is an RDP desktop, a file manager, not connected, or a local shell and the script lacks `tabs:local` |
| `transitus-cli run-script --tab TAB` | The tab `TAB` names, see [Run scripts from the command line](cli-and-scheduler.md) |
| `transitus-cli run-script` without `--tab`, or with no tab open | No tab |

- A call on another tab fails with `tab_out_of_scope`, and a run bound to no tab fails every tab call with `tab_not_bound`. The calls that act on a tab are `tabs.disconnect`, `tabs.forwards`, `tabs.add_forward`, `tabs.remove_forward`, `send_text`, `send_keys`, `read_screen`, `read_scrollback`, `read_text`, `wait_for`, `run_command`, `button_bars.invoke`, `broadcast.send` and a `ui` question that names a `tab`
- `broadcast.send` must name the run's tab with `target = { kind = "tabs", tabs = { TAB } }`; the other targets (`current_tab`, `all_tabs_in_window`, `all_tiles_in_view`, `group`) can reach other tabs and are refused
- `tabs.list`, the `sessions`, `folders` and `profiles` groups, `vault.list`, `vault.find`, `secrets.get` and `secrets.set` work as before, and a `ui` question without a `tab` opens in the window of the run's tab
- A tab the script opens itself with `sessions.connect` is another tab: acting on it needs `tabs:any`
- A local shell tab also needs `tabs:local` for `send_text`, `send_keys`, `run_command` (shell mode only: exec mode needs an SSH tab) and `button_bars.invoke`, and a `broadcast.send` whose target includes a local shell tab fails with `tab_out_of_scope` without sending anything. `tabs.list` marks such a tab with `local_shell: true`
- Once the run's tab is closed, or when it is a restored tab that has not connected yet (connect it, then start the script again), its next tab call fails with `tab_gone`
- A script learns its tab with `transitus.run.info()`, which needs no scope and returns `tab` (the tab id, or null), `any_tab` (true with `tabs:any`), `attended` (whether you can answer a dialog) and `label` (the script's name). Pass `tab` on to the tab calls: nothing fills it in for you. A script that works from the Scripts panel, a button or `transitus-cli run-script --tab` needs no tab argument of its own

To let a script act on every tab, add `tabs:any` to its manifest. The script's **Properties** window shows it as `tabs:any (can act on any tab)`:

```lua
-- transitus:capabilities
-- api = ["tabs:read", "tabs:write", "tabs:any"]
```

#### While a script runs

A run that Transitus starts from the Scripts panel or a button holds the tab it is bound to until it ends, so nobody types into the tab while the script does. Only terminal and VNC tabs are held (SSH, Telnet, serial, local shell and VNC); RDP and file tabs are not, and a run bound to no tab holds nothing. A run started by `transitus-cli` never holds a tab

A held tab shows a card over its terminal: `Running <script>`, a ring with the percentage and the message from [`run.set_progress`](#show-progress-and-a-result) (`In progress` while the script reports none), the time elapsed and **Cancel script**. The card also covers the tab in a detached window and in a tile. **Cancel script** only asks the run to stop: the button reads `Cancelling...` and the tab stays locked until the run has ended.

- Blocked in a held tab: typing, paste (Ctrl+Shift+V and the menu), the mouse reaching a program in the terminal, focus reports, **Send to sessions**, a button of a [button bar](button-bars.md) that sends text or runs a script (a second script cannot start there; the notice names the running one), **Disconnect**, **Reconnect** and **Send keys** in the tab menu, **Disconnect** and **Reconnect** in the status bar, and Enter to reconnect. The send panel and the bars say that a script is running in the tab
- Still usable: the wheel to scroll back, every dialog (host key and password prompts, questions of the script), the other tabs and the rest of the window. The card takes every click over the tab, so you cannot select text with the mouse in a held terminal; copy it after the run, or read it from the run's output
- Closing the tab asks first: the tab's close button, middle click, Ctrl+W, **Close other tabs** and the two tab menu entries that close the tabs to one side, closing a tile and closing all tabs show `Cancel the running script?` and name the script. **Cancel script and close** cancels the run and closes the tab or tabs; **Cancel** leaves everything open. Several held tabs are asked about in one question. Closing the window of a detached tab with the window's own close button cancels the script and closes its tabs without this question. A remote end that closes the session releases the tab as before
- Detaching a held tab to its own window keeps the lock and the card; a VNC tab's monitor window shows a banner instead
- A tab is held by one run: starting another script on it from the Scripts panel or a button is refused with a notice that names the running script. The tab is free again when the run ends, however it ends
- Another program that writes to the held tab through the API (`send_text`, `send_keys`, `run_command`, `button_bars.invoke`, `disconnect`) fails with `tab_busy`; reads such as `read_screen` and `read_text` still work. The run that holds the tab is not affected. `broadcast.send` and the send panel leave a held tab out and say how many tabs they skipped, for example `1 tab skipped: a script is running in it`
- A run bound to a tab with `tabs:any` still holds only that one tab, not the tabs it opens or acts on

### Sessions scripts may not read

Uncheck **Scripts may read this tab** in a session's properties (see [Sessions](sessions.md)) to keep the text of its tabs from every script, from `transitus-cli` and from the local API, whatever scopes they hold. The API shows the choice as `scripts_read_blocked: true`:

- `tabs.read_screen`, `read_scrollback`, `read_text`, `wait_for` and `run_command` on its tabs fail with `permission_denied` ("this session does not let scripts read its tab"), and `run_command` types nothing
- Sending input (`send_text`, `send_keys`, `broadcast.send`, `button_bars.invoke`) still works, and so do your own panels, the send panel and copying from the tab
- Each call reads the saved session, so blocking or allowing applies to tabs that are already open. A quick-connect tab has no saved session and is always readable. A `wait_for` that was already waiting when the block was set keeps waiting until it matches or times out
- `sessions.get` shows `scripts_read_blocked: true` while it is set. `sessions.create` and `sessions.update` take it, and an update without it keeps what is stored. Setting it to `false` needs an attended run (one you can answer a dialog in), so a scheduled or other unattended script cannot lift a block you set

### Grant capabilities to a script without a manifest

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

An administrator policy that turns the [local automation API](#the-local-automation-api) off still stops Python runs, granted or not. The grants file cannot turn on anything a manifest could not

## Built-in scripts

The installed package carries a read-only `builtin-scripts` folder of ready-made scripts. It sits next to the `transitus` program (Windows installer, portable zip, tarball) or in `../lib/transitus` beside it (deb, AppImage). Without that folder, for example in a build run from the source tree, there are no built-in scripts and nothing is shown or reported

- The Scripts panel lists them in a **Built-in** group below your own scripts. **Run (Defaults)**, **Run (Prompt All)** and **Properties** work as for your scripts: the parameter form, the tab the run is bound to and the permissions shown in Properties are the same, and your choices in Properties apply to the built-in script under its `builtin:` identity
- A button hook names one as `builtin:` followed by its path inside the folder, for example `builtin:linux/<script>.py`. The script picker of the button bar editor offers these names after your own. A name without the prefix never reaches into the built-in folder
- Built-in scripts cannot be edited where they are. **Copy to my library** copies the one file to `sysadmin/` in your script folder (the folder the Scripts panel shows, `<script folder>/sysadmin/<file name>`) and says where it went. A copy never replaces a file: if the name is taken the copy is called `<name>-copy`, then `<name>-copy-2` and so on up to `-99`. Edit the copy and run it from your own list
- A built-in script gets only what its manifest declares. A script without a manifest gets nothing, and the [grants file](#grant-capabilities-to-a-script-without-a-manifest) does not apply to the built-in folder. Helper code (`lib`) and test folders next to the scripts are never listed or run

## The local automation API

Transitus serves the same API to programs on your machine over a per-user named pipe on Windows, or a Unix socket in `$XDG_RUNTIME_DIR` on Linux. It is on by default and is switched under **Settings - Automation - Automation API**. Access is limited to your user by the operating system and by a token kept in your OS keyring; Python scripts get a short-lived token limited to their manifest's scopes. An administrator can turn it off: see [Local API policy](../admin/local-api-policy.md)

Script output goes to the run's window only (open it from **Script Run History**), never to the application log, and a run's log is capped in lines and line length

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "The scripts folder could not be read: ..." | The folder is not readable | Check permissions on the `scripts` folder |
| "Scripting is not available: the automation API could not be opened" | The stores could not be opened | Check the data folder and restart |
| `permission_denied` error in a script | The manifest does not grant what the script uses, for example ``needs the `sessions:read` API scope`` | Add the entry or scope to `transitus:capabilities` |
| ``script secret `NAME` is not listed in this script's manifest`` | The manifest's `secrets` key does not name the secret | Add the name to `secrets`. See [Script secrets](#script-secrets) |
| ``script `SCRIPT` is not allowed to use script secret `NAME` `` | The secret's allowed scripts do not name this script, or the script was renamed or moved | Allow `SCRIPT` for the secret in the vault. See [The script's identity](#the-scripts-identity) |
| ``no script secret `NAME` `` | No script secret has the name, or it was renamed | Create it, or fix the name in the script |
| `only a script run can read script secrets` | The caller is not a script Transitus or `transitus-cli` runs, for example a program using the per-install token | Run the code as a script |
| `your administrator does not allow scripts to use script secrets` | The `ForbidScriptSecrets` policy is on | Ask your administrator, see the [policy reference](../admin/policy-reference.md) |
| `tab_out_of_scope` error: `this run is bound to tab 3 and may not act on tab 7` | The script acts on a tab other than the one it was started from, or broadcasts to a target that is not its tab | Start it from the tab it should act on, or add `tabs:any` to its manifest. See [Tab binding](#tab-binding) |
| `tab_not_bound` error | The run has no tab: `transitus-cli` without `--tab`, or no tab was open | Pass `--tab`, start it from a tab, or add `tabs:any` |
| `tab_out_of_scope` error: ``reaches local shell tab 4`` | The script types into, runs a command in or broadcasts to a local shell tab without `tabs:local` | Add `tabs:local` to its manifest if it should reach local shells. See [Tab binding](#tab-binding) |
| `tab_gone` error | The run's tab was closed while it ran, or is a restored tab that has not connected yet | Start the script again from an open, connected tab |
| `tab_busy` error: `tab 3 is in use by the script ... until it ends` | A script that Transitus started holds the tab, and another program or script tried to type into it, run a command in it, press a button in it or disconnect it | Wait for the script to end or cancel it from the card on the tab; reads still work. See [While a script runs](#while-a-script-runs) |
| "Grant void: the script changed since it was granted" | The script was edited after its grant was written | Check the change, then copy the new SHA-256 into `script-grants.toml` |
| "The grants file script-grants.toml is invalid and grants nothing: ..." | A mistake in the grants file, named after the colon | Fix that entry; every grant is off until the file is valid |
| `the script exceeded its time limit` (or memory, or instruction limit) | A run passed one of the limits | Simplify the script, or give waits a `timeout_ms` |
| `... is locked by the administrator policy` | The write changes a locked field | Leave that field unchanged |
| `local shell sessions are turned off by the administrator policy` | The administrator turned local shells off, so no script can save or open one | Ask your administrator, see [Local shell policy](../admin/local-shell-policy.md) |
