# Script API reference

Audience: users

The calls a Lua, JavaScript or Python script makes on the `transitus` object, with what each needs and returns. For running a script and the first steps see [Scripting](scripting.md); for what a script is allowed to call see [Capabilities](scripting-capabilities.md)

## The API

The global `transitus` object has these groups. Every call takes a table (Lua) or an object (JavaScript) of named parameters:

| Group | Calls |
| --- | --- |
| `transitus.api` | `version`: `{ major, minor }`, 1.8 in this release. A new minor number only adds calls, parameters or events, or fields to a result that used to be null; a removal or change bumps the major number. A security fix is the exception: it may refuse a call that an earlier minor number accepted |
| `transitus.run` | `info`: the run's own binding, see [Tab binding](scripting-capabilities.md#tab-binding); `set_progress` and `set_result`: how far the run is and what it found, see [Show progress and a result](#show-progress-and-a-result) |
| `transitus.sessions` | `list`, `get` (what the session stores), `get_effective` (what a connect resolves, with where each value comes from, see [Profiles](#profiles)), `create`, `update`, `move`, `delete`, `connect` |
| `transitus.folders` | `list`, `create`, `rename`, `move`, `delete` (empty folders only) |
| `transitus.profiles` | `list`, `get`, `get_default`, `create`, `update`, `delete`, `set_default`, each for one `kind`: `color`, `highlight`, `keepalive`, `key_mapping`, `ssh_config`, `button_bar` or one of the eight protocol profile kinds `protocol_ssh`, `protocol_sftp`, `protocol_scp`, `protocol_telnet`, `protocol_serial`, `protocol_rdp`, `protocol_vnc` and `protocol_ftp` |
| `transitus.tabs` | `list`, `disconnect`, `send_text`, `send_keys`, `read_screen`, `read_scrollback`, `read_text` (read history in pages that continue where the last read ended, see [Read terminal text](#read-terminal-text)), `wait_for`, `run_command` (run a command and get what it printed, see [Run a command on a tab](#run-a-command-on-a-tab)) |
| `transitus.broadcast` | `send`, the same as [Send to several sessions](broadcast.md); `send` takes `keys: true` to read `{key:NAME}` tokens as the send panel does (not together with `line_ending`) |
| `transitus.button_bars` | `list`, `invoke` (`tab`, `bar`, `button`; `answers` gives the values of the button's `{prompt:Label}` questions by label and `use_defaults = true` lets the rest take their defaults, see [Button bars](button-bars.md)) |
| `transitus.vault` | `list` entry ids, plus the user name of the entries the manifest `vault` key lists while the vault is unlocked (a locked vault gives ids only); `find` maps entry labels to ids, see [Find a vault entry by label](#find-a-vault-entry-by-label); `set_tags` and `clear_tags` change an entry's tags, see [Tag a vault entry](#tag-a-vault-entry). Credential secrets are never returned by the API |
| `transitus.secrets` | `get` the value of a script secret, `set` (create or replace) one, see [Script secrets](scripting-secrets.md#script-secrets) |
| `transitus.export` | `write` an encrypted export file of the saved configuration, see [Write an export](#write-an-export) |
| `transitus.import` | `apply`: preview an export file, or import it once you confirm, see [Import an export file](#import-an-export-file). In Python it is `client.import_`, because `import` is a Python keyword |
| `transitus.ui` | `confirm`, `select`, `choose`, `checklist`, `input`, `form`, `secret`: ask the user a question in a dialog, see [Ask the user](scripting-dialogs.md#ask-the-user) |

`tabs.list` reports each open tab with a `kind` of `terminal` (SSH, Telnet and serial), `remote_display` (RDP and VNC) or `files` (SFTP, SCP and FTP file managers), and its connection state. Only terminal tabs take `send_text`, `send_keys`, `read_screen`, `read_scrollback`, `read_text`, `wait_for` and `run_command`, except that a VNC tab also takes `send_text` and `send_keys` as key presses; on the other kinds they fail with `invalid_request`. `send_text` and `send_keys` return `{ skipped }`, the number of characters a VNC desktop has no key for and that were left out (0 for a terminal tab). `tabs.disconnect` works on every kind. A script that switches on `kind` should handle values it does not know

`tabs.wait_for` always needs `timeout_ms`; a call without it is rejected. A write that changes a field an administrator locks is rejected with an error that names the field, instead of being ignored. Scripts receive their arguments as `transitus.args`, text in Lua and JavaScript. A Python script reads them as `Run.args` (`from transitus import Run`), a read-only mapping typed by the script's [parameter declarations](scripting.md#script-parameters): an `integer` is an `int`, a `boolean` a `bool`, a `multichoice` a tuple of texts, while an undeclared name and a `secret` handle stay text. `Run.args.texts` holds every value as text, and the runner still passes the same values as `name=value` words of `sys.argv`. Arguments come from the [parameter form](scripting.md#script-parameters) of the Scripts panel, from `transitus-cli run-script --arg KEY=VALUE` or from a [button bar](button-bars.md#script-arguments) button that runs the script, which sets up to 8 fixed `name=value` pairs (names of letters, digits, `_` and `-`, values of at most 256 bytes). `--arg` and a button refuse a name that looks like a credential; secrets belong in the vault and are read with `transitus.vault.resolve` or, for a token a script sends itself, as a [script secret](scripting-secrets.md#script-secrets), not passed as arguments. A password you type for one run, such as the one `sudo` asks for, goes through `ui.secret` instead, see [Scrollback and secrets](scripting-secrets.md#scrollback-and-secrets)

The exact names and types are generated from the API model: `crates/transitus-script/typings/api.d.ts` for JavaScript, `api.luals.lua` for Lua language servers and `api.pyi` for Python, in the same folder, and `crates/transitus-script/schema/api.v1.json` as JSON Schema. The JavaScript and Lua typings also describe what only those two engines provide: the [capability-gated](scripting-capabilities.md#capabilities-what-a-script-may-touch) `transitus.fs`, `transitus.process.exec`, `transitus.net.tcp_exchange` and `transitus.vault.resolve`, `transitus.args` and `console` (JavaScript) or `print` (Lua), each with the manifest entry it needs
## Session settings

The `protocol` of a session is an object with a `protocol` field (`Ssh`, `Telnet`, `Serial`, `Rdp`, `Vnc`, `Sftp`, `Scp` or `Ftp`) and that protocol's settings, and the typings describe every one of them: for SSH the `username`, auth method, jump host or proxy, file transfer mode and the `options` (port forwards, port knock, agent and X11 forwarding, inline algorithms, Kerberos delegation, smart card key), for SFTP and SCP the same settings as SSH (the terminal-only ones are not used), for FTP the `security` (`Plain`, `ExplicitTls` or `ImplicitTls`), `username`, `passive` and proxy (a port left out follows the resolved security: 21, or 990 for implicit TLS), for RDP the security mode, monitors, display scale and channels (clipboard, shared folder with its read-only switch, smart card), for VNC the security type, view-only, scale and clipboard, and the port settings for serial. Editors complete and check these names. A setting the typings mark optional (`?`) can be left out: the session then inherits it from the protocol profile it names (`protocol_profile`, the id of a profile of the session's own protocol; a profile of another protocol or one that does not exist is refused with `invalid_request`) or, naming none, from a profile of its protocol that carries one of its `tags` (see [Profiles applied by tag](profiles.md#profiles-applied-by-tag)), else from the default profile of its protocol, and below that from the built-in value. That holds for the port, the credential, the user name, the jump host or proxy and the port forwards too: a `sessions.create` or `sessions.update` without `port`, `credential`, `proxy` or `forwards` inherits them, it does not mean none. To override a value to nothing, say so: `"direct"` for `proxy`, `"none"` for `credential`, `[]` for the forwards and an empty string for the user name. `sessions.get` returns only what the session stores, so an inherited setting is absent there and an explicit `"direct"`, `"none"` or `[]` is still shown; `sessions.get_effective` returns what a connect would use. `sessions.update` replaces `protocol_profile` like every other field, so pass back what `sessions.get` returned to keep it (without one the session follows the default profile of its protocol). A session also has a one-line `description` (a line break in it becomes a space when saved) and free-form multi-line `notes`; both are optional on `sessions.create`, and `sessions.update` replaces them like every other field, so pass back what `sessions.get` returned to keep them. The `tags` follow the rules of the Tags field in the dialog (at most 32, each 1 to 256 characters without control characters or commas, an exact repeat dropped, `Core` and `core` being two tags, and the result sorted without regard to case): `sessions.create` and `sessions.update` refuse others with `invalid_request`, but an update that leaves the stored tags as they are is not checked again. A session also has an optional `accent`, one of `red`, `orange`, `yellow`, `green`, `teal`, `blue`, `purple`, `pink` or `gray` (any other name is refused with `invalid_request`); `sessions.update` replaces it like every other field, so a session passed back without `accent` loses its color. The terminal choices of a session (color, highlight and keepalive profiles, logging, copy on select, cursor blink, scrollback lines, tab title) and its position in the session tree are not part of the API, apart from `scripts_read_blocked` (see [Sessions scripts may not read](scripting-capabilities.md#sessions-scripts-may-not-read)): `sessions.update` leaves what the GUI stored for them untouched, and `sessions.get_effective` shows the terminal values the session resolves to

The port knock of an SSH, SFTP or SCP session is `options.knock`, a list of steps `{ port, protocol, delay_ms }`: `port` is 1 to 65535, `protocol` is `"tcp"` (the default) or `"udp"`, and `delay_ms` is the pause after the step in milliseconds, 0 (the default) to 10,000. A list has at most 16 steps and its pauses add up to at most 60,000 ms. A session without `knock` inherits the sequence of its protocol profile, and `[]` sends no knock whatever the profile sets, like `[]` for the forwards. `sessions.create` and `sessions.update` check the sequence like a profile write: one that breaks a limit is refused with `invalid_request` and a `port knock:` problem that names the step (never a port). `sessions.get` returns the ports in clear text, so a script that holds `sessions:read` can read the sequence. See [Port knocking](sessions.md#port-knocking) for what is sent and to which host

## Profiles

`profiles.get` returns a profile in full, and `profiles.create` and `profiles.update` take one: an object with the same `kind` as the call, holding the fields the profile has when stored (see the typings for each kind). `profiles.create` may leave out `id` and `schema_version`: the API gives a new profile its own id and sets the schema version, and whatever a script sends for them is ignored (`update` still takes a full profile); `update` replaces the profile named by its `id` parameter. Reading profiles needs `sessions:read`; creating, changing, deleting and setting defaults need `profiles:write`. A button bar whose new or changed button text types a vault entry (`{vault:...}` or `{vault-user:...}`) also needs that entry, see [Scripts that assign credentials](scripting-capabilities.md#scripts-that-assign-credentials)

A profile is checked as in the profile editors before it is saved: its name must be unused among the profiles of its kind (ignoring case) and at most 80 characters, keepalive intervals and payloads and key mapping bindings must be within the editor's limits, highlight rules must compile, and an SSH algorithm profile may list only algorithms Transitus supports and legacy ones only when it allows them. A rejected write changes nothing and fails with `invalid_request` naming each problem. A color with a channel outside 0 to 255 or a button with an invalid string is rejected the same way. A highlight rule color (`fg`, `bg`) is an RGB object `{ "r": 255, "g": 0, "b": 0 }`, an ANSI palette color `{ "palette": 9 }` (0 to 15, a higher number is refused naming the rule) or a theme role `{ "role": "danger" }` (`success`, `warning`, `danger` or `info`); palette and role colors follow the tab's color profile and high-contrast palette (API 1.2, see [palette and role colors](highlighting.md#palette-and-role-colors)). A highlight rule may also set `group` (a capture group number, 1 to 32) to color only that group of each match instead of the whole match (see [capture groups](highlighting.md#capture-groups)); 0, a group the pattern does not have and a number above 32 are refused naming the rule. A highlight profile reads back with `schema_version` 1 while it uses only RGB colors and no group, and 2 once it uses a palette or role color or a group

`profiles.delete` refuses a profile that saved sessions use, naming some of them, unless the call says what they use instead: `replacement` is the id of another profile of the same kind, or `use_default = true` points them at the default. It returns how many sessions were reassigned. `profiles.set_default` makes a profile the default of its kind, and without an `id` it leaves the kind with no default; deleting the default profile clears it. `profiles.get_default` takes a `kind` and returns the default profile as `{ id, name }`, or nothing (`nil` in Lua, `null` in JavaScript and `None` in Python) while the kind has none. A button bar's default is the default bar. Terminals that are already open are not updated when a profile changes

The eight protocol kinds (`protocol_ssh`, `protocol_sftp`, `protocol_scp`, `protocol_telnet`, `protocol_serial`, `protocol_rdp`, `protocol_vnc` and `protocol_ftp`) hold what sessions of one protocol inherit. A profile has a `name`, optional `tags` (the session tags it is applied by, see [Profiles applied by tag](profiles.md#profiles-applied-by-tag), checked by the same rules as the `tags` of a session, and a write that leaves the stored tags as they are is not checked again; a profile reads back with `schema_version` 1 without tags and 2 with them) and the groups its protocol uses (`endpoint`, `login`, `connect_through`, `ssh`, `ssh_extras`, `cleartext`, `telnet`, `serial`, `rdp`, `vnc`, `remote_desktop`, `ftp`, `terminal`, `keepalive` and `tab_title`; the typings list them per kind), and each group holds only the units the profile sets: a unit left out inherits from the layer below, and `"direct"`, `"none"` and `[]` set a unit to nothing. An SSH, SFTP or SCP profile holds the port knock as `ssh.knock`, with the same steps and the same absent and `[]` meanings as on a session. An SSH, Telnet or Serial profile holds `terminal.cursor_blink` (a boolean, built-in `true`) and `terminal.scrollback_lines` (a whole number, built-in 10,000, `0` keeps no history). A knock that breaks a limit is refused with `invalid_request` and a `port knock:` problem that names the step. A `scrollback_lines` above 100,000 is stored as written and the terminal uses 100,000, and `sessions.get_effective` reports the stored number, unless the administrator [caps the history](../admin/terminal-scrollback-policy.md): a larger stored value is still accepted, and `get_effective` then reports the cap with the source `policy` (the API reads the cap when Transitus or the CLI run starts). Each protocol also has a read-only built-in profile (`Built-in (SSH)` and so on) that holds the built-in values. It is listed and read like any profile, and `profiles.update` and `profiles.delete` refuse it with `invalid_request`: create a profile of your own instead. The [managed profiles](profiles.md#managed-profiles) an administrator provides are listed, read and refused the same way. In `profiles.list` and `profiles.get_default` a built-in summary carries `builtin: true` and a managed one `managed: true`

For the protocol kinds `profiles.set_default` and `profiles.get_default` work on the default profile of the protocol, the one sessions of that protocol inherit from while they name none (the built-in profile may be the default, and no default leaves sessions on the built-in values); the default of one protocol never changes another, and `use_default = true` of `profiles.delete` points sessions at it. The `color`, `highlight`, `keepalive`, `key_mapping` and `ssh_config` kinds have no default of their own: it is a unit of the protocol profiles (`terminal.color_profile`, `terminal.highlight_profile`, `keepalive.keepalive_profile`, `terminal.key_mapping_profile` and `ssh.algorithms`), so `profiles.set_default` and `profiles.get_default` fail for those five with `invalid_request` naming the protocol kinds, and a script sets the unit on a `protocol_*` profile instead

Writes to protocol profiles obey the administrator's locks and the connect-through chain check as the session editor does. A profile that turns on something a lock forbids (SSH forwarding, agent or X11 forwarding, RDP clipboard, drive or smart card redirection, RDP without NLA, a jump host or proxy) is refused with `permission_denied` naming the lock, and so is making such a profile the default, pointing sessions at it (`protocol_profile` of a session, or `replacement` of `profiles.delete`), and a session that inherits the value; a write that makes a saved session connect through itself is refused with `invalid_request` naming the chain. A refused write changes nothing. A script may not turn `allow_cleartext_credential` on for a session or a profile: that is refused with `permission_denied` and a message that says to enable it in the session or profile editor, where the risk is confirmed. Setting it to `false` or removing it works, and a value already stored stays when other settings are edited

The RDP drive share rule of a Lua or JavaScript script covers profiles as well as sessions: a folder that `profiles.create` or `profiles.update` shares must be an absolute path inside the script's `filesystem` grant, and a share the server may write is refused when it lies in or contains a script folder (see [Capabilities](scripting-capabilities.md))

`sessions.get_effective` takes a session `id` and needs `sessions:read`. It returns the `id`, `name`, `protocol` (`ssh`, `sftp`, `scp`, `telnet`, `serial`, `rdp`, `vnc` or `ftp`), `host` or `device`, the `parent` profile the values come from (`{ kind: "profile" | "default_profile", id, name }`, `{ kind: "tag_profile", id, name, tag }` for a profile one of its tags applies, or `{ kind: "none" }`), `notices` (such as a named profile that is gone, in which case a tagged or the default profile of the protocol is used, or several profiles or vault entries that carry one of its tags, in which case the first by name is used), `settings` with every unit resolved, grouped as above (a group the protocol does not use is absent; the terminal choices are under `terminal`, `keepalive` and `tab_title`), and `sources`. `sources` is flat: the key is `<group>.<unit>`, such as `endpoint.port` or `login.credential`, and the value says where the unit came from, `{ source: "session" }`, `{ source: "profile", id, name }`, `{ source: "tag_profile", id, name, tag }`, `{ source: "tag_credential", id, tag }` (the vault entry one of the session's tags gives its unset credential, by id only, see [Credentials applied by tag](vault.md#credentials-applied-by-tag); in the app it follows what the vault knows of its tags since its last unlock, and a headless run knows none), `{ source: "default_profile", id, name }`, `{ source: "policy" }` (the session logging default when the administrator locks it, applied to `terminal.logging` of a session that sets nothing; the headless CLI loads no administrator settings and reports none) or `{ source: "built_in" }`. Credentials appear only as vault entry ids, never as secrets, here and in every profile: the API shows no more of a credential than the stored session or profile does

## Events

The API's event stream carries `session_created`, `session_updated`, `session_deleted` and the same three for folders, with ids only. They are sent for every change to the session tree, whoever made it: a script or RPC client, an edit in the window (create, rename, move, delete, duplicate, saving in the session editor) or another program writing the data folder. Each change is reported once, and a write that leaves a session or folder unchanged reports nothing. Changes made by another program are noticed by polling and arrive within about two seconds

Profile writes made through the API send `profile_changed` (for a create, an update and a delete) with the kind and id, and `profile_default_changed` with the kind. Edits made in the profile editors are not announced. Open tabs follow a profile write made through the API at once, as after a save in the profile editors
## Show progress and a result

A run can tell Transitus how far it is and what it found (API 1.3). Both calls need no scope and are shown with the run: the progress on the card over the tab (see [While a script runs](scripting-capabilities.md#while-a-script-runs)) and as a percentage in the **Script run history** row, and the result in the run's window, where it replaces the plain output as the first thing you read

| Call | Takes | Shows |
| --- | --- | --- |
| `run.set_progress` | `fraction` (0 to 1; leave it out when the script cannot tell how far it is, and the card shows it as working), `message` (what the script is doing now, one line of up to 200 characters) | A ring with the percentage and the message on the card; the percentage and the elapsed time in the history row |
| `run.set_result` | `status` (`success`, `warning`, `error` or `info`; leave it out to follow how the run ends), `summary` (up to 4000 characters, line breaks kept), `rows` (up to 40 `{ label, value }` lines, a label of up to 80 characters and a value of up to 1000), `sections` (up to 16 `{ title, text, rows, monospace }`; a title of up to 120 characters, a text of up to 65,536, up to 40 rows, `monospace` for command output) | The run window's **Summary**, with a pill for `success`, `warning` or `error`, and one collapsible section per entry |

- A Python script talks to the host over the local API, which accepts about 50 requests a second per connection (a burst of 100) and answers a faster caller with `resource_limit` (code -32010, `too many requests, slow down`). The Python client waits and sends such a request again (50 ms, doubling to 1 s, 8 tries) before it raises the error. Report progress when it moved by about 1% or after a quarter of a second, not on every item of a long loop
- The last call wins: each call replaces the one before it as a whole, so repeat the `fraction` when you only change the `message`, and send the whole result again when it changes. A script may call `set_result` at any time, also before it ends, and the window follows
- The texts are plain text: control characters and text direction marks are removed and nothing is interpreted as markup. All texts of one result together may hold up to 262,144 characters. A `fraction` outside 0 to 1, a text over its limit and more rows or sections than allowed fail with `invalid_request` naming the limit, and the previous progress or result stays
- Text that holds a [secret handle](scripting-secrets.md#scrollback-and-secrets) and the values typed for the run through `ui.secret` are replaced by `<secret>` before they are shown or kept in the history. Over the local API the connection's own bearer token is replaced too. Only the whole value is matched, so do not print a part of a secret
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
from transitus import ResultStatus, Run

Run.progress(0.5, "half way")
Run.result(status=ResultStatus.SUCCESS, rows=[{"label": "Hosts", "value": "12"}])
```

`Run.progress` and `Run.result` check the limits above before the call and clamp a `fraction` to 0 to 1. In a loop, `with Progress("Syncing") as progress: progress.update(done / total)` sends at most four updates a second and a final 100 percent when the block ends cleanly. Over an explicit client the calls are `client.run.set_progress(...)` and `client.run.set_result(...)`, see [the Python client](script-examples.md#advanced-explicit-client)

[Bulk-create sessions from a CSV file](script-examples.md#bulk-create-sessions-from-a-csv-file) shows both calls in a loop. The [built-in scripts](builtin-scripts.md) report their steps this way

## Dialog limits

The dialogs of `ui` check their text before they open, and a dialog over a limit fails with `invalid_request` naming it (the host never shortens text for you)

| Part | Limit |
| --- | --- |
| Title | 120 characters |
| Message | 4000 characters |
| Options of a select or checklist | 1 to 200, each with a unique value |
| Option value, label and description | 200 characters each |
| Buttons of a choose dialog | 2 to 6 |
| Fields of a form | 1 to 32 |
| Form field name | 64 characters |
| Typed answer | 4096 bytes (1024 bytes for a secret) |

The Python helper of the [built-in scripts](builtin-scripts.md) clips an option label and description to 200 characters with a trailing `...` and refuses an option value over the limit, because the value comes back as the answer

## Run a command on a tab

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
| `secret_input` | None | `{ handle, prompt }`: in shell mode the [secret](scripting-secrets.md#scrollback-and-secrets) behind `handle` is typed once, with Enter, when the last output line matches the regex `prompt` and is not the echo of the command line itself. A program that asks the same question again on a later line has refused the secret: the call then fails at once with `permission_denied`, the program gets Ctrl-C and the secret is not typed a second time. The tab stays busy until its prompt shows again after the Ctrl-C, for at most 5 seconds, so another `run_command` on it meanwhile fails with `unavailable`. In exec mode it is the command's input, with a line break after it |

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
## Read terminal text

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
## Find a vault entry by label

`vault.find` turns vault entry labels into ids, for a script that names the credential of a session by its label (for example from an inventory). It needs the `vault:list` scope and takes `labels`, 1 to 256 labels of at most 128 characters each. The labels are matched exactly and case-sensitively after trimming. The result holds one match per label, in the order asked: `{ label, id }` with the id of the one entry that has the label, or `id` null with a `reason`

- `missing`: no entry has the label
- `ambiguous`: several entries share the label (labels need not be unique), so none is picked
- `unavailable`: the vault was not unlocked since Transitus started, or there is none. A headless run (`transitus-cli run-script` without a window) unlocks the vault with its [unattended key](vault.md#unattended-unlock) and gets `unavailable` without one. Leave the credential of the session unchanged and report it

Only the labels asked for are answered: there is no way to list labels, and no user name or secret comes back. Labels stay encrypted on disk; Transitus reads them when you unlock the vault and keeps them in memory, also after the vault locks, until it exits. A rename made by another process shows after the next unlock, and an entry deleted by another process is never returned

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

## Tag a vault entry

`vault.set_tags` and `vault.clear_tags` change the tags of a vault entry, the tags that pick the credential of a saved session that has none of its own (see [Credentials applied by tag](vault.md#credentials-applied-by-tag)). They need the `credentials:write` scope, which no other scope includes and nothing grants by default. The scope alone does not let a script add a tag: it also needs the entry under `vault` in its manifest, or the scope `credentials:assign`, see [Scripts that assign credentials](scripting-capabilities.md#scripts-that-assign-credentials)

| Call | Parameters | Result |
| --- | --- | --- |
| `vault.set_tags` | `id`, `tags` | `{ id, tags }` with the tags as stored |
| `vault.clear_tags` | `id` | `{ id, tags }` with `tags` empty |

- `id` is an entry id from `vault.list` or `vault.find`. An id no entry has fails with `not_found`
- `tags` replaces every tag the entry has. The rules are those of the **Tags** tab: 1 to 32 tags, each trimmed, 1 to 256 characters without commas or control characters. Case matters, an exact repeat is dropped and the result is sorted. Anything else fails with `invalid_request` and changes nothing. An empty list fails too; use `vault.clear_tags` to remove the tags
- Only the tags change. The password or key, the name and the user name stay as they are, and the result never holds them
- The vault must be unlocked. A locked vault fails with `unavailable`; a run you attend in the window asks you to unlock it first, and a headless run (`transitus-cli run-script` without a window) unlocks it with its [unattended key](vault.md#unattended-unlock)

A tag decides which password or key a tagged session sends when it connects, so give `credentials:write` only to scripts you trust with that choice. Taking a tag away can make a session sign in with another entry that has the tag, and then the script needs that entry too. A tag change that leaves a session only the login of its protocol's default profile needs nothing more

```lua
-- transitus:capabilities
-- api = ["vault:list", "credentials:write", "credentials:assign"]

local found = transitus.vault.find{ labels = { "netops-ro" } }
local id = found.matches[1].id
if id then
  local entry = transitus.vault.set_tags{ id = id, tags = { "core", "lab" } }
  print("tags", table.concat(entry.tags, ", "))
end
```

## Change the forwards of a tab

`tabs.forwards`, `tabs.add_forward` and `tabs.remove_forward` list, start and stop the port forwards of a connected SSH tab, as the **Forwards** window does. They need the `tabs:forward` scope, which no other scope includes because a forward opens a listener

| Call | Parameters | Result |
| --- | --- | --- |
| `tabs.forwards` | `tab` | The running forwards, oldest first |
| `tabs.add_forward` | `tab`, `forward` | The forward that started |
| `tabs.remove_forward` | `tab`, `id` | Nothing |

`forward` has the shape a session stores a forward in: `kind` is `local`, `remote` or `dynamic`, with `bind_addr`, `bind_port`, `remote_host`, `remote_port` (or `remote_bind_addr`, `remote_bind_port`, `local_host`, `local_port` for a remote forward) and `allow_non_loopback_bind`. A SOCKS forward that asks for a login sets `socks_auth_required` and names the vault password entry with `credential`; a login is never typed into the call. The script needs that entry under `vault` in its manifest, or the scope `credentials:assign`, see [Scripts that assign credentials](scripting-capabilities.md#scripts-that-assign-credentials). Each forward in the result has an `id`, its `kind`, the `listen` address, the `port` it got (a listen port of 0 is resolved) and its `destination` as `host:port`, null for a SOCKS proxy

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
## Write an export

`export.write` writes the encrypted file that **Export...** in the window and `transitus-cli export` write, so a script can take a backup of the saved configuration. It needs the `export:write` scope and takes

| Parameter | Meaning |
| --- | --- |
| `path` | The file to write, an absolute path in an existing folder (conventionally ending in `.txexport`). A Lua or JavaScript script needs the path inside its `filesystem` grant. A relative path is refused, because Transitus writes the file and not the script |
| `passphrase` | A [secret handle](scripting-secrets.md#scrollback-and-secrets) from `ui.secret`, a `secret` form field or a secret script parameter, never text. The script does not see the passphrase, and run output that would show it shows `<secret>` |
| `categories` | Optional list of `folders_and_sessions`, `color_profiles`, `highlight_profiles`, `keepalive_profiles`, `key_mapping_profiles`, `ssh_config_profiles`, `protocol_profiles`, `button_bars`, `broadcast_groups`, `bar_assignments` and `settings`. Left out or empty, everything is exported. Items an exported item uses come along, as in the window |
| `force` | Replace the file when it exists. Without it an existing file is an error |

The result is `{ path, counts }`, with one `{ kind, count }` per kind of item in the file. Credentials are never in a file a script writes, whatever the state of the vault, and the file is written to a temporary file first and renamed, so an existing file is replaced only by a complete export. [`import.apply`](#import-an-export-file) reads the file back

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

## Import an export file

`import.apply` reads the encrypted file that `export.write`, **Export...** in the window and `transitus-cli export` write, and tells the script what importing it would do. Asked to, it imports the file after you confirm. It needs the `import:write` scope, for a preview too, because it reads a file of yours, and takes

| Parameter | Meaning |
| --- | --- |
| `path` | The file to read, an absolute path. A Lua or JavaScript script needs the path inside its `filesystem` grant |
| `passphrase` | A [secret handle](scripting-secrets.md#scrollback-and-secrets) from `ui.secret`, a `secret` form field or a secret script parameter, never text |
| `mode` | `preview` (the default) reads the file and changes nothing. `apply` imports it once you confirm |
| `categories` | Optional list with the names `export.write` takes. Left out or empty, everything in the file is imported. Unlike an export, nothing comes along: a session imported without its profiles keeps naming them, and uses them only when they exist here |
| `apply_settings` | Also change the settings and the script settings (choices and triggers) the file holds. Off by default, so they stay as they are |
| `conflicts` | What happens to an item that exists here with other content: `skip` (the default) keeps yours, `overwrite` replaces it with the one in the file |

The result tells what the import would do, or did:

| Field | Meaning |
| --- | --- |
| `applied` | `false` for a preview, `true` once the file was imported |
| `counts` | One `{ kind, created, updated, skipped }` per kind of item: new here, replaced (with `conflicts = "overwrite"`), and kept or already the same |
| `conflicts` | The `{ kind, name }` of each item that exists here with other content |
| `settings_changes` | The settings in the file that differ from yours, by name |
| `settings_applied` | Whether the settings and script settings of the file were applied |
| `locked` | Settings in the file that your administrator manages: they never change |
| `script_changes` | One `{ script, state }` per script the file holds settings for: `changed`, `same`, or `missing` when the script is not installed here |
| `credentials_not_imported` | Credentials, credential links and credential sources in the file. A script never imports them, and the references sessions hold to them are cleared. A reference to a login that is not in the file stays, and uses that login when your vault has it |
| `names_saved_credentials` | How many of the created or replaced sessions, profiles and button bars, and the proxy setting when `apply_settings` changes it, can use a login your vault already has: because they name it, because of the tags of a session, or through a protocol profile, the default profile of the protocol included. An item that makes a session you already have use another login, or sends its login elsewhere, counts too. When the vault cannot be listed, every one that names a login counts, and when its tags cannot be read, every session they may decide |

How an apply gets your consent:

- In Transitus every apply shows a dialog, **Import into Transitus?**, that names the file and lists how many items can use a login already in your vault, the counts, what the items would do that you should check first (such as port forwards, proxies and strings they send), the items that differ here and, with `apply_settings`, the settings and the scripts whose settings and triggers change. Nothing is written until you choose **Import**. **Cancel** makes the call fail with `cancelled`. The call also fails, with nothing written, when an item changed here while the dialog was open: run the import again to see the new state. Holding `import:write` does not skip the dialog
- A run nobody can answer (a scheduled run, `--non-interactive` or `--detach`) cannot apply: the call fails with `permission_denied`, and a preview still works
- A headless `transitus-cli run-script` (`--headless`, `--data-dir`, or no Transitus running) has nobody to ask, so it applies only when you start it with `--allow-import`; without it the call fails with `permission_denied`. With `apply_settings` it is refused while Transitus runs on the same folders, because Transitus would overwrite the imported settings from memory

The write is all or nothing: a wrong passphrase or a damaged file fails with `invalid_request` before anything is written, and a write that fails part way is undone

```lua
-- transitus:capabilities
-- api = ["import:write", "ui:prompt"]
-- filesystem = ['C:\backups']

local answer = transitus.ui.secret{ label = "Passphrase of the backup" }
if answer.submitted then
  local file = "C:\\backups\\nightly.txexport"
  local preview = transitus.import.apply{ path = file, passphrase = answer.handle }
  for _, count in ipairs(preview.counts) do
    print(count.kind .. ": " .. count.created .. " new, " .. count.skipped .. " kept")
  end
  if #preview.conflicts == 0 then
    transitus.import.apply{ path = file, passphrase = answer.handle, mode = "apply" }
  end
end
```

An import can change your sessions and, with `apply_settings`, the triggers that start scripts on their own. After you confirm it, the imported sessions and profiles can also use logins your vault already has, for the hosts the file names, without the check of [Scripts that assign credentials](scripting-capabilities.md#scripts-that-assign-credentials). So give `import:write` only to scripts you trust and read the dialog before you choose **Import**

## Next steps

- [Ask the user](scripting-dialogs.md): the `transitus.ui` dialogs
- [Secrets in scripts](scripting-secrets.md): secret handles and script secrets
- [Script examples and the Python client](script-examples.md): worked scripts
