# Scripting

Audience: users

Scripts create and organise sessions, open connections, type into terminals and wait for output. You run them from the **Scripts** panel, from a [button bar](button-bars.md) button, or from the [command line and a scheduler](cli-and-scheduler.md). Worked examples are in [Script examples and the Python client](script-examples.md)

The guide is split by topic: this page covers running scripts, parameters and properties, and the pages below cover the rest

| Page | Covers |
| --- | --- |
| [Script API reference](scripting-api.md) | Every `transitus` call, session settings, profiles, progress, commands on a tab, forwards and export |
| [Ask the user](scripting-dialogs.md) | The `transitus.ui` dialogs |
| [Secrets in scripts](scripting-secrets.md) | Secret handles and script secrets |
| [Capabilities](scripting-capabilities.md) | The manifest, tab binding, the tab lock and the grants file |

## Quickstart: run your first script

1. Open the **Scripts** panel by clicking the **Scripts** tab at the bottom of the window (the tab is part of the Extensibility drawer: the panel floats over the sessions, and Esc closes it; with **Extensibility opens on** set to **Hover** in [Settings](settings.md), pointing at the tab opens it too). It shows the scripts folder, which is `scripts` in the data folder
2. Save this as `hello.lua` in that folder

   ```lua
   -- transitus:capabilities
   -- api = ["sessions:read"]
   print("sessions: " .. #transitus.sessions.list())
   ```

   The first two lines are its [manifest](scripting-capabilities.md#capabilities-what-a-script-may-touch): they let it read the saved sessions

3. Choose **Refresh** in the panel header. `hello.lua` appears in the list
4. Choose **Run (Defaults)** under its name. A row such as `#1  14:02:11  hello.lua` appears in **Script run history** with a pill that reads **Running**, then **Finished**. Choose the row to open the run's window, where the output `sessions: 12` is shown
5. **Cancel** on a running row stops the script. The history keeps the last 20 runs of the session. **Dismiss** only closes the notice the panel can show above the list

While the **Scripts** tab is active, the bar beside the tabs has a **Search scripts** box that finds your scripts and the [built-in ones](builtin-scripts.md). Choose a script from the list it shows and **Run (Defaults)**, **Run (Prompt All)** and **Properties** appear beside the box. The text also filters the list in the panel, and clicking a script in the panel list selects it too (its row is marked), so its buttons appear in the bar. Editing the text clears the selection

The panel has three buttons per script. **Run (Defaults)** starts the script, asking first only when it needs values (see [Script parameters](#script-parameters)). **Run (Prompt All)** always asks first; it is disabled for a script that declares no parameters. **Properties** opens a window with the script's name, location, path and language, the permissions its manifest asks for and the parameters it declares, and lets you choose how the script behaves for you (see [Change how a script behaves](#change-how-a-script-behaves)); for a script without a manifest it also shows the SHA-256 to copy into the [grants file](scripting-capabilities.md#grant-capabilities-to-a-script-without-a-manifest). A built-in script has a **Copy to my library** button too. The result window of a run opens from its row in **Script run history**. Its **Summary** shows the verdict, the summary and the rows the script reported with [`run.set_result`](scripting-api.md#show-progress-and-a-result), then when the run started and ended, how long it took, its progress while it runs and why it failed if it did. Below are one collapsible section per section the script reported and the **Output** (with **Copy output**); a header opens with a click or Enter, and a section has its own **Copy** button. The strip under a text box resizes it: drag it, or Tab to it and press Up or Down. The **Output** is open only when the script reported no summary, and **Copy summary** copies the Summary (never the sections or the output)

Switch on **Close on action** in the panel header to close the drawer once a script was started from the panel or the bar, see [Button bars](button-bars.md)

An empty library shows `No scripts yet: put .lua, .js, .mjs or .py files in the scripts folder and press Refresh`. Sub-folders are listed too, up to eight levels, and a script is named by its path below the folder, for example `network/backup.lua`. Symbolic links are not followed. A `.mjs` script can import other `.mjs` files from the folder by relative path, for example `import { host } from "./lib/hosts.mjs"`; nothing outside the folder can be imported

The library is the `scripts` folder inside the data folder unless you choose another one in **Settings > Automation > Script folder**: type an absolute path or choose **Browse...**, then **Apply**. A relative path is not used; the default folder stays in effect and the settings problems list names the value. Empty or `Default` restores the default. The change applies after Transitus restarts, and the Scripts panel, the script buttons of [button bars](button-bars.md), the credential delete check and the import check all use the folder in effect. Transitus does not move scripts for you; copy the existing ones to the new folder yourself. A warning appears in the settings problems list when other users can write to the folder (on Linux group or other write permission, on Windows an owner or an access entry that lets an account other than you, SYSTEM or the administrators write), because scripts there run with your permissions; the folder is still used. On Windows a script folder Transitus creates allows only your account and SYSTEM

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
## Script parameters

A script can declare the values it takes in a `transitus:parameters` block at the top, next to its [manifest](scripting-capabilities.md#capabilities-what-a-script-may-touch). Transitus checks the values before the script starts, fills in the defaults and asks for the ones that are missing in a form: in the Scripts panel, or on the command line with `transitus-cli run-script --ask`. The Scripts panel lists the declared names under the script. The block is TOML in comment lines, started by a `transitus:parameters` line, with one `[[parameter]]` table per value:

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

The same block in a Python script uses `#`, and the values arrive in `Run.args`, typed by their declarations:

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

from transitus import Run

print(Run.args["folder"], Run.args["dry_run"])  # dry_run is a bool
```

- The comment prefix is `--` in Lua, `//` in JavaScript and `#` in Python, as for the manifest. The block ends at the first line that is not a comment, which includes a blank line, or where the manifest starts. The manifest and the parameters can come in either order, each once, and both must stand before any code. `/* */` comments are not read
- `name` is required: 1 to 64 letters, digits, `_` or `-`, starting with a letter or `_`. `type` is required: `string`, `integer`, `number`, `boolean`, `choice`, `multichoice` or `secret`
- The other keys are `label` and `description` (shown in the form), `default`, `required`, `choices` (texts, or tables with `value` and `label`), `min`, `max`, `pattern` (a regular expression a text value must match), `max_length` and `multiline`. They mean what they mean in a [`ui.form` field](scripting-dialogs.md#ask-the-user). A secret takes only `label`, `description`, `required` and `max_length`
- An `ask = "..."` line before the first `[[parameter]]` says when the form opens for **Run (Defaults)** in the Scripts panel and for `--ask`: `"missing"` (the default) when a required value has neither a value nor a default, `"always"` on every run, with the defaults filled in, or `"never"`, never. With `"missing"` and every value defaulted, **Run** starts the script at once. With `"never"` a required value that is missing fails the run; in the Scripts panel nothing starts and the notice names the parameter. A script's **Properties** window can replace the `ask` line for you
- A `description = "..."` line before the first `[[parameter]]` is the script's own one-line description, shown under Overview in the script's **Properties** window. It is plain text on one line, up to 200 characters, and it grants nothing
- A `result_window = "..."` line next to `ask` says whether the Scripts panel opens the run's result window by itself when the run ends: `"auto"`, or `"never"` (the default, so a script that says nothing never opens it). **Settings > Automation > Open result window** overrides it: `Use the script's setting` (the default), `Always open` or `Never open`. A script's **Properties** window can replace the script's own choice for you, which `Use the script's setting` then follows. Clicking a run in the history always opens or focuses the window. The new window may take keyboard focus for a moment before Transitus hands it back to the window that had it, so a few keystrokes can land in the result window
- The values reach the script in `transitus.args` as text: `true` or `false` for a boolean, the digits of a number, the choices joined with `,` for a `multichoice`. A script converts them itself, for example with `tonumber(transitus.args.retries)`. A Python script gets them typed in `Run.args` (a `bool`, an `int`, a `float`, a tuple for a `multichoice`), the text form in `Run.args.texts`, and the same text as `name=value` entries of `sys.argv`, which older scripts read A value from `--arg` or from a button's arguments wins over the form's answer, which wins over your default from **Properties** (or the one you keep for a [session or protocol profile](#defaults-for-one-session-or-protocol-profile)), which wins over the script's `default`. An argument the script does not declare passes through unchanged
- A value that does not fit its declaration (not a number, not one of the `choices`, too long, not matching `pattern`) ends a `transitus-cli` run with exit code 2 and names the parameter, before the script starts. A mistake in the block itself, such as an unknown `type` or key, does the same
- A name that looks like a credential (`password`, `token`, `pin` and so on) is refused for every type but `secret`. A `secret` parameter is typed into the form and reaches the script as a [secret handle](scripting-secrets.md#scrollback-and-secrets), never as text, and is never given with `--arg`

### In the Scripts panel

Every script has **Run (Defaults)** and **Run (Prompt All)**, and **Properties** lists the parameters a script declares:

- **Run (Defaults)** opens the form when the script needs values (see `ask` above), and starts the script at once when it does not. A script without a `transitus:parameters` block starts at once
- **Run (Prompt All)** always opens the form, with the defaults filled in, even when every value has one. Scripts with `ask = "never"` open it only this way
- The form is named for the script, shows each parameter's `label` and `description`, marks required values with `*` and refuses a value that does not fit before it enables **Run**. **Cancel**, Esc or closing the window starts nothing and adds no row to the history. Transitus does not remember answers between runs: the form starts from the defaults each time, your own where you set one in **Properties**
- A `secret` parameter is typed into a field that is always masked. The script gets a [secret handle](scripting-secrets.md#scrollback-and-secrets) in `transitus.args`, never the text; the text is kept in memory for that run only
- The run is bound to the tab that was active when you pressed the button, as for [Tab binding](scripting-capabilities.md#tab-binding). With no tab open the panel says so once and the script still starts, but its tab calls fail with `tab_not_bound`
- A [button bar](button-bars.md#script-arguments) button opens the form only when it is marked **Ask for values when pressed**, with its arguments filled in as the defaults to change; any other button never opens it: its arguments are checked against the declarations, and a required value it does not give stops the run with a notice in the bar that names it

See [Script parameters](cli-reference.md#script-parameters) for the exit codes and `--ask`. The scripts in [Script examples and the Python client](script-examples.md) declare their parameters this way

## Change how a script behaves

A script's **Properties** window keeps your own choices for the script, apart from the script file, so they stay when you edit or update the script. Nothing changes until you choose **Save**. **Reset** goes back to what was saved. Closing the window with unsaved changes, with **Close**, Esc or the window's close button, first asks whether to discard them, and so does closing Transitus

**Behaviors** has two rows. Each has a selector with two lines below it: **Script setting**, what the script declares, and **In use**, what runs use now

| Row | Choices | Replaces |
| --- | --- | --- |
| **Ask for parameters** | `Use script setting`, `When a value is missing`, `Every run`, `Never`. Off for a script that declares no parameters | the script's `ask` line |
| **Open result window** | `Use script setting`, `When a run ends`, `Only when I ask`. **Settings > Automation > Open result window** still decides when it is not `Use the script's setting` | the script's `result_window` line |

Under **Parameters**, each parameter that is not a `secret` has a **Default value** control of its type: a text field, a number field checked against the declared `min` and `max`, a check box, or the declared choices. A value that does not fit the declaration is shown in red with the reason and **Save** stays off until you fix it. The **Use default** check box is on while you have no value of your own, and the default a run starts with is shown read-only; turn it off to type a value of your own, and turn it on again to go back to the script's own `default`, shown as **Declared default**. A required parameter without any default says what a run does without a value

Values come from, first to last: `--arg` or a button's arguments, the form's answer, your default for the session the run works on, your default for that session's protocol profile, your default for the script, the script's `default`. A default can also be [read from a vault entry field](#read-a-default-from-a-vault-entry); it takes the place of a typed default at the same level

### Defaults for one session or protocol profile

A parameter default can also be kept for one saved session or one protocol profile, so the same script starts with other values there. These scoped defaults are kept with your other choices in `script-settings.toml` (see [Where the choices are kept](#where-the-choices-are-kept)) and travel with the [script settings of an export](import-export.md#script-settings-in-the-file)

- For a run on a session, the session's default wins over the default of the session's protocol profile, which wins over your default for the script. A value that is not set for the session falls through to the profile, then to the script. Profiles a session gets from its tags never count
- A run has a session when it is bound to the tab of a saved session: a **Run** or **Run...** press in the Scripts panel or a button pressed on that tab (the tab active now, for a press with no tab beside it), a trigger that reacts to a session connecting or disconnecting (the session it is about), and `transitus-cli run --tab` (the session of the tab it names). Any other run - a quick connect tab, a trigger that is not about a session, `run` without `--tab` - takes your default for the script
- The form of a run that asks starts from the same defaults
- Only a parameter that is not a `secret` takes a scoped default. A secret binding is set for the whole script
- A scoped default that no longer fits the script is ignored and reported like any other choice, and the next default down applies
- A default kept for a session or profile that was deleted applies to nothing

Where you set them:

- In a session's properties and in a protocol profile's editor, the **Script parameters** section at the bottom of the **General** tab. **Add script** lists the scripts that have parameters other than secrets; each added script shows a control per parameter, headed by its name, type and display name, with a **Use default** check box. While it is on, the parameter shows what the run would start with, read-only; turn it off to type a value of your own, and turn it on again to give the value up. They are saved when you save the session or the profile
- In the script's **Properties**, under **Parameters**: **Defaults for** picks **Everywhere**, a session or a protocol profile, and the controls below then edit that scope. **Scoped defaults** lists every session and protocol profile that has defaults for the script, with **Remove**; one for a deleted session or profile is shown as `missing session` or `missing protocol profile`

### Read a default from a vault entry

A parameter that is not a `secret` can take its default from a field of a [vault entry](vault.md) instead of a typed value, so a script for a server reads the server's host or account from the entry you keep for it. Under **Parameters**, turn **Use default** off and set the source to **A vault entry field**, then pick the **Vault entry** and the **Field**: **Username**, **Host**, **Label**, **Tags** or one of the entry's custom fields (`Custom: NAME`). Picking needs the vault unlocked (**Unlock vault to choose**). The same works for a [session or protocol profile](#defaults-for-one-session-or-protocol-profile) picked under **Defaults for**

- Only the entry and the field's name are saved, never a value, and the window never shows a value. The password and any other secret are never offered and cannot be written in the settings file, because a parameter's value reaches the script's arguments, the log and the run history as text. For a secret, [bind a script secret](#bind-a-secret-parameter-to-a-script-secret) instead
- **Tags** gives the entry's tags in their order, joined with `, `. An empty field counts as missing
- For a [linked credential](vault.md) the entry's own username, host or custom field wins, and the KeePass or Bitwarden item's is used when the entry has none. Reading the item's field opens the source the same way a credential read does
- A run reads the field when it starts, before the form opens, so the form shows it as the default. A value from `--arg`, a button's arguments or the form still wins
- The field is checked against the parameter like any default. When the entry is gone, the field is missing or empty, or its text does not fit, the run uses the next default down (the profile's, your script default, the script's `default`) and the log and `transitus-cli` say why
- With the vault locked, a run from the window opens the unlock dialog, once per run. **Skip** stops the run, naming the parameter. A [triggered run](script-triggers.md) never asks: it waits for the next unlock, as a script that reads the vault does. A headless `transitus-cli run-script` reads the field with [unattended unlock](vault.md#unattended-unlock) or fails before the script starts, and a run that `transitus-cli` forwards to the window cannot read it and fails, naming the parameter
- When the vault [cannot be opened](vault.md), the run still starts and uses the next default down, and the log says that the vault could not be opened. This applies to runs started from the window: a triggered run does not start, and `transitus-cli run-script` fails before the script starts. **Properties** says the same in place of the entry list and keeps the saved choice
- Turning **Use default** on gives the vault field up, and **A value typed here** goes back to the typed default

### Change many scripts at once

**Edit several** in the Scripts drawer's header opens one window for the choices of many scripts. It lists every script with its ask mode, result window and number of triggers (`2 (1 paused)` when some are switched off); tick the scripts to change, or **Select all** for the ones the filter shows. A script whose manifest is still being read or cannot be read cannot be ticked

- **Ask for parameters**, **Open result window** and **Triggers** start at **Leave as is**. Pick a value to set it for every ticked script (**Use script setting** goes back to the script's own choice); **Pause** switches every trigger of the ticked scripts off, **Resume** switches them on. Nothing else about a trigger changes, and the running schedule follows at once. **Pause** also switches off the [triggers this version cannot read](script-triggers.md#triggers-this-version-cannot-read); **Resume** does not switch those on again
- **Parameters** lists each parameter name that at least one ticked script declares, with how many do (hover for their names). A default is set per name for every ticked script that declares it: change the control to set a value, **Clear** to give the default up, **Leave as is** to undo the choice. When the scripts hold different defaults the row says `(mixed)` and keeps each script's own until you change it
- A secret parameter has no default; its row offers the script secret to bind (pick one while the vault is unlocked, or type the name), **Unbind**, or **Leave as is**, with the same `(mixed)` rule
- A name declared with different types, or as a `secret` in some scripts and not in others, is shown with the reason and cannot be changed here
- The value is checked against each script's own declaration (its range, choices and pattern). When one script refuses it, **Apply** says which script and changes nothing
- **Apply** writes every ticked script in one step or none of them, and the table shows the new choices. A script that does not declare a changed parameter is left alone and listed as skipped; one that still keeps a saved choice for a name it no longer declares is listed as left as it is (remove it in that script's **Properties**)
- Closing the window asks first while something you chose is not applied
- Only a script's own defaults are changed. Defaults kept for a [session or protocol profile](#defaults-for-one-session-or-protocol-profile) stay as they are, edit them in the session, the profile or the script's **Properties**

### Bind a secret parameter to a script secret

A `secret` parameter takes no default. Under **Vault secret** you can bind it to a [script secret](scripting-secrets.md#script-secrets) instead: pick the name from the list, which needs the vault unlocked (**Unlock vault to choose** opens the unlock dialog), or type the name. Only the name is saved, never the value, and the window never shows a value. A run then reads the secret from the vault before the script starts and gives the script a [secret handle](scripting-secrets.md#scrollback-and-secrets), as for a typed secret

- The binding applies only to this script and only to a `secret` parameter. The script is named by its [identity](scripting-secrets.md#the-scripts-identity), which Transitus works out from the file, so a copy of the script or another script gets nothing from it. The script needs no `secrets:read` scope or `secrets` key for a binding, but the secret must allow it
- The secret must list the script in **Credentials > Script secrets** ([Allowed scripts](vault.md#allowed-scripts)). When it does not, the window says so and offers **Allow this script to use NAME**. That asks first, naming the script and the secret, then adds this script and no other to the secret's allowed scripts. It never changes the value. It is not offered while the vault is locked, when the secret does not exist, when the script is already listed or under the policy below
- A bound parameter counts as given, so the form does not open for it. When the form shows every value (`Every run` or **Run (Prompt All)**), it shows the binding, and a value you type there is used for that run only. It is never saved, and the next run uses the binding again
- With the vault locked, a run from the window opens the unlock dialog. **Skip** stops the run, naming the parameter and the secret. A headless `transitus-cli run-script` never asks: it reads the secret with [unattended unlock](vault.md#unattended-unlock) or fails before the script starts. A run that `transitus-cli` forwards to the window cannot read a binding, so a required bound parameter fails it and an optional one is left without a value
- A secret that does not exist or does not allow the script fails the run before it starts, naming the parameter and the secret
- Under the administrator's `ForbidScriptSecrets` policy ([policy reference](../admin/policy-reference.md)) the **Vault secret** control is off with the reason, and no binding is read: a required bound parameter fails the run and an optional one is left without a value

### Run a script by itself

The **Schedule** section at the end of **Properties** says when a script runs without you: at app start, on the first or every vault unlock, on vault lock, when a saved session connects or disconnects, daily at a time or every few minutes. It is saved with the rest of your choices for the script, and only library and built-in scripts take it

- A time or interval that cannot be used is explained under the rows and **Save** stays off until it is fixed
- Under the rows the window shows when each trigger last ran and how it ended, and warns when a trigger cannot work: a required parameter without a default (set one under **Behaviors**), a script that reads the vault and so waits for the next unlock, automatic runs paused, built-in scripts not allowed to run
- A script with a switched-on trigger shows **Auto** beside its name in the Scripts panel; its tooltip lists the triggers

What each trigger does, the rules of an unattended run, **Pause automatic runs**, the failures list, the `ForbidScriptTriggers` policy and when to use cron instead are in [Run scripts automatically](script-triggers.md)

### Where the choices are kept

The choices of every script are in `script-settings.toml` in the config folder (see [Where files live](settings.md#where-files-live)), under each script's [identity](scripting-secrets.md#the-scripts-identity). **Properties** writes it and every run reads it when it starts, in the window and in `transitus-cli run-script`. You can also edit it by hand:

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

[[script.scope]]
session = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"

[[script.scope.parameter]]
name = "folder"
default = "/srv/web"
```

- `ask` is `missing`, `always` or `never`, and `result_window` is `auto` or `never`. Leave a key out to use the script's own
- `default` is a text, a whole number, a number, `true` or `false`, or a list of texts for a `multichoice`. `secret` is the name of a script secret
- `vault = { entry = "ID", field = "host" }` [reads the default from a vault entry](#read-a-default-from-a-vault-entry) in place of `default`: `entry` is the entry's id and `field` is `username`, `host`, `label`, `tags` or `{ custom = "NAME" }`. A `vault` together with a `default` or a `secret`, and any other field, are mistakes
- A `[[script.scope]]` table holds the [defaults for one session or protocol profile](#defaults-for-one-session-or-protocol-profile): `session` or `profile` is its id, and each `[[script.scope.parameter]]` has a `name` and a `default`. A `secret` there, a scope with both or neither id, and two scopes for the same session or profile are mistakes
- A version of Transitus from before scoped defaults does not know `[[script.scope]]`, so it ignores the whole file while one is in it: every script runs with its own settings, without your defaults, secret bindings and triggers, until you remove the scopes. It does not write over the file, so going back to a newer version brings everything back
- A file with any mistake (a TOML error, an unknown key, a bad `id` or secret name, a script listed twice, too many scripts or too large) is ignored as a whole and every script runs with its own settings. The **Properties** window and `transitus-cli` say why, and **Save** fails rather than write over the file, so fix it by hand
- A choice that no longer fits after the script changed (the parameter is gone, the default no longer fits its type or range, a binding sits on a parameter that is not a `secret`) is ignored and reported: **Properties** lists it with **Remove stale settings**, and the log and `transitus-cli` warn about it. The rest of the script's choices still apply
- Moving or renaming a script changes its identity, so its saved choices no longer apply to it
## Built-in scripts

The installed package carries a read-only `builtin-scripts` folder of ready-made scripts. It sits next to the `transitus` program (Windows installer, portable zip, tarball) or in `../lib/transitus` beside it (deb, AppImage, Flatpak). Without that folder, for example in a build run from the source tree, there are no built-in scripts and nothing is shown or reported

- The Scripts panel lists them in a **Built-in** group below your own scripts. **Run (Defaults)**, **Run (Prompt All)** and **Properties** work as for your scripts: the parameter form, the tab the run is bound to and the permissions shown in Properties are the same, and your choices in Properties apply to the built-in script under its `builtin:` identity
- A button hook names one as `builtin:` followed by its path inside the folder, for example `builtin:linux/<script>.py`. The script picker of the button bar editor offers these names after your own. A name without the prefix never reaches into the built-in folder
- Built-in scripts cannot be edited where they are. **Copy to my library** copies the one file to `sysadmin/` in your script folder (the folder the Scripts panel shows, `<script folder>/sysadmin/<file name>`) and says where it went. A copy never replaces a file: if the name is taken the copy is called `<name>-copy`, then `<name>-copy-2` and so on up to `-99`. Edit the copy and run it from your own list
- A built-in script gets only what its manifest declares. A script without a manifest gets nothing, and the [grants file](scripting-capabilities.md#grant-capabilities-to-a-script-without-a-manifest) does not apply to the built-in folder. Helper code (`lib`) and test folders next to the scripts are never listed or run

## The local automation API

Transitus serves the same API to programs on your machine over a per-user named pipe on Windows, or a Unix socket in `$XDG_RUNTIME_DIR` on Linux. It is on by default and is switched under **Settings - Automation - Automation API**. Access is limited to your user by the operating system and by a token that Transitus makes at each start and keeps in memory only; it gives full access to the `transitus-cli` installed next to it, and Python scripts get a short-lived token limited to their manifest's scopes. These limits keep other users out, not other programs of yours: any program you run, a Python script included, can run `transitus-cli` and so use every scope on every tab, for example run commands in every open SSH session. Script secrets are the exception: Transitus refuses a forwarded run that claims to act as a script, so a `transitus-cli` run that lists script secrets in its manifest fails against a running Transitus and has to run with `--headless` or from the Scripts panel, unless you turn on **Settings - Automation - Script secrets for forwarded runs**, which lets any program you run read every script secret a script lists. An administrator can turn the API off: see [Local API policy](../admin/local-api-policy.md)

Script output goes to the run's window only (open it from **Script run history**), never to the application log, and a run's log is capped in lines and line length
## The API

Scripts call the `transitus` object: sessions, folders, profiles, tabs, broadcast, button bars, the vault, script secrets, export and questions. The [Script API reference](scripting-api.md) lists every call. The sections below point to the calls most often linked

### Session settings

How a script reads and writes the protocol settings of a session: see [Session settings](scripting-api.md#session-settings)

### Show progress and a result

A run reports how far it is and what it found with `run.set_progress` and `run.set_result`: see [Show progress and a result](scripting-api.md#show-progress-and-a-result)

### Change the forwards of a tab

A script lists, starts and stops the port forwards of an SSH tab: see [Change the forwards of a tab](scripting-api.md#change-the-forwards-of-a-tab)

### Write an export

A script writes the encrypted export file with `export.write`: see [Write an export](scripting-api.md#write-an-export)

### Import an export file

A script previews an export file with `import.apply` and imports it once you confirm in a dialog; a headless `transitus-cli run-script` applies an import only with `--allow-import`. See [Import an export file](scripting-api.md#import-an-export-file)

## Capabilities: what a script may touch

A script gets nothing but `transitus.api.version` unless its manifest asks for more. The manifest keys, the API scopes and the sandbox are described in [Capabilities](scripting-capabilities.md#capabilities-what-a-script-may-touch)

### Tab binding

A run acts on one tab only: see [Tab binding](scripting-capabilities.md#tab-binding)

#### While a script runs

A run that Transitus starts holds its tab until it ends: see [While a script runs](scripting-capabilities.md#while-a-script-runs)

### Sessions scripts may not read

A session can keep its tab text from every script: see [Sessions scripts may not read](scripting-capabilities.md#sessions-scripts-may-not-read)

## Secrets in scripts

A password typed for one run and the named values kept in the vault never appear in a script, its output or its log. They are described in [Secrets in scripts](scripting-secrets.md)

### Scrollback and secrets

Secret handles and what the terminal scrollback holds: see [Scrollback and secrets](scripting-secrets.md#scrollback-and-secrets)

### Script secrets

Named vault values that scripts read, such as an API token: see [Script secrets](scripting-secrets.md#script-secrets)

#### The script's identity

How Transitus names a script for a secret's allowed list: see [The script's identity](scripting-secrets.md#the-scripts-identity)

## Linked credentials in scripts

A [credential that links to a KeePass or Bitwarden source](vault.md#credential-sources) is used like any other: list its id under `vault` in the manifest and call `transitus.vault.resolve(id)` in a Lua or JavaScript script. The call reads the secret from the source at that moment, so it is never part of the script, its output or its log. Python scripts and the local API never get a credential, linked or not, see [Capabilities](scripting-capabilities.md)

```lua
-- transitus:capabilities
-- vault = ["6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10"]
local password = transitus.vault.resolve("6f1c2d1e-3b7a-4f0e-9c55-2b1d9e7a4c10")
```

What happens when the source is locked depends on who runs the script:

| Run | A locked source |
| --- | --- |
| Attended: from the window, a button or **Run** in the Scripts panel | **Unlock a credential source** opens and waits for you. **Skip** ends the call with `unavailable`. If the source is set to **Use a password stored in the vault**, it unlocks without asking |
| Unattended: a scheduled or `--non-interactive` run, or the local API | Never asks. The source unlocks only from its vault password entry, and only while the administrator has not set `ForbidUnattendedExternalSources`. Otherwise the call fails with `unavailable` and `the credential source is locked` |
| Headless `transitus-cli run-script` | The same as unattended, with the vault opened by [unattended unlock](vault.md#unattended-unlock). The call fails with `unavailable` when the source asks for its password, or when the policy forbids unattended unlocks |

A source that the administrator blocks, or that is not set up on this computer, fails the call with a message saying so. `transitus.vault.find` and `transitus.vault.list` need nothing from the source: the names and user names of linked credentials are in the vault

A headless run writes an `external-read` line for every linked credential it reads and an `external-source-unlock` line for every source it unlocks to `vault-audit.log`, with the source and the vault entry and never an item id or a value. See [Audit log](vault.md#audit-log). The window writes the same to its log

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| "The scripts folder could not be read: ..." | The folder is not readable | Check permissions on the `scripts` folder |
| "Scripting is not available: the automation API could not be opened" | The stores could not be opened | Check the data folder and restart |
| `permission_denied` error in a script | The manifest does not grant what the script uses, for example ``needs the `sessions:read` API scope`` | Add the entry or scope to `transitus:capabilities` |
| ``script secret `NAME` is not listed in this script's manifest`` | The manifest's `secrets` key does not name the secret | Add the name to `secrets`. See [Script secrets](scripting-secrets.md#script-secrets) |
| ``script `SCRIPT` is not allowed to use script secret `NAME` `` | The secret's allowed scripts do not name this script, or the script was renamed or moved | Allow `SCRIPT` for the secret in the vault. See [The script's identity](scripting-secrets.md#the-scripts-identity) |
| ``no script secret `NAME` `` | No script secret has the name, or it was renamed | Create it, or fix the name in the script |
| `the credential source is locked` from `transitus.vault.resolve` | The credential links to a source that is locked, and the run cannot ask: it is unattended or headless, the source asks for its password, or the administrator forbids unattended unlocks | Set the source to **Use a password stored in the vault**, or run the script from the window. See [Linked credentials in scripts](#linked-credentials-in-scripts) |
| `only a script run can read script secrets` | The caller is not a script Transitus or `transitus-cli` runs, for example a program that calls the API without being run as a script | Run the code as a script |
| `this Transitus does not let a forwarded run act as a script` | A `transitus-cli` run forwarded to a running Transitus lists script secrets in its manifest. The window does not accept the script identity a forwarded run sends, since any program you run can start one | Run it with `--headless` or from the Scripts panel, or turn on **Settings - Automation - Script secrets for forwarded runs**, which lets any program you run read every script secret a script lists. See [Script secrets](scripting-secrets.md#script-secrets) |
| `your administrator does not allow scripts to use script secrets` | The `ForbidScriptSecrets` policy is on | Ask your administrator, see the [policy reference](../admin/policy-reference.md) |
| `tab_out_of_scope` error: `this run is bound to tab 3 and may not act on tab 7` | The script acts on a tab other than the one it was started from, or broadcasts to a target that is not its tab | Start it from the tab it should act on, or add `tabs:any` to its manifest. See [Tab binding](scripting-capabilities.md#tab-binding) |
| `tab_not_bound` error | The run has no tab: `transitus-cli` without `--tab`, or no tab was open | Pass `--tab`, start it from a tab, or add `tabs:any` |
| `tab_out_of_scope` error: ``reaches local shell tab 4`` | The script types into, runs a command in or broadcasts to a local shell tab without `tabs:local` | Add `tabs:local` to its manifest if it should reach local shells. See [Tab binding](scripting-capabilities.md#tab-binding) |
| `tab_gone` error | The run's tab was closed while it ran, or is a restored tab that has not connected yet | Start the script again from an open, connected tab |
| `tab_busy` error: `tab 3 is in use by the script ... until it ends` | A script that Transitus started holds the tab, and another program or script tried to type into it, run a command in it, press a button in it or disconnect it | Wait for the script to end or cancel it from the card on the tab; reads still work. See [While a script runs](scripting-capabilities.md#while-a-script-runs) |
| "Grant void: the script changed since it was granted" | The script was edited after its grant was written | Check the change, then copy the new SHA-256 into `script-grants.toml` |
| "The grants file script-grants.toml is invalid and grants nothing: ..." | A mistake in the grants file, named after the colon | Fix that entry; every grant is off until the file is valid |
| `the script exceeded its time limit` (or memory, or instruction limit) | A run passed one of the limits | Simplify the script, or give waits a `timeout_ms` |
| `... is locked by the administrator policy` | The write changes a locked field | Leave that field unchanged |
| `local shell sessions are turned off by the administrator policy` | The administrator turned local shells off, so no script can save or open one | Ask your administrator, see [Local shell policy](../admin/local-shell-policy.md) |

## Next steps

- [Script API reference](scripting-api.md), [Ask the user](scripting-dialogs.md), [Secrets in scripts](scripting-secrets.md) and [Capabilities](scripting-capabilities.md): the rest of the scripting guide
- [Script examples and the Python client](script-examples.md): worked scripts
- [Built-in scripts](builtin-scripts.md): ready-made sysadmin scripts
- [Run scripts from the command line and on a schedule](cli-and-scheduler.md): run without the window
