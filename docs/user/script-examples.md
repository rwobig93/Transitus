# Script examples and the Python client

Audience: users and developers

The `examples/` folder holds worked scripts that bulk-create sessions from a CSV file, run a command on every session of a folder, and move sessions behind a jump host. It also holds the `transitus` Python package, the client Python scripts use to drive a running Transitus over its local API

The examples are not part of the install: copy the ones you want from the repository. Run an example from the Scripts panel by copying it into the scripts folder, or from a terminal or a scheduler with `transitus-cli run-script` ([command-line runs](cli-reference.md)). CI runs the Lua and JavaScript examples through `transitus-cli` and tests the Python client against a real local API server

## Quickstart: list your sessions from Python

Prerequisites: a running Transitus with the local API on (it is on by default), and Python for [Python scripts](scripting.md)

Run the example with `transitus-cli` from the repository root

```bash
transitus-cli run-script examples/python/example_list_sessions.py
```

`transitus-cli` asks the running Transitus for a token limited to the scopes the example's manifest lists (`sessions:read`) and hands it to the script. Expected output is one line per saved session, name then id separated by a tab

```text
core-sw1	0f6c1d2e-3b7a-4f0e-9c55-2b1d9e7a4c10
```

A Python program you start on its own gets no token: Transitus keeps its owner token in memory only, and gives owner rights only to the `transitus-cli` installed with it. Run your programs with `transitus-cli run-script` or from the Scripts panel

## The Python client

A script run by Transitus imports the namespace classes and calls the API like a function

```python
from transitus import Folders, Sessions, Ui

for session in Sessions.list():
    print(session["name"])
if Ui.confirm("Create the folder Lab?"):
    Folders.create(name="Lab")
```

`Sessions`, `Tabs`, `Folders`, `Profiles`, `Secrets`, `Vault` and the other namespace classes share one connection that opens on first use and closes when the script ends. `Ui` asks questions and returns a result that is truthy once the user submitted it (`Ui.confirm`, `Ui.ask`, `Ui.choose`, `Ui.checklist`, `Ui.form`; `Outcome` and `FieldType` name the answers and field types). `Run.progress(0.5, "Checking")` and `Run.result(status=ResultStatus.SUCCESS, summary="Done")` report progress and a result. A server error raises a typed `RpcError` such as `NotFoundError` or `PermissionDeniedError`, and `error.kind` is an `ErrorKind`, see `example_errors.py`

A program you start on its own gets no token and cannot connect; run it with `transitus-cli run-script` or from the Scripts panel. A token never belongs in a script file

### Advanced: explicit client

The namespace classes use `TransitusClient.connect()` for you. Use the client directly to pick the endpoint or token, to read the `scopes` the token holds, or to keep one connection per thread or process

```python
from transitus import TransitusClient

with TransitusClient.connect() as transitus:
    folder = transitus.folders.create(name="Lab")
    transitus.sessions.create(folder=folder["id"], name="edge1", protocol={"protocol": "Ssh", "host": "10.0.0.2", "port": 22, "auth_method": "Password"})
    print(transitus.sessions.list(folder=folder["id"]))
```

Every API function is `transitus.<namespace>.<function>(**params)` with keyword parameters, for example `transitus.tabs.wait_for(tab=1, pattern="$ ", timeout_ms=30000)`; the run helpers are `transitus.run.set_progress` and `transitus.run.set_result` (`transitus.run` is the client's namespace, while `from transitus import Run` is the helper class). A namespace named after a Python keyword takes a trailing underscore: `import` is `transitus.import_`. A request the server refuses for its rate limit (`resource_limit`, code -32010) is sent again after a growing pause before the error is raised. The names, parameters and result types come from the generated stubs in `examples/python/transitus/api.pyi`, so editors and type checkers know them

| Setting | Source |
| --- | --- |
| Endpoint | `connect(endpoint=...)`, then `TRANSITUS_API_ENDPOINT`, then your own endpoint: the pipe `\\.\pipe\transitus-api-<your SID>` on Windows, `$XDG_RUNTIME_DIR/transitus/api.sock` on Linux |
| Token | `connect(token=...)`, then the contents of the file named by `TRANSITUS_API_TOKEN_FILE` |

The token is a secret. It is never read from an environment variable, because other local users can see a process environment, and it never belongs in a script. A script run by Transitus (the Scripts panel or `transitus-cli`) needs no setup: the Python runner hands it a short-lived token that allows only the scopes its manifest lists, through an owner-only file named by `TRANSITUS_API_TOKEN_FILE`, and revokes the token when the run ends. On Linux the client refuses a token file that other users can read

The client only sends the token to a server run by you:

| System | Check before the token is sent |
| --- | --- |
| Linux | The socket directory is a real directory, owned by you, with no group or other access |
| Windows | The process serving the pipe runs as your user, compared by SID |

### Install, bundle and keep in sync

- Standalone: `pip install ./examples/python` from a checkout, for an interpreter other than the one bundled with Transitus. There is no PyPI package
- Bundled: every package that ships the Python interpreter (`python-runtime/`) ships this package next to it as `python-client/transitus/`, and the Python runner puts it first on `sys.path`, so `import transitus` works without an install
- Stubs: `examples/python/transitus/api.pyi` is a copy of `crates/transitus-script/typings/api.pyi`. `scripts/regenerate-api.sh` refreshes both after an API change, and a client test fails when the copy is stale

## API scopes and the sandbox

Every script, in any of the three languages, reaches the automation API only with the scopes its manifest lists in `api`. The scopes are the same ones the local API's tokens carry:

| Scope | Allows |
| --- | --- |
| `sessions:read` | List and read saved sessions, folders, profiles and button bars |
| `sessions:write` | Create, change, move and delete saved sessions and folders |
| `profiles:write` | Create, change and delete profiles (color, highlight, keepalive, SSH algorithm, button bar) and set the default button bar |
| `tabs:read` | List tabs, read their screen and scrollback (`read_scrollback`, and `read_text` in pages that continue where the last read ended), wait for text. Scrollback holds whatever the terminal printed, passwords typed with echo on included |
| `tabs:write` | Connect saved sessions, disconnect and type into tabs, broadcast, run buttons |
| `tabs:exec` | Run commands on terminal tabs and read what they print (`tabs.run_command`); not part of `tabs:write` |
| `vault:list` | List vault entry ids (never secrets) |
| `credentials:write` | Set and clear the tags of vault entries (`vault.set_tags`, `vault.clear_tags`), which pick the credential of a session that has none; never a password, key, name or user name |
| `export:write` | Write an encrypted export file of the saved configuration, without credentials (`export.write`) |
| `import:write` | Preview an export file and import it once you confirm (`import.apply`); never its credentials |
| `tabs:forward` | List, start and stop the port forwards of a connected SSH tab (`tabs.forwards`, `tabs.add_forward`, `tabs.remove_forward`); opens listeners, so it is not part of `tabs:write` |
| `ui:prompt` | Asks you questions, reaches nothing else |
| `tabs:any` | Lets the tab scopes reach every open tab instead of only the run's own tab; no call needs it on its own |
| `tabs:local` | Lets `sessions:write` save and `tabs:write` or `tabs:exec` open, type into and run commands in local shell sessions; no call needs it on its own, and reading a local shell tab needs only `tabs:read` |

`api.version` and `run.info` (the run's own tab binding) need no scope. A script without an `api` key gets no scope, and a call it makes without the scope fails with `permission_denied` naming the missing scope. An unknown scope is a manifest error, so a typo never widens what a script may do

The tab scopes reach one tab: the tab the run was started from (the active tab when you press **Run** or a script button, or the tab `transitus-cli run-script --tab` names). A call on another tab fails with `tab_out_of_scope`, a run started without a tab fails every tab call with `tab_not_bound`, and a call after its tab closed fails with `tab_gone`. While a run started in Transitus is working, the tab is locked and a write from another program fails with `tab_busy`. The binding is kept by Transitus, for a Python run with its token on the server side, so no API call can change it. `tabs:any` lifts it; see [Tab binding](scripting-capabilities.md#tab-binding)

| | Lua and JavaScript | Python |
| --- | --- | --- |
| Where it runs | Inside Transitus, sandboxed | Its own process, not sandboxed |
| Manifest keys | `api`, `filesystem`, `exec`, `network`, `vault`, `secrets` | `api` and `secrets` |
| API scopes checked by | The script host, before every call, whether the run is in the GUI, headless or forwarded by `transitus-cli` to a running Transitus | The local API server, through the run's short-lived token |
| Files, programs, connections | Only the listed folders, programs and `host:port` endpoints | Anything your user can do |

What the Lua and JavaScript sandbox contains:

- No file, program or network access except the listed `filesystem`, `exec` and `network` entries, and no automation API call except the listed `api` scopes
- An RDP drive share a script saves with `sessions.create` or `sessions.update` must be the absolute path of a folder inside its `filesystem` grant, even with `sessions:write`. This also applies when a script writes back a session that already shares a folder. An administrator lock on drive redirection still applies on top

What the API scopes hand over, so grant them like `network` or `filesystem`:

- `tabs:write` types into the run's tab, which can be an SSH session you are logged in to, and connects any saved session
- `tabs:exec` is the strongest tab scope: it runs commands on the run's terminal tab and returns their output. In exec mode the command runs on the tab's SSH connection without anything showing in the tab; in shell mode it is typed into the tab like `tabs:write` text, and the output is read back
- `tabs:any` widens `tabs:read`, `tabs:write` and `tabs:exec` to every open tab: with `tabs:write` a script types into every tab you have open, with `tabs:exec` it runs commands on all of them
- `tabs:local` hands over this computer: a local shell runs as you, outside the Lua and JavaScript sandbox, so a script holding it with `tabs:write` can run any program its `exec` grant does not list. Without it a script cannot save, open, type into or broadcast to a local shell, even with `sessions:write` and `tabs:any`; an SSH session to `localhost` is an ordinary SSH session and needs no `tabs:local`. An administrator who turns local shells off refuses them to every script
- `sessions:write` with `tabs:write` reaches any host: a script can save a session to a host of its choosing and connect it, and with `tabs:any` type into the tab it opened. The `network` grant is not checked on `sessions.connect`, because saved sessions are endpoints you chose and a run over a folder must reach them
- `sessions:write` can turn on clipboard or smart card redirection in an RDP session it saves, unless an administrator locks them
- `profiles:write` changes how sessions that use a profile look and keep alive, and can allow legacy SSH algorithms in an SSH algorithm profile; deleting a profile points the sessions that use it at another one. A button bar it saves sends its text to a terminal when someone clicks one of its buttons
- `ui:prompt` shows questions whose text the script writes, so a dialog can claim to be anything; never type a password into a script's text field

Python scripts are not sandboxed. A Python script can do anything your user can do: read and write files, run programs, open connections. The only limit on what it can do to Transitus is the scopes of its token, which the server checks. So its manifest may only list API scopes, for example `# api = ["sessions:read"]`, and the names of the script secrets it reads (`secrets`); the `filesystem`, `exec`, `network` and `vault` grants of Lua and JavaScript are rejected, since nothing could enforce them

## Examples

| File | Language | What it does | Capability manifest | Runs in CI |
| --- | --- | --- | --- | --- |
| `examples/lua/bulk-create-from-csv.lua` | Lua | Creates a session per row of `data/hosts.csv` in a folder, skipping ones that exist; reports progress per row and a result with the created and skipped counts | `api = ["sessions:read", "sessions:write"]`, `filesystem = ["data"]` | Yes, through `transitus-cli` |
| `examples/lua/run-command-on-folder.lua` | Lua | Opens a tab for every session of a folder that has none, runs a command on each in exec mode and writes the output and exit status to `output/<folder>.txt`; reports progress per session and a result with the sessions, successes and failures | `api = ["sessions:read", "tabs:read", "tabs:write", "tabs:exec", "tabs:any"]`, `filesystem = ["output"]` | No, manual only: it needs live SSH targets |
| `examples/lua/run-command-on-tab.lua` | Lua | Runs one command on a terminal tab (`tabs.run_command`, mode `auto`) and prints the output and exit status; acts only on the tab the run is bound to | `api = ["tabs:exec"]` | Parameters are parsed in the example test; running it needs a live tab |
| `examples/lua/ui-secret-sudo.lua` | Lua | Asks for the sudo password with `ui.secret`, runs a command as root with `secret_input`, then `sudo -k` | `api = ["ui:prompt", "tabs:exec"]` | No, manual only: it needs a dialog answer and a host with sudo |
| `examples/js/pick-and-confirm.js` | JavaScript | Asks where to release with `ui.select` and for confirmation with `ui.confirm`; every question has a default so it also runs unattended | `api = ["ui:prompt"]` | Yes, unattended through `transitus-cli` and in the example test |
| `examples/js/update-jump-host.js` | JavaScript | Sets a jump host on the SSH sessions whose name contains a text; lists the changes unless `apply=true` | `api = ["sessions:read", "sessions:write"]` | Yes, through `transitus-cli` |
| `examples/lua/ensure-keepalive-profile.lua` | Lua | Creates a keepalive profile unless one with that name exists | `api = ["sessions:read", "profiles:write"]` | Yes, through `transitus-cli` and in the example test |
| `examples/js/ensure-keepalive-profile.js` | JavaScript | The same in JavaScript | `api = ["sessions:read", "profiles:write"]` | Yes, through `transitus-cli` and in the example test |
| `examples/python/example_list_sessions.py` | Python | Prints the saved sessions | `api = ["sessions:read"]` | Yes, standalone against the test server |
| `examples/python/example_tab_command.py` | Python | Runs `uname -a` on the tab the run is bound to (`Tabs.run_command`) and prints the exit status and output | `api = ["tabs:exec"]` | Parameters are parsed in the example test; running it needs a live tab |
| `examples/python/example_errors.py` | Python | Asks for a session that does not exist and handles the `NotFoundError`; shows `RpcError` and `ErrorKind` | `api = ["sessions:read"]` | Yes, standalone against the test server |
| `examples/python/example_prompt.py` | Python | Asks which checks to run (`ui.checklist`) and for a few settings (`ui.form`), then prints the answers | `api = ["ui:prompt"]` | Yes, standalone against the test server |
| `examples/python/example_sync_netbox.py` | Python | Keeps a folder tree of SSH sessions in step with the devices of a NetBox server; lists the changes unless `apply=true`. See [Sync sessions from NetBox or Nautobot](inventory-sync.md) to run it and [Inventory sync conventions](inventory-sync-reference.md) for its rules | `api = ["sessions:read", "sessions:write", "vault:list", "secrets:read"]`, `secrets = ["netbox"]` | Yes, standalone against the inventory stub server |
| `examples/python/example_sync_nautobot.py` | Python | The same for a Nautobot server | `api = ["sessions:read", "sessions:write", "vault:list", "secrets:read"]`, `secrets = ["nautobot"]` | Yes, standalone against the inventory stub server |

Each manifest is the comment block at the top of the script, after the `transitus:capabilities` line. It requests only what that script uses: no example asks for `exec`, `network` or `vault`, only the two inventory sync examples ask for `vault:list` and `secrets:read`, only the folder runner opens tabs and so asks for `tabs:any`, and the filesystem grants are single folders next to the script

Arguments are passed to a script as `transitus.args`, for example `folder=Lab` (`--arg folder=Lab` with `transitus-cli`). The Lua and JavaScript examples that take arguments declare them in a `transitus:parameters` block after the manifest ([Script parameters](scripting.md#script-parameters)), so `transitus-cli` checks a value, fills in a default and names a required one that is missing before the script starts. Every `wait_for` and `run_command` call needs `timeout_ms`; a call without it is rejected

The built-in sysadmin scripts (disks, domain join, cleanup, updates, audits) are not examples: they ship with the package and are listed in the **Built-in** group of the Scripts panel, see [Built-in scripts](builtin-scripts.md). To write a script in their style, with a plan, a dry run and a confirmation, read [Writing a built-in style script](../../builtin-scripts/README.md)

### Bulk-create sessions from a CSV file

The CSV has the header `name,host,port,profile`. `profile` is the name of an SSH algorithm profile and may be empty. The script creates the target folder when it is missing, reports bad rows with the offending line, and skips names that already exist, so a second run changes nothing. After each row it calls `transitus.run.set_progress{ fraction = i / n, message = name }`, and at the end `transitus.run.set_result` with the rows `Created` and `Skipped` and, when something was skipped, a `Skipped` section that lists the names with the reason. Started from the Scripts panel the progress shows on the card over the tab and in the history, and the result in the run's window; through `transitus-cli` the calls succeed and show nothing, and the last printed line is the same

### Run a command on every session of a folder

The script connects each session that has no connected tab, waits for the shell prompt so the connection is up, then runs the command with `tabs.run_command` in exec mode: on the tab's own SSH connection, nothing typed into the tab, with the output, the error output and the exit status returned separately. A session that fails is recorded in the report and the others continue. It sets the progress per session and ends with a result whose rows are `Sessions`, `Succeeded` and `Failed`, and a `Failures` section when a session failed. It opens tabs other than the one it was started from, so its manifest lists `tabs:any`. Use it on hosts you control: it runs commands on live servers

### Report progress and a result

The two Lua examples above call `transitus.run.set_progress` and `transitus.run.set_result`. From Python, `Run.progress` and `Run.result` take the same values, and `Progress` sends at most a few updates a second from a loop. The progress and result calls need no API scope of their own (the manifest above is for the session list); see [Show progress and a result](scripting-api.md#show-progress-and-a-result) for the limits

```python
# transitus:capabilities
# api = ["sessions:read"]
from transitus import Progress, ResultStatus, Run, Sessions

sessions = Sessions.list()
with Progress("Counting") as progress:
    for i, session in enumerate(sessions, start=1):
        progress.update(i / len(sessions), session["name"])
Run.result(status=ResultStatus.SUCCESS, summary=f"{len(sessions)} sessions", rows=[{"label": "Sessions", "value": str(len(sessions))}])
```

### Run a command on one tab

`run-command-on-tab.lua` takes a `command` and a `timeout` in seconds and prints how the command ran and what it printed. Its manifest has `tabs:exec` but not `tabs:any`, so it acts only on the tab it was started from: start it from that tab in the Scripts panel, or pass `--tab` to `transitus-cli run-script`. The script learns that tab from `transitus.run.info().tab`, so it needs no `tab` argument; the optional `tab` parameter is for a command line run that names the tab itself. Naming any other tab fails with `tab_out_of_scope`

### Ask the user a question

`pick-and-confirm.js` asks where a release should go and then for a confirmation. Both questions carry a `default`, so a run that nobody can answer (`transitus-cli run-script --non-interactive`, a scheduled run) takes the defaults and prints `confirmed lab`. `example_prompt.py` does the same from Python with a checklist and a form; it needs a running Transitus to show them

### Run a command as root with sudo

`ui-secret-sudo.lua` asks for the sudo password in a masked dialog. It runs on the tab the run is bound to, which it learns from `transitus.run.info()`. The script never sees the password: `ui.secret` returns a handle that only `tabs.run_command` accepts as `secret_input`, which types the password when the line `sudo password: ` appears. `sudo -k` at the end drops sudo's cached credentials. It needs somebody to answer the dialog, so it fails in an unattended run. See [Scrollback and secrets](scripting-secrets.md#scrollback-and-secrets)

### Run the examples from the command line

```bash
# a question with defaults, answered by nobody
transitus-cli run-script examples/js/pick-and-confirm.js --non-interactive

# a command on the tab with id 3, the tab the run is bound to (the script reads it with run.info)
transitus-cli run-script examples/lua/run-command-on-tab.lua --tab 3 --arg command="uptime"

# sudo on tab 3: Transitus shows the password dialog
transitus-cli run-script examples/lua/ui-secret-sudo.lua --tab 3 --arg command="systemctl status ssh"

# every session of the folder Lab, output in examples/lua/output/Lab.txt
transitus-cli run-script examples/lua/run-command-on-folder.lua --arg folder=Lab

# the Python prompt example, through the Python runner
transitus-cli run-script examples/python/example_prompt.py
```

The commands that use tabs and dialogs need a running Transitus with a connected SSH tab, which CI does not have, so only `pick-and-confirm.js` and the parameter declarations are part of the smoke tests

### Update the jump host in bulk

Run it without `apply=true` first to see which sessions would change, then with it to save. The jump host is stored in the SSH session's `proxy` field as `{ kind = "Session", value = <session id> }`

### Preview an import, then apply it

`import.apply` previews by default, so a script can show what an export file would change before it asks for the import. The apply then shows the confirmation dialog in Transitus, and nothing is written until you choose **Import** ([Import an export file](scripting-api.md#import-an-export-file)):

```python
# transitus:capabilities
# api = ["import:write", "ui:prompt"]
from transitus import TransitusClient

BACKUP = "/home/me/backups/nightly.txexport"

with TransitusClient.connect() as client:
    answer = client.ui.secret(label="Passphrase of the backup")
    if answer["submitted"]:
        preview = client.import_.apply(path=BACKUP, passphrase=answer["handle"])
        for count in preview["counts"]:
            print(f"{count['kind']}: {count['created']} new, {count['skipped']} kept")
        if not preview["conflicts"]:
            client.import_.apply(path=BACKUP, passphrase=answer["handle"], mode="apply")
```

A headless run (`transitus-cli run-script --headless`) has nobody to confirm the import, so the apply needs `--allow-import` on its command line

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `NotRunningError` | No Transitus serves the endpoint | Start Transitus, and check the local API is not turned off in the settings or by the administrator policy |
| `UntrustedServerError` | The endpoint is not provably yours | Do not send the token there; on Linux check the owner and mode (0700) of `$XDG_RUNTIME_DIR/transitus` |
| `RpcError` with code -32001 | The token is wrong, expired or revoked; the connection is closed | Use the current token |
| `RpcError` with code -32002 | The token lacks the scope the call needs | Use a token with that scope; for a script run by Transitus, add the scope to its `api` list |
| `permission_denied` naming a scope in a Lua or JavaScript script | The manifest's `api` list lacks it | Add the scope to `api` under `transitus:capabilities` |
| `TransitusError: no token` | Neither `token=` nor `TRANSITUS_API_TOKEN_FILE` is set: the program was not started by Transitus | Run it with `transitus-cli run-script` or from the Scripts panel |

## Next steps

- [Scripting](scripting.md): running scripts, parameters and properties
- [Script API reference](scripting-api.md): every `transitus` call
- [Built-in scripts](builtin-scripts.md): ready-made sysadmin scripts
- [Testing](../dev/build.md#testing): running the Python client tests and the example smoke test from a checkout
