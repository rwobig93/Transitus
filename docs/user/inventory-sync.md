# Sync sessions from NetBox or Nautobot

Audience: users

Two built-in scripts read the devices of a NetBox or Nautobot server and keep a folder tree of SSH sessions in step with them: one session per device, in folders for its location and role. A run only reports what it would change until you turn on `apply`, and it never changes a folder or session it did not create. The parameters, folder tree and ownership rules are in [Inventory sync conventions](inventory-sync-reference.md); this page is how to run them

To modify a script, choose **Copy to my library** in its **Properties** and edit the copy, see [The scripts](#the-scripts)

## Before you start

- Transitus with the local automation API on (it is on by default; the scripts are Python, see [Scripting](scripting.md#languages)). A run is refused with exit code 6 when the API is off, and so is a `builtin:` run while **Settings > Automation > Allow running built-in scripts** is off
- An API token for the server that can read devices, virtual machines, locations and racks. Create a read-only one in NetBox or Nautobot
- Optional: a custom field on the devices that holds the label of a vault credential, so each new session signs in with it. Its key is `transitus_vault_entry` unless you set `vault_field`. Enter the key exactly as defined on the server, not its label. A dotted path such as `vault.entry` reads a nested value. Turn the lookup off with `use_vault_field=false`, see [Credential lookup](inventory-sync-reference.md#credential-lookup)

## The scripts

The scripts are built in: they ship with Transitus, so there is nothing to download, copy or install with pip. They are read-only and appear in the **Scripts** panel and the button bar editor while **Enable built-in scripts** is on. They run from the panel, a button or `transitus-cli` only while **Settings > Automation > Allow running built-in scripts** is on (it is by default), see [Built-in scripts](builtin-scripts.md)

| Server | Script | Name for `transitus-cli` |
| --- | --- | --- |
| NetBox | `inventory_netbox.py` | `builtin:inventory/inventory_netbox.py` |
| Nautobot | `inventory_nautobot.py` | `builtin:inventory/inventory_nautobot.py` |

To change a script (the defaults at the top, the tree, the `secrets` line of the manifest), choose **Copy to my library** in its **Properties**. The copy is yours: edit it and run it from your own list. A newer built-in version is never applied to it, so compare the two when you update Transitus. A copy is a new script with a new identity, so allow it again for a script secret, see [The script's identity](scripting.md#the-scripts-identity)

## Store the API token

The script reads the token from one of two places. A token file wins when you give one. The token is never a run argument, an environment variable or part of a task definition, see [Credentials](cli-reference.md#credentials)

### In the vault as a script secret

Use this for runs from the window, and for scheduled runs of an account with [unattended unlock](vault.md#unattended-unlock)

1. Open **Credentials** (the key icon in the toolbar) and choose the **Script secrets** tab
2. Choose **New**. Set **Name** to `netbox` (or `nautobot`), paste the token into the masked **Value** and save
3. Under **Allowed scripts** add the sync script with **Add from library** (type `inventory`), it is listed as `builtin:inventory/inventory_netbox.py` or `builtin:inventory/inventory_nautobot.py`. A script that is not listed there cannot read the secret

[Script secrets](vault.md#script-secrets) has the details. Three more things must agree before the script can read the secret:

- The manifest of the script lists the name in its `secrets` line. The built-in scripts list `netbox` or `nautobot`; to use another name, copy the script to your library and change the line
- The script keeps its identity. A built-in script has the same one on every run; a copy in your library is a different script and must be allowed on its own, see [The script's identity](scripting.md#the-scripts-identity)
- Your administrator does not forbid script secrets (the `ForbidScriptSecrets` [policy](../admin/policy-reference.md)). With the policy on, use a token file

A locked vault asks you to unlock it when you start the run from the window. A scheduled run has nobody to ask, see [Run on a schedule](#run-on-a-schedule)

### In a file

Use this on a server with no desktop session, or when script secrets are forbidden. Pass the path as `auth_file`

On Linux:

```bash
install -m 600 /dev/null ~/.config/netbox-token
```

Open `~/.config/netbox-token` in an editor and paste the token on one line

On Windows:

```powershell
New-Item -ItemType File -Path "$env:USERPROFILE\netbox-token.txt"
```

Open the file in Notepad and paste the token on one line, then remove the access of everyone but you:

```powershell
icacls "$env:USERPROFILE\netbox-token.txt" /inheritance:r /grant:r "${env:USERNAME}:R"
```

- Keep the file readable only by the account that runs the job, outside shared, synced or world-readable folders, and out of the scripts folder and any repository
- One trailing newline is ignored. An empty file, or a token with white space inside, ends the run with an error

## Run from the Scripts panel

1. Select the script and choose **Run (Prompt All)**. The form lists every parameter with its default

   | Field | Parameter | Enter |
   | --- | --- | --- |
   | NetBox URL or Nautobot URL | `url` | The base URL, for example `https://netbox.example.net` |
   | Token file | `auth_file` | The path of the token file, or leave it empty to use the script secret |
   | Token secret | `auth_name` | The name of the script secret |
   | Root folder | `root` | A folder to put the tree under, or empty for the top level |
   | Include tags, Exclude tags | `include_tags`, `exclude_tags` | Comma-separated tags of devices and virtual machines |
   | Protocol rules | `protocol_rules` | One rule per line, or empty to leave the protocols alone |
   | Save the changes | `apply` | Leave it off for the first run |

2. Choose **Run** with **Save the changes** off. Open the run's row in **Script run history**. **Summary** shows the counts and **Output** has one line for each change the run would make
3. Read the lines, then run again with **Save the changes** on. The new sessions and folders appear in the session tree

**Run (Defaults)** opens the same form only while a required value, the `url`, is missing

### A button for each run

A [button bar](button-bars.md#script-arguments) button of type **Run script** starts the script with fixed arguments. Make one for the dry run with these arguments:

```text
url=https://netbox.example.net
auth_name=netbox
include_tags=lab
```

Make a second button that adds `apply=true` for the real run. Tick **Ask for values when pressed** on either one to change the values first

## Run from the command line

Run the dry run first. It prints what it would do and changes nothing. The examples use NetBox; for Nautobot use `builtin:inventory/inventory_nautobot.py` and `auth_name=nautobot`:

```bash
transitus-cli run-script builtin:inventory/inventory_netbox.py --arg url=https://netbox.example.net --arg auth_name=netbox
```

```powershell
transitus-cli run-script builtin:inventory/inventory_netbox.py --arg url=https://netbox.example.net --arg auth_name=netbox
```

Add `--arg apply=true` to save the changes. To read the token from a file, replace `auth_name` with `auth_file`:

```bash
transitus-cli run-script builtin:inventory/inventory_netbox.py --arg url=https://netbox.example.net --arg auth_file="$HOME/.config/netbox-token" --arg apply=true --log ~/netbox-sync.log --timeout 900
```

Check how the run ended:

```bash
echo $?
```

```powershell
$LASTEXITCODE
```

`0` is success. Any other code is listed in [Exit codes](cli-reference.md#exit-codes). A token problem makes the script exit with code 2, which the CLI reports as exit code 1 and the line `the script exited with code 2`; the `error:` line before it names the cause

- `--ask` shows the parameters that `--arg` did not give as a form in the running Transitus window, see [Ask for the values](cli-reference.md#ask-for-the-values)
- `--headless` runs on the saved sessions without the window. A run without a running Transitus is headless anyway, and so is a run from cron. Use it in scheduled runs so they behave the same whether or not the window is open
- `--log FILE` appends the output to `FILE`. A run that goes to a running Transitus cannot hide a printed secret in that file, which the sync scripts never print

## Run on a schedule

Transitus can run a script after an unlock or at a set time while it is open, see below. To run while Transitus is closed, cron, a `systemd --user` timer or Task Scheduler starts `transitus-cli`. The generic parts are in [Schedule a run with cron](cli-and-scheduler.md#schedule-a-run-with-cron-linux) and [Schedule a run with Windows Task Scheduler](cli-and-scheduler.md#schedule-a-run-with-windows-task-scheduler). A scheduled run has nobody to answer a question, so it needs one of these for the token:

| Token | What the scheduled run needs |
| --- | --- |
| `auth_file` | Nothing else. It works in cron, in a timer and in a task that runs without you signed in |
| Script secret | [Unattended unlock](vault.md#unattended-unlock) turned on for the account that runs the job (`transitus-cli vault unattended enable`). Check it with `transitus-cli vault unattended status`. Each read is written to `vault-audit.log` |

Cron usually has no Secret Service, and a Windows task that runs without a stored password cannot read the Credential Manager, see [Where it works](vault.md#where-it-works). Use `auth_file` there

Without unattended unlock the lookup of vault credentials also finds nothing (`unavailable`). The run still succeeds and leaves the credentials of the sessions as they are. It also cannot change the host or protocol of a session that signs in with a vault entry of its own or of a profile other than the default, because only the unlocked vault says which scripts an entry allows. Such a session is skipped with `skip <folder>/<name>: <reason>`, the other sessions sync and the run ends as a success

### Run after the first unlock of the day

While Transitus is open it can start the sync itself, with no cron or task. The run is unattended, so it uses the defaults and the script secret you saved. Follow the Quickstart of [Run scripts automatically](script-triggers.md#quickstart): give `url` a **Default value**, bind the token parameter to your script secret under **Behaviors**, then check **First unlock of the day** under **Schedule**. The sync runs after the first vault unlock of each day, and a failure shows in the **script failures** pill in the status bar

This works only while Transitus is open and the vault is unlocked. Use cron or a task, as below, for a sync that must run while you are away

### Limit what a scheduled run may delete

Nobody reads the plan of a scheduled run before it is applied, and a server that answers with an empty or cut-off list would delete the sessions it left out. The examples below pass `--arg max_delete_percent=25`: a run that would delete more is refused as a whole, see [Deletion limit](inventory-sync-reference.md#deletion-limit). They also pass `--arg keep_existing_logins=true`, so an edit on the server cannot move an existing session to another of your credentials, see [What the server decides](inventory-sync-reference.md#what-the-server-decides). A copy of a script made earlier ignores `max_delete_percent`, `keep_existing_logins` and `vault_labels` without an error, so copy the script again first

### Cron

```text
0 2 * * * /usr/bin/transitus-cli run-script builtin:inventory/inventory_netbox.py --headless --arg url=https://netbox.example.net --arg auth_file="$HOME/.config/netbox-token" --arg max_delete_percent=25 --arg keep_existing_logins=true --arg apply=true --timeout 900 --log "$HOME/.local/share/Transitus/logs/netbox-sync.log"
```

### systemd user timer

Save `~/.config/systemd/user/transitus-netbox-sync.service`:

```ini
[Unit]
Description=Sync Transitus sessions from NetBox

[Service]
Type=oneshot
ExecStart=/usr/bin/transitus-cli run-script builtin:inventory/inventory_netbox.py --headless --arg url=https://netbox.example.net --arg auth_name=netbox --arg max_delete_percent=25 --arg keep_existing_logins=true --arg apply=true --timeout 900 --log %h/.local/share/Transitus/logs/netbox-sync.log
```

Save `~/.config/systemd/user/transitus-netbox-sync.timer`:

```ini
[Unit]
Description=Nightly NetBox sync

[Timer]
OnCalendar=*-*-* 02:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

Run the unit as the account that turned on unattended unlock, with no `Environment=` line for the token. To use a token file, replace `auth_name=netbox` with `auth_file=%h/.config/netbox-token`. Then enable the timer:

```bash
systemctl --user enable --now transitus-netbox-sync.timer
```

### Windows Task Scheduler

Build the action with the paths of your install, then register the task as in [Schedule a run with Windows Task Scheduler](cli-and-scheduler.md#schedule-a-run-with-windows-task-scheduler):

```powershell
$cli = "$env:LOCALAPPDATA\Programs\Transitus\transitus-cli.exe"
$action = New-ScheduledTaskAction -Execute $cli -Argument "run-script builtin:inventory/inventory_netbox.py --headless --arg url=https://netbox.example.net --arg auth_file=`"$env:USERPROFILE\netbox-token.txt`" --arg max_delete_percent=25 --arg keep_existing_logins=true --arg apply=true --timeout 900 --log `"$env:LOCALAPPDATA\Transitus\logs\netbox-sync.log`""
```

The `S4U` task of that guide can read the token file. To use a script secret instead, store the account password with the task, turn on unattended unlock for the account and replace the `auth_file` argument with `--arg auth_name=netbox`

## Virtual machines and folder names

Both scripts also sync virtual machines, one session each, in the same location and role folders as the devices. The API token needs read access to virtual machines too (and to clusters on Nautobot). Set these parameters to change the layout, see [Folder tree](inventory-sync-reference.md#folder-tree):

- `vm_folder`: a folder to create below the role folder of each virtual machine. Empty, the default, puts them directly in the role folder
- `device_folder`: a folder to create below the role folder of each device. Empty, the default, puts devices directly in the role folder
- `unknown_location_folder`: the folder for a device or virtual machine with no site or location, `Unknown` by default. Empty puts it at the top of the tree
- `sync_devices`, `sync_vms`: turn one kind off. The next run with `apply` on deletes the sessions the script made for that kind
- `protocol_rules`: choose the protocol of the sessions from the fields of the devices, for example `Rdp: role,tag => windows,windows_server` on one line. A device that matches no rule gets SSH. See [Protocol rules](inventory-sync-reference.md#protocol-rules)

Runs before this default changed put virtual machines in a `Servers` folder. The next run with `apply` on moves those sessions once into their role folder and deletes the emptied `Servers` folders. Set `vm_folder=Servers` to keep the old layout

## Read the result

Each change is one line that starts with its action:

```text
would create Room 101/Switch/core-sw1: host 10.0.0.1, credential "netops-ro"
would update Room 101/Switch/core-sw2: host 10.0.0.9 -> 10.0.0.2, description "" -> "Rack R01 U14 front"
would delete Room 101/Switch/old-sw3
conflict Room 101/Switch/core-sw4: another session already has this name in the folder
skip edge-sw5: it has no primary IP
would done: 1 created, 1 updated, 1 deleted, 1 conflicts
```

- A dry run starts the last line, and the lines that change something, with `would`. The counts are what `apply` would do
- A `conflict` is a session you made by hand with the name of a device, in the folder the device belongs in. The script leaves it alone and does not adopt it. Rename, move or delete your session, then run again
- A `skip` is a device the run left out, for example one without a primary IP while `require_ip` is on, or a change Transitus refused, see [When a login is refused](#when-a-login-is-refused)
- The same counts are in the **Summary** of the run's window, with the credential lookups that found nothing. The status is a warning when there is a conflict, a session made without its login, a refused session or a saved credential that goes to a new host

What a run owns and when it deletes is in [Ownership and safety](inventory-sync-reference.md#ownership-and-safety)

A synced session can change its [protocol](sessions.md#create-and-edit-a-session) in its properties: while `protocol_rules` is empty a run owns the host, not the protocol, so the change is kept on later runs. With rules set the run also owns the protocol and sets it back

## When a login is refused

Transitus refuses to save a session with the credential the server names when the vault is locked, the entry allows other scripts only, or the connection does not check the server (FTP without TLS, and VNC unless its security type is VeNCrypt over TLS or RA2, which you can set on the VNC default profile)

- A new session is still created, without the login. Its line reads `create <folder>/<name>: without its login: <reason>` and the last line ends with `N without a login`
- A change to a session without a login of its own is saved without the login, so its host, name, folder, tags and description still follow the server. The line reads `update <folder>/<name>: <other changes>, without its login: <reason>`, or `move` with the old and new place, and the last line ends with `N without a login`
- A change to a session with a login of its own is skipped whole, so its address does not change either, also when the server names another login. The line reads `skip <folder>/<name>: <reason>` and the last line ends with `N refused`
- A change is also skipped whole when Transitus refuses it without the login too, for example because a tag or a named profile gives the session a login
- Every later run tries the login again and adds it once it is allowed. While the login is all that differs and it is refused, the run reports the session as refused, not as updated. A dry run cannot tell whether the login is allowed by now, so it still lists it as `would update <folder>/<name>: credential none -> "<label>"`

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Exit code 6 | The local API is off in the settings or by policy | Turn it on under **Settings > Automation**, or ask your administrator, see [Local automation API policy](../admin/local-api-policy.md) |
| Exit code 5 | `transitus-cli` could not authenticate to the running Transitus | See the [troubleshooting table](cli-reference.md#troubleshooting). `--headless` skips the running Transitus |
| Exit code 4 | Another headless run is using the store | Space the runs apart or add `--lock-wait 300` |
| Exit code 1, `the script exited with code 3`, `refused: this run would delete ...` | The run would delete more than `max_delete_percent` allows, or the server returned no objects | Check the server answer and the filters. When the deletions are wanted, run once with `--arg max_delete_percent=100` |
| Exit code 2 before the script starts | A missing `url`, or an `--arg` that looks like a credential or does not fit its parameter | Read the message, it names the parameter |
| Exit code 1, `the script exited with code 2`, `API token from auth_file ...` | The token file is missing, unreadable or empty | Check the path and that the account running the job can read the file |
| Exit code 1, `script secret ... is not listed in this script's manifest` | The `secrets` line of the manifest does not name the secret | Add the name to the `secrets` line |
| Exit code 1, `script ... is not allowed to use script secret` | The secret's **Allowed scripts** does not name the script, or the script was renamed or moved | Add the script under **Allowed scripts** in **Credentials > Script secrets** |
| Exit code 1, `no script secret ...` | No script secret has that name | Create it, or fix `auth_name` |
| Exit code 1, `the vault is locked` or `unavailable` | The window's vault is locked and nobody can unlock it, or a headless run has no unattended unlock | Unlock the vault, or turn on [unattended unlock](vault.md#unattended-unlock), or use `auth_file` |
| Exit code 1, `your administrator does not allow scripts to use script secrets` | The `ForbidScriptSecrets` policy is on | Use `auth_file` |
| Exit code 1, `/api/dcim/... answered 401` or `answered 403` | The server refused the token | Create a new token with read access and store it again. A NetBox token that starts with `nbt_` is sent as `Bearer`, any other as `Token` |
| Exit code 1, `could not be read` with a certificate error | The server certificate is not trusted by this computer | Install the certificate authority in the system store. The script does not turn certificate checks off |
| The credentials of new sessions stay empty | The lookup counts `missing`, `ambiguous` or `unavailable`, or the login was refused (the line says `without its login`, see [When a login is refused](#when-a-login-is-refused)), see the **Summary** | Check that `vault_field` is the custom field key as defined on the server, fix the label in the device's custom field, or unlock the vault once since Transitus started. A headless run needs unattended unlock |
| Exit code 1, a message that names `credentials:assign` | Your own copy of the script does not have the scope that lets it use the credentials it finds | Add `"credentials:assign"` to the `api` line at the top of the copy, see [Scripts that assign credentials](scripting-capabilities.md#scripts-that-assign-credentials) |
| `done: 0 created, 0 updated, 0 deleted, 0 conflicts` and nothing else | No device passed the filters | Check `include_tags` and `exclude_tags` (a tag matches by name or slug), and that the devices have a primary IP or set `require_ip=false` |

## Next steps

- [Inventory sync conventions](inventory-sync-reference.md): the parameters, folder tree, ownership and output rules
- [Command line reference](cli-reference.md): every option and exit code
- [Credential vault](vault.md): script secrets and unattended unlock
