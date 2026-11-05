# Run scripts from the command line and on a schedule

Audience: users who run Transitus scripts from a terminal, cron or Windows Task Scheduler

`transitus-cli run-script` runs a Lua (`.lua`, `.luau`), JavaScript (`.js`, `.mjs`) or Python (`.py`) script without opening the Transitus window. When Transitus is running, the script drives it and its changes show up at once; otherwise the script runs headless against your saved sessions. Exit codes and a log file make it fit for cron and Task Scheduler, which start the runs. Transitus can also run a script by itself, but only while it is open, see [Run scripts automatically](user/script-triggers.md)

`transitus-cli forget-host` clears a server's stored identity, see [Forget a server's stored identity](#forget-a-servers-stored-identity). `transitus-cli export` and `transitus-cli import` write and read the encrypted export file, see [Export and import from the command line](#export-and-import-from-the-command-line). `transitus-cli vault unattended` turns the opt-in unattended vault unlock of headless runs on and off, see [Unattended vault unlock](#unattended-vault-unlock)

The scripts themselves, their capability manifests and the API they call are described in [Script examples and the Python client](scripting-examples.md)

## Quickstart: run a script once

Prerequisites: Transitus installed. `transitus-cli` sits next to the `transitus` program: `/usr/bin` for the deb, the install folder on Windows (per-user installs: `%LOCALAPPDATA%\Programs\Transitus`, per-machine: `C:\Program Files\Transitus`), the archive root for the portable zip and tarball

1. Save this script as `hello.lua`

   ```lua
   -- transitus:capabilities
   -- api = ["sessions:read"]
   print("sessions: " .. #transitus.sessions.list())
   ```

2. Run it

   ```bash
   transitus-cli run-script hello.lua
   ```

   The output is what the script printed

   ```text
   sessions: 12
   ```

3. Check how it ended

   ```bash
   echo $?
   ```

   `0` means success; the other codes are listed in [Exit codes](#exit-codes). In PowerShell, read `$LASTEXITCODE` instead

The GUI program accepts the same command line, for when only `transitus` is at hand: `transitus --run-script hello.lua` behaves exactly like `transitus-cli run-script hello.lua` and exits without opening a window

## Where a script runs

| Situation | Where it runs | What it can do |
| --- | --- | --- |
| Transitus is running for your user and its local API is on | Against the running Transitus: every API call goes to it over the local API, so new sessions appear in the session tree at once | Everything the API offers, including open tabs; vault entries can be listed but no secret is read |
| Transitus is not running, its local API is off, `--headless`, or `--data-dir` | Headless, directly on the saved sessions | Sessions, folders, profiles and button bars; no tab is open and nothing can connect. The vault only with [unattended unlock](#unattended-vault-unlock) turned on for the account, and a secret only for a Lua or JavaScript script |

The CLI and the running Transitus must be the same build family: a newer `transitus-cli` cannot forward a run to an older running Transitus (it fails closed with exit code 5), so restart Transitus after updating

A run forwarded to the running Transitus makes API calls over up to 4 connections at once, so JavaScript calls under `Promise.all` run in parallel there too

Headless runs apply the same administrator policy as the window: fields the policy locks cannot be changed. One headless run uses a store at a time; a second one ends with exit code 4 unless `--lock-wait` lets it wait. A running Transitus window is never blocked: each saved file is written whole under a lock both share, and the window picks up the changes

On Linux a run finds the running Transitus through `$XDG_RUNTIME_DIR`. Cron jobs usually have no `XDG_RUNTIME_DIR`, so they run headless

Python scripts always run in a separate Python process that reaches Transitus through the local API. A headless Python run starts a private, temporary local API for itself, so it needs the local API to be allowed: when the settings or the administrator policy turn it off, the run is refused with exit code 6. Python scripts are not sandboxed: they can do anything your user can do, and only the API scopes in their manifest limit what they can do in Transitus

## When a run asks questions

Scripts can ask you questions with `transitus.ui` (the `ui:prompt` scope). A question is only shown when someone can answer it. The CLI cannot tell a scheduler from a person, so it decides from how it was started: the run is attended only when the first row below applies, and unattended otherwise

| Situation | Attended | What a `ui` call does |
| --- | --- | --- |
| Transitus is running, standard input is a terminal, no `--non-interactive`, no `--detach` | Yes | The question is shown in the Transitus window, named after the script |
| Standard input is not a terminal: cron, Task Scheduler, a pipe or a redirect | No | The call returns the `default` of the question; without one it fails with `unavailable` and a message saying the run is unattended |
| `--non-interactive` or `--detach` | No | The same |
| Headless (`--headless`, `--data-dir`, or Transitus is not running) | No | The same, because there is no window to ask in, even from a terminal |

The CLI never asks on its own terminal. A scheduled script that has to ask something should give every question a `default`. Python scripts follow the same rule: the token the run gets carries whether it is attended, and the script cannot change it

## Bind a run to a tab

A script acts only on the tab its run is bound to (see [Tab binding](user/scripting.md#tab-binding)). A run from the command line has no tab unless `--tab` names one of the open tabs of the running Transitus:

```bash
transitus-cli run-script show-version.lua --tab 12
```

```bash
transitus-cli run-script show-version.lua --tab "core-sw1"
```

- A number is a tab id, as `tabs.list` reports it. Any other text is the exact name of a saved session, and exactly one open tab may show that session
- The tab is looked up once, when the run starts. A tab id that is not open, a session name no open tab shows or one several tabs show ends the run with exit code 2 before the script starts, naming the tabs that matched, for example `--tab "edge": 2 open tabs match (tabs 3, 4); pass one tab id instead`
- `--tab` needs a running Transitus: without one, and with `--headless` or `--data-dir`, the run ends with exit code 2 (`--tab needs a running Transitus to find the tab in`)
- Without `--tab` the run still runs, but every call that acts on a tab fails with `tab_not_bound`; `tabs.list`, `sessions.list` and the other calls that act on no tab work. A script whose manifest lists `tabs:any` may act on every tab with or without `--tab`
- A scheduled job passes `--tab` on the scheduler's command line like any other option. Tab ids change every time Transitus starts, so a scheduled job is better off naming a session

## Built-in scripts

Transitus installs a set of read-only scripts in a `builtin-scripts` folder: next to the program in the Windows installer, the portable zip and the tarball, in `../lib/transitus` relative to the program for the deb package and the AppImage. Name one with the `builtin:` prefix instead of a file path:

```bash
transitus-cli run-script builtin:linux/01-lvm-expand.py --tab "web01" --arg target=/var
```

- The run behaves like a run of any script file: `--arg` is checked against the script's [declared parameters](#script-parameters), `--tab` binds the run to a tab, and `--non-interactive`, `--detach`, `--headless`, `--timeout` and `--log` work as before. `transitus --run-script builtin:...` does the same
- A built-in script that acts on a tab needs `--tab`, like every script: without it the run ends with `tab_not_bound`
- The names are the paths below the `builtin-scripts` folder, for example `builtin:linux/30-health-report.py`. The run log names the script by that `builtin:` name, not by its install path
- A name that is not installed, a name that leaves the folder (`builtin:../x.py`) and a run of a package without the folder end with exit code 2. The message lists up to ten installed names
- A file that really starts with `builtin:` is given as `./builtin:x`
- **Settings > Automation > Allow running built-in scripts** (on by default) lets button bar buttons and `transitus-cli` run built-in scripts. While it is off, a `builtin:` run, with or without a running Transitus, prints that it is not allowed and ends with exit code 6; scripts you wrote and the Scripts panel's Run button are not affected
- A scheduled job passes `--tab` and `--arg` like any script; add `--non-interactive` so a script question never waits for an answer

```text
0 3 * * 0 /usr/bin/transitus-cli run-script builtin:linux/21-docker-cleanup.py --tab "build01" --arg dry_run_only=true --non-interactive --log "$HOME/.local/share/Transitus/logs/docker-cleanup.log"
```

## Script parameters

A script can declare the values it takes in a `transitus:parameters` comment block next to its capability manifest. The comment starts with `--` in Lua, `//` in JavaScript and `#` in Python

```lua
-- transitus:parameters
-- [[parameter]]
-- name = "retries"
-- type = "integer"
-- default = 2
-- [[parameter]]
-- name = "folder"
-- type = "string"
-- required = true
```

Every key a declaration takes is described in [Script parameters](user/scripting.md#script-parameters)

Before the script starts, the CLI checks every `--arg` that names a declared parameter against its declaration: the type, the choices, the length and the pattern. A value that does not fit ends the run with exit code 2 and names the parameter, and the script prints nothing. Arguments the script does not declare pass through unchanged. A declared `default` fills in a parameter that `--arg` did not give; an explicit `--arg` always wins over it. A default you saved in the script's **Properties** window ([Change how a script behaves](user/scripting.md#change-how-a-script-behaves)) replaces the declared one here too, and `--arg` still wins over it

A required parameter with neither a value nor a default ends the run with exit code 2, naming the parameter and the `--arg name=value` that supplies it. The CLI never asks for it on its own terminal, and a run without `--ask`, with `--non-interactive` or without a terminal fails the same way

A plain parameter cannot hold a credential: one whose name looks like one (`password`, `token`, `pin` and so on) is refused when the script is read. A password typed for one run is declared with `type = "secret"` instead (keys `label`, `description`, `required` and `max_length`): `--ask` shows it as a masked field, Transitus keeps what you type in memory for the run, and the script gets a secret handle in its arguments that it can only pass to `tabs.run_command` (see [Scrollback and secrets](user/scripting.md#scrollback-and-secrets)). A secret parameter is never given with `--arg`, and a required one left without a value ends the run with exit code 2 and says to use `--ask`. Store long-lived secrets in the vault

### Ask for the values

`--ask` shows the declared parameters that `--arg` did not give as one form in the running Transitus window, named after the script, and runs the script with the answers

```bash
transitus-cli run-script backup.lua --ask --arg retries=5
```

- It needs a running Transitus and a terminal, like any question. Without a running Transitus the run ends with exit code 5 (exit code 6 when the local API is turned off) and the message "--ask needs a running Transitus window; pass the values with --arg instead". Without a terminal it ends with exit code 2
- It cannot be combined with `--detach`, `--headless`, `--data-dir` or `--non-interactive`
- Closing the form ends the run with exit code 130 and the note "the parameter form was cancelled". Ctrl-C while the form is open closes it. A form left unanswered for `--timeout` seconds is withdrawn and the run ends with exit code 3; the script then gets its own full `--timeout`
- When `--arg` gives every parameter, no form is shown
- A script that declares `ask = "never"` cannot be asked: its missing required parameters fail the run

## Options

| Option | Default | What it does |
| --- | --- | --- |
| `--arg KEY=VALUE` | none | Passes an argument to the script (`transitus.args.KEY` in Lua and JavaScript, `sys.argv` in Python). Repeat it for more arguments. Checked against the script's [declared parameters](#script-parameters) |
| `--headless` | off | Runs headless even when Transitus is running |
| `--data-dir DIR` | your Transitus folders | Runs headless on `DIR` instead, with settings in `DIR/config` and logs in `DIR/logs`, laid out like a portable install. For tests and separate stores |
| `--timeout SECONDS` | `3600` | Stops the run after this long, waits included (an unanswered `--ask` form counts separately from the run); at most `86400` (one day) |
| `--lock-wait SECONDS` | `0` | Waits up to this long for another headless run to finish with the store |
| `--log FILE` | none | Also appends the output to `FILE`, with a timestamped line where each run starts and ends; the folder is created when missing |
| `--detach` | off | Starts the run in the background and returns at once; see [Run in the background](#run-in-the-background) |
| `--non-interactive` | off | Never asks the user: a script question gets its default answer, or the call fails when it has none; see [When a run asks questions](#when-a-run-asks-questions). Implied by `--detach` |
| `--ask` | off | Shows the declared parameters that `--arg` did not give as a form in the running Transitus window; see [Ask for the values](#ask-for-the-values). Cannot be combined with `--detach`, `--headless`, `--data-dir` or `--non-interactive` |
| `--tab TAB` | none | Binds the run to one open tab of the running Transitus, by tab id or by the exact name of a saved session; see [Bind a run to a tab](#bind-a-run-to-a-tab). Cannot be combined with `--headless` or `--data-dir` |

Run `transitus-cli run-script --help` for the same list

## Exit codes

| Code | Meaning | Typical cause |
| --- | --- | --- |
| `0` | Success | |
| `1` | The script failed | An uncaught error, an API error the script did not handle, a memory or instruction limit |
| `2` | Usage error | An unknown option, a script file that cannot be read, an extension no engine runs, an `--arg` that looks like a credential, an `--arg` that does not fit a declared parameter, a required parameter without a value, a `--tab` that matches no open tab or several, `--tab` without a running Transitus, a `builtin:` name that is not installed; for `export` and `import` also an export file that cannot be read or is not a Transitus export, a wrong or empty passphrase, an existing file without `--force` |
| `3` | Timed out | The run took longer than `--timeout` |
| `4` | Store busy | Another headless run is using the store (`export` and `import` too, after `--lock-wait`) |
| `5` | Connection failed | Transitus is running but the CLI could not authenticate to it, or the connection broke during the run |
| `6` | Refused by policy | A Python script while the local API is turned off in the settings or by the administrator policy; a `builtin:` script while **Allow running built-in scripts** is off; `import --apply-settings` while Transitus is running; `vault unattended enable` as root, or when the administrator policy forbids unattended vault unlock |
| `7` | Internal error | The Transitus folders, the settings or a background run could not be set up; a store that cannot be read or written |
| `8` | Vault unavailable | The vault cannot be opened without a prompt: there is no vault, unattended unlock is off or forbidden by the administrator policy, the keyring of this account is not reachable or holds no key for the vault; for `vault unattended enable` and `disable` also a wrong master password. The message says which |
| `130` | Interrupted | Ctrl-C, or a termination signal on Linux. A second Ctrl-C ends the CLI at once. Also `vault unattended enable` answered with anything but the confirmation phrase |

The codes are stable; wrapper scripts may branch on them

## Logs

Printed lines go to standard output and errors to standard error, prefixed with `error:`. Messages of the CLI itself start with `transitus-cli:`

With `--log FILE` the same lines are appended to `FILE`, framed by one line per run

```text
[2026-10-01T02:00:00Z] run-script /home/me/scripts/nightly-import.lua (arguments: folder)
[2026-10-01T02:00:00Z] headless on /home/me/.local/share/Transitus
created core-sw1
done: 1 created in folder Imported
[2026-10-01T02:00:01Z] exit 0 (success) after 0.4 s
```

Timestamps are UTC. Argument names are logged, values are not. What a script prints is logged as it is, so keep secrets out of `print`

## Schedule a run with cron (Linux)

1. Open your crontab

   ```bash
   crontab -e
   ```

2. Add a line; this one runs the script every night at 02:00 and logs to the Transitus log folder

   ```text
   0 2 * * * /usr/bin/transitus-cli run-script "$HOME/scripts/nightly-import.lua" --timeout 900 --log "$HOME/.local/share/Transitus/logs/nightly-import.log"
   ```

3. After the first run, check the end of the log

   ```bash
   tail -n 3 ~/.local/share/Transitus/logs/nightly-import.log
   ```

   The last line contains `exit 0 (success)` when the run worked

The job runs as your user, with your saved sessions. Use the full path of `transitus-cli`; cron's `PATH` is short

## Schedule a run with Windows Task Scheduler

1. Open PowerShell as the user whose sessions the script uses

2. Create the task; this one runs the script every night at 02:00 whether you are signed in or not, without storing your Windows password

   ```powershell
   $cli = "$env:LOCALAPPDATA\Programs\Transitus\transitus-cli.exe"
   $action = New-ScheduledTaskAction -Execute $cli -Argument 'run-script C:\Scripts\nightly-import.lua --headless --timeout 900 --log C:\Scripts\nightly-import.log'
   $trigger = New-ScheduledTaskTrigger -Daily -At 2am
   $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType S4U
   $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
   Register-ScheduledTask -TaskName 'Transitus nightly import' -Action $action -Trigger $trigger -Principal $principal -Settings $settings
   ```

   Use `C:\Program Files\Transitus\transitus-cli.exe` for a per-machine install

3. Run it once now and read the result

   ```powershell
   Start-ScheduledTask -TaskName 'Transitus nightly import'
   (Get-ScheduledTaskInfo -TaskName 'Transitus nightly import').LastTaskResult
   ```

   `0` is success; any other value is one of the [exit codes](#exit-codes). `267009` means the task is still running

A task that runs while you are not signed in (`S4U`) only has access to local resources and cannot rely on the Windows Credential Manager, so it passes `--headless` rather than trying to reach a Transitus window it may not be able to authenticate to. Keep `--timeout` below the task's execution time limit: Task Scheduler ends a task that runs too long without letting the CLI clean up. Such a task also cannot use [unattended vault unlock](#unattended-vault-unlock): a task that needs the vault stores the account's password (**Run whether user is logged on or not** without **Do not store password**)

## Run in the background

`--detach` starts the same run as a background process and returns at once with code `0`, printing the process id and the log file. The background run writes to `--log FILE`, or to `transitus-cli.log` in the Transitus log folder (`%LOCALAPPDATA%\Transitus\logs` on Windows, `~/.local/share/Transitus/logs` on Linux, `data/logs` for portable installs). Its exit code is not reported anywhere but the log, so schedulers that track the result should run without `--detach`

On Windows the background process has no console and is not stopped by closing the window it was started from. On Linux it runs in its own process group, out of reach of the terminal's Ctrl-C

## Forget a server's stored identity

`transitus-cli forget-host` clears what Transitus remembers about one server's identity - an SSH host key, or an RDP, FTPS or VNC certificate or key - so the next connection to it asks about the identity again, as on a first connection. Use it after a server was reinstalled or its certificate or host key was rotated on purpose, or when [changed identities cannot be accepted](admin/changed-identity-policy.md#recovering-a-legitimately-changed-server). It works while Transitus is running: the files are written under the same lock, and the window reads them again on its next connect

Without `--yes` it only lists what it would remove

```bash
transitus-cli forget-host --protocol ssh core-sw1.example.com
```

```text
would remove /home/me/.local/share/Transitus/ssh/known_hosts line 12
1 entry would be removed; run again with --yes to remove it
```

```bash
transitus-cli forget-host --protocol ssh core-sw1.example.com --yes
transitus-cli forget-host --protocol rdp 10.0.0.5 --port 3390 --yes
transitus-cli forget-host --protocol vnc lab-pc --yes
```

| Option | Default | What it does |
| --- | --- | --- |
| `--protocol ssh\|rdp\|vnc\|ftps` | required | Which stored identity: `ssh` the entries in Transitus' own `ssh/known_hosts`, `rdp` the pinned certificates in `rdp/certificates`, `ftps` those in `ftp/certificates`, `vnc` the certificates and RA2 keys in `vnc/known_servers` |
| `HOST` | required | The host name or address as the session spells it (an IPv6 address without brackets); case does not matter |
| `--port PORT` | `22` for ssh, `3389` for rdp, `5900` for vnc, `21` for ftps | The server's port. Identities are stored per host and port, and the CLI does not look at your sessions, so for a session that uses another port - also one it inherits from a protocol profile - give that port |
| `--yes` | off | Remove the entries; without it they are only listed (`--dry-run` says the same and refuses `--yes`) |
| `--data-dir DIR` | your Transitus folders | Use `DIR` as the data folder instead, laid out like a portable install |
| `--lock-wait SECONDS` | `5` | Waits up to this long for another process that is writing the same store |

Only the lines of that host and port are removed (both kinds for VNC); other servers, other ports, comments and lines Transitus cannot read stay as they are. SSH entries that name the host, hashed or not, are removed; a line that lists several names loses just this host. A line that matches through a wildcard pattern (`*.example.com`) also covers other hosts, so it is reported and kept: edit it by hand if it should go

Your OpenSSH file `~/.ssh/known_hosts` is never changed. When it has an entry for the host, the command prints its line and the `ssh-keygen -R` command that removes it; Transitus reads that file too, so the host stays known while the entry is there

The command prints one line per entry and a count, and `nothing to remove` (exit code `0`) when the file or the host is not there. Its exit codes are `0` success, `2` usage error (an unknown protocol, no host, a host name that cannot be an identity), `4` another process held the store longer than `--lock-wait`, and `7` a store that cannot be read (for instance larger than 1 MiB), which is then left unchanged

## Export and import from the command line

`transitus-cli export` and `transitus-cli import` write and read the encrypted file of **Settings > Import and export** ([the file and what it holds](user/import-export.md#native-export-file)), so a backup or a move can be scripted or scheduled. Both work on the saved files of Transitus, running or not, and take the store lock of headless runs

```bash
transitus-cli export /backup/transitus.txexport --passphrase-stdin --force < /root/transitus-passphrase
transitus-cli import /backup/transitus.txexport --passphrase-stdin < /root/transitus-passphrase
transitus-cli import /backup/transitus.txexport --passphrase-stdin --apply --on-conflict rename < /root/transitus-passphrase
```

The passphrase is the first line of standard input, without its line break, and is required: `--passphrase-stdin` has no alternative. There is no `--passphrase` option and no environment variable, because both can be read by other local users. An empty line is refused. Keep the passphrase file readable by you only. The file is always encrypted

`export FILE` options:

| Option | Default | What it does |
| --- | --- | --- |
| `--passphrase-stdin` | required | Reads the passphrase that encrypts the file |
| `--category CATEGORY` | everything | Exports only this category; repeat it for more. One of `folders-and-sessions`, `color-profiles`, `highlight-profiles`, `keepalive-profiles`, `ssh-config-profiles`, `button-bars`, `protocol-profiles`, `broadcast-groups`, `bar-assignments`, `settings`. Items a chosen item uses come along, as in the window |
| `--force` | off | Replaces `FILE` when it exists; without it an existing file is an error and nothing is read or written |
| `--with-credentials` | off | Also exports the credentials the exported items use, read from the vault with the [unattended unlock](#unattended-vault-unlock) of this account. Exit code `8` when the vault cannot be opened that way |
| `--data-dir DIR` | your Transitus folders | Uses `DIR` as the data folder, with settings in `DIR/config`, laid out like a portable install. A folder that does not exist is refused, so a mistyped path never makes an empty backup |
| `--lock-wait SECONDS` | `5` | Waits up to this long for another process that is writing the store |

The file is written to a temporary file next to `FILE` and renamed, so a failed export leaves an earlier file as it was. The output lists how many items of each kind went in

`import FILE` options:

| Option | Default | What it does |
| --- | --- | --- |
| `--passphrase-stdin` | required | Reads the passphrase of the file |
| `--apply` | off | Writes the import. Without it the command only prints the preview - items per kind as new, identical or in conflict, the conflicts, the fields that cannot be imported and the settings that would change - and changes nothing |
| `--on-conflict skip\|rename` | `skip` | What to do with an item that exists here with other content: keep the one here, or import the file's item as a copy named "(imported)". A second import of the same file with `skip` changes nothing |
| `--make-defaults` | off | Makes the protocol profiles that were the defaults where the file was made the defaults here. Needs `--apply` |
| `--apply-settings` | off | Also applies the settings of the file, except the ones an administrator manages, which the output lists as left alone. Needs `--apply`, and is refused while Transitus is running |
| `--data-dir DIR` | your Transitus folders | Imports into `DIR` instead. A running Transitus is not looked for then |
| `--lock-wait SECONDS` | `5` | Waits up to this long for another process that is writing the store |

An import is written all or nothing: if a write fails, what was written is rolled back. The command does not need Transitus to be closed, because every file is written whole under the lock the window shares and the window reads the change. Settings are the exception: Transitus writes its settings file from memory, which would undo the import, so `--apply-settings` ends with exit code `6` while a running Transitus answers on its local API (use the window then, or close Transitus). A Transitus whose local API is turned off cannot be found, so close it before importing settings

Credentials are exported only with `--with-credentials`, which opens the vault with the [unattended unlock](#unattended-vault-unlock) of the account the command runs as: the file then also holds the credentials the exported items use, like a window export with **Credentials** ticked, and the use is written to the vault audit log. Without unattended unlock the export ends with exit code `8` and writes nothing. `import` never imports credentials: an `import` of a file that holds some imports everything else, clears the credential references of the sessions, profiles and settings that used them, and lists the credentials as not imported with exit code `0`. Use the window for a file with credentials

A scheduled backup that reads the passphrase from a file:

```text
30 1 * * * /usr/bin/transitus-cli export /backup/transitus.txexport --passphrase-stdin --force --lock-wait 60 < /home/me/.config/transitus-passphrase
```

Exit codes are the ones in [Exit codes](#exit-codes): `0` for success (also a preview and skipped conflicts), `2` for bad arguments, an unreadable, foreign or damaged file, or a wrong or empty passphrase (the message never repeats the passphrase), `4` when the store stayed busy, `6` for `--apply-settings` beside a running Transitus, `7` when a store cannot be read or written and `8` for `--with-credentials` without a usable unattended unlock

## Unattended vault unlock

Headless runs open the vault only when unattended unlock is turned on for the account they run as. It stores a key that opens the whole vault in the OS keyring of that account, so any program running as that account can read every credential: read [Unattended unlock](user/vault.md#unattended-unlock) for the risk, the dedicated account it calls for and what each scheduler needs before you turn it on. An administrator can forbid it with the `ForbidUnattendedVaultUnlock` policy (see [policy-reference.md](admin/policy-reference.md)): `enable` is then refused with exit code `6`, and a key that was turned on before is never used by a headless run or by `export --with-credentials`, which end with exit code `8` and say that your administrator does not allow it. `status` says so and `disable` keeps working. A policy value that is invalid (a DWORD of `2` where only `0` and `1` are allowed, say) is ignored, so unlock stays allowed; every command that checks the policy prints each such problem once as `warning: administrator policy: ...` on standard error

| Command | What it does | Exit codes |
| --- | --- | --- |
| `transitus-cli vault unattended enable` | Prints the warning, asks for the phrase `enable unattended unlock` and the master password (never an argument), and turns it on for the account it runs as. Only on a terminal, never as `root` | `0` on, `2` not on a terminal, `6` as root, `8` no vault or a wrong password, `130` cancelled |
| `transitus-cli vault unattended status` | Prints the vault folder and id, whether it is on and whether this account can use it here. Asks for nothing | `0` only when on and usable, else `8` |
| `transitus-cli vault unattended disable` | Turns it off and removes the account's key. Asks for the master password only when the account's key no longer opens the vault. `--vault-id ID` removes the key of a vault folder that is gone | `0` off, `8` no vault or a wrong password |

All three take `--data-dir DIR` like the other commands; `enable` and `disable` also `--lock-wait SECONDS` (default `5`). A run that uses the key notes `vault opened with this account's unattended key` in its output, and every use is written to `vault-audit.log` in the log folder

A scheduled job can check first, so a missing key or an unreachable keyring shows up as exit code 8 before the job does anything. As the command of a `systemd --user` service of the account, for example:

```bash
/usr/bin/transitus-cli vault unattended status > /dev/null && /usr/bin/transitus-cli export /backup/transitus.txexport --passphrase-stdin --force --with-credentials < /home/svc-transitus/.config/transitus-passphrase
```

A cron job usually has no Secret Service, and a Windows task needs the account's password stored, see [Where it works](user/vault.md#where-it-works)

## Credentials

Never put a password, token or other secret on the command line, in a task definition or in an environment variable: other local users and processes can read them. The CLI accepts none of these:

- `--arg` refuses argument names that look like credentials, such as `password`, `secret`, `token`, `api_key` or `pin`, with exit code 2
- The local API token is read from the OS keyring of the user the run belongs to, and only after the running Transitus proved it runs as that same user
- Python scripts get a short-lived token limited to their manifest's scopes, through a file only your user can read, revoked when the run ends

A secret a job reads from a file, such as an `auth_file` API token, the passphrase file of `export --passphrase-stdin` or anything else a script reads by path, must be permission gated or otherwise protected: readable only by the account that runs the job (`chmod 600` on Linux, a Windows ACL that grants only that account read access with inheritance removed, for example `icacls FILE /inheritance:r /grant:r "ACCOUNT:R"`). Keep it outside shared, synced and world-readable folders, and out of the script folder and any repository. The inventory sync examples read their API token from a script secret or from such a file, see [Sync sessions from NetBox or Nautobot](user/inventory-sync.md)

Scripts reference vault entries by id instead of carrying secrets. A run against a running Transitus can list the entries but never read a secret: run scripts that type stored passwords from the Scripts panel. A headless Lua or JavaScript run reads a secret only with [unattended unlock](#unattended-vault-unlock) turned on for the account it runs as; it gets a handle that only `tabs.send_text` accepts, and a headless run has no tab, so today `export --with-credentials` is what uses it. Python scripts never get a credential: credentials never travel over the local API

[Script secrets](user/scripting.md#script-secrets), such as the API token of an inventory system, are the exception: they do travel over the local API, to a script that holds `secrets:read` or `secrets:write`, lists the secret's name in its manifest and that the secret allows. That holds for Lua, JavaScript and Python, headless or forwarded to a running Transitus:

- A forwarded run reads them from the window's vault. It asks you to unlock it only when you can answer (from a terminal, without `--non-interactive` or `--detach`); a scheduled run gets `unavailable` while the vault is locked
- A headless run opens the vault with [unattended unlock](#unattended-vault-unlock) and writes every script secret read, write and refusal to `vault-audit.log`, without the value. Without unattended unlock the call fails and names `transitus-cli vault unattended enable`
- The script's identity, which the secret's allowed scripts name, is worked out by `transitus-cli` from the script file: its path in the script folder (`network/netbox_sync.py`), `builtin:<name>`, or `file:` and its full path. A forwarded run reads the settings only when the settings file exists, so it never creates the config folder, and uses `<data>/scripts` without one
- Values a run reads or writes show as `<secret>` in its output, except what a Python script forwarded to a running Transitus prints: that goes to the terminal or `--log` directly. Never print a script secret
- Anything that holds your local API token can run as any script identity, see the [security model](dev/security-model.md#local-api-and-scripting)

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Exit code 4, `another headless run is using the store` | Two scheduled runs overlap | Space the schedules apart, or add `--lock-wait 300` |
| Exit code 5, `its API token is not in the OS keyring of this user` | Transitus runs for another user, or the keyring is locked or not reachable (cron, a task without your sign-in) | Run as the user who runs Transitus, or pass `--headless` |
| Exit code 5, `rejected the API token` | The keyring entry `transitus-local-api` does not match the running Transitus | Restart Transitus, which keeps the token it finds in the keyring |
| Exit code 6 | The local API is turned off, and the script is a Python script | Turn on Settings - Automation - Automation API, or ask your administrator ([policy](admin/local-api-policy.md)) |
| Exit code 3 although the script is quick | The script waits for something that never comes, such as `wait_for` on a tab | Give `wait_for` a shorter `timeout_ms`, or raise `--timeout` |
| A Python run fails with `no Python interpreter` | A build without the bundled interpreter (`python-runtime` next to the program) | Use an installed package of Transitus |
| A headless run fails with `needs a running Transitus` | The script uses tabs or connects | Start Transitus first, or remove those calls from scheduled scripts |
| A headless run's vault call fails with `vault unattended enable` in the message | Unattended unlock is off for the account the run uses | Turn it on as that account, see [Unattended vault unlock](#unattended-vault-unlock) |
| Exit code 8 | The vault cannot be opened without a prompt | Run `transitus-cli vault unattended status` as the account of the job; its message says why. See [troubleshooting in the vault guide](user/vault.md#troubleshooting) |
| A run fails with `tab_not_bound` | The run was started without `--tab`, so it may act on no tab | Pass `--tab` with a tab id or session name, or add `tabs:any` to the script's manifest |
| Exit code 2, `open tabs match` | The session `--tab` names is open in several tabs | Close the extra tabs, or pass the tab id |
