# Command line and scheduled runs

Audience: end users who run Transitus scripts without the window, from a terminal, cron or Windows Task Scheduler

`transitus-cli run-script` runs a Lua, JavaScript or Python [script](scripting.md) without opening the Transitus window. Cron or Task Scheduler start the runs, and the CLI gives them exit codes and a log file to report back with. Transitus can also run a script by itself while it is open, see [Run scripts automatically](script-triggers.md). The full guide is [Run scripts from the command line and on a schedule](../cli-scheduling.md); this page is the short version

## Quickstart

1. Save `hello.lua`

   ```lua
   -- transitus:capabilities
   -- api = ["sessions:read"]
   print("sessions: " .. #transitus.sessions.list())
   ```

2. Run it

   ```bash
   transitus-cli run-script hello.lua
   ```

3. Read the result. The output is what the script printed, and the exit code is `0` on success

`transitus-cli` is installed next to `transitus`. The GUI program accepts the same command line, so `transitus --run-script hello.lua` does the same without opening a window

On Windows `transitus.exe` is a GUI program: starting it opens no console window. `--version`, `--run-script`, `--check-for-updates` and `--rollback-update` still print to the console you typed them in, and redirected output (`> out.txt`, a pipe) works. cmd.exe and PowerShell do not wait for a GUI program, so the prompt returns at once and the exit code is not available to the next command. To wait for it, use `start /wait transitus --check-for-updates` in cmd.exe or `Start-Process -Wait -PassThru transitus -ArgumentList '--check-for-updates'` in PowerShell and read `ExitCode`. For scripts, `transitus-cli run-script` is a console program and behaves like any other command

## Where the script runs

| Situation | What happens |
| --- | --- |
| Transitus is running and its local API is on | The script drives the running app over the local API, including its open tabs. Vault entries can be listed but no secret is read |
| Transitus is not running, the local API is off, or you pass `--headless` or `--data-dir` | The script runs headless on your saved sessions, folders, profiles and button bars. No tab can be opened. The vault only with [unattended unlock](vault.md#unattended-unlock) turned on for the account |

Use the same build of `transitus-cli` and the running Transitus: a newer CLI cannot forward a run to an older running Transitus (it fails with exit code 5), so restart Transitus after updating

Headless runs apply the same administrator policy as the window, and take a lock on the store so that two headless runs never write at once. A headless run opens the vault only when [unattended unlock](vault.md#unattended-unlock) is turned on for the account it runs as; a headless run has no tab to type a stored password into, so `export --with-credentials` is what uses it today

## Questions in scripts

A script can ask you something with `transitus.ui`. The question appears in the running Transitus window when you started the run from a terminal. A scheduled run, a run with `--non-interactive` or `--detach`, and every headless run never shows a question: the script gets the question's `default`, or fails with `unavailable` when it has none. Give every question of a scheduled script a default. See [When a run asks questions](../cli-scheduling.md#when-a-run-asks-questions)

## Script parameters

When a script declares its parameters, `--arg` values are checked before it starts: a value that does not fit ends the run with code 2 and names the parameter, declared defaults are filled in, and a missing required value is reported with the `--arg name=value` that gives it. `--ask` shows the parameters you did not pass as a form in the running Transitus window

```bash
transitus-cli run-script backup.lua --ask --arg retries=5
```

It needs a terminal and a running Transitus, so it cannot be used for scheduled runs. See [Script parameters](../cli-scheduling.md#script-parameters)

The choices saved in a script's **Properties** window apply here too ([Change how a script behaves](scripting.md#change-how-a-script-behaves)): your defaults rank below `--arg`, and a `secret` parameter bound to a script secret is read before the script starts, with [unattended unlock](vault.md#unattended-unlock) in a headless run and never by asking. A run forwarded to the running Transitus cannot read a binding, so a required bound parameter fails it

## Bind a run to a tab

A script acts only on the tab its run is bound to. From the command line that is the tab `--tab` names, by tab id or by the exact name of a saved session open in one tab; without `--tab` the script can act on no tab, unless its manifest lists `tabs:any`. A scheduled job passes `--tab` on its command line too

```bash
transitus-cli run-script show-version.lua --tab "core-sw1"
```

See [Bind a run to a tab](../cli-scheduling.md#bind-a-run-to-a-tab) and [Tab binding](scripting.md#tab-binding)

`transitus-cli` does not show the progress or the result a script reports, and a command line run never locks its tab. Its writes to a tab that a run started in Transitus holds fail with `tab_busy`, see [While a script runs](scripting.md#while-a-script-runs)

## Built-in scripts

The scripts installed with Transitus run by name with the `builtin:` prefix, with the same `--arg`, `--tab` and `--non-interactive` options as any script

```bash
transitus-cli run-script builtin:linux/01-lvm-expand.py --tab "web01" --arg target=/var
```

While **Settings > Automation > Allow running built-in scripts** is off, this fails with exit code 6 and a message, with or without a running Transitus

See [Built-in scripts](../cli-scheduling.md#built-in-scripts)

## Options and exit codes

| Option | What it does |
| --- | --- |
| `--arg KEY=VALUE` | Passes an argument to the script (`transitus.args.KEY`). Names that look like credentials are refused |
| `--ask` | Ask for the declared parameters `--arg` did not give, in a form in the running Transitus window |
| `--tab TAB` | Bind the run to one open tab of the running Transitus, by tab id or session name |
| `--headless`, `--data-dir DIR` | Run headless, optionally on another store |
| `--timeout SECONDS` | Stop the run after this long. Default 3600, at most 86400 |
| `--lock-wait SECONDS` | Wait for another headless run to finish with the store |
| `--log FILE` | Append the output, framed by one line per run, to a file |
| `--detach` | Start in the background and return at once |
| `--non-interactive` | Never ask the user: script questions get their default answer or fail. Implied by `--detach` and by a run that does not start from a terminal |

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | The script failed |
| `2` | Usage error |
| `3` | Timed out |
| `4` | Store busy |
| `5` | Connection to the running Transitus failed |
| `6` | Refused by policy: a Python script while the local API is off, a `builtin:` script while **Allow running built-in scripts** is off, `import --apply-settings` while Transitus runs, or `vault unattended enable` as root or when the administrator forbids it |
| `7` | Internal error |
| `8` | Vault unavailable: no vault, unattended unlock off, forbidden by the administrator or not usable by this account, or a wrong master password |
| `130` | Interrupted |

## Forget a server's identity

`transitus-cli forget-host --protocol ssh|rdp|vnc|ftps HOST [--port PORT]` lists the stored SSH host key, RDP or FTPS certificate pin or VNC identity of one server, and `--yes` removes it, so the next connection asks about the identity again. It works while Transitus runs. The port defaults to the protocol's own (22, 3389, 5900, 21); give `--port` when the session uses another one. Your OpenSSH `~/.ssh/known_hosts` is only reported, never edited. Exit codes: `0` success or nothing to remove, `2` usage error, `4` store busy, `7` unreadable store. See [Forget a server's stored identity](../cli-scheduling.md#forget-a-servers-stored-identity)

## Export and import

`transitus-cli export FILE --passphrase-stdin` writes the encrypted export file, and `transitus-cli import FILE --passphrase-stdin` shows what it would add (add `--apply` to import it). The passphrase is the first line of standard input, for example `< passphrase-file`, never an argument. Credentials are exported only with `--with-credentials` and [unattended unlock](vault.md#unattended-unlock) turned on, never imported, and `--apply-settings` is refused while Transitus runs. Exit codes: `0` success, `2` usage error or a wrong passphrase, `4` store busy, `6` refused, `7` store error, `8` vault unavailable. See [Export and import from the command line](../cli-scheduling.md#export-and-import-from-the-command-line) and [Import and export](import-export.md#command-line)

```bash
transitus-cli export /backup/transitus.txexport --passphrase-stdin --force < ~/.config/transitus-passphrase
transitus-cli import /backup/transitus.txexport --passphrase-stdin --apply < ~/.config/transitus-passphrase
```

## Unattended vault unlock

`transitus-cli vault unattended enable` lets the headless runs of the account it runs as open the vault without a prompt, after a warning: any program running as that account can then read every credential, so use a dedicated account. `status` exits with `0` only when it is on and usable here, which makes it a check for a scheduled job, and `disable` turns it off. Changing the master password also turns it off. See [Unattended unlock](vault.md#unattended-unlock) and [Unattended vault unlock](../cli-scheduling.md#unattended-vault-unlock)

```bash
transitus-cli vault unattended status
```

## Schedule it

The guide has copy-paste setups: [cron on Linux](../cli-scheduling.md#schedule-a-run-with-cron-linux) and [Task Scheduler on Windows](../cli-scheduling.md#schedule-a-run-with-windows-task-scheduler). Never put a password, token or other secret on the command line or in a task definition
