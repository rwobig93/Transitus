# Run scripts from the command line and on a schedule

Audience: users

Run a Transitus script without opening the window, once from a terminal or on a schedule with cron or Windows Task Scheduler. `transitus-cli run-script` runs a Lua, JavaScript or Python [script](scripting.md) and reports back with an exit code and an optional log file. Cron or Task Scheduler start these runs. While Transitus is open it can also run a script by itself, see [Run scripts automatically](script-triggers.md)

## Quickstart

Prerequisites: Transitus installed. `transitus-cli` sits next to the `transitus` program: `/usr/bin` for the deb, the install folder on Windows (per-user installs: `%LOCALAPPDATA%\Programs\Transitus`, per-machine: `C:\Program Files\Transitus`), the archive root for the portable zip and tarball. In the Flatpak, run `flatpak run --command=transitus-cli tech.wobig.Transitus`; it reads only the files its [sandbox](../admin/flatpak.md#what-the-sandbox-allows) can see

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

   `0` means success; the other codes are listed in [Exit codes](cli-reference.md#exit-codes). In PowerShell, read `$LASTEXITCODE` instead

The GUI program accepts the same command line, for when only `transitus` is at hand: `transitus --run-script hello.lua` does the same without opening a window

On Windows `transitus.exe` is a GUI program: starting it opens no console window. `--version`, `--run-script`, `--check-for-updates` and `--rollback-update` still print to the console you typed them in, and redirected output (`> out.txt`, a pipe) works. cmd.exe and PowerShell do not wait for a GUI program, so the prompt returns at once and the exit code is not available to the next command. To wait for it, use `start /wait transitus --check-for-updates` in cmd.exe or `Start-Process -Wait -PassThru transitus -ArgumentList '--check-for-updates'` in PowerShell and read `ExitCode`. For scripts, `transitus-cli run-script` is a console program and behaves like any other command

## Find the right option

The [command line reference](cli-reference.md) holds the full text for each of these

| You want to | Read |
| --- | --- |
| Know whether the run drives the open window or runs headless | [Where a script runs](cli-reference.md#where-a-script-runs) |
| Act on one open tab | [Bind a run to a tab](cli-reference.md#bind-a-run-to-a-tab) |
| Pass values to a script | [Script parameters](cli-reference.md#script-parameters) |
| Run a script installed with Transitus | [Built-in scripts](cli-reference.md#built-in-scripts) |
| Stop a scheduled script from waiting for an answer | [When a run asks questions](cli-reference.md#when-a-run-asks-questions) |
| Branch on the result in a wrapper | [Exit codes](cli-reference.md#exit-codes) |
| Keep a log of each run | [Logs](cli-reference.md#logs) |
| Schedule a backup | [Export and import from the command line](cli-reference.md#export-and-import-from-the-command-line) |
| Let a scheduled job use the vault | [Unattended vault unlock](cli-reference.md#unattended-vault-unlock) |
| Let a scheduled job run a script that asks for exec, network or vault grants | [Approve a script for unattended runs](cli-reference.md#approve-a-script-for-unattended-runs) |
| Forget a changed server identity | [Forget a server's stored identity](cli-reference.md#forget-a-servers-stored-identity) |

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

A script whose manifest asks for `exec`, `network`, `vault` or another [grant that needs your consent](scripting-capabilities.md#grants-that-need-your-consent) fails when cron starts it until you approve it once from a terminal

```bash
transitus-cli script approve "$HOME/scripts/nightly-import.lua"
```

Approve it again after you change its manifest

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

   `0` is success; any other value is one of the [exit codes](cli-reference.md#exit-codes). `267009` means the task is still running

The same applies to a Task Scheduler task: run `transitus-cli.exe script approve C:\Scripts\nightly-import.lua` in a terminal as the task's user before its first run, or the run fails

A task that runs while you are not signed in (`S4U`) only has access to local resources and cannot rely on the Windows Credential Manager, so it passes `--headless` rather than trying to reach a Transitus window it may not be able to authenticate to. Keep `--timeout` below the task's execution time limit: Task Scheduler ends a task that runs too long without letting the CLI clean up. Such a task also cannot use [unattended vault unlock](cli-reference.md#unattended-vault-unlock): a task that needs the vault stores the account's password (**Run whether user is logged on or not** without **Do not store password**)


## Next steps

- [Command line reference](cli-reference.md): every option, exit code and the troubleshooting table
- [Scripting](scripting.md): what a script may do, its manifest and its parameters
- [Sync sessions from NetBox or Nautobot](inventory-sync.md): a complete scheduled job
- Never put a password, token or other secret on the command line or in a task definition, see [Credentials](cli-reference.md#credentials)
