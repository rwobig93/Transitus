# Run scripts automatically

Audience: users

A script can run by itself while Transitus is open: at app start, when the vault unlocks or locks, when a saved session connects or disconnects, when the network changes, when Transitus closes, at a time of day, on a cron schedule or at an interval. This page shows how to set that up, what an automatic run can and cannot do, and where to look when one fails

## Quickstart

This sets up the NetBox sync (see [Sync sessions from NetBox or Nautobot](inventory-sync.md)) to run after the first vault unlock of each day

1. Open **Properties** for `inventory_netbox.py` in the **Built-in** group of the **Scripts** panel
2. Under **Behaviors**, give the required parameters a **Default value**, for example `url`. An automatic run cannot ask, so a required parameter without a default stops it
3. Bind the token parameter to your script secret under **Vault secret**, see [Bind a secret parameter to a script secret](scripting.md#bind-a-secret-parameter-to-a-script-secret)
4. Under **Schedule**, check **First unlock of the day**
5. Choose **Save**. The script shows **Auto** beside its name in the Scripts panel
6. Lock and unlock the vault. If this is the first unlock of the day, the script runs, and the run appears in the panel's run history as **Automatic - first unlock of the day**
7. Open the run to read its output. No result window opens by itself

## Choose when a script runs

A script can have up to 8 triggers. Each kind is used once, apart from **Daily at**, which takes up to 3 times. Only library and built-in scripts can have triggers, not a script you run from a file. Set them under **Properties > Schedule**; [Triggers](#triggers) lists what each one does

**Also run when Transitus starts later that day** under **Daily at** runs a missed time at the next start, wake or tick of the same day. Without it a time runs only within 15 minutes after it

**Daily at** runs every day unless you untick weekdays in its row. A time on a day you left out does not run, and is not made up the next day

**When the network changes** runs the script after an interface or address came, went or changed, such as joining another Wi-Fi network, plugging in a cable or starting a VPN. Changes within 5 seconds of each other count as one run, which starts after the network has been quiet for 5 seconds. Transitus only watches the network while a script uses this trigger

**When Transitus closes** runs the script as the app shuts down, see [Exit scripts](#exit-scripts)

**Cron** takes a 5-field expression: minute, hour, day of month, month and day of week, for example `*/15 8-18 * * mon-fri`. Seconds and years are not accepted. It is read in local time. A time that does not exist when the clock goes forward is skipped. Like **Every**, it does not make up times that passed while Transitus was closed, asleep or paused

**When a session connects** and **When a session disconnects** react to your saved sessions. Under each one a list limits it to **Any session**, one folder or one session. The folder choice covers the sessions saved directly in that folder, not those in its subfolders. To react to several chosen sessions, add a `sessions = ["<session id>", ...]` line (up to 64 ids) to the trigger in `script-settings.toml`, see [Session triggers](#session-triggers)

Three choices apply to every trigger of the script

- **Spread starts at random by up to** adds a random wait of 0 to the number of seconds you enter (at most 3600) to each start, so several computers do not all start at the same second. It is added to the start delay of **On app start** and comes on top of the 2 second gap between runs. The default is 0, no spread
- **Only run on AC power** skips a run while the computer runs on battery. A desktop, or a computer whose power source cannot be read, counts as on AC. A skipped **Daily at** time is tried again at the next tick while it may still run

## What an automatic run can and cannot do

An automatic run is unattended: nobody is there to answer it

- It never opens a parameter form or an unlock dialog. A question a script asks with `ui.*` is answered with its default, and a question without a default fails the run instead of waiting
- Its parameters come from the **Default value** and **Vault secret** choices in **Behaviors**. A required parameter with neither refuses the run, naming the parameter
- A script that reads a script secret needs the vault unlocked. If the vault is locked when the trigger fires, the run waits and starts at the next unlock. It is not shown as a failure and it opens no dialog. **On vault lock** never waits: such a script is skipped, because the vault is locked by then
- A run is bound to no tab
- It opens no result window, whatever the script's **Open result window** choice says. Open the run from the panel's history to read it
- A script runs one copy at a time. If it is running (by hand or by a trigger) when a trigger fires, that trigger is skipped and its day is not used up, so the next qualifying event runs it
- With **Only run on AC power** on, a run is skipped while the computer is on battery. The skip is listed in **Schedule** and does not use up the day
- At most 2 automatic runs go at once, started 2 seconds apart. The others wait their turn
- Built-in scripts follow **Allow running built-in scripts** under **Settings > Automation**. With it off, their automatic runs are skipped
- Runs you start yourself, button bar buttons and `transitus-cli` runs are not affected by triggers

## Missed runs and the day boundary

- A day is a local calendar day. **First unlock of the day** runs on the first unlock after midnight, even if the last run was late the evening before
- A run that fails is tried again at the next unlock of the same day, up to 3 attempts a day
- A run that is skipped (already running, paused, not allowed) does not use up the day
- Transitus does not make up missed runs. If it was closed, asleep or paused when a trigger would have fired, that run is lost. The next qualifying event runs the script once, never a backlog
- After the computer wakes, an **Every** trigger whose interval passed runs once, not once per missed interval
- A **Daily at** time is checked against the local clock. A clock set back by a day lets a daily trigger run once more

## Pause automatic runs

**Pause automatic runs** stops every trigger at once, without editing each script. It is a check box in the **Scripts** panel header and a row under **Settings > Automation**, and both change the same setting

- Runs that are due or waiting when you pause are dropped. A run already under way finishes
- Nothing is made up when you clear the check box. Events that pass while paused are lost
- **Auto** markers in the Scripts panel are dimmed while paused, and the tooltip says why
- A script's **Schedule** section notes that automatic runs are paused

## Failures and where to look

A run that fails is marked failed in the run history like any other run. It also adds to the **script failures** pill in the status bar, such as **2 script failures**, and a notice names the script and the trigger when the run fails. Only the first failure since you last read the list shows a notice; later ones only count in the pill. The pill counts failures you have not seen in this session. A run that could not start because a required parameter had no value counts as a failure and raises the notice too. A failed run you start yourself raises no notice and is not counted

![The status bar at the bottom of the main window with the red 2 script failures pill beside the Update 1.4.0 available pill](../assets/screenshots/status-pills.png)

1. Click the pill. The count clears and **Failed automatic runs** opens, with one entry per failed run: the script, the trigger, when it failed and why
2. Click an entry to open that run, with its output. A failure that never started a run opens the script's **Properties**, where **Schedule** explains what to fix. A run that has dropped out of the run history shows **Run no longer available**
3. Fix the cause, often a missing default or an expired token, and run the script by hand to check it

Every failure is listed, also several for the same script on the same day. The list keeps the last 100 failures of the session and is empty after a restart. The **Schedule** section of **Properties** also shows when each trigger last ran and how it ended, and that survives a restart. It also shows when the script runs next, in local time, or `-` when no time is set (only unlock, lock or app start triggers), the trigger is off or automatic runs are paused. The tooltip of the **Auto** marker in the Scripts panel shows the same time

Skipped runs are not failures. They add nothing to the pill, and the **Schedule** section names the reason

## Administrator control

An administrator can switch automatic runs off for everyone with the `ForbidScriptTriggers` policy, see the [policy reference](../admin/policy-reference.md). Then the **Schedule** rows are off and read-only, **Pause automatic runs** is locked on, **Auto** markers are dimmed, and no script runs by itself. Runs you start and `transitus-cli` runs are not affected. A policy that stops scripts from reading vault secrets also stops the secret parameters of automatic runs

## Reference

### Triggers

| Trigger | Runs | Pick it for |
| --- | --- | --- |
| **On app start** | Once, 15 seconds after Transitus starts | Setup that should always be done, such as opening a set of sessions |
| **First unlock of the day** | On the first vault unlock of a calendar day | A daily job that needs the vault, such as an inventory sync |
| **Every unlock** | On every vault unlock, at most once a minute | Work to redo each time you come back to the vault |
| **On vault lock** | Every time the vault locks, at most once a minute | Cleanup. Only scripts that need no vault access run, because the vault is already locked |
| **When a session connects** | Each time a saved session of the chosen scope becomes connected | Work that follows a login, such as a health check of the host |
| **When a session disconnects** | Each time such a connection ends | Cleanup or a note of when you left |
| **When the network changes** | After the network has been quiet for 5 seconds following a change | Work that depends on where you are, such as reconnecting tunnels or syncing after joining the office network |
| **When Transitus closes** | When you close the main window, waiting at most 10 seconds | Cleanup or a last sync, such as saving a note or stopping a tunnel |
| **Cron** | At the times of a 5-field cron expression, in local time | Schedules a daily time cannot say, such as every 15 minutes on weekdays |
| **Daily at** | At a local time `HH:MM`, on every day or on the weekdays you pick | A job at a set hour while Transitus is open, such as a weekday report |
| **Every** | Every 5 to 1440 minutes while Transitus is running | A poll or a refresh |

### Triggers this version cannot read

A trigger in `script-settings.toml` that Transitus cannot read, such as one a newer version added, never runs. It is kept with its keys and values when settings are saved, it is not exported, and you remove it only by editing the file. **Schedule** in **Properties** says how many a script has

**Pause** under [**Edit several**](scripting.md) switches these triggers off too, by writing `enabled = false` into them, so that a newer version sharing the file does not run them. **Resume** does not switch them on again: remove `enabled = false` in `script-settings.toml`, or use the newer version

### Session triggers

A session trigger reacts to the connection of a saved session, whichever protocol it uses: SSH, SFTP, SCP, FTP, Telnet, serial, local shell, RDP and VNC

- A session counts as connected when its tab reaches **Connected**. A connection that drops and comes back by itself (reconnecting) is the same connection, so **When a session connects** does not run again for it
- A connection ends when its tab shows disconnected or failed, when you connect it again by hand, or when you close the tab while it is up. **When a session disconnects** runs once for that
- A connect that fails, or a tab that never got connected, runs neither trigger. A quick connect that is not a saved session runs neither
- Two tabs of one session are two connections
- Every connection that matches runs the script, so opening ten sessions at once asks for ten runs. A script runs one copy at a time, so runs that find it busy are skipped, see [What an automatic run can and cannot do](#what-an-automatic-run-can-and-cannot-do). The script is not told which session it was, so use `tabs.list` to look at the open tabs
- Sessions opened before the trigger was saved do not run it
- The scope uses the ids of your saved sessions and folders. A native export carries them as they are, and an import keeps the ids of the sessions it adds, so the scope works on a computer that imported the same sessions. A session imported as a renamed copy has a new id and is not in the scope. An id that matches no session here matches nothing and does no harm

### Exit scripts

A script with **When Transitus closes** runs when you close Transitus for good: the close button or the title bar close of the main window, after the question about active sessions or unsaved changes is answered

- A box **Running exit scripts...** covers the window while they run. Transitus closes when they have all ended, or after 10 seconds at the latest, whichever comes first. A run still going then is cancelled. **Close now** in the box, or closing the window a second time, stops the wait
- The runs start at once, up to 4 at a time. The start delay and the spread of random seconds do not apply
- A run is unattended like every automatic run. A question without a default fails the run, and a script that reads a script secret is skipped when the vault is locked, because there is no later unlock to wait for. Nothing opens that could keep Transitus from closing
- Pause automatic runs, the administrator policy and **Only run on AC power** apply as for the other triggers: with automatic runs paused or forbidden Transitus closes at once
- These ways of leaving run no exit scripts: the restart into an installed update, the restart after a lost graphics device, and the end of the session by the operating system (log off, shut down) or by a killed process. Transitus is not given the time there

### Triggers versus cron and Task Scheduler

Transitus triggers and an operating system scheduler do different jobs. Use both when you need both

| | In-app triggers | cron, systemd timer or Task Scheduler |
| --- | --- | --- |
| Needs Transitus open | Yes | No, `transitus-cli run-script` runs without the window |
| Needs the vault unlocked | Only for scripts that read a script secret | Needs [unattended unlock](vault.md#unattended-unlock) or a token file |
| Runs after a reboot or login | Once Transitus is open | Yes, as the scheduler is set up |
| Fits | Work tied to your session: unlock, lock, app start | Work that must run when you are away |
| Where to see results | Run history in the Scripts panel, the failures pill | Exit codes and the `--log` file |
| Set up in | **Properties > Schedule** | The scheduler, see [Command line and scheduled runs](cli-and-scheduler.md) |

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Nothing ran after the unlock | The vault was locked at the time, so a script that reads a secret waits for the next unlock | Unlock the vault. The run starts then |
| Nothing ran at all | **Pause automatic runs** is on, or an administrator turned automatic runs off | Clear the check box in the Scripts panel header. If it is locked on, ask your administrator |
| **First unlock of the day** did not run today | It already ran today | Check the last run under **Schedule**. Trigger a run by hand if you need one |
| The run is missing from the history | The script was already running when the trigger fired, so the trigger was skipped | Wait for the run to end. The next unlock runs it |
| The run failed at once and names a parameter | A required parameter has no default and no bound secret | Set a **Default value** or a **Vault secret** under **Behaviors** |
| A built-in script never runs by itself | **Allow running built-in scripts** is off | Turn it on under **Settings > Automation** |
| A trigger never runs while the laptop is unplugged | **Only run on AC power** is on and the computer is on battery | Plug in the computer, or clear the check box |
| A daily time did not run today | Today is not one of its ticked weekdays | Tick the day in the row of the time |
| A session trigger did not run when a session opened | The session was in the scope but connected before the trigger was saved, it is not a saved session (quick connect), or the connection failed | Pick **Any session** to test, and connect again after saving |
| Fewer runs than sessions that connected | A run is skipped while the script is still running | Let the script finish quickly, or limit the scope |
| **On vault lock** does nothing for a script | The script reads the vault, which is locked when this trigger fires | Use a script that needs no secret |
| **Save** is off in **Properties** | A time, a cron expression or an interval is invalid | Read the message under the rows. A time is `HH:MM`, a cron expression has 5 fields, an interval is 5 to 1440 minutes and the spread is 0 to 3600 seconds |
| A saved **Cron** trigger never runs and **Schedule** says that its expression cannot be read | The expression is invalid, such as `0 0 5, * *` with an empty list entry. Transitus keeps it as it is and does not run it | Correct the expression and save. You can switch the trigger off or remove it as it is, but any other change to the schedule needs a correct expression. An import leaves the script's triggers as they are |
| Transitus closes without waiting for the exit script | Triggers are paused or forbidden, the window was closed a second time, or the script reads the vault and the vault was locked | Clear the pause, close once, or use a script that needs no secret |
| A network change trigger never runs | Linux: NetworkManager is not running or the system bus is not reachable. Other systems than Windows and Linux report no network changes | Use a trigger that does not depend on the network, or run NetworkManager |

## Next steps

- [Scripting](scripting.md#run-a-script-by-itself) for the **Schedule** rows next to the other script choices
- [Sync sessions from NetBox or Nautobot](inventory-sync.md#run-after-the-first-unlock-of-the-day) for the sync on a trigger
- [Command line and scheduled runs](cli-and-scheduler.md) for runs that work while Transitus is closed
- [Credential vault](vault.md#script-secrets) for script secrets and unattended unlock
