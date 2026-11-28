# Built-in scripts

Audience: users, administrators

Transitus ships fourteen Python scripts that grow disks, join a domain, clean up space, report on health, install updates, restart services, manage SSH keys and audit certificates and firewalls. They work through the tab you start them from: they type their commands into that tab, so you see everything they do. Every script that changes something shows a plan, runs a dry run and asks before it touches the host

For the scripting basics (the Scripts panel, parameters, capabilities) see [Scripting](scripting.md)

## What they are

The package carries a read-only `builtin-scripts` folder next to the program (where it lands per package: [Deployment](../admin/deployment.md#built-in-scripts))

- The **Scripts** panel lists them in a **Built-in** group below your own scripts. **Run (Defaults)** and **Run (Prompt All)** work as for your own scripts
- **Copy to my library** copies one script to `sysadmin/` in your script folder, where you can edit it and run it from your own list
- `transitus-cli run-script builtin:linux/<script>.py` runs one from the command line, see [Built-in scripts](cli-reference.md#built-in-scripts)
- A build run from the source tree has no `builtin-scripts` folder, so the group is absent

Python scripts need the [local automation API](scripting.md#the-local-automation-api) to be on

## Run a script

1. Open the host from a saved SSH session. A tab opened with quick connect is refused by every script that can change something
2. Select that tab, then open the **Scripts** panel
3. In the **Built-in** group choose **Run (Prompt All)** under the script. The parameter form opens with the defaults filled in
4. Fill in the values and choose **Run**. A row for the script appears in **Script Run History** with a **Running** pill and the percentage the script reports; choose it to follow the log as the commands run. A card covers the tab for the whole run: `Running` and the script's name, a ring with the percentage and the step it is on, the time elapsed and **Cancel script**
5. Answer the questions as they appear: the sudo password (once) and the confirmation of the plan
6. Read the result at the end: choose the run's row in **Script Run History** and its window opens with a **Summary**: the outcome, the host, whether changes were applied, whether a reboot is needed, how long it took and the numbers that matter for that script, a size or count that changed as one `before -> after` value. Below it come the script's own tables first (the findings of a report, the space reclaimed), then a collapsed **Steps** section that lists every step as applied, skipped, failed or not run (only for a script that changes the host, or when a step failed), then notes that appear nowhere else and the next actions. The full log is the **Output** section. **Copy summary** copies the Summary

You can also find a built-in script by name in the **Search scripts** box of the bar beside the drawer tabs while the **Scripts** tab is active: choose it from the list and its **Run (Defaults)**, **Run (Prompt All)** and **Properties** buttons appear beside the box. **Properties** also keeps your own defaults and choices for a built-in script, as for your scripts (see [Change how a script behaves](scripting.md#change-how-a-script-behaves))

The **Enable built-in scripts** check box next to the **Refresh** button of the Scripts panel (also under **Settings > Automation**) hides the built-in scripts from the panel, its search box and the button bar editor when cleared. It only hides them: buttons that already run a built-in script and `transitus-cli run-script builtin:...` keep working. **Settings > Automation > Allow running built-in scripts** (on by default) is the switch for those two: when cleared, a button that names a built-in script shows a notice in its bar and `transitus-cli run-script builtin:...` exits with code 6; the Run button of the Scripts panel still works. When a run from the panel ends, its result window opens by itself and the keyboard goes back to the window you were using; **Settings > Automation > Open result window** changes that

From the command line, name the tab with `--tab`:

```bash
transitus-cli run-script builtin:linux/20-disk-cleanup.py --tab "web01" --arg dry_run_only=true
```

The run is bound to that one tab and cannot touch another one: a call on any other tab fails with `tab_out_of_scope`. No built-in script asks for `tabs:any`, and the lint test of the scripts rejects one that does. See [Tab binding](scripting-capabilities.md#tab-binding)

## How a run stays safe

Every script follows the same steps in this order:

| Step | What happens |
| --- | --- |
| Tab check | The tab must be a connected SSH terminal tab. Telnet, serial, remote display and file tabs are refused |
| Probe | One read-only command batch reads the distribution, the user, the tools on the host, the kernel and the shell. A shell that is not POSIX is refused |
| Parameters | Values are checked before the first command that uses them. Paths, names, devices and sizes that do not fit are refused, nothing is run |
| Dry run | The plan lists each step with what it would do. Steps that can preview themselves run a read-only form of the command (`growpart --dry-run`, `pvresize --test`, `lvextend -t`, `find` listings) and show the output |
| Confirmation | One dialog shows the plan. Plans that delete data or grant access carry the danger flag, and a destructive step also asks you to type a phrase (table below) |
| Apply | Steps run in order. The run stops at the first failure, and the steps never reached are marked `not run` |
| Verify | Each step checks its result after the change, for example the kernel size of a grown partition |
| Summary | Outcome, a table of the steps with their time, before and after numbers, a reboot note and the manual actions that remain |

- A step that finds its work already done is marked `skipped`, so running a script twice is safe: the second run changes nothing
- `dry_run_only` (named `Plan only` or `Dry run only` in the form) stops after the dry run and changes nothing
- A script ends with exit code 0 when it is done, had nothing to do or was cancelled, 1 when a step failed, 2 when it refused before changing anything and 3 when you declined the plan or the typed phrase (nothing was changed). Transitus and `transitus-cli` show any non-zero code as a failed script run
- Before the confirmation the script refuses to send a command that changes the host, and it checks the tab again before every change
- A command that does not finish in time gets Ctrl-C once, and then nothing more is typed into the tab. The summary says what to check
- The script never reboots the host. It tells you when a reboot is needed
- The tab takes no input while the script runs: the card over it blocks typing, paste, the mouse, **Send to sessions** and the button bars, and the tab cannot be disconnected, and closing it asks first because it cancels the script. **Cancel script** asks the run to stop and the tab stays locked until it has. See [While a script runs](scripting-capabilities.md#while-a-script-runs)

Phrases you type to confirm a destructive step:

| Script | Step | You type |
| --- | --- | --- |
| `01-lvm-expand`, `02-lvm-add-disk` | The first step that grows or writes a disk | The disk path, such as `/dev/sdb` |
| `11-ad-leave` | Leaving the domain | The domain name |
| `21-docker-cleanup` | `volumes_scope=all_unused` (named volumes) | `DELETE <n> VOLUMES` |
| `13-user-ssh-keys` | Removing your own login key | `REMOVE MY OWN KEY <user>` |

## Passwords

Two passwords can be asked for. Both are typed into a masked Transitus dialog and never into the tab

| Password | When it is asked | Where it goes |
| --- | --- | --- |
| `sudo` | Once per run, the first time a step needs root and `sudo` is not already usable without a password | `sudo` reads it at its own prompt, which Transitus answers for the script |
| Domain account (`10-ad-join`, `11-ad-leave` with `remove_account`) | After you confirm the plan, right before `realm` runs | `realm` reads it at its `Password for` prompt, which Transitus answers for the script |

- The script never sees a password. It holds a [secret handle](scripting-secrets.md#scrollback-and-secrets) that Transitus redeems at the one prompt it was meant for
- A password lives in memory for the run only. It is not written to disk, to the log, to a command line or to the summary
- If the run itself cached the `sudo` credentials, `sudo -k` runs at the end and drops them. If the credentials were already there, or `sudo` did not need a password, they are left alone. After a timeout the script types nothing more, and the summary asks you to run `sudo -k` yourself
- A run nobody can answer cannot type a password or confirm a plan: a scheduled run, `--non-interactive` or `--detach` ends with a refusal at the first such question. `dry_run_only=true` and the read-only scripts still run when `sudo` needs no password or you log in as root

## Supported systems

The scripts read `/etc/os-release` and handle three families

| Family | Distributions (`ID`) | Written for |
| --- | --- | --- |
| RHEL | `rhel`, `rocky`, `almalinux`, `centos`, `ol`, `fedora`, `amzn` | RHEL, Rocky and Alma 8 and newer, Fedora current and the two releases before it |
| Debian | `debian`, `ubuntu`, `linuxmint` | Debian 11 and newer, Ubuntu 20.04 and newer |
| SUSE | `sles`, `sled`, `suse`, `opensuse*` | SLES and Leap 15 SP4 and newer |

- A script that can change something refuses any other distribution. `21-docker-cleanup` is the exception: it runs on any Linux host that has Docker or Podman
- A read-only script (`12-users-list`, `30-health-report`, `34-cert-expiry`, `35-firewall-status`) runs on an unknown distribution with a note that results may be incomplete
- The family is checked, not the version. A release older than the ones above is tried and can fail on a missing tool; the plan or the failing step says which
- The login shell of the tab must be `sh`, `bash`, `dash`, `zsh`, `ksh` or another POSIX shell. `fish`, `csh`, `tcsh`, PowerShell and network device command lines are refused
- The Docker e2e lane checks the real command lines against Rocky 9, Fedora, Debian 12, Ubuntu 24.04 and Leap 15.6, see [Built-in scripts: Docker e2e lanes](../../builtin-scripts/tests/e2e/README.md)

## The scripts

| Script | What it does | Changes things | Needs root | Main parameters | Systems |
| --- | --- | --- | --- | --- | --- |
| `01-lvm-expand` | Rescans the disk and grows the partition, LVM physical volume, logical volume and filesystem behind a mount point after the disk was enlarged | Yes | Yes | `target`, `grow_by`, `rescan`, `force_rescan`, `dry_run_only` | RHEL, Debian, SUSE |
| `02-lvm-add-disk` | Adds one blank whole disk to a volume group and grows a mounted logical volume into it | Yes | Yes | `vg`, `lv`, `grow_by`, `dry_run_only` | RHEL, Debian, SUSE |
| `10-ad-join` | Joins the host to an Active Directory domain with `realmd` and SSSD | Yes | Yes | `domain`, `join_user`, `computer_ou`, `computer_name`, `login_policy`, `permit_groups`, `permit_users`, `fqdn_usernames`, `home_pattern`, `mkhomedir`, `sudo_group`, `ad_gpo_permissive`, `probe_user`, `dry_run_only` | RHEL, Debian, SUSE |
| `11-ad-leave` | Leaves the domain and removes what the join script wrote | Yes | Yes | `domain`, `remove_account`, `join_user`, `dry_run_only` | RHEL, Debian, SUSE |
| `12-users-list` | Lists the human accounts with lock state, groups and key fingerprints | No | Yes, to read key files | `user` | RHEL, Debian, SUSE |
| `13-user-ssh-keys` | Adds or removes one public key of an existing user | Yes | Yes | `action`, `user`, `public_key`, `dry_run_only` | RHEL, Debian, SUSE |
| `14-user-account` | Locks or unlocks an existing user, or adds the user to a group | Yes | Yes | `action`, `user`, `group`, `dry_run_only` | RHEL, Debian, SUSE |
| `20-disk-cleanup` | Frees space from temp files, package caches, the journal, rotated logs, old kernels, core dumps, caches and orphan packages | Yes | Yes (user cache area: no) | `tmp_age_days`, `journal_keep`, `journal_time`, `log_age_days`, `kernels_keep`, `dry_run_only` | RHEL, Debian, SUSE |
| `21-docker-cleanup` | Prunes stopped containers, images, networks, volumes and build cache of Docker or Podman, and can empty big container logs | Yes | Only when the login user cannot use Docker, and for logs | `engine`, `until`, `volumes_scope`, `log_threshold`, `truncate_logs`, `dry_run_only` | Any Linux with Docker or Podman |
| `30-health-report` | Reports load, memory, disks and inodes, failed units, sockets, journal errors, logins, reboot-needed, time sync and the biggest disk consumers | No | Optional, asked once | `sections`, `top_n`, `scan_root`, `big_file_mb`, `save_dir` | RHEL, Debian, SUSE, others with a note |
| `31-updates` | Lists pending and security updates; in `apply` mode installs them | `apply` mode only | Yes | `mode`, `scope`, `refresh`, `dry_run_only` | RHEL, Debian, SUSE |
| `32-services` | Lists systemd services, shows the status and journal of one, and can restart or reload it | `restart` and `reload` only | Only to change | `scope`, `action`, `log_lines`, `dry_run_only` | RHEL, Debian, SUSE |
| `34-cert-expiry` | Lists certificates in folders and on TLS endpoints, sorted by expiry, with warnings | No | Yes, to read the folders | `dirs`, `endpoints`, `warn_days`, `critical_days` | RHEL, Debian, SUSE, others with a note |
| `35-firewall-status` | Shows the active firewall (firewalld, ufw, nftables or iptables) and the listening ports, flagging those open to all addresses | No | Optional, asked once | `show_ports`, `with_process` | RHEL, Debian, SUSE, others with a note |

The full parameter list of each script, with defaults, is in its Scripts panel form and in the `transitus:parameters` block at the top of the file

The commands each script types into the tab, per script, are in [Commands the built-in scripts run](builtin-scripts-commands.md)

## Inventory sync scripts

Two more built-in scripts do not work on a host: `inventory/inventory_netbox.py` and `inventory/inventory_nautobot.py` read the devices of a NetBox or Nautobot server and keep a folder tree of sessions in step with them. They need no tab and no sudo, and they list their changes until you turn on `apply`. Run them as `transitus-cli run-script builtin:inventory/inventory_netbox.py`, see [Sync sessions from NetBox or Nautobot](inventory-sync.md) for the token, the parameters and scheduling. Like the other built-in scripts they run only while **Allow running built-in scripts** is on, and **Copy to my library** is the way to change one

## Changed in this release

`33-users-ssh-keys` was replaced by three scripts: `12-users-list` (list), `13-user-ssh-keys` (`add`, `remove`) and `14-user-account` (`lock`, `unlock`, `add_to_group`). The behaviour, the safety rules and the typed phrase are unchanged, but nothing is migrated. Vault allowed-script lists, script secrets, schedules, triggers, button bars and command-line calls that name `33-users-ssh-keys` must be pointed at the new scripts by hand, and `action=add_key` and `action=remove_key` are now `action=add` and `action=remove`

## Limits

- A run lasts one hour at most, prompts included. The script stops starting commands after 55 minutes, and the summary says how far it got
- A command waits 2 minutes by default. Package manager commands wait 30 minutes. A command that runs out gets Ctrl-C once
- Command output is capped at 256 KiB per command (more for the big reads of the health report), and output beyond the cap is cut
- Commands appear in the tab as you would type them and can end up in the shell history of the login user. The tab is the audit trail of the run. Passwords never appear there
- One command runs at a time on the tab. Do not type into the tab while a script runs: what you type ends up in the output the script reads
- Quote-sensitive values (device paths, names, domains, keys) are checked and passed as single arguments, so a value cannot become an extra command

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `the tab runs fish, not a POSIX shell` or `no reply from the tab's shell within 30 s` | The login shell is not `sh`, `bash`, `zsh`, `ksh` or `dash`, or the tab sits in a program | Start `bash` in the tab, or change the login shell, and run again |
| `this task needs root, but <user> is not root and sudo is not installed` | The user is not root and the host has no `sudo` | Log in as root, or install `sudo` |
| `sudo did not accept the password for <user>, or <user> may not use sudo` | Wrong password, or the user is not allowed | Run again with the right password, or add the user to `wheel` or `sudo` |
| `tab 3 was not opened from a saved SSH session` | The tab came from quick connect | Save the host as a session and open it from there |
| `tab 3 is a Telnet session, not SSH` or `is not a terminal tab` | The tab is not an SSH terminal | Start the script from an SSH terminal tab |
| `tab_out_of_scope` | The run touched a tab other than the one it started from. Built-in scripts do not, so a copy you edited did | Start the script from the tab it should act on, see [Tab binding](scripting-capabilities.md#tab-binding) |
| `tab_busy` or `A script is running in this tab` | Another script holds the tab, or a program tried to write to a tab a script run holds | Wait for the running script to end, or cancel it from the card on the tab |
| `tab_not_bound` or `this run is not bound to a tab` | The run has no tab: `transitus-cli` without `--tab`, or no tab was open | Pass `--tab`, or run it from the Scripts panel with a tab selected |
| `tab 3 no longer shows the session it showed when the run started` | The tab was closed or reconnected to something else mid-run | Check what ran in the summary, then start again |
| `<distribution> (<family>) is not supported by this script` | The script changes things and the distribution is not RHEL, Debian or SUSE family | Use a supported host |
| `unavailable` or a refusal at a question | Nobody can answer: a scheduled or `--non-interactive` run | Run it attended, or use `dry_run_only=true` |
| `Python scripts reach Transitus only through the local automation API` | The API is off | Turn it on under **Settings - Automation**, or ask your administrator, see [Local API policy](../admin/local-api-policy.md) |
| The Built-in group is missing | No `builtin-scripts` folder next to the program | Install from a package, see [Deployment](../admin/deployment.md#built-in-scripts) |
| A refusal that names a layout, such as LUKS or a degraded array | The script cannot grow it with certainty | Grow it by hand |

## See also

- [Scripting](scripting.md) for parameters, capabilities and tab binding
- [Command line reference](cli-reference.md#built-in-scripts) for `builtin:` names and `--tab`
- [Deployment](../admin/deployment.md#built-in-scripts) for where the folder lands
- [Sync sessions from NetBox or Nautobot](inventory-sync.md) for the inventory sync scripts
- [Built-in scripts: developer guide](../../builtin-scripts/README.md) to add a script and run its tests
