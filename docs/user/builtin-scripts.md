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
4. Fill in the values and choose **Run**. A row for the script appears in **Script run history** with a **Running** pill and the percentage the script reports; choose it to follow the log as the commands run. A card covers the tab for the whole run: `Running` and the script's name, a ring with the percentage and the step it is on, the time elapsed and **Cancel script**
5. Answer the questions as they appear: the sudo password (once) and the confirmation of the plan
6. Read the result at the end: choose the run's row in **Script run history** and its window opens with a **Summary**: the outcome, the host, whether changes were applied, whether a reboot is needed, how long it took and the numbers that matter for that script, a size or count that changed as one `before -> after` value. Below it come the script's own tables first (the findings of a report, the space reclaimed), then a collapsed **Steps** section that lists every step as applied, skipped, failed or not run (only for a script that changes the host, or when a step failed), then notes that appear nowhere else and the next actions. The full log is the **Output** section. **Copy summary** copies the Summary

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
| Confirmation | One dialog lists the planned changes, one line per step, with short notes. Plans that delete data or grant access carry the danger flag, and when a step is destructive the same dialog asks you to type a phrase (table below). A package install the plan needs first is asked about in that dialog too |
| Apply | Steps run in order. The run stops at the first failure, and the steps never reached are marked `not run` |
| Verify | Each step checks its result after the change, for example the kernel size of a grown partition |
| Summary | Outcome, a table of the steps with their time, before and after numbers, a reboot note and the manual actions that remain |

- A step that finds its work already done is marked `skipped`, so running a script twice is safe: the second run changes nothing
- `dry_run_only` (named `Dry run only` in the form) stops after the dry run and changes nothing. A script that only reads (`12`, `30`, `34`, `35`) has no such parameter, and `31-updates` uses it only with `mode=apply`
- A parameter that does not apply to the other values you chose (`permit` unless `login_policy=groups_users`, `dry_run_only` in `31-updates` report mode) is dropped without a message, so a form that sends every field still works. A required one that is missing, or a value that does not fit, ends the run with exit code 2 before any command
- A script ends with exit code 0 when it is done, had nothing to do or was cancelled, 1 when a step failed, 2 when it refused before changing anything and 3 when you declined the plan or the typed phrase (nothing was changed). Transitus shows code 3 of a built-in script as `Declined - nothing was changed`, and `transitus-cli run-script builtin:...` exits with 9 for it, see [exit codes](cli-reference.md#exit-codes). Every other non-zero code is a failed run, and a script of your own that exits with 3 is still a failure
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
| `01-lvm-expand` | Rescans the disk and grows the partition, LVM physical volume, logical volume and filesystem behind a mount point after the disk was enlarged | Yes | Yes | `target`, `grow_by`, `rescan`, `dry_run_only` | RHEL, Debian, SUSE |
| `02-lvm-add-disk` | Adds one blank whole disk to a volume group and grows a mounted logical volume into it | Yes | Yes | `vg`, `lv`, `grow_by`, `dry_run_only` | RHEL, Debian, SUSE |
| `10-ad-join` | Joins the host to an Active Directory domain with `realmd` and SSSD | Yes | Yes | `domain`, `join_user`, `computer_ou`, `login_policy`, `permit`, `computer_name`, `sudo_group`, `mkhomedir`, `fqdn_usernames`, `ad_gpo_permissive`, `probe_user`, `dry_run_only` | RHEL, Debian, SUSE |
| `11-ad-leave` | Leaves the domain and removes what the join script wrote | Yes | Yes | `domain`, `remove_account`, `join_user`, `dry_run_only` | RHEL, Debian, SUSE |
| `12-users-list` | Lists the human accounts with lock state, groups and key fingerprints | No | Yes, to read key files | `user` | RHEL, Debian, SUSE |
| `13-user-ssh-keys` | Adds or removes one public key of an existing user | Yes | Yes | `action`, `user`, `public_key`, `dry_run_only` | RHEL, Debian, SUSE |
| `14-user-account` | Locks or unlocks an existing user, or adds the user to a group | Yes | Yes | `action`, `user`, `group`, `dry_run_only` | RHEL, Debian, SUSE |
| `20-disk-cleanup` | Frees space from temp files, package caches, the journal, rotated logs, old kernels, core dumps, caches and orphan packages | Yes | Yes (user cache area: no) | `tmp_age_days`, `journal_keep`, `journal_time`, `log_age_days`, `kernels_keep`, `dry_run_only` | RHEL, Debian, SUSE |
| `21-docker-cleanup` | Prunes stopped containers, images, networks, volumes and build cache of Docker or Podman, and can empty big container logs | Yes | Only when the login user cannot use Docker, and for logs | `engine`, `until`, `volumes_scope`, `truncate_logs_over`, `dry_run_only` | Any Linux with Docker or Podman |
| `30-health-report` | Reports load, memory, disks and inodes, failed units, sockets, journal errors, logins, reboot-needed, time sync and the biggest disk consumers | No | Optional, asked once | `sections`, `top_n`, `scan_root`, `big_file_mb`, `save_dir` | RHEL, Debian, SUSE, others with a note |
| `31-updates` | Lists pending and security updates; in `apply` mode installs them | `apply` mode only | Yes | `mode`, `scope`, `refresh`, `dry_run_only` | RHEL, Debian, SUSE |
| `32-services` | Lists systemd services, shows the status and journal of one, and can restart or reload it | `restart` and `reload` only | Only to change | `scope`, `action`, `log_lines`, `dry_run_only` | RHEL, Debian, SUSE |
| `34-cert-expiry` | Lists certificates in folders and on TLS endpoints, sorted by expiry, with warnings | No | Yes, to read the folders | `dirs`, `endpoints`, `warn_days`, `critical_days` | RHEL, Debian, SUSE, others with a note |
| `35-firewall-status` | Shows the active firewall (firewalld, ufw, nftables or iptables) and the listening ports, flagging those open to all addresses | No | Optional, asked once | `show_ports`, `with_process` | RHEL, Debian, SUSE, others with a note |

The full parameter list of each script, with defaults, is in its Scripts panel form and in the `transitus:parameters` block at the top of the file

The commands each script types into the tab, per script, are in [Commands the built-in scripts run](builtin-scripts-commands.md)

### Numbers

The number groups the scripts by task: `01`-`02` storage, `10`-`14` identity and users, `20`-`21` cleanup, `30`-`35` reports and operations. The numbers have gaps on purpose, and `33` is unused (see [Changed in this release](#changed-in-this-release)). The identity of a script is `builtin:linux/<file>` and never changes, so a button, a schedule or a command line that names it keeps working

## Parameters and examples

Run any script from the Scripts panel with **Run (Prompt All)**, or name its parameters on the command line with `--arg name=value`. Unattended runs (`--non-interactive`, scheduled) must pass every value a script would otherwise ask for

### 01-lvm-expand

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `target` | Mount point | empty: pick (one that can grow is used) | A mount point such as `/` or `/var`. The picker shows each mount point with its size and what it can gain, such as `/var  8G  +4G` |
| `grow_by` | Grow by | `all` | `all`, or a size of at least 16 MiB such as `10G`, `512M`, `1.5GiB` |
| `rescan` | Rescan the disk | `auto` | `auto` (only when a partition or physical volume has to grow), `always`, `never` |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/01-lvm-expand.py --tab "web01" --arg target=/var --arg grow_by=10G --arg rescan=always
```

### 02-lvm-add-disk

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `vg` | Volume group | empty: pick (one group is used) | A volume group name |
| `lv` | Logical volume | empty: pick (one volume is used) | A mounted logical volume name such as `root` |
| `grow_by` | Grow by | `all` | `all`, or a size of at least 16 MiB such as `20G` |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/02-lvm-add-disk.py --tab "db01" --arg vg=vg_data --arg lv=data --arg grow_by=all
```

The disk is picked from the unused disks, and a single unused disk is used without asking. Either way the plan dialog asks you to type its path, and right before the first change both LVM scripts read the disks and volumes again and stop, nothing changed, if anything differs from the plan

### 10-ad-join

The form lists the essentials first (`domain` to `permit`) and the rest with an `Advanced:` prefix in their description

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `domain` | Active Directory domain | required | A DNS name such as `corp.example.com` |
| `join_user` | Domain account that joins the host | `Administrator` | An account name. Its password is asked for after you confirm |
| `computer_ou` | OU of the computer account | empty: default Computers container | A distinguished name such as `OU=Linux Servers,DC=corp,DC=example,DC=com` |
| `login_policy` | Who may log in | `all` | `all`, `groups_users` |
| `permit` | Domain groups and users that may log in | empty | `group:<name>` and `user:<name>` entries separated by commas, such as `group:linux-admins,user:carol`. Required with `login_policy=groups_users`, dropped otherwise |
| `computer_name` | Computer account name | empty: the host name | Up to 15 characters |
| `sudo_group` | Domain group that may use sudo | empty: none | One group name |
| `mkhomedir` | Create home directories at the first login | on | `true`, `false` |
| `fqdn_usernames` | Log in with user@domain names | on | `true` keeps `user@domain`, `false` allows short names |
| `ad_gpo_permissive` | Log GPO access decisions instead of enforcing them | off | `true` only logs the decisions (a weaker setting) |
| `probe_user` | Domain user to look up after the join | empty: skip | A user name |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/10-ad-join.py --tab "app01" --arg domain=corp.example.com --arg login_policy=groups_users --arg permit=group:linux-admins,user:carol
```

### 11-ad-leave

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `domain` | Active Directory domain to leave | empty: the one joined domain | A DNS name. Empty with several joined domains opens a picker, with none the run is refused |
| `remove_account` | Also delete the computer account in the domain | off | `true`, `false`. Asks for the domain password after you confirm |
| `join_user` | Domain account that deletes the computer account | `Administrator` | An account name, used only with `remove_account` |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/11-ad-leave.py --tab "app01" --arg remove_account=true --arg join_user=svc-join
```

### 12-users-list

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `user` | User | empty: all human accounts | An existing local login name |

```bash
transitus-cli run-script builtin:linux/12-users-list.py --tab "web01"
```

### 13-user-ssh-keys

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `action` | Action | `add` | `add`, `remove` |
| `user` | User | required | An existing local login name |
| `public_key` | Public key (one line) | empty | One `.pub` line (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-*`, `sk-*`). Required for `add`. For `remove` it selects the key to delete, and empty lists the keys of the user by fingerprint to pick from. Removing every key of the login user is refused |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/13-user-ssh-keys.py --tab "web01" --arg action=add --arg user=carol --arg "public_key=ssh-ed25519 AAAA... carol@laptop"
```

- Everything below the home folder is read and written as the target user, never as root, so a link the user planted reaches only what that user can reach anyway. Accounts with a `nologin` shell and locked accounts work too
- The host needs `runuser` and `setsid` from util-linux and `timeout` from coreutils. Without them the script refuses before it looks at any file
- A command that runs as the user ends after its time limit, gets none of the environment of root and no access to your terminal
- A `.ssh` folder or `authorized_keys` that the user cannot write (owned by root, or immutable) is not changed: the step fails and names the file to edit by hand
- To undo a removal, copy the backup back as the user with the command in the plan, `sudo runuser -u <user> -- cp -p <backup> <file>`. Do not use a plain root `cp`, the user can change the backup
- A copy of an earlier version of this script in your own library still works with root rights inside the home folder, and its check after the change now fails. Delete it, or use **Copy to my library** again and redo your changes

### 14-user-account

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `action` | Action | required, no default | `lock`, `unlock`, `add_to_group`. A missing value ends the run with `parameter action is required` |
| `user` | User | required | An existing local login name |
| `group` | Group | empty | An existing group. Required for `add_to_group`, and never chosen for you |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/14-user-account.py --tab "web01" --arg action=add_to_group --arg user=carol --arg group=wheel
```

### 20-disk-cleanup

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `tmp_age_days` | Temp file age (days) | `10` | 1 to 3650. `/var/tmp` uses three times as many |
| `journal_keep` | Journal size to keep | `200M` | A size such as `500M` |
| `journal_time` | Journal age to keep | `2weeks` | A number with `s`, `m`, `h`, `days`, `weeks`, `months` or `years` |
| `log_age_days` | Log and user cache age (days) | `30` | 1 to 3650 |
| `kernels_keep` | Kernels to keep | `2` | 2 to 50 |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/20-disk-cleanup.py --tab "web01" --arg tmp_age_days=7 --arg journal_keep=500M --arg dry_run_only=true
```

### 21-docker-cleanup

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `engine` | Container engine | `auto` | `auto` (Docker, else Podman), `docker`, `podman` |
| `until` | Older than (hours) | `168` | 0 to 99999 whole hours. `0` removes everything eligible whatever its age |
| `volumes_scope` | Volumes to prune | `anonymous` | `anonymous`, `all_unused` (needs the typed phrase) |
| `truncate_logs_over` | Truncate container logs over | empty: off | A size such as `100M`. Lists the logs over it and truncates the ones you pick (rootful Docker only) |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/21-docker-cleanup.py --tab "ci01" --arg until=24 --arg truncate_logs_over=100M
```

### 30-health-report

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `sections` | Sections | all ten | Any of `load`, `memory`, `disks`, `services`, `network`, `logs`, `logins`, `reboot`, `time`, `top_usage` |
| `top_n` | Rows in the top lists | `15` | 1 to 50 |
| `scan_root` | Folder the disk usage scan starts at | `/` | An absolute path on the host |
| `big_file_mb` | Big file threshold (MiB) | `500` | 1 to 1048576 |
| `save_dir` | Save the report in this folder on your machine | empty: do not save | An absolute path of an existing folder on your machine |

```bash
transitus-cli run-script builtin:linux/30-health-report.py --tab "web01" --arg sections=load,memory,disks
```

### 31-updates

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `mode` | What to do | `report` | `report` (lists, changes nothing), `apply` (installs after you confirm) |
| `scope` | Which updates | `all` | `all`, `security` |
| `refresh` | Refresh the package metadata first | on | `true`, `false` |
| `dry_run_only` | Dry run only | off | `true`, `false`. Used only with `mode=apply`, dropped in report mode |

```bash
transitus-cli run-script builtin:linux/31-updates.py --tab "web01" --arg mode=apply --arg scope=security --arg dry_run_only=true
```

### 32-services

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `scope` | Which services to list | `failed` | `failed`, `running`, `all` |
| `action` | What to do with the picked service | empty: asked after the pick | `inspect`, `restart`, `reload`. SSH units are offered `inspect` and `reload` only. An unattended run must pass it |
| `log_lines` | Journal lines to show | `30` | 5 to 200 |
| `dry_run_only` | Dry run only | off | `true`, `false` |

```bash
transitus-cli run-script builtin:linux/32-services.py --tab "web01" --arg scope=running --arg action=inspect
```

### 34-cert-expiry

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `dirs` | Folders to scan | `/etc/letsencrypt/live,/etc/pki/tls/certs` | Comma separated absolute paths |
| `endpoints` | TLS endpoints to check | empty: none | Comma separated `host:port`, checked from the host behind the tab |
| `warn_days` | Warn when a certificate expires within (days) | `30` | 0 to 3650, not below `critical_days` |
| `critical_days` | Critical when a certificate expires within (days) | `7` | 0 to 3650, not above `warn_days` |

```bash
transitus-cli run-script builtin:linux/34-cert-expiry.py --tab "web01" --arg endpoints=example.com:443 --arg warn_days=45
```

### 35-firewall-status

| Parameter | Label | Default | Accepted |
| --- | --- | --- | --- |
| `show_ports` | List the listening ports | on | `true`, `false` |
| `with_process` | Show the process of each listening port | off | `true`, `false`. Needs root; when `sudo` is declined the ports are listed without process names |

```bash
transitus-cli run-script builtin:linux/35-firewall-status.py --tab "web01" --arg with_process=true
```

The reports `30-health-report`, `34-cert-expiry` and `35-firewall-status` lead with a headline such as `1 critical, 2 warnings` or `all clear, nothing to report`. When you decline `sudo`, `30` and `35` say that root was not used and that some output shows less

## Inventory sync scripts

Two more built-in scripts do not work on a host: `inventory/inventory_netbox.py` and `inventory/inventory_nautobot.py` read the devices of a NetBox or Nautobot server and keep a folder tree of sessions in step with them. They need no tab and no sudo, and they list their changes until you turn on `apply`. Run them as `transitus-cli run-script builtin:inventory/inventory_netbox.py`, see [Sync sessions from NetBox or Nautobot](inventory-sync.md) for the token, the parameters and scheduling. Like the other built-in scripts they run only while **Allow running built-in scripts** is on, and **Copy to my library** is the way to change one

## Changed in this release

`33-users-ssh-keys` was replaced by three scripts: `12-users-list` (list), `13-user-ssh-keys` (`add`, `remove`) and `14-user-account` (`lock`, `unlock`, `add_to_group`). The behaviour, the safety rules and the typed phrase are unchanged, but nothing is migrated. Vault allowed-script lists, script secrets, schedules, triggers, button bars and command-line calls that name `33-users-ssh-keys` must be pointed at the new scripts by hand, and `action=add_key` and `action=remove_key` are now `action=add` and `action=remove`

### Renamed parameters

No aliases exist: an old name is refused as an unknown parameter, so change schedules, button bars and command lines by hand

| Script | Old | New |
| --- | --- | --- |
| `01-lvm-expand` | `force_rescan=true` | `rescan=always` |
| `01-lvm-expand` | `rescan=true`, `rescan=false` | `rescan=auto`, `rescan=never` (`true` and `false` are refused) |
| `10-ad-join` | `permit_groups`, `permit_users` | `permit=group:<name>,user:<name>` |
| `10-ad-join` | `home_pattern` | removed |
| `13-user-ssh-keys` | `action=add_key`, `action=remove_key` | `action=add`, `action=remove` |
| `14-user-account` | `action` had a default | `action` is required |
| `21-docker-cleanup` | `truncate_logs=true` with `log_threshold=100M` | `truncate_logs_over=100M` (empty is off) |
| `21-docker-cleanup` | `until=168h` | `until=168` (whole hours, `0` is no age limit) |
| `32-services` | `action` defaulted to `inspect` | `action` is asked after the pick, an unattended run passes it |

Other changes: `11-ad-leave` no longer needs `domain` when the host is joined to one domain, and `14-user-account` no longer picks `wheel` or `sudo` for you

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
