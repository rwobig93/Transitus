# Built-in scripts

Audience: administrators and users who run ready-made sysadmin scripts on the Linux host behind an SSH tab

Transitus ships twelve Python scripts that grow disks, join a domain, clean up space, report on health, install updates, restart services, manage SSH keys and audit certificates and firewalls. They work through the tab you start them from: they type their commands into that tab, so you see everything they do. Every script that changes something shows a plan, runs a dry run and asks before it touches the host

For the scripting basics (the Scripts panel, parameters, capabilities) see [Scripting](scripting.md)

## What they are

The package carries a read-only `builtin-scripts` folder next to the program (where it lands per package: [Deployment](../admin/deployment.md#built-in-scripts))

- The **Scripts** panel lists them in a **Built-in** group below your own scripts. **Run (Defaults)** and **Run (Prompt All)** work as for your own scripts
- **Copy to my library** copies one script to `sysadmin/` in your script folder, where you can edit it and run it from your own list
- `transitus-cli run-script builtin:linux/<script>.py` runs one from the command line, see [Built-in scripts](cli-and-scheduler.md#built-in-scripts)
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

The **Enable built-in scripts** check box next to the **Refresh** button of the Scripts panel (also under **Settings > Automation**) hides the built-in scripts from the panel, its search box and the button bar editor when cleared. It only hides them: buttons that already run a built-in script and `transitus-cli run-script builtin:...` keep working. **Settings > Automation > Allow running built-in scripts** (on by default) is the switch for those two: when cleared, a button that names a built-in script shows a notice in its bar and `transitus-cli run-script builtin:...` exits with code 6; the Run button of the Scripts panel still works. When a run from the panel ends, its result window opens by itself and the keyboard goes back to the window you were using; **Settings > Automation > Open result window** changes that.

From the command line, name the tab with `--tab`:

```bash
transitus-cli run-script builtin:linux/20-disk-cleanup.py --tab "web01" --arg dry_run_only=true
```

The run is bound to that one tab and cannot touch another one: a call on any other tab fails with `tab_out_of_scope`. No built-in script asks for `tabs:any`, and the lint test of the scripts rejects one that does. See [Tab binding](scripting.md#tab-binding)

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
- Before the confirmation the script refuses to send a command that changes the host, and it checks the tab again before every change
- A command that does not finish in time gets Ctrl-C once, and then nothing more is typed into the tab. The summary says what to check
- The script never reboots the host. It tells you when a reboot is needed
- The tab takes no input while the script runs: the card over it blocks typing, paste, the mouse, **Send to sessions** and the button bars, and the tab cannot be disconnected, and closing it asks first because it cancels the script. **Cancel script** asks the run to stop and the tab stays locked until it has. See [While a script runs](scripting.md#while-a-script-runs)

Phrases you type to confirm a destructive step:

| Script | Step | You type |
| --- | --- | --- |
| `01-lvm-expand`, `02-lvm-add-disk` | The first step that grows or writes a disk | The disk path, such as `/dev/sdb` |
| `11-ad-leave` | Leaving the domain | The domain name |
| `21-docker-cleanup` | `volumes_scope=all_unused` (named volumes) | `DELETE <n> VOLUMES` |
| `33-users-ssh-keys` | Removing your own login key | `REMOVE MY OWN KEY <user>` |

## Passwords

Two passwords can be asked for. Both are typed into a masked Transitus dialog and never into the tab

| Password | When it is asked | Where it goes |
| --- | --- | --- |
| `sudo` | Once per run, the first time a step needs root and `sudo` is not already usable without a password | `sudo` reads it at its own prompt, which Transitus answers for the script |
| Domain account (`10-ad-join`, `11-ad-leave` with `remove_account`) | After you confirm the plan, right before `realm` runs | `realm` reads it at its `Password for` prompt, which Transitus answers for the script |

- The script never sees a password. It holds a [secret handle](scripting.md#scrollback-and-secrets) that Transitus redeems at the one prompt it was meant for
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
- A read-only script (`30-health-report`, `34-cert-expiry`, `35-firewall-status`) runs on an unknown distribution with a note that results may be incomplete
- The family is checked, not the version. A release older than the ones above is tried and can fail on a missing tool; the plan or the failing step says which
- The login shell of the tab must be `sh`, `bash`, `dash`, `zsh`, `ksh` or another POSIX shell. `fish`, `csh`, `tcsh`, PowerShell and network device command lines are refused
- The Docker e2e lane checks the real command lines against Rocky 9, Fedora, Debian 12, Ubuntu 24.04 and Leap 15.6, see [Built-in scripts: Docker e2e lanes](../../builtin-scripts/tests/e2e/README.md)

## The scripts

| Script | What it does | Changes things | Needs root | Main parameters | Systems |
| --- | --- | --- | --- | --- | --- |
| `01-lvm-expand` | Rescans the disk and grows the partition, LVM physical volume, logical volume and filesystem behind a mount point after the disk was enlarged | Yes | Yes | `target`, `grow_by`, `rescan`, `force_rescan`, `dry_run_only` | RHEL, Debian, SUSE |
| `02-lvm-add-disk` | Adds one blank whole disk to a volume group and grows a mounted logical volume into it | Yes | Yes | `vg`, `lv`, `grow_by`, `dry_run_only` | RHEL, Debian, SUSE |
| `10-ad-join` | Joins the host to an Active Directory domain with `realmd` and SSSD | Yes | Yes | `domain`, `join_user`, `computer_ou`, `login_policy`, `permit_groups`, `permit_users`, `sudo_group`, `dry_run_only` | RHEL, Debian, SUSE |
| `11-ad-leave` | Leaves the domain and removes what the join script wrote | Yes | Yes | `domain`, `remove_account`, `join_user`, `dry_run_only` | RHEL, Debian, SUSE |
| `20-disk-cleanup` | Frees space from temp files, package caches, the journal, rotated logs, old kernels, core dumps, caches and orphan packages | Yes | Yes (user cache area: no) | `tmp_age_days`, `journal_keep`, `journal_time`, `log_age_days`, `kernels_keep`, `dry_run_only` | RHEL, Debian, SUSE |
| `21-docker-cleanup` | Prunes stopped containers, images, networks, volumes and build cache of Docker or Podman, and can empty big container logs | Yes | Only when the login user cannot use Docker, and for logs | `engine`, `until`, `volumes_scope`, `log_threshold`, `truncate_logs`, `dry_run_only` | Any Linux with Docker or Podman |
| `30-health-report` | Reports load, memory, disks and inodes, failed units, sockets, journal errors, logins, reboot-needed, time sync and the biggest disk consumers | No | Optional, asked once | `sections`, `top_n`, `scan_root`, `big_file_mb`, `save_dir` | RHEL, Debian, SUSE, others with a note |
| `31-updates` | Lists pending and security updates; in `apply` mode installs them | `apply` mode only | Yes | `mode`, `scope`, `refresh`, `dry_run_only` | RHEL, Debian, SUSE |
| `32-services` | Lists systemd services, shows the status and journal of one, and can restart or reload it | `restart` and `reload` only | Only to change | `scope`, `action`, `log_lines`, `dry_run_only` | RHEL, Debian, SUSE |
| `33-users-ssh-keys` | Lists local users with their key fingerprints; adds or removes one public key, locks or unlocks an account, adds a user to a group | All actions except `list` | Yes | `action`, `user`, `public_key`, `group`, `dry_run_only` | RHEL, Debian, SUSE |
| `34-cert-expiry` | Lists certificates in folders and on TLS endpoints, sorted by expiry, with warnings | No | Yes, to read the folders | `dirs`, `endpoints`, `warn_days`, `critical_days` | RHEL, Debian, SUSE, others with a note |
| `35-firewall-status` | Shows the active firewall (firewalld, ufw, nftables or iptables) and the listening ports, flagging those open to all addresses | No | Optional, asked once | `show_ports`, `with_process` | RHEL, Debian, SUSE, others with a note |

The full parameter list of each script, with defaults, is in its Scripts panel form and in the `transitus:parameters` block at the top of the file

Every command goes through one shell line in the tab, shaped like `command env LC_ALL=C PAGER=cat ... <program> <arguments>`, with `sudo -n` in front when it needs root and you are not root. The tables below leave that prefix out

### 01-lvm-expand

Grows each layer that is behind, from the disk up: rescan, partition, physical volume, logical volume, filesystem. A layer that is already grown is skipped. `grow_by` is `all` (every free byte of the volume group) or a size to add to the logical volume, such as `10G`. `force_rescan=true` rescans the disk even when the kernel shows nothing to grow yet (a disk just enlarged in the hypervisor); run the script again afterwards

It stops with exit code 2 and changes nothing for layouts it cannot grow with certainty: LUKS, software RAID, multipath, thin or stacked LVM, MBR logical partitions, btrfs or ZFS without LVM, a degraded array, a volume group with a missing physical volume, and a volume over more than one disk

| Phase | Commands | Families |
| --- | --- | --- |
| Read | `findmnt -no SOURCE,FSTYPE,TARGET`, `lsblk -J -b`, `cat /proc/mdstat`, `pvs`, `vgs`, `lvs`, `parted -s -m <disk> unit B print free`, `df -B1` | All |
| Install `growpart` (own confirmation) | `dnf install -y cloud-utils-growpart` (`dnf5`, `yum`) | RHEL |
| | `apt-get install -y cloud-guest-utils` | Debian |
| | Never installs; grows with `parted` | SUSE |
| Rescan | `sh -c 'echo 1 > /sys/class/block/<disk>/device/rescan'` | All |
| Partition | `growpart --dry-run <disk> <n>`, then `growpart <disk> <n>` | RHEL, Debian |
| | `parted -s <disk> resizepart <n> 100%` | SUSE, or any host without `growpart` |
| Refresh | `partprobe <disk>`, else `partx -u <disk>` | All |
| Physical volume | `pvresize --test <pv>`, then `pvresize <pv>` | All |
| Backup | `vgcfgbackup -f /root/transitus-vg-<vg>-<time>.vg <vg>` | All |
| Logical volume | `lvextend -t ...`, then `lvextend -l +100%FREE` or `-L +<n>m`, with `-r` for ext and XFS when `fsadm` exists | All |
| Filesystem | `resize2fs <lv>` (ext), `xfs_growfs <mount>` (XFS), `btrfs filesystem resize max <mount>` | All |

### 02-lvm-add-disk

Offers only a disk that passes every rule: a whole disk (`sd*`, `vd*`, `xvd*` or `nvme*`) of at least 1 GiB, not the disk of `/`, `/boot` or `/boot/efi`, not mounted, not in RAID, not a physical volume of another group, no partitions, no signature, nothing holding it. Disks that fail a rule are listed with the reason. The survey runs again right before `pvcreate`, and nothing is forced or wiped. If `vg` or `lv` is empty you choose from a list

| Phase | Commands |
| --- | --- |
| Read | The reads of `01-lvm-expand`, plus `lsblk -dn -o NAME,MODEL`, `wipefs -n <disk>`, `blkid -p <disk>` |
| Disk | `pvcreate --test <disk>`, then `pvcreate -qq <disk>` (`-qq` answers every question with no) |
| Group | `vgextend <vg> <disk>` |
| Backup and grow | `vgcfgbackup`, `lvextend`, and the filesystem grow as in `01-lvm-expand` |

The commands are the same on every family. A host without `pvcreate` is refused with the command that installs `lvm2`

### 10-ad-join

Runs a preflight table first (host name, DNS and SRV records, clock offset, ports to the domain controller, current membership) with pass, warn and fail rows, then the plan. The join password is asked for after you confirm

| Phase | Commands | Families |
| --- | --- | --- |
| Preflight | `realm list`, `realm discover <domain>`, `hostnamectl --static`, `resolvectl status`, `host -t SRV _ldap._tcp.dc._msdcs.<domain>` (else `dig +short SRV`), `timedatectl show -p NTPSynchronized --value`, `chronyc tracking` (else `timedatectl timesync-status`), a TCP check of ports 53, 88, 389, 445, 464 and 3268, `authselect current` | All |
| Backup | Copies `sssd.conf`, `krb5.conf` and `nsswitch.conf` to `/root/transitus-backup-<time>/`, and the current `authselect` profile | All, `authselect` on RHEL |
| Packages (own confirmation) | `dnf install -y realmd sssd sssd-tools oddjob oddjob-mkhomedir adcli samba-common-tools krb5-workstation authselect` | RHEL |
| | `apt-get update`, then `apt-get install -y realmd sssd sssd-ad sssd-tools adcli libnss-sss libpam-sss samba-common-bin packagekit krb5-user` | Debian |
| | `zypper -n install realmd adcli sssd sssd-tools sssd-ad samba-client krb5-client` | SUSE |
| Join | `realm join --verbose -U <join_user> [--computer-ou=... --computer-name=...] <domain>` | All |
| Home directories | `authselect enable-feature with-mkhomedir` or `authselect select sssd with-mkhomedir`, then `systemctl enable --now oddjobd.service` | RHEL |
| | `pam-auth-update --enable mkhomedir` | Debian |
| | `pam-config -a --mkhomedir` | SUSE |
| Who may log in | `realm permit -R <realm> --all`, or `realm permit -R <realm> -g <groups>` and `realm permit -R <realm> <users>` | All |
| SSSD drop-in | Writes `/etc/sssd/conf.d/50-transitus.conf` (0600), checks it with `sssctl config-check`, removes it again when the check fails, then `systemctl restart sssd.service` and `sss_cache -E` | All |
| Sudo group | Writes `/etc/sudoers.d/transitus-ad` through a temporary file checked with `visudo -cf` | All |
| Verify | `getent passwd` and `id` for `probe_user`, `klist -k`, `systemctl is-active sssd.service` | All |

### 11-ad-leave

| Phase | Commands | Families |
| --- | --- | --- |
| Read | `realm list`, `authselect current` | All, `authselect` on RHEL |
| Leave | `realm leave <domain>`, or `realm leave -U <join_user> --remove <domain>` with `remove_account` (asks for the domain password) | All |
| Clean up | `rm -f /etc/sssd/conf.d/50-transitus.conf` then `systemctl try-restart sssd.service`; `rm -f /etc/sudoers.d/transitus-ad`. Only files that carry the `managed by transitus` header | All |
| Restore (own confirmation) | `authselect select <profile> <features>` from the record the join made | RHEL |
| Manual | Prints `pam-auth-update --disable mkhomedir` or `pam-config -d --mkhomedir` for you to run | Debian, SUSE |

### 20-disk-cleanup

Offers a checklist of areas with their sizes. An area that does not apply on this host (no folder, no package manager support) is shown greyed out with the reason and cannot be ticked. Temp files, package caches, the journal and rotated logs are ticked; the rest you tick yourself. Only a fixed list of folders can be cleaned (`/tmp`, `/var/tmp`, the package cache folders, `/var/log`, the core dump folders and the cache folders under a home folder). `/`, `/usr`, `/etc`, `/var`, `/home`, `/boot` and symbolic links are refused. The dry run lists the 15 biggest matches of each file area, using the same `find` words as the deletion

| Area | Commands | Families |
| --- | --- | --- |
| Temp files | `find -P /tmp /var/tmp -xdev ... -delete`: files unused for `tmp_age_days` (three times that in `/var/tmp`), then empty folders. Sockets, `systemd-private-*` and `.X11-unix` stay | All |
| Package caches | `dnf clean all` (`dnf5`, `yum`) | RHEL |
| | `apt-get clean`, `apt-get autoclean` | Debian |
| | `zypper -n clean --all` | SUSE |
| Journal | `journalctl --disk-usage`, then `journalctl --vacuum-size=<journal_keep> --vacuum-time=<journal_time>` | All with systemd |
| Rotated logs | `find -P /var/log -xdev ... -delete` for `*.gz`, `*.[0-9]`, `*.old` and dated files older than `log_age_days`; active logs and `/var/log/journal` stay | All |
| Old kernels | `dnf5 remove -y --oldinstallonly --limit=<kernels_keep>`, or `dnf remove -y <names>` from `dnf repoquery --installonly` | RHEL |
| | `apt-get -y autoremove --purge` (removes every unused package it lists, not only kernels) | Debian |
| | `zypper -n purge-kernels`, only when `multiversion.kernels` is set in `/etc/zypp/zypp.conf` | SUSE |
| Core dumps | `find` over `/var/lib/systemd/coredump` and `/var/crash` | All |
| User caches | `find` over `~/.cache`, `~/.npm/_cacache` and `~/.local/share/Trash` of the login user, files older than `log_age_days`. Runs without root | All |
| Other users' caches | The same over `.cache` of up to 30 other users under `/home` | All |
| Orphan packages | `dnf -y autoremove` (`dnf5`) | RHEL |
| | `apt-get -y autoremove` | Debian |
| | Not offered | SUSE |

The running kernel is never removed, and at least `kernels_keep` kernels stay. The summary reports the space freed from `df` and names processes that still hold deleted files open

### 21-docker-cleanup

Works with Docker or Podman, found with `command -v`. If the login user cannot reach Docker, it uses `sudo -n docker`. Containers, images and networks are listed from `ps`, `images` and `network ls`, which cannot filter by age, so the lists can hold more than the prune removes. Anything labelled `transitus.keep` is kept by every prune that takes a label filter. Running containers and images, networks and volumes in use are never candidates

| Area | Commands |
| --- | --- |
| Preview | `docker version`, `docker info`, `docker system df`, `docker ps -a --filter status=exited --filter status=created`, `docker images --filter dangling=true`, `docker network ls`, `docker volume ls --filter dangling=true`, `docker builder du` |
| Stopped containers | `docker container prune -f --filter until=<until> --filter label!=transitus.keep` |
| Dangling images | `docker image prune -f --filter until=<until> --filter label!=transitus.keep` |
| All unused images | `docker image prune -f -a --filter until=<until> --filter label!=transitus.keep` |
| Unused networks | `docker network prune -f --filter label!=transitus.keep` |
| Anonymous volumes | `docker volume prune -f --filter label!=transitus.keep` |
| All unused volumes | `docker volume prune -f --all --filter label!=transitus.keep`, after the typed `DELETE <n> VOLUMES` and a second read of the volume list |
| Build cache | `docker builder prune -f --filter until=<until>` |
| Container logs (`truncate_logs`) | `stat -c '%s %n' <logs>`, then `truncate -s 0 <log>` for each log over `log_threshold` under the Docker root, as root |

- Docker before version 23 and Podman grey out the volume area: their `volume prune` would remove named volumes too
- Podman has no build cache area. Its stopped containers, images and networks are offered when `podman <noun> prune --help` names `--filter` and `label` (Podman 4.3, 4.9 and 5.8 do; the age filter `until` works on container and image prune although the help never lists it), otherwise that area is greyed out with the reason
- Log truncation is offered for rootful Docker only
- Containers go last, so a prune never removes more than the preview showed; things only a removed container used wait for the next run

### 30-health-report

Read-only. Pick the sections in the form; each prints as it completes, and findings go into the summary: a disk over 85 percent warns and over 95 percent fails, and a failed unit, a required reboot or an unsynchronised clock warn. The exit code stays 0 for findings. If `save_dir` names a folder on your own machine, the report is also saved there as a file only you can read

| Section | Commands |
| --- | --- |
| `load` | `uptime`, `nproc`, `cat /proc/loadavg` |
| `memory` | `free -b`, `cat /proc/pressure/memory` |
| `disks` | `df -hT -x tmpfs -x devtmpfs`, `df -i -x tmpfs -x devtmpfs` |
| `services` | `systemctl --failed --no-pager --plain --no-legend` |
| `network` | `ss -s`, `ss -tulnH` (`-tulnHp` with root) |
| `logs` | `journalctl -p err -b -n 50 --no-pager` |
| `logins` | `last -n 5`, `who` |
| `reboot` | `needs-restarting -r` or `dnf needs-restarting -r` (RHEL); `test -f /var/run/reboot-required` and its `.pkgs` file (Debian); `zypper -n needs-rebooting`, else `zypper -n ps -s` (SUSE) |
| `time` | `timedatectl show -p NTPSynchronized -p Timezone`, `chronyc tracking` |
| `top_usage` | `du -xh --max-depth=1 <scan_root>` and `find <scan_root> -xdev -type f -size +<big_file_mb>M`. Slow, so it asks first |

The network, logs and top usage sections show more with root. One question asks whether to use `sudo`; declining runs them as the login user with a note

### 31-updates

`mode=report` (the default) lists the pending updates, flags security ones and held-back packages, and says whether a reboot is needed. It refreshes the package metadata first unless `refresh` is off. `mode=apply` installs them after the plan is confirmed. `scope=security` limits the install to security updates. The script never reboots the host and never restarts services; the package manager has 30 minutes

| Phase | Commands | Families |
| --- | --- | --- |
| Refresh and list | `dnf check-update`, `dnf updateinfo list security` (`--security` on `dnf5`); `rpm -q --qf ...` | RHEL |
| | `apt-get update`, `apt list --upgradable`, `apt-get -s upgrade` | Debian |
| | `zypper -n refresh`, `zypper -n list-updates`, `zypper -n list-patches` | SUSE |
| Apply | `dnf upgrade -y [--security]` | RHEL |
| | `apt-get -y upgrade`, or `apt-get -y install --only-upgrade <names>` for security only | Debian |
| | `zypper -n patch [--category security]` | SUSE |
| Reboot check | `needs-restarting -r` (`dnf needs-restarting -r` on `dnf5`) | RHEL |
| | `test -f /var/run/reboot-required` | Debian |
| | `zypper -n needs-rebooting`, `zypper -n ps -s` | SUSE |

A locked package manager fails the step and shows who holds the lock. A host that cannot tell security updates apart refuses `scope=security`

### 32-services

`action=inspect` (the default) lists the services of the chosen `scope`, lets you pick one, and shows its state, its status text and the last `log_lines` of its journal. It changes nothing and uses no `sudo`. `restart` and `reload` show the units that depend on the one you picked, ask to confirm, run the change and then poll `systemctl is-active` up to three times, two seconds apart

- Restarting an `ssh` or `sshd` unit (service or socket, or an alias of one) is refused: use `action=reload`, which first runs `sshd -t` and stops when it fails
- Restarting a network or firewall unit (NetworkManager, `systemd-networkd`, `networking`, `wicked`, `firewalld`, `ufw`, `nftables`, `iptables` and similar) asks for a second confirmation, because the SSH connection you work over may drop
- `reload` is refused for a unit that cannot reload or is not active
- A host where systemd is not the init system, such as a container, is refused

The commands are the same on every family: `systemctl list-units --type=service`, `systemctl show <unit> --property=Names,ActiveState,SubState,CanReload,UnitFileState`, `systemctl status <unit> --no-pager`, `journalctl -u <unit> -n <log_lines> --no-pager`, `systemctl list-dependencies --reverse <unit>`, `systemctl is-active <unit>`, and for the change `systemctl restart <unit>` or `systemctl reload <unit>`. On a failure it also reads the status and the last 30 journal lines

### 33-users-ssh-keys

Works on existing local users only. It never creates or deletes users, never sets or reads passwords and never touches private keys

| Action | Commands |
| --- | --- |
| `list` | `getent passwd`, `passwd -S <user>`, `id -nG <user>`, `ssh-keygen -lf <authorized_keys>`, `sshd -T -C user=<user>,host=localhost,addr=127.0.0.1` |
| `add_key` | `install -d -m 700` and `install -m 600` for a new `.ssh` or `authorized_keys`, then an exact-line append (a second run skips), and `restorecon -R <.ssh>` on a host with SELinux |
| `remove_key` | `cp -p` of `authorized_keys` to a backup next to it, then a rewrite without the chosen line that keeps owner, mode and SELinux context |
| `lock`, `unlock` | `usermod -L <user>`, `usermod -U <user>` |
| `add_to_group` | `usermod -aG <group> <user>`; an empty `group` picks `wheel` or `sudo` by family |

The commands are the same on every family. The public key must be one valid line that `ssh-keygen` accepts. Locking an account and adding a user to a privileged group (`wheel`, `sudo`, `root`, `admin`, `docker`, `lxd`) carry the danger flag. A `.ssh` folder or `authorized_keys` file that is a symbolic link leaving the home folder is refused. The script edits the standard `~/.ssh/authorized_keys`. For `add_key` and `remove_key` it first reads the file sshd really uses (`sshd -T -C user=<user>,host=localhost,addr=127.0.0.1`) and refuses when that is not `.ssh/authorized_keys` (optionally with `.ssh/authorized_keys2`), naming the setting so you can edit that file by hand; `list` notes it. When `sshd -T` is missing or fails, the script goes on with the standard file and says in the next steps that `sshd_config` was not read

### 34-cert-expiry

Read-only. Lists the certificates in `dirs` (by default `/etc/letsencrypt/live` and `/etc/pki/tls/certs`, searched two levels deep) and the TLS certificate each `host:port` of `endpoints` presents, sorted by expiry. A certificate expiring within `warn_days` is a warning and within `critical_days` is critical. Private keys are excluded by name, and `/etc/ssl/private` is refused

| Phase | Commands |
| --- | --- |
| Find | `find <dir> -mindepth 2 -maxdepth 2 -name fullchain.pem` for the Let's Encrypt folder; `find <dir> -maxdepth 2 -type f ( -name *.pem -o -name *.crt -o -name *.cer ) ! -name *key*` for the others |
| Read | `openssl x509 -noout -enddate -subject -in <file>`, `openssl x509 -noout -checkend <seconds> -in <file>` |
| Endpoints | `timeout 10 openssl s_client -connect <host:port> -servername <host>` piped to `openssl x509 -noout -enddate -subject`, run from the host behind the tab |

The commands are the same on every family

### 35-firewall-status

Read-only. Finds which firewall is active, lists its rules and lists the listening ports. A port that listens on every address is flagged, and the port of your own SSH connection is marked. `with_process` adds the owning process of each port and needs root. One question asks whether to use `sudo` for a fuller view; declining runs without it and says what is missing

| Firewall | Commands |
| --- | --- |
| firewalld | `firewall-cmd --state`, `--get-active-zones`, `--list-all` |
| ufw | `ufw status`, `ufw status verbose` |
| nftables | `nft list ruleset` |
| iptables | `iptables -S`, `ip6tables -S` |
| Ports | `ss -tulnH` (`-tulpnH` with `with_process`) |
| Detection | `systemctl is-active firewalld`, `command -v` for each tool |

The commands are the same on every family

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
| `tab_out_of_scope` | The run touched a tab other than the one it started from. Built-in scripts do not, so a copy you edited did | Start the script from the tab it should act on, see [Tab binding](scripting.md#tab-binding) |
| `tab_busy` or `A script is running in this tab` | Another script holds the tab, or a program tried to write to a tab a script run holds | Wait for the running script to end, or cancel it from the card on the tab |
| `tab_not_bound` or `this run is not bound to a tab` | The run has no tab: `transitus-cli` without `--tab`, or no tab was open | Pass `--tab`, or run it from the Scripts panel with a tab selected |
| `tab 3 no longer shows the session it showed when the run started` | The tab was closed or reconnected to something else mid-run | Check what ran in the summary, then start again |
| `<distribution> (<family>) is not supported by this script` | The script changes things and the distribution is not RHEL, Debian or SUSE family | Use a supported host |
| `unavailable` or a refusal at a question | Nobody can answer: a scheduled or `--non-interactive` run | Run it attended, or use `dry_run_only=true` |
| `Python scripts reach Transitus only through the local automation API` | The API is off | Turn it on under **Settings - Automation**, or ask your administrator, see [Local API policy](../admin/local-api-policy.md) |
| The Built-in group is missing | No `builtin-scripts` folder next to the program | Install from a package, see [Deployment](../admin/deployment.md#built-in-scripts) |
| A refusal that names a layout, such as LUKS or a degraded array | The script cannot grow it with certainty | Grow it by hand |

## Manual checks before you trust a new distribution

The tests run the real command lines in containers and the rest against recorded output. These checks need real machines and have not been run by the tests

1. LVM grow after a hypervisor resize on Rocky, Ubuntu and SLES: enlarge the disk, run `01-lvm-expand`, confirm the grown filesystem and run it again to see every step skipped (on VMware also try `force_rescan=true`)
2. Adding a disk: attach a blank disk to a Rocky, Ubuntu and SLES VM and run `02-lvm-add-disk`; also attach a disk with an old filesystem and check it is listed as not offered
3. AD join against a real domain controller or a Samba AD DC: join from Rocky and Ubuntu, log in as a domain user, then run `11-ad-leave`
4. A Docker host with large `json-file` logs: run `21-docker-cleanup` with `truncate_logs=true` and check the container keeps logging
5. `32-services` restart and reload on one host per family, including a reload of `ssh` with a broken `sshd_config` (refused before the confirmation)

## See also

- [Scripting](scripting.md) for parameters, capabilities and tab binding
- [Command line and scheduled runs](cli-and-scheduler.md#built-in-scripts) for `builtin:` names and `--tab`
- [Deployment](../admin/deployment.md#built-in-scripts) for where the folder lands
- [Built-in scripts: developer guide](../../builtin-scripts/README.md) to add a script and run its tests
