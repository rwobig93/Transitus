# Commands the built-in scripts run

Audience: users, administrators

Per-script detail for the [built-in scripts](builtin-scripts.md): what each one checks before it acts and the command lines it types into the tab, so you can review them before you run a script on a host

Every command goes through one shell line in the tab, shaped like `command env LC_ALL=C PAGER=cat ... <program> <arguments>`, with `sudo -n` in front when it needs root and you are not root. The tables below leave that prefix out

## 01-lvm-expand

Grows each layer that is behind, from the disk up: rescan, partition, physical volume, logical volume, filesystem. A layer that is already grown is skipped. `grow_by` is `all` (every free byte of the volume group) or a size to add to the logical volume, such as `10G`. `rescan=auto` (the default) rescans the disk only when a partition or physical volume has to grow, `rescan=always` rescans even when the kernel shows nothing to grow yet (a disk just enlarged in the hypervisor; run the script again afterwards) and `rescan=never` skips the rescan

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

## 02-lvm-add-disk

Offers only a disk that passes every rule: a whole disk (`sd*`, `vd*`, `xvd*` or `nvme*`) of at least 1 GiB, not the disk of `/`, `/boot` or `/boot/efi`, not mounted, not in RAID, not a physical volume of another group, no partitions, no signature, nothing holding it. Disks that fail a rule are listed with the reason. The survey runs again right before `pvcreate`, and nothing is forced or wiped. If `vg` or `lv` is empty you choose from a list

| Phase | Commands |
| --- | --- |
| Read | The reads of `01-lvm-expand`, plus `lsblk -dn -o NAME,MODEL`, `wipefs -n <disk>`, `blkid -p <disk>` |
| Disk | `pvcreate --test <disk>`, then `pvcreate -qq <disk>` (`-qq` answers every question with no) |
| Group | `vgextend <vg> <disk>` |
| Backup and grow | `vgcfgbackup`, `lvextend`, and the filesystem grow as in `01-lvm-expand` |

The commands are the same on every family. A host without `pvcreate` is refused with the command that installs `lvm2`

## 10-ad-join

Runs a preflight table first (host name, DNS and SRV records, clock offset, ports to the domain controller, current membership) with pass, warn and fail rows, then the plan. The join password is asked for after you confirm. `permit` is read only with `login_policy=groups_users` and is required then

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
| Who may log in | `realm permit -R <realm> --all`, or with `login_policy=groups_users` `realm permit -R <realm> -g <groups>` and `realm permit -R <realm> <users>` from the entries of `permit` | All |
| SSSD drop-in | Writes `/etc/sssd/conf.d/50-transitus.conf` (0600), checks it with `sssctl config-check`, removes it again when the check fails, then `systemctl restart sssd.service` and `sss_cache -E` | All |
| Sudo group | Writes `/etc/sudoers.d/transitus-ad` through a temporary file checked with `visudo -cf` | All |
| Verify | `getent passwd` and `id` for `probe_user`, `klist -k`, `systemctl is-active sssd.service` | All |

## 11-ad-leave

With `domain` empty the script uses the one realm the host is joined to, offers a pick when there are several and refuses when there is none

| Phase | Commands | Families |
| --- | --- | --- |
| Read | `realm list`, `authselect current` | All, `authselect` on RHEL |
| Leave | `realm leave <domain>`, or `realm leave -U <join_user> --remove <domain>` with `remove_account` (asks for the domain password) | All |
| Clean up | `rm -f /etc/sssd/conf.d/50-transitus.conf` then `systemctl try-restart sssd.service`; `rm -f /etc/sudoers.d/transitus-ad`. Only files that carry the `managed by transitus` header | All |
| Restore (own confirmation) | `authselect select <profile> <features>` from the record the join made | RHEL |
| Manual | Prints `pam-auth-update --disable mkhomedir` or `pam-config -d --mkhomedir` for you to run | Debian, SUSE |

## 20-disk-cleanup

Offers a checklist of areas with their sizes. An area that does not apply on this host (no folder, no package manager support) is shown greyed out with the reason and cannot be ticked. Temp files, package caches, the journal and rotated logs are ticked; the rest you tick yourself. Only a fixed list of folders can be cleaned (`/tmp`, `/var/tmp`, the package cache folders, `/var/log`, the core dump folders and the cache folders under a home folder). `/`, `/usr`, `/etc`, `/var`, `/home`, `/boot` and symbolic links are refused. The dry run lists the 15 biggest matches of each file area, using the same `find` words as the deletion

| Area | Commands | Families |
| --- | --- | --- |
| Temp files | `find -P /tmp /var/tmp -xdev ... -delete`: files unused for `tmp_age_days` (three times that in `/var/tmp`), then empty folders. Sockets, `systemd-private-*` and `.X11-unix` stay | All |
| Package caches | `dnf clean all` (`dnf5`, `yum`) | RHEL |
| | `apt-get clean`, `apt-get autoclean` | Debian |
| | `zypper -n clean --all` | SUSE |
| Journal | `journalctl --disk-usage`, then `journalctl --vacuum-size=<journal_keep> --vacuum-time=<journal_time>` | All with systemd |
| Rotated logs | `find -P /var/log -xdev ... -delete` for `*.gz`, `*.[0-9]`, `*.old` and dated files that do not end in `.log` older than `log_age_days`; active logs and `/var/log/journal` stay | All |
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

## 21-docker-cleanup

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
| Container logs (`truncate_logs_over`) | `stat -c '%s %n' <logs>`, then `truncate -s 0 <log>` for each log you pick over `truncate_logs_over` under the Docker root, as root. Off while the parameter is empty |

- `<until>` is the `until` parameter in hours, written `<n>h` (`168h` for the default). With `until=0` the age filter is left out and everything eligible is removed whatever its age
- Docker before version 23 and Podman grey out the volume area: their `volume prune` would remove named volumes too
- Podman has no build cache area. Its stopped containers, images and networks are offered when `podman <noun> prune --help` names `--filter` and `label` (Podman 4.3, 4.9 and 5.8 do; the age filter `until` works on container and image prune although the help never lists it), otherwise that area is greyed out with the reason
- Log truncation is offered for rootful Docker only
- Containers go last, so a prune never removes more than the preview showed; things only a removed container used wait for the next run

## 30-health-report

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

## 31-updates

`mode=report` (the default) lists the pending updates, flags security ones and held-back packages, and says whether a reboot is needed. It refreshes the package metadata first unless `refresh` is off. `mode=apply` installs them after the plan is confirmed. `scope=security` limits the install to security updates. `dry_run_only` applies to `mode=apply` only and is dropped in report mode. The script never reboots the host and never restarts services; the package manager has 30 minutes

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

## 32-services

Without `action`, the script asks what to do once you picked the unit (a run that cannot ask must pass `action=`). `action=inspect` lists the services of the chosen `scope`, lets you pick one, and shows its state, its status text and the last `log_lines` of its journal. It changes nothing and uses no `sudo`. `restart` and `reload` show the units that depend on the one you picked, ask to confirm, run the change and then poll `systemctl is-active` up to three times, two seconds apart

- Restarting an `ssh` or `sshd` unit (service or socket, or an alias of one) is refused: use `action=reload`, which first runs `sshd -t` and stops when it fails
- Restarting a network or firewall unit (NetworkManager, `systemd-networkd`, `networking`, `wicked`, `firewalld`, `ufw`, `nftables`, `iptables` and similar) asks for a second confirmation, because the SSH connection you work over may drop
- `reload` is refused for a unit that cannot reload or is not active
- A list of more than 200 services (`scope=all` on many hosts) first asks for part of the service name and narrows the list with it, again if it is still too long; a name that matches nothing ends the run
- A host where systemd is not the init system, such as a container, is refused

The commands are the same on every family: `systemctl list-units --type=service`, `systemctl show <unit> --property=Names,ActiveState,SubState,CanReload,UnitFileState`, `systemctl status <unit> --no-pager`, `journalctl -u <unit> -n <log_lines> --no-pager`, `systemctl list-dependencies --reverse <unit>`, `systemctl is-active <unit>`, and for the change `systemctl restart <unit>` or `systemctl reload <unit>`. On a failure it also reads the status and the last 30 journal lines

## 12-users-list

Read-only. Lists the human accounts (root and every account with uid 1000 or more and a login shell), or the one named in `user` (empty lists all), with the lock state of the password, the groups and the fingerprints of the keys in `authorized_keys`. Key bodies are never printed. Keys are read only for accounts whose home folder is under `/home` or is `/root`; an account with another home (for example `/var/backups`) is listed without keys. Everything below a home folder is read as that user (`runuser -u <user> --`); when that does not work, or the user stops it or lets it time out, that account is listed with `could not read as user` and the others are not affected

| Phase | Commands |
| --- | --- |
| Accounts | `getent passwd`, `passwd -S <user>`, `id -nG <user>` |
| Keys | `true`, `test -d`, `test -f`, `ssh-keygen -lf <authorized_keys>`, each as the user |
| Key file | `sshd -T -C user=<user>,host=localhost,addr=127.0.0.1`; a file other than `.ssh/authorized_keys` (optionally with `.ssh/authorized_keys2`) is noted |

The commands are the same on every family

## 13-user-ssh-keys

Works on existing local users only. It never creates or deletes users, never sets or reads passwords and never touches private keys. Every command below the home folder runs as the target user (`runuser -u <user> --`); only `restorecon` runs as root

| Action | Commands |
| --- | --- |
| `add` | `install -d -m 700` and `install -m 600` for a new `.ssh` or `authorized_keys`, then an exact-line append (a second run skips), and `restorecon -- <.ssh> <authorized_keys>` as root on a host with SELinux |
| `remove` | `cp -p` of `authorized_keys` to a backup next to it (an existing backup name is refused), then a rewrite without the chosen line through a new temporary file that keeps mode and SELinux context |

The commands are the same on every family. Keys are managed only for accounts whose home folder is under `/home` or is `/root`; an account with another home (for example `/var/backups`) is refused. The public key must be one valid line that `ssh-keygen` accepts. A `.ssh` folder or `authorized_keys` file that is a symbolic link is refused. With `remove`, `public_key` names the key to delete, and empty offers the keys of the user by fingerprint to pick from. Removing every key of the login user is refused. Removing a key carries the danger flag, and removing a key of the login user needs the typed phrase. The script edits the standard `~/.ssh/authorized_keys`: it first reads the file sshd really uses (`sshd -T -C user=<user>,host=localhost,addr=127.0.0.1`) and refuses when that is not `.ssh/authorized_keys` (optionally with `.ssh/authorized_keys2`), naming the setting so you can edit that file by hand. When `sshd -T` is missing or fails, the script goes on with the standard file and says in the next steps that `sshd_config` was not read

## 14-user-account

Works on existing local users only. It never creates or deletes users and never sets or reads passwords

| Action | Commands |
| --- | --- |
| `lock`, `unlock` | `usermod -L <user>`, `usermod -U <user>` |
| `add_to_group` | `usermod -aG <group> <user>`; `group` is required and never chosen for you |

The commands are the same on every family. `root` and the login user of the tab are never locked, and locking changes the password only, so key logins continue. Locking an account and adding a user to a privileged group (`wheel`, `sudo`, `root`, `admin`, `docker`, `lxd`) carry the danger flag

## 34-cert-expiry

Read-only. Lists the certificates in `dirs` (by default `/etc/letsencrypt/live` and `/etc/pki/tls/certs`, searched two levels deep) and the TLS certificate each `host:port` of `endpoints` presents, sorted by expiry. A certificate expiring within `warn_days` is a warning and within `critical_days` is critical; `warn_days` below `critical_days` is refused. Private keys are excluded by name, and `/etc/ssl/private` is refused

| Phase | Commands |
| --- | --- |
| Find | `find <dir> -mindepth 2 -maxdepth 2 -name fullchain.pem` for the Let's Encrypt folder; `find <dir> -maxdepth 2 -type f ( -name *.pem -o -name *.crt -o -name *.cer ) ! -name *key*` for the others |
| Read | `openssl x509 -noout -enddate -subject -in <file>`, `openssl x509 -noout -checkend <seconds> -in <file>` |
| Endpoints | `timeout 10 openssl s_client -connect <host:port> -servername <host>` piped to `openssl x509 -noout -enddate -subject`, run from the host behind the tab |

The commands are the same on every family

## 35-firewall-status

Read-only. Finds which firewall is active, lists its rules and lists the listening ports. A port that listens on every address is flagged, and the port of your own SSH connection is marked. `with_process` adds the owning process of each port and needs root. One question asks whether to use `sudo` for a fuller view; declining runs without it and says what is missing. When the rules of ufw, nftables or iptables could not be read without root and no other firewall is active, the result says the active firewall is unknown instead of none

| Firewall | Commands |
| --- | --- |
| firewalld | `firewall-cmd --state`, `--get-active-zones`, `--list-all` |
| ufw | `ufw status`, `ufw status verbose` |
| nftables | `nft list ruleset` |
| iptables | `iptables -S`, `ip6tables -S` |
| Ports | `ss -tulnH` (`-tulpnH` with `with_process`) |
| Detection | `systemctl is-active firewalld`, `command -v` for each tool |

The commands are the same on every family

## Next steps

- [Built-in scripts](builtin-scripts.md): run a script, the safety steps, passwords and supported systems
- [Scripting](scripting.md): parameters, properties and the Scripts panel
