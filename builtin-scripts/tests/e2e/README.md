# Built-in scripts: Docker e2e lanes

Audience: developers

The real task code of the built-in scripts (`builtin-scripts/linux/`) runs against real Linux containers. A `docker exec` implementation of `Remote` (`exec_remote.py`) replaces the SDK terminal, so command syntax, quoting and tool behaviour are checked on RHEL, Debian, Ubuntu and SUSE userlands. The SDK plumbing (terminal tabs, dialogs, secrets) is not covered here

This is a local lane. It is not part of `cargo xtask ci` or any CI job; the unit tests of the lane code (`test_exec_remote.py`, `test_pins.py`) run with `scripts/builtin-scripts-tests.sh`

## Run

```bash
scripts/builtin-scripts-e2e.sh --list
scripts/builtin-scripts-e2e.sh                                   # readonly, cleanup, users, certs on all five images
scripts/builtin-scripts-e2e.sh --lane cleanup --distro debian12
scripts/builtin-scripts-e2e.sh --lane lvm --distro rocky9        # privileged
scripts/builtin-scripts-e2e.sh --lane docker --distro ubuntu2404 # privileged
```

Without Python 3.11 on the host (Windows) the driver runs inside the CI Python image from `ci/script-examples.yml` and talks to the host's Docker through `/var/run/docker.sock`. Every container is labelled `transitus-e2e=<run id>` and removed when the run ends, also after Ctrl-C, unless `--keep` is given

## Images

`IMAGES` in `scripts/builtin-scripts-e2e.sh` lists one image per distribution. Each reference must end in `@sha256:<digest>` of the multi-platform index; `--check-pins` and `test_pins.py` enforce it. Resolve a new digest with `docker buildx imagetools inspect <name>:<tag>` and read the build date with `docker image inspect`. Docker Hub's `library/rockylinux` is no longer updated (it stops at 9.3), so Rocky comes from `quay.io/rockylinux/rockylinux`. Leap 15.6 is the closest public userland to SLES 15; it is past its end of life, so its repositories may disappear

| Name | Image |
| --- | --- |
| `rocky9` | Rocky Linux 9 (RHEL family, dnf 4) |
| `fedora` | Fedora, current stable (dnf5) |
| `debian12` | Debian 12 |
| `ubuntu2404` | Ubuntu 24.04 |
| `leap` | openSUSE Leap 15.6 (zypper) |

## Lanes

| Lane | Scripts | Checks |
| --- | --- | --- |
| `readonly` | `30-health-report`, `31-updates` (report), `35-firewall-status` | exit 0, no mutating command, the sections that need no systemd, the severity headline (`N critical, N warnings` or `all clear, nothing to report`) |
| `cleanup` | `20-disk-cleanup` | a declined plan (exit 3, outcome `declined, nothing was changed`) deletes nothing; old files in `/tmp`, `/var/tmp` and `/var/log` deleted, fresh files and roots outside the allowlist kept, package cache cleaned, second run does nothing |
| `users` | `12-users-list`, `13-user-ssh-keys`, `14-user-account` | key added (modes 700/600, second run skipped), removed after it was picked from a select dialog, `lock`/`unlock` change `passwd -S`; a missing `action` and locking `root` are refused (exit 2) with their texts; a key is added to and removed from a `nologin` user, and a link planted at the old temporary file name leaves its target unchanged |
| `certs` | `34-cert-expiry` | a 3-day certificate is critical (the report leads with `1 critical`), a 400-day one is ok; narrow limits give `all clear, nothing to report`; `warn_days` below `critical_days` is refused |
| `updates` (changes packages) | `31-updates` (`apply`) | the dry run and a declined plan (exit 3) change nothing, the confirmed plan installs the pending updates of the image once, the second run has nothing to do. Not a default lane: it needs the package mirrors and takes minutes |
| `services` (privileged, systemd) | `32-services` | the unit is picked and the action asked in dialogs, or `action` is given: inspect, declined restart (exit 3), dry run, restart (new main process), reload (`ExecReload` ran, same process); restarting the SSH unit is refused and never offered |
| `lvm` (privileged) | `01-lvm-expand`, `02-lvm-add-disk` | a loop disk is grown with `truncate` and `losetup -c`; the partition, PV, LV and filesystem (ext4 and xfs) follow and the data survives; the add-disk script refuses a loop device |
| `docker` (privileged) | `21-docker-cleanup` | a nested Docker daemon: stopped containers, dangling images, unused networks and anonymous volumes are pruned; the running and the `transitus.keep` containers and named volumes stay |

A lane whose script file does not exist yet is printed as `PENDING`, not as a failure

The `lvm`, `docker` and `services` lanes need `docker run --privileged` (loop devices, device-mapper, a nested daemon, systemd as PID 1); CI does not grant that. Run them and the `updates` lane once per release. The `services` lane starts each container with a shell that installs `systemd` and then `exec`s `/sbin/init`, so it needs a host where systemd can run in a privileged container (cgroup v2, as on Docker Desktop with WSL2); it runs on `debian12`, `ubuntu2404` and `rocky9`, and the container is ready once `systemctl is-system-running` answers `running` or `degraded`. They work on Docker Desktop for Windows (WSL2 kernel) for `rocky9`, `fedora`, `debian12` and `ubuntu2404`; the `docker` lane runs on `debian12` (Docker 20.10) and `ubuntu2404` (Docker 29). The `lvm` lane is skipped on `leap` there (the driver prints `SKIPPED` with the reason): the `growpart` of Leap 15.6 cannot read a four-part host kernel version such as `6.18.33.2-microsoft-standard-WSL2` (`syntax error: invalid arithmetic operator`), so run that combination on a native Linux Docker host. The container has no udev, so the lane makes the partition node by hand and switches `udev_sync`, `udev_rules` and SUSE's `external_device_info_source = "udev"` off in `lvm.conf`. Loop devices and device-mapper volumes belong to the host kernel and outlive a container, so the lane writes `/run/transitus-e2e-cleanup.sh` and the driver and the shell wrapper run it before the container is removed. After a hard kill of Docker, check `losetup -a` and `dmsetup ls` in a privileged container

## Not covered

- `10-ad-join` and `11-ad-leave`: no Samba AD lane; they stay on unit fixtures and a manual check (see below)
- `02-lvm-add-disk` adding a disk: the script only offers `sd*`, `vd*`, `xvd*` and `nvme*` disks, and a container has no such disk. A real add needs a VM with a spare virtual disk, or a Linux host where `modprobe scsi_debug dev_size_mb=2048` provides `/dev/sdX`
- `health-report` section `services`: it asks systemd; the `services` lane runs `32-services` only
- `31-updates` with `scope=security`: the pinned images are not guaranteed to have a pending security update

## Manual check of 10-ad-join and 11-ad-leave

Run it against a throwaway test realm, never a production domain, before a release that changes either script.

1. Realm: a Samba AD DC (for example `samba-tool domain provision --realm=LAB.EXAMPLE.TEST --domain=LAB --use-rfc2307`) or a Windows Server test domain, reachable by DNS from the host. Create the user `joiner` (allowed to join computers) and, for the group policy check, the group `linux-admins` with the user `carol` in it
2. Host: a Rocky 9 or Debian 12 VM (not a container: realmd, SSSD and PAM need a real init) whose DNS server is the DC; open it in a Transitus SSH tab
3. Dry run: run `builtin:10-ad-join` with `domain=lab.example.test`, `join_user=joiner`, `dry_run_only=true`. Expected: the read-only checks (DNS, `realm discover`, time) pass, the plan lists the packages and the `realm join` command, outcome `dry run only, nothing was changed`, nothing installed
4. Join: the same without `dry_run_only`, `login_policy=groups_users`, `permit=group:linux-admins`. Expected: one plan confirmation, then the password prompt; outcome `applied`; `realm list` shows the domain; `id carol@lab.example.test` resolves; a login as `carol` works and as another domain user is denied; a second run reports `nothing to do`
5. Declining the plan exits 3 (`Declined - nothing was changed` in the app)
6. Leave: run `builtin:11-ad-leave` with `domain` empty. Expected: the one joined realm is used (a picker with several, a refusal with none); with `remove_account=true` and `join_user=joiner` the computer account disappears from the directory; `realm list` is empty and the second run is refused or does nothing

## Files

- `exec_remote.py`: `Docker` client, `ExecRemote` (`docker exec <container> sh -c <line>`; root, so no sudo), `ExecUi` (scripted dialogs), `ExecBinding`
- `containers.py`: the image table reader, package names per family, `Container`
- `lane_base.py`: `LaneContext` (run a script, record expectations, defer cleanup) and the `Lane` base
- `lanes.py`: the lanes and the `LANES` registry; `run_lane.py`: the driver

## Captured fixtures

The fixtures under `builtin-scripts/tests/fixtures/` are `source: authored` unless a header says `source: captured`. A captured file also carries `image: <reference>@sha256:<digest>`, the image the output was recorded on, and `tests/harness/test_fixtures_and_loader.py` fails when a captured fixture names none. They were recorded with the same pinned images as the lanes, by running the exact command lines of the scripts inside the container:

- `<distro>/health-report/`: `free -b`, `df -hT`, `df -i`, `ss -s`, `ss -tulnH[p]` (with `sshd` listening) and `chronyc tracking` on all five images; `test -f /var/run/reboot-required` on Debian 12; `zypper -n needs-rebooting` and `zypper -n ps -s` on Leap 15.6 (with `lsof` installed). A fixture that models a scenario no fresh container can show stays authored: a host without `chronyc` (Debian, Ubuntu), a reboot being required (Ubuntu), and `needs-restarting -r` ending 0 (a container always looks updated since boot)
- `docker-cleanup/captured/<engine>/`: the previews and prunes of Docker 29.1.3 (`docker29`, with `docker29-buildkit` for the BuildKit `builder du` and `builder prune`), Docker 20.10.24 (`docker20`) and the help texts, `system df` and prunes of Podman 4.3.1, 4.9.3 and 5.8.9 (`podman43`, `podman49`, `podman58`), each against a nested daemon in a privileged container. `RecordedOutputTests` in `tests/test_docker_cleanup.py` runs the script's parsers and the whole task over them

The reboot-needed outputs of `needs-restarting -r` (dnf 4 and dnf5) and `zypper needs-rebooting` (exit 102) that the tests use are recorded in `tests/test_health_report.py`
