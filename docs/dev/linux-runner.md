# Linux docker runner maintenance

Audience: maintainers

This page covers the maintenance of the Linux GitLab Runner (`general-runner-01`, host `atmos-utility`) that runs the docker-executor merge request jobs, and the setup of the separate [release runner](#release-runner). The runner is a shared instance runner: other projects use it too, so maintenance must only touch this project's resources. It creates per-slot volumes named `runner-<token>-project-108-concurrent-<n>-...` for build directories and caches, and they grow without bound unless pruned

## Weekly volume prune

`/usr/share/gitlab-runner/clear-docker-cache` is broken for volume pruning on Docker 23+ ([#29668](https://gitlab.com/gitlab-org/gitlab-runner/-/issues/29668), [#39101](https://gitlab.com/gitlab-org/gitlab-runner/-/issues/39101)) and would also remove other projects' volumes. Use `scripts/runner-maintenance/prune-project-volumes.sh` instead

It removes a volume only when all of these hold:

- the name matches `^runner-[^-]+-project-<id>-concurrent-[0-9]+-` (project 108 by default, so project 1080 is never matched)
- no container, running or stopped, references it
- the newest file or directory modification time inside it is older than `--max-age-days` (default 7)

Docker volumes carry no last-used timestamp and the runner deletes its job containers when a job ends, so the age comes from the newest mtime inside the volume, read by a throwaway read-only `busybox` container (override the image with `HELPER_IMAGE`)

### Dry run first

The script lists candidates with size and age and removes nothing unless `--apply` is given:

```sh
sudo /opt/transitus/scripts/runner-maintenance/prune-project-volumes.sh
```

Lines starting `WOULD REMOVE` are the volumes `--apply` would delete

### Install the cron job

Copy the script to the host (any path root can execute), then add a weekly root cron entry, for example in `/etc/cron.d/transitus-prune-volumes`:

```cron
17 3 * * 0 root /opt/transitus/scripts/runner-maintenance/prune-project-volumes.sh --apply >> /var/log/transitus-prune-volumes.log 2>&1
```

The script sets its own `PATH`, logs to stdout and exits non-zero if a volume could not be inspected or removed

## Release runner

The Linux jobs of protected refs, `package:linux:release` and every job of [`ci/release.yml`](../../ci/release.yml) (`plan-release`, `tag-release`, `release-notes`, `merge-sha256sums`, `sign-manifest`, `publish-release`), run on a runner tagged `linux-release` instead of `general`. `general` runs every merge request job and is shared with other projects, and its cache and build volumes outlive a job, so a merge request could leave an implant there for the next release build. [Release runner isolation](ci-security.md#release-runner-isolation) explains the threat and what `xtask lint` checks

Set it up as a project runner on a host that does not run `general-runner-01`:

1. Use a Docker executor on a dedicated host or VM, ideally one restored from a clean snapshot before each release. It must be able to pull `$CI_LINUX_IMAGE` from this project's container registry
2. In GitLab, **Settings > CI/CD > Runners > New project runner**: tag `linux-release` and no other tag, **Run untagged jobs** off, **Protected** on (`access_level` `ref_protected`, so it takes jobs of protected branches and tags only), and locked to this project. Copy the runner authentication token
3. Register it with that token and `--executor docker`. Tags, protection and untagged jobs come from step 2, not from the command line
4. Confirm the settings with `glab api runners/<id>`: `access_level` is `ref_protected`, `run_untagged` is `false`, `locked` is `true` and `tag_list` is `["linux-release"]`
