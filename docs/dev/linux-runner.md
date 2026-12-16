# Linux docker runner maintenance

Audience: developers

This page covers the maintenance of the Linux GitLab Runner (`general-runner-01`, host `atmos-utility`) that runs the docker-executor CI jobs. The runner is a shared instance runner: other projects use it too, so maintenance must only touch this project's resources. It creates per-slot volumes for build directories and caches, and they grow without bound unless pruned. Runners before 18.4 name them `runner-<token>-project-108-concurrent-<n>-...`; from 18.4 on (ours are 19.5.0) the name is a hash, `runner-<32 hex>-cache-<32 hex>` with a `-protected` suffix for protected refs, and the project id only lives in the volume label `com.gitlab.gitlab-runner.project.id` ([docs](https://docs.gitlab.com/runner/executors/docker/))

## Daily volume prune

`/usr/share/gitlab-runner/clear-docker-cache` is broken for volume pruning on Docker 23+ ([#29668](https://gitlab.com/gitlab-org/gitlab-runner/-/issues/29668), [#39101](https://gitlab.com/gitlab-org/gitlab-runner/-/issues/39101)) and would also remove other projects' volumes. Use `scripts/runner-maintenance/prune-project-volumes.sh` instead

It removes a volume only when all of these hold:

- it belongs to the project (108 by default, so project 1080 is never matched), either by a legacy name matching `^runner-[^-]+-project-<id>-concurrent-[0-9]+-` or by an 18.4+ name matching `^runner-[0-9a-f]{32}-cache-[0-9a-f]{32}(-protected)?# Linux docker runner maintenance

Audience: developers

This page covers the maintenance of the Linux GitLab Runner (`general-runner-01`, host `atmos-utility`) that runs the docker-executor CI jobs. The runner is a shared instance runner: other projects use it too, so maintenance must only touch this project's resources. It creates per-slot volumes for build directories and caches, and they grow without bound unless pruned. Runners before 18.4 name them `runner-<token>-project-108-concurrent-<n>-...`; from 18.4 on (ours are 19.5.0) the name is a hash, `runner-<32 hex>-cache-<32 hex>` with a `-protected` suffix for protected refs, and the project id only lives in the volume label `com.gitlab.gitlab-runner.project.id` ([docs](https://docs.gitlab.com/runner/executors/docker/))

## Daily volume prune

`/usr/share/gitlab-runner/clear-docker-cache` is broken for volume pruning on Docker 23+ ([#29668](https://gitlab.com/gitlab-org/gitlab-runner/-/issues/29668), [#39101](https://gitlab.com/gitlab-org/gitlab-runner/-/issues/39101)) and would also remove other projects' volumes. Use `scripts/runner-maintenance/prune-project-volumes.sh` instead

It removes a volume only when all of these hold:

 whose `com.gitlab.gitlab-runner.project.id` label equals the project id
- no container, running or stopped, references it
- the newest file or directory modification time inside it is older than `--max-age-days` (default 7)

Docker volumes carry no last-used timestamp and the runner deletes its job containers when a job ends, so the age comes from the newest mtime inside the volume, read by a throwaway read-only `busybox` container (override the image with `HELPER_IMAGE`)

### Dry run first

The script lists candidates with size and age and removes nothing unless `--apply` is given:

```sh
sudo /opt/transitus/scripts/runner-maintenance/prune-project-volumes.sh
```

Lines starting `WOULD REMOVE` are the volumes `--apply` would delete. 18.4+ volumes without a project label are listed as `unlabelled - skipped` with size and age and are never removed by default, because the host serves other projects. Pass `--include-unlabelled` to treat them as candidates (they still need to pass the in-use and age checks); check the dry run output first. Volumes labelled with another project are never touched

`bash scripts/runner-maintenance/prune-project-volumes.sh --self-test` checks the selection rules against a fake `docker` and touches no host

### Install the cron job

Copy the script to the host (any path root can execute), then add a daily root cron entry, for example in `/etc/cron.d/transitus-prune-volumes`:

```cron
17 3 * * * root /opt/transitus/scripts/runner-maintenance/prune-project-volumes.sh --apply >> /var/log/transitus-prune-volumes.log 2>&1
```

The script sets its own `PATH`, logs to stdout and exits non-zero if a volume could not be inspected or removed
