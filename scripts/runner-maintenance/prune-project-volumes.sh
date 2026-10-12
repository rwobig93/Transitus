#!/usr/bin/env bash
# Removes this project's stale GitLab Runner docker volumes (build dirs and caches) on the Linux
# docker runner host. Replaces /usr/share/gitlab-runner/clear-docker-cache, which is broken for
# volume pruning on Docker 23+ (gitlab-org/gitlab-runner issues 29668, 39101) and prunes the
# volumes of every project sharing the runner.
#
# Only volumes named runner-<token>-project-<id>-concurrent-<n>-* are considered (anchored match,
# so project 1080 is never selected for project 108). A volume is removed only when no container,
# running or stopped, references it AND nothing inside it was modified for --max-age-days.
#
# Age method: docker volumes have no last-used timestamp, and the runner deletes its job
# containers when a job ends, so no container FinishedAt survives. The age is the newest mtime of
# any file or directory inside the volume, read by a throwaway read-only busybox container.
#
# Usage: prune-project-volumes.sh [--project-id N] [--max-age-days N] [--apply]
#   default is a dry run that only prints candidates; --apply removes them
#   HELPER_IMAGE   image used to inspect volumes (default public.ecr.aws/docker/library/busybox:stable; pulled once if missing)
# Output goes to stdout (cron mails it or redirect it). Run as root or a docker group member.
set -eu

PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

project_id=108
max_age_days=7
apply=0
helper_image=${HELPER_IMAGE:-public.ecr.aws/docker/library/busybox:stable}

die() { echo "error: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case $1 in
    --project-id) [ $# -ge 2 ] || die "--project-id needs a value"; project_id=$2; shift 2 ;;
    --max-age-days) [ $# -ge 2 ] || die "--max-age-days needs a value"; max_age_days=$2; shift 2 ;;
    --apply) apply=1; shift ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

case $project_id in ''|*[!0-9]*) die "--project-id must be a number" ;; esac
case $max_age_days in ''|*[!0-9]*) die "--max-age-days must be a number" ;; esac

command -v docker >/dev/null 2>&1 || die "docker not found in PATH"

pattern="^runner-[^-]+-project-${project_id}-concurrent-[0-9]+-"
max_age_secs=$((max_age_days * 86400))
now=$(date +%s)

# Prints "<newest mtime epoch> <size in KiB>" for a volume, read-only and without network.
inspect_volume() {
  docker run --rm --network none -v "$1:/v:ro" "$helper_image" sh -c \
    'm=$(find /v -exec stat -c %Y {} + | sort -n | tail -n 1); s=$(du -sk /v | cut -f1); echo "$m $s"'
}

in_use() {
  [ -n "$(docker ps -a -q --filter "volume=$1")" ]
}

mode="dry run"
[ "$apply" -eq 1 ] && mode="apply"
echo "prune-project-volumes: project=$project_id max-age-days=$max_age_days mode=\"$mode\""

seen=0 selected=0 removed=0 failed=0
for name in $(docker volume ls -q | grep -E "$pattern" || true); do
  seen=$((seen + 1))
  if in_use "$name"; then
    echo "keep    $name (referenced by a container)"
    continue
  fi
  if ! info=$(inspect_volume "$name"); then
    echo "skip    $name (could not inspect)"
    failed=$((failed + 1))
    continue
  fi
  mtime=${info%% *}
  size_kib=${info##* }
  case $mtime in
    ''|*[!0-9]*) echo "skip    $name (no mtime)"; failed=$((failed + 1)); continue ;;
  esac
  age_secs=$((now - mtime))
  age_days=$((age_secs / 86400))
  if [ "$age_secs" -lt "$max_age_secs" ]; then
    echo "keep    $name (age ${age_days}d, ${size_kib} KiB)"
    continue
  fi
  selected=$((selected + 1))
  if [ "$apply" -ne 1 ]; then
    echo "WOULD REMOVE $name (age ${age_days}d, ${size_kib} KiB)"
    continue
  fi
  # Re-check right before removal; docker volume rm (no -f) also refuses a volume in use.
  if in_use "$name"; then
    echo "keep    $name (became referenced)"
    continue
  fi
  if docker volume rm "$name" >/dev/null; then
    echo "REMOVED $name (age ${age_days}d, ${size_kib} KiB)"
    removed=$((removed + 1))
  else
    echo "FAILED  $name"
    failed=$((failed + 1))
  fi
done

echo "summary: matched=$seen selected=$selected removed=$removed failed=$failed"
[ "$failed" -eq 0 ]
