#!/usr/bin/env bash
# Removes this project's stale GitLab Runner docker volumes (build dirs and caches) on the Linux
# docker runner host. Replaces /usr/share/gitlab-runner/clear-docker-cache, which is broken for
# volume pruning on Docker 23+ (gitlab-org/gitlab-runner issues 29668, 39101) and prunes the
# volumes of every project sharing the runner.
#
# Two volume naming schemes are recognised (anchored matches, so project 1080 is never selected
# for project 108):
#   legacy  runner-<token>-project-<id>-concurrent-<n>-*   the project id is in the name
#   18.4+   runner-<32 hex>-cache-<32 hex>[-protected]     the name is a hash; the project id is
#           only in the volume label com.gitlab.gitlab-runner.project.id
# A 18.4+ volume is selected when its label equals the project id. One without that label is listed
# as "unlabelled - skipped" and left alone (the host may serve other projects) unless
# --include-unlabelled is given. A volume labelled with another project is never touched.
#
# For every candidate: it is removed only when no container, running or stopped, references it AND
# nothing inside it was modified for --max-age-days.
#
# Age method: docker volumes have no last-used timestamp, and the runner deletes its job
# containers when a job ends, so no container FinishedAt survives. The age is the newest mtime of
# any file or directory inside the volume, read by a throwaway read-only busybox container.
#
# Usage: prune-project-volumes.sh [--project-id N] [--max-age-days N] [--include-unlabelled] [--apply]
#   default is a dry run that only prints candidates; --apply removes them
#   --include-unlabelled   also treat 18.4+ volumes without a project label as candidates
#   --self-test            run the built-in checks against a fake docker (touches no real host)
#   HELPER_IMAGE   image used to inspect volumes (default public.ecr.aws/docker/library/busybox:stable; pulled once if missing)
# Output goes to stdout (cron mails it or redirect it). Run as root or a docker group member.
set -eu

# The self-test puts a fake docker first on PATH, so it must survive.
if [ "${PRUNE_SELFTEST:-0}" != 1 ]; then
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  export PATH
fi

project_id=108
max_age_days=7
apply=0
include_unlabelled=0
self_test=0
helper_image=${HELPER_IMAGE:-public.ecr.aws/docker/library/busybox:stable}
label_key=com.gitlab.gitlab-runner.project.id

die() { echo "error: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case $1 in
    --project-id) [ $# -ge 2 ] || die "--project-id needs a value"; project_id=$2; shift 2 ;;
    --max-age-days) [ $# -ge 2 ] || die "--max-age-days needs a value"; max_age_days=$2; shift 2 ;;
    --include-unlabelled) include_unlabelled=1; shift ;;
    --apply) apply=1; shift ;;
    --self-test) self_test=1; shift ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

# Runs the script against a fake docker and checks the selection logic.
run_self_test() {
  here=$(cd "$(dirname "$0")" && pwd)
  script="$here/$(basename "$0")"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  mkdir "$tmp/bin"
  h32a=0cd2963584b7ed5bd650584807225eaa
  h32b=3c3f060a0374fc8bc39395164f415a70
  h32c=c33bcaa1fd2c77edfc3893b41966cea8
  # name|project label|age days|in use (0/1)
  cat > "$tmp/volumes" <<EOF
runner-tok-project-108-concurrent-0-cache-aaa|-|30|0
runner-tok-project-1080-concurrent-0-cache-bbb|-|30|0
runner-$h32a-cache-$h32b|108|30|0
runner-$h32a-cache-$h32c-protected|108|30|0
runner-$h32c-cache-$h32b|999|30|0
runner-$h32b-cache-$h32c|-|30|0
runner-tok-project-108-concurrent-1-cache-busy|-|30|1
runner-tok-project-108-concurrent-2-cache-young|-|1|0
other-volume-not-runner|108|30|0
EOF
  cat > "$tmp/bin/docker" <<'EOF'
#!/bin/sh
db=$FAKE_DOCKER_DB
case "$1 $2" in
  "volume ls") cut -d'|' -f1 "$db" ;;
  "volume inspect")
    # volume inspect --format <tmpl> <name>
    for last; do :; done
    l=$(grep -F "$last|" "$db" | head -n 1 | cut -d'|' -f2)
    [ "$l" = "-" ] && l=
    echo "$l" ;;
  "volume rm") echo "$3" >> "$FAKE_DOCKER_RM" ;;
  "ps -a")
    # ps -a -q --filter volume=<name>
    name=${5#volume=}
    grep -F "$name|" "$db" | head -n 1 | cut -d'|' -f4 | grep -qx 1 && echo abc123
    exit 0 ;;
  "run --rm")
    for a; do case $a in *:/v:ro) name=${a%:/v:ro} ;; esac; done
    days=$(grep -F "$name|" "$db" | head -n 1 | cut -d'|' -f3)
    echo "$(( $(date +%s) - days * 86400 )) 1234" ;;
  *) echo "fake docker: unexpected: $*" >&2; exit 1 ;;
esac
EOF
  chmod +x "$tmp/bin/docker"
  failures=0
  check() { # description, output, pattern, expect (1 present / 0 absent)
    if printf '%s\n' "$2" | grep -Eq -- "$3"; then found=1; else found=0; fi
    if [ "$found" -eq "$4" ]; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
  }
  run() { PRUNE_SELFTEST=1 PATH="$tmp/bin:$PATH" FAKE_DOCKER_DB="$tmp/volumes" FAKE_DOCKER_RM="$tmp/rm.log" \
    sh -c 'bash "$0" "$@"' "$script" "$@"; }

  : > "$tmp/rm.log"
  out=$(run --project-id 108 --max-age-days 7)
  check "legacy 108 selected" "$out" "WOULD REMOVE runner-tok-project-108-concurrent-0-cache-aaa" 1
  check "legacy 1080 not selected for 108" "$out" "project-1080" 0
  check "new-format labelled 108 selected" "$out" "WOULD REMOVE runner-$h32a-cache-$h32b " 1
  check "new-format protected labelled 108 selected" "$out" "WOULD REMOVE runner-$h32a-cache-$h32c-protected" 1
  check "new-format labelled other project skipped" "$out" "runner-$h32c-cache-$h32b" 0
  check "unlabelled skipped by default" "$out" "unlabelled - skipped +runner-$h32b-cache-$h32c" 1
  check "unlabelled not a candidate by default" "$out" "WOULD REMOVE runner-$h32b-cache-$h32c" 0
  check "in-use volume kept" "$out" "keep +runner-tok-project-108-concurrent-1-cache-busy" 1
  check "too-young volume kept" "$out" "keep +runner-tok-project-108-concurrent-2-cache-young" 1
  check "non-runner volume ignored" "$out" "other-volume-not-runner" 0
  check "dry run removed nothing" "$(cat "$tmp/rm.log")" "." 0

  out=$(run --project-id 108 --max-age-days 7 --include-unlabelled)
  check "unlabelled selected with flag" "$out" "WOULD REMOVE runner-$h32b-cache-$h32c" 1
  check "other project still skipped with flag" "$out" "runner-$h32c-cache-$h32b" 0

  out=$(run --project-id 1080 --max-age-days 7)
  check "legacy 1080 selected for 1080" "$out" "WOULD REMOVE runner-tok-project-1080-" 1
  check "legacy 108 not selected for 1080" "$out" "project-108-concurrent" 0

  out=$(run --project-id 108 --max-age-days 7 --apply)
  rm_log=$(cat "$tmp/rm.log")
  check "apply removed legacy" "$rm_log" "^runner-tok-project-108-concurrent-0-cache-aaa$" 1
  check "apply removed labelled new-format" "$rm_log" "^runner-$h32a-cache-$h32b$" 1
  check "apply did not remove unlabelled" "$rm_log" "$h32b-cache-$h32c$" 0
  check "apply did not remove in-use or young" "$rm_log" "busy|young" 0
  check "apply did not remove other project" "$rm_log" "^runner-$h32c-cache" 0

  if [ "$failures" -gt 0 ]; then
    echo "self-test: $failures check(s) failed" >&2
    return 1
  fi
  echo "self-test: all checks passed"
}

if [ "$self_test" -eq 1 ]; then
  run_self_test
  exit $?
fi

case $project_id in ''|*[!0-9]*) die "--project-id must be a number" ;; esac
case $max_age_days in ''|*[!0-9]*) die "--max-age-days must be a number" ;; esac

command -v docker >/dev/null 2>&1 || die "docker not found in PATH"

legacy_pattern="^runner-[^-]+-project-${project_id}-concurrent-[0-9]+-"
hashed_pattern='^runner-[0-9a-f]{32}-cache-[0-9a-f]{32}(-protected)?$'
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

# Prints the project id label of a volume (empty when the label is absent).
project_label() {
  docker volume inspect --format "{{ index .Labels \"$label_key\" }}" "$1"
}

mode="dry run"
[ "$apply" -eq 1 ] && mode="apply"
echo "prune-project-volumes: project=$project_id max-age-days=$max_age_days include-unlabelled=$include_unlabelled mode=\"$mode\""

seen=0 selected=0 removed=0 failed=0 unlabelled=0 other=0
for name in $(docker volume ls -q | grep -E "${legacy_pattern}|${hashed_pattern}" || true); do
  skip_unlabelled=0
  if ! printf '%s\n' "$name" | grep -Eq "$legacy_pattern"; then
    if ! label=$(project_label "$name"); then
      echo "skip    $name (could not read label)"
      failed=$((failed + 1))
      continue
    fi
    case $label in
      "$project_id") ;;
      ''|'<no value>')
        unlabelled=$((unlabelled + 1))
        [ "$include_unlabelled" -eq 1 ] || skip_unlabelled=1 ;;
      *) other=$((other + 1)); continue ;;
    esac
  fi
  seen=$((seen + 1))
  if [ "$skip_unlabelled" -eq 0 ] && in_use "$name"; then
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
  if [ "$skip_unlabelled" -eq 1 ]; then
    echo "unlabelled - skipped $name (age ${age_days}d, ${size_kib} KiB; use --include-unlabelled to prune)"
    continue
  fi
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

echo "summary: matched=$seen selected=$selected removed=$removed failed=$failed unlabelled=$unlabelled other-project=$other"
[ "$failed" -eq 0 ]
