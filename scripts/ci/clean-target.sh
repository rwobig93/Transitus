#!/usr/bin/env bash
# Removes the Cargo build output from a Linux CI job's checkout once the job is done, so the
# docker runner's persistent per-slot /builds volume does not keep a full target/ (tens of GB)
# between jobs (ci/quality.yml `.linux_job`, after_script).
#
# Usage: scripts/ci/clean-target.sh
# Env:
#   CI_KEEP_TARGET_PATHS  whitespace-separated paths (globs allowed, relative to the project
#                         directory) that stay: everything GitLab uploads AFTER after_script
#                         runs, i.e. every `artifacts:` and `cache:` path below target/ or
#                         fuzz/target/. Unset or empty removes the whole tree.
#   CI_PROJECT_DIR        project directory (default: the current directory)
# Cleaned trees: target/ and fuzz/target/. Anything else in the checkout is left alone; the next
# job's git clean (-ffdx) removes it.
# Exit: always 0 - a cleanup problem must never fail a job, and output is limited to one line.
set +x
set -u

cd "${CI_PROJECT_DIR:-.}" 2>/dev/null || exit 0
shopt -s nullglob dotglob

keep=()
# Unquoted on purpose: split on whitespace and expand globs.
for pattern in ${CI_KEEP_TARGET_PATHS:-}; do
  for path in $pattern; do
    keep+=("${path#./}")
  done
done

# Prints 0 when $1 is kept or lies inside a kept path, 1 when it only contains kept paths
# (descend into it), 2 when it can go.
classify() {
  local entry="$1" k
  for k in "${keep[@]+"${keep[@]}"}"; do
    case "$entry" in "$k" | "$k"/*) return 0 ;; esac
  done
  for k in "${keep[@]+"${keep[@]}"}"; do
    case "$k" in "$entry"/*) return 1 ;; esac
  done
  return 2
}

prune() {
  local dir="$1" entry rc
  for entry in "$dir"/*; do
    classify "$entry"
    rc=$?
    if [ "$rc" -eq 1 ] && [ -d "$entry" ] && [ ! -L "$entry" ]; then
      prune "$entry"
    elif [ "$rc" -eq 2 ]; then
      rm -rf -- "$entry" 2>/dev/null || true
    fi
  done
}

for root in target fuzz/target; do
  [ -d "$root" ] || continue
  classify "$root"
  case $? in
    0) ;;
    1) prune "$root" ;;
    *) rm -rf -- "$root" 2>/dev/null || true ;;
  esac
done
echo "clean-target: done (kept: ${CI_KEEP_TARGET_PATHS:-nothing})"
exit 0
