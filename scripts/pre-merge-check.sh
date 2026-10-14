#!/usr/bin/env bash
# Runs the checks a merge request pipeline runs, before the merge request is pushed:
#   1. `bash scripts/xtask.sh ci` on the host (fmt-check, lint, test, deny), like the Windows jobs
#   2. `scripts/linux-check.sh --workspace` in the CI Rust image with the tests run by
#      cargo-nextest (TRANSITUS_LINUX_NEXTEST=1), like the test:linux job, so failures that only
#      appear with parallel test processes on Linux (shared ephemeral ports, root user) show up
#      here and not in the pipeline.
# The first failing step stops the run with a non-zero exit status.
#
# Usage: scripts/pre-merge-check.sh
#   TRANSITUS_LINUX_REPEAT         how often the Linux nextest run repeats (default 1); raise it
#                                  (e.g. 5) to shake out flaky tests
#   TRANSITUS_LINUX_SKIP_CLIPPY    skip the Linux clippy step (the host lint already ran)
#   TRANSITUS_LINUX_TARGET_VOLUME  named volume holding the Linux target/ (set one per worktree)
#   Every other TRANSITUS_LINUX_* variable of scripts/linux-check.sh applies as well.
#
# Needs Docker for the Linux step; the Linux build is slow the first time (cold target volume).
set -euo pipefail

cd "$(dirname "$0")/.."

step() {
    echo
    echo "==== pre-merge-check: $1"
}

fail() {
    echo "==== pre-merge-check: FAILED at: $1" >&2
    exit 1
}

step "bash scripts/xtask.sh ci (host)"
bash scripts/xtask.sh ci || fail "xtask ci"

step "scripts/linux-check.sh --workspace (Linux, cargo nextest, ${TRANSITUS_LINUX_REPEAT:-1} run(s))"
TRANSITUS_LINUX_NEXTEST=1 bash scripts/linux-check.sh --workspace || fail "Linux nextest run"

echo
echo "==== pre-merge-check: all steps passed"
