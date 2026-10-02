#!/usr/bin/env bash
# Performance review harness runner (11-2): runs the ignored perf tests in release mode on
# this host and writes raw output plus the extracted `PERF` lines to the output folder.
# Thresholds live in temp/performance-review/report.md; nothing here asserts on a number.
#
# Usage:   scripts/perf-review/run.sh [suite...]      suites: term script app  (default: all three)
#          scripts/perf-review/run-vnc.sh             VNC per encoding (Docker servers)
#          scripts/perf-review/run-rdp.sh             RDP update rate (Docker xrdp)
#          scripts/perf-review/run-linux.sh [suite]   the same suites inside the Linux CI image
# Environment:
#   PERF_OUT_DIR   output folder, default target/perf-review
#
# Suites:
#   term    crates/transitus-term/tests/perf_review.rs      VT parser, highlight overhead, scrollback memory
#   script  crates/transitus-script/tests/perf_review.rs    Lua / JavaScript startup and memory, Python runner
#                                                            (needs TRANSITUS_PYTHON for the runner)
#   app     crates/transitus-app (session::tests::perf_review + the existing full_screen_build)
#                                                            input latency, 50 SSH sessions, 1000-tab leak run
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    export MSYS_NO_PATHCONV=1
fi
cd "$repo_root"

out="${PERF_OUT_DIR:-target/perf-review}"
os="$(uname -s | tr 'A-Z' 'a-z' | cut -c1-5)"
[ "$os" != mingw ] || os=windows
mkdir -p "$out"
suites=("$@")
[ "${#suites[@]}" -gt 0 ] || suites=(term script app)

# run_suite <name> <cargo test args before --> <test filter args after -->
run_suite() {
    local name="$1"
    shift
    local raw="$out/$name-$os.raw.txt"
    echo "== $name -> $raw"
    cargo test --release --locked "$@" -- --ignored --nocapture --test-threads=1 >"$raw" 2>&1 \
        || { echo "FAIL $name: see $raw"; return 1; }
    { grep -o -e 'PERF .*' -e '200x60 full frame build.*' "$raw" || true; } | tee "$out/$name-$os.perf.txt"
}

status=0
for suite in "${suites[@]}"; do
    case "$suite" in
        term) run_suite term -p transitus-term --test perf_review || status=1 ;;
        script) run_suite script -p transitus-script --test perf_review || status=1 ;;
        app)
            # One process per test: memory readings of the leak run must not inherit the
            # heap of the 50-session stress test.
            for test in perf_telnet_input_to_grid_latency perf_ssh_input_to_grid_latency \
                perf_session_memory_with_full_scrollback perf_fifty_concurrent_ssh_sessions \
                perf_open_close_thousand_tabs; do
                run_suite "app-${test#perf_}" -p transitus-app --bin transitus "$test" || status=1
            done
            # Existing 4-2 measurement of a full 200x60 frame build (T6b); not modified.
            run_suite app-frame -p transitus-app --bin transitus full_screen_build || status=1
            ;;
        idle)
            # 12-25: idle CPU of 50 sessions split by transport and harness loop; also the 50-session run (T5c)
            run_suite app-idle_cpu_breakdown -p transitus-app --bin transitus perf_idle_cpu_breakdown || status=1
            run_suite app-fifty_concurrent_ssh_sessions -p transitus-app --bin transitus perf_fifty_concurrent_ssh_sessions || status=1
            ;;
        *) echo "unknown suite $suite (term, script, app, idle)" >&2; status=2 ;;
    esac
done
exit "$status"
