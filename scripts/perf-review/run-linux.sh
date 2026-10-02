#!/usr/bin/env bash
# The headless (non-GUI) perf suites on Linux, inside the Rust image the CI uses (11-2), plus
# the Python interpreter numbers (T10c/T10d). Run from a Windows host with Docker Desktop
# (Git Bash) or from Linux. No display, X11 or Wayland session is involved: rendering and
# windowing profiles are NOT measured by this script.
#
# Usage:   scripts/perf-review/run-linux.sh [suite...]    suites: term script app idle python  (default: all but idle)
# Environment:
#   PERF_OUT_DIR                   output folder on the host, default target/perf-review
#   TRANSITUS_LINUX_IMAGE          image, default rust:1.98.1-bookworm
#   TRANSITUS_LINUX_TARGET_VOLUME  named volume with target/ (default transitus-linux-target;
#                                  a second volume "<name>-cargo" caches downloaded crates)
#   CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS  passed through when set. The widget tests of
#                                  transitus-app (12-41, 12-45) use iced's `()` null renderer,
#                                  which iced only compiles with debug assertions, so the app
#                                  suites need `=true` in release until those tests are gated.
#
# The source tree is mounted read-only; build output lives in the named volume.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    export MSYS_NO_PATHCONV=1
fi
cd "$repo_root"

image="${TRANSITUS_LINUX_IMAGE:-rust:1.98.1-bookworm}"
volume="${TRANSITUS_LINUX_TARGET_VOLUME:-transitus-linux-target}"
out="${PERF_OUT_DIR:-target/perf-review}"
mkdir -p "$out"
source_dir="$(pwd -W 2>/dev/null || pwd)"
out_dir="$(cd "$out" && (pwd -W 2>/dev/null || pwd))"
suites=("$@")
[ "${#suites[@]}" -gt 0 ] || suites=(term script app python)
suite_list="${suites[*]}"

docker run --rm \
    -v "${source_dir}:/src:ro" \
    -v "${out_dir}:/out" \
    -v "${volume}:/target" \
    -v "${volume}-cargo:/usr/local/cargo/registry" \
    -e CARGO_TARGET_DIR=/target \
    -e SUITES="$suite_list" \
    ${CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS:+-e CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS} \
    -w /src \
    "$image" \
    bash -c '
        set -euo pipefail
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends libpcsclite-dev libxkbcommon-dev libudev-dev pkg-config python3 time >/dev/null
        run() {
            name="$1"; shift
            echo "== $name -> /out/$name-linux.raw.txt"
            cargo test --release --locked "$@" -- --ignored --nocapture --test-threads=1 >"/out/$name-linux.raw.txt" 2>&1 \
                || { echo "FAIL $name"; return 1; }
            { grep -o -e "PERF .*" -e "200x60 full frame build.*" "/out/$name-linux.raw.txt" || true; } | tee "/out/$name-linux.perf.txt"
        }
        for suite in $SUITES; do
            case "$suite" in
                term) run term -p transitus-term --test perf_review ;;
                script)
                    TRANSITUS_PYTHON="$(command -v python3)" run script -p transitus-script --test perf_review ;;
                app)
                    # One process per test (see run.sh).
                    for test in perf_telnet_input_to_grid_latency perf_ssh_input_to_grid_latency \
                        perf_session_memory_with_full_scrollback perf_fifty_concurrent_ssh_sessions \
                        perf_open_close_thousand_tabs; do
                        run "app-${test#perf_}" -p transitus-app --bin transitus "$test"
                    done
                    run app-frame -p transitus-app --bin transitus full_screen_build ;;
                idle)
                    # 12-25: idle CPU of 50 sessions split by transport and harness loop.
                    run app-idle_cpu_breakdown -p transitus-app --bin transitus perf_idle_cpu_breakdown
                    run app-fifty_concurrent_ssh_sessions -p transitus-app --bin transitus perf_fifty_concurrent_ssh_sessions ;;
                python)
                    # Interpreter start to exit and peak RSS (T10c/T10d).
                    bash scripts/perf-review/python-startup.sh 20 | tee /out/python-linux.perf.txt ;;
                *) echo "unknown suite $suite"; exit 2 ;;
            esac
        done'
