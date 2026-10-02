#!/usr/bin/env bash
# RDP update rate against xrdp (11-2, threshold T9): builds and starts the xrdp test server of
# ci/rdp-xrdp.Dockerfile on loopback, runs the ignored `perf_rdp_frame_rate` test of
# crates/transitus-rdp/tests/perf_review.rs in release mode, and - once the test has measured
# its idle window - starts a driver in the xrdp session that changes the whole desktop
# continuously (xsetroot patterns, which compress far better than real desktop content).
#
# Usage:   scripts/perf-review/run-rdp.sh
# Environment:
#   PERF_OUT_DIR       where the raw output goes, default target/perf-review
#   PERF_SECS          animated window in seconds, default 10
#   RDP_E2E_IMAGE      image tag (default transitus-rdp-xrdp:local; reused if it exists
#                      and PERF_SKIP_BUILD=1)
#   PERF_RDP_PORT      host port for xrdp, default 33489
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    export MSYS_NO_PATHCONV=1
fi
cd "$repo_root"

out="${PERF_OUT_DIR:-target/perf-review}"
image="${RDP_E2E_IMAGE:-transitus-rdp-xrdp:local}"
port="${PERF_RDP_PORT:-33489}"
container="perf-rdp-xrdp"
mkdir -p "$out"
os="$(uname -s | tr 'A-Z' 'a-z' | cut -c1-5)"
[ "$os" != mingw ] || os=windows
raw="$out/rdp-xrdp-$os.raw.txt"

cleanup() { docker rm -f "$container" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

if [ -z "${PERF_SKIP_BUILD:-}" ]; then
    docker build --file ci/rdp-xrdp.Dockerfile --tag "$image" ci >/dev/null
fi
docker run --detach --name "$container" --publish "127.0.0.1:${port}:3389" "$image" >/dev/null

for _ in $(seq 1 60); do
    if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
        break
    fi
    sleep 1
done

cargo test --release -p transitus-rdp --locked --test perf_review --no-run >/dev/null

TRANSITUS_RDP_E2E=1 TRANSITUS_RDP_HOST=127.0.0.1 TRANSITUS_RDP_TLS_PORT="$port" \
    TRANSITUS_RDP_USERNAME=tester TRANSITUS_RDP_PASSWORD=hunter2 \
    TRANSITUS_PERF_SECS="${PERF_SECS:-10}" \
    cargo test --release -p transitus-rdp --locked --test perf_review -- --ignored \
    --nocapture --test-threads=1 >"$raw" 2>&1 &
test_pid=$!

# The idle window is over once the test prints its marker; then the driver starts.
for _ in $(seq 1 180); do
    grep -q 'PERF_MARK idle_done' "$raw" 2>/dev/null && break
    kill -0 "$test_pid" 2>/dev/null || break
    sleep 1
done
docker exec -d -u tester "$container" sh -c 'D=$(ls /tmp/.X11-unix | grep -v "^X5$" | head -n 1 | tr X :); export DISPLAY=$D
    while :; do for m in 3 4 5 6 7 8 9; do
        xsetroot -mod $m $((m + 2)) -fg "#cc3311" -bg "#1133cc"
        xsetroot -mod $((m + 1)) $m -fg "#11cc33" -bg "#331199"
    done; done'

if wait "$test_pid"; then
    { grep -o 'PERF .*' "$raw" || true; } | tee "$out/rdp-xrdp-$os.perf.txt"
else
    echo "FAIL rdp: see $raw"
    exit 1
fi
