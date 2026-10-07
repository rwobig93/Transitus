#!/usr/bin/env bash
# VNC frame rate and client CPU per encoding (11-2, thresholds T8a-T8c) against the 7-10
# interop servers: TigerVNC (Xvnc), x11vnc (Xvfb) and wayvnc (sway headless), each started in
# Docker on loopback only, then the ignored `perf_vnc_decode_per_encoding` test of
# crates/transitus-rfb/tests/perf_review.rs in release mode.
#
# While the test runs, a small driver inside each container changes the whole desktop
# continuously (xsetroot patterns, or sway background colours) so the incremental phase has
# something to report. The patterns compress far better than real desktop content: the
# numbers are an upper bound for rate and a lower bound for per-frame CPU on photo-like
# screens.
#
# Usage:   scripts/perf-review/run-vnc.sh
# Environment:
#   PERF_OUT_DIR        where raw and PERF lines go, default target/perf-review
#   PERF_SECS           seconds per phase, default 5
#   PERF_BASE_PORT      first host port, default 16900 (three ports from it)
#   VNC_E2E_SKIP_BUILD  1 reuses already built local images (as scripts/vnc-e2e.sh)
#   PERF_VNC_SERVERS    servers to measure, default "tigervnc x11vnc wayvnc"
#   PERF_TIGERVNC_OPENBOX  0 starts the TigerVNC image without its openbox supervisor
#                       (OPENBOX_ENABLED=0); the image's supervisor has been seen exiting with
#                       "daemon not healthy" while the bare Xvnc runs fine
#   PERF_TEST_EXE       path of an already built perf_review test binary to run instead of cargo
#   TRANSITUS_PERF_UNBUFFERED  1 reads the socket unbuffered (the 11-2 setup); default is the
#                       BufReader the application uses
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    export MSYS_NO_PATHCONV=1
fi
cd "$repo_root"

out="${PERF_OUT_DIR:-target/perf-review}"
base="${PERF_BASE_PORT:-16900}"
mkdir -p "$out"
os="$(uname -s | tr 'A-Z' 'a-z' | cut -c1-5)"
[ "$os" != mingw ] || os=windows
tigervnc_image="$(sed -n 's/^ *CI_VNC_TIGERVNC_IMAGE: *"\([^"]*\)".*/\1/p' ci/vnc-interop.yml)"
[ -n "$tigervnc_image" ] || { echo "CI_VNC_TIGERVNC_IMAGE not found in ci/vnc-interop.yml" >&2; exit 1; }

containers=(perf-vnc-tigervnc perf-vnc-x11vnc perf-vnc-wayvnc)
cleanup() { docker rm -f "${containers[@]}" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

if [ -z "${VNC_E2E_SKIP_BUILD:-}" ]; then
    docker build -q -f ci/vnc-x11vnc.Dockerfile -t transitus-vnc-x11vnc:local ci >/dev/null
    docker build -q -f ci/vnc-wayvnc.Dockerfile -t transitus-vnc-wayvnc:local ci >/dev/null
    docker pull -q "$tigervnc_image" >/dev/null
fi

docker run -d --name perf-vnc-tigervnc ${PERF_TIGERVNC_OPENBOX:+-e "OPENBOX_ENABLED=$PERF_TIGERVNC_OPENBOX"} \
    -p "127.0.0.1:$base:5900" "$tigervnc_image" >/dev/null
docker run -d --name perf-vnc-x11vnc -p "127.0.0.1:$((base + 1)):5900" transitus-vnc-x11vnc:local >/dev/null
docker run -d --name perf-vnc-wayvnc -p "127.0.0.1:$((base + 2)):5900" transitus-vnc-wayvnc:local >/dev/null

# The service is up once it answers with an RFB banner.
banner() {
    local port="$1"
    for _ in $(seq 1 120); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$port" && head -c 4 <&3 | grep -q RFB) 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# Starts the animation driver of one container, detached.
animate_x11() {
    docker exec -d "$1" sh -c 'D=$(ls /tmp/.X11-unix | head -n 1 | tr X :); export DISPLAY=$D
        while :; do for m in 3 4 5 6 7 8 9; do
            xsetroot -mod $m $((m + 2)) -fg "#cc3311" -bg "#1133cc"
            xsetroot -mod $((m + 1)) $m -fg "#11cc33" -bg "#331199"
        done; done'
}
animate_sway() {
    docker exec -d "$1" sh -c 'export SWAYSOCK=$(ls $XDG_RUNTIME_DIR/sway-ipc.*.sock | head -n 1)
        while :; do for c in 336699 cc3311 11cc33 9933cc ffcc00 00ccff; do
            swaymsg output "*" bg "#$c" solid_color >/dev/null
        done; done'
}

# server security container host-port size
cases=(
    "tigervnc none perf-vnc-tigervnc $base 1280x800"
    "x11vnc vncauth perf-vnc-x11vnc $((base + 1)) 1024x768"
    "wayvnc none perf-vnc-wayvnc $((base + 2)) 1024x768"
)

if [ -z "${PERF_TEST_EXE:-}" ]; then
    cargo test --release -p transitus-rfb --locked --test perf_review --no-run >/dev/null
fi
# PERF_TEST_EXE runs a previously built perf_review test binary (before/after comparisons).
run_test() {
    if [ -n "${PERF_TEST_EXE:-}" ]; then
        "$PERF_TEST_EXE" --ignored --nocapture --test-threads=1
    else
        cargo test --release -p transitus-rfb --locked --test perf_review -- --ignored \
            --nocapture --test-threads=1
    fi
}

failed=0
for case in "${cases[@]}"; do
    read -r server security container port size <<<"$case"
    case " ${PERF_VNC_SERVERS:-tigervnc x11vnc wayvnc} " in *" $server "*) ;; *) continue ;; esac
    if ! banner "$port"; then
        echo "FAIL $server: no RFB banner on 127.0.0.1:$port"
        failed=1
        continue
    fi
    case "$server" in
        wayvnc) animate_sway "$container" ;;
        *) animate_x11 "$container" ;;
    esac
    raw="$out/vnc-$server-$os.raw.txt"
    if TRANSITUS_VNC_E2E=1 TRANSITUS_VNC_SERVER="$server" TRANSITUS_VNC_HOST=127.0.0.1 \
        TRANSITUS_VNC_PORT="$port" TRANSITUS_VNC_SECURITY="$security" \
        TRANSITUS_VNC_PASSWORD=hunter2 TRANSITUS_PERF_SECS="${PERF_SECS:-5}" \
        run_test >"$raw" 2>&1; then
        { grep -o 'PERF .*' "$raw" || true; } | tee "$out/vnc-$server-$os.perf.txt"
    else
        echo "FAIL $server: see $raw"
        failed=1
    fi
done
exit "$failed"
