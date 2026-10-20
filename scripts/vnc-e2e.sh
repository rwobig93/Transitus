#!/usr/bin/env bash
# Local run of the VNC interop cases of ci/vnc-interop.yml (7-10) against the same servers, for
# the ignored `vnc_e2e` test in crates/transitus-rfb/tests/live_server.rs.
#
# Builds ci/vnc-x11vnc.Dockerfile, ci/vnc-wayvnc.Dockerfile and ci/vnc-tigervnc.Dockerfile, pulls the pinned TigerVNC image
# (digest read from ci/vnc-interop.yml), publishes every server port on 127.0.0.1 only, runs
# each case the CI job runs (same environment contract) and then each case forced to one
# encoding per server, and prints a pass/fail line per case,
# then the two split-screen cases of transitus-app (7-6) against TigerVNC and x11vnc.
# The images are built with --load so they reach the local daemon under the buildx docker-container
# driver too. A container that is not running three seconds after start is removed and started once
# more (the retry is logged); a second failure aborts the run.
# The containers are removed on exit. The test output (negotiated security, encodings) is in
# the log directory.
#
# Usage:
#   scripts/vnc-e2e.sh                 build, start, run every case
#   VNC_E2E_SKIP_BUILD=1 scripts/vnc-e2e.sh   reuse already built local images
#
# Environment:
#   VNC_E2E_LOG_DIR     where per-case test output goes, default target/vnc-e2e
#   VNC_E2E_BASE_PORT   first host port used, default 15900 (seven ports from it)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    export MSYS_NO_PATHCONV=1
fi
cd "$repo_root"

base="${VNC_E2E_BASE_PORT:-15900}"
log_dir="${VNC_E2E_LOG_DIR:-target/vnc-e2e}"
mkdir -p "$log_dir"
tigervnc_image="$(sed -n 's/^ *CI_VNC_TIGERVNC_IMAGE: *"\([^"]*\)".*/\1/p' ci/vnc-interop.yml)"
[ -n "$tigervnc_image" ] || { echo "CI_VNC_TIGERVNC_IMAGE not found in ci/vnc-interop.yml" >&2; exit 1; }

containers=(vnc-e2e-tigervnc vnc-e2e-tigervnc-auth vnc-e2e-x11vnc vnc-e2e-wayvnc)
cleanup() { docker rm -f "${containers[@]}" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

if [ -z "${VNC_E2E_SKIP_BUILD:-}" ]; then
    docker build --load -q -f ci/vnc-x11vnc.Dockerfile -t transitus-vnc-x11vnc:local ci >/dev/null
    docker build --load -q -f ci/vnc-wayvnc.Dockerfile -t transitus-vnc-wayvnc:local ci >/dev/null
    docker build --load -q -f ci/vnc-tigervnc.Dockerfile -t transitus-vnc-tigervnc:local ci >/dev/null
    docker pull -q "$tigervnc_image" >/dev/null
fi

# Starts a container and retries it once when it is not running shortly after start.
start_container() {
    local name="$1"
    shift
    local attempt
    for attempt in 1 2; do
        docker run -d --name "$name" "$@" >/dev/null || true
        sleep 3
        if [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ]; then
            return 0
        fi
        if [ "$attempt" -eq 1 ]; then
            echo "retrying $name: container did not stay up" >&2
            docker logs --tail 20 "$name" >&2 2>&1 || true
            docker rm -f "$name" >/dev/null 2>&1 || true
        fi
    done
    echo "FAIL $name: container did not stay up after a retry" >&2
    exit 1
}

start_container vnc-e2e-tigervnc -p "127.0.0.1:$base:5900" "$tigervnc_image"
start_container vnc-e2e-tigervnc-auth -p "127.0.0.1:$((base + 6)):5900" transitus-vnc-tigervnc:local
start_container vnc-e2e-x11vnc -p "127.0.0.1:$((base + 1)):5900" \
    -p "127.0.0.1:$((base + 2)):5901" transitus-vnc-x11vnc:local
start_container vnc-e2e-wayvnc -p "127.0.0.1:$((base + 3)):5900" \
    -p "127.0.0.1:$((base + 4)):5901" -p "127.0.0.1:$((base + 5)):5902" \
    transitus-vnc-wayvnc:local

# server security container-port host-port size (the cases of ci/vnc-interop.yml)
cases=(
    "tigervnc none 5900 $base 1280x800"
    "tigervnc vncauth 5900 $((base + 6)) 1280x800"
    "x11vnc vncauth 5900 $((base + 1)) 1024x768"
    "x11vnc vencrypt 5901 $((base + 2)) 1024x768"
    "wayvnc none 5900 $((base + 3)) 1024x768"
    "wayvnc vencrypt 5901 $((base + 4)) 1024x768"
    "wayvnc none 5902 $((base + 5)) 800x600"
)

cargo test -p transitus-rfb --locked --test live_server --no-run >/dev/null 2>&1

# The service is up once it answers with an RFB banner.
banner() {
    local port="$1"
    for _ in $(seq 1 60); do
        if (exec 3<>"/dev/tcp/127.0.0.1/$port" && head -c 4 <&3 | grep -q RFB) 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# The encodings each server is forced to per case (VNC_ENCODINGS of ci/vnc-interop.yml).
forced_encodings() {
    case "$1" in
        wayvnc) echo "raw zrle tight" ;;
        *) echo "raw hextile zrle tight" ;;
    esac
}

failed=0
for case in "${cases[@]}"; do
    read -r server security container_port port size <<<"$case"
    name="$server-$security-$container_port"
    # Only the local tigervnc-auth image keeps changing its clipboard (TRANSITUS_VNC_CLIPBOARD).
    clipboard=""
    if [ "$server $security" = "tigervnc vncauth" ]; then clipboard=1; fi
    if ! banner "$port"; then
        echo "FAIL $name: no RFB banner on 127.0.0.1:$port"
        failed=1
        continue
    fi
    if TRANSITUS_VNC_E2E=1 TRANSITUS_VNC_SERVER="$server" TRANSITUS_VNC_HOST=127.0.0.1 \
        TRANSITUS_VNC_PORT="$port" TRANSITUS_VNC_SECURITY="$security" \
        TRANSITUS_VNC_USERNAME=tester TRANSITUS_VNC_PASSWORD=hunter2 \
        TRANSITUS_VNC_EXPECT_SIZE="$size" TRANSITUS_VNC_CLIPBOARD="$clipboard" \
        cargo test -p transitus-rfb --locked --test live_server -- --ignored vnc_e2e \
        --test-threads=1 --nocapture >"$log_dir/$name.log" 2>&1; then
        echo "PASS $name: $(grep -oE '[a-z0-9]+ [a-z]+:[0-9]+: .*' "$log_dir/$name.log" | tr '\n' ' ')"
    else
        echo "FAIL $name: see $log_dir/$name.log"
        failed=1
    fi
    for encoding in $(forced_encodings "$server"); do
        if TRANSITUS_VNC_E2E=1 TRANSITUS_VNC_SERVER="$server" TRANSITUS_VNC_HOST=127.0.0.1 \
            TRANSITUS_VNC_PORT="$port" TRANSITUS_VNC_SECURITY="$security" \
            TRANSITUS_VNC_USERNAME=tester TRANSITUS_VNC_PASSWORD=hunter2 \
            TRANSITUS_VNC_EXPECT_SIZE="$size" TRANSITUS_VNC_ENCODING="$encoding" \
            cargo test -p transitus-rfb --locked --test live_server -- --ignored \
            vnc_e2e_forced_encoding --test-threads=1 --nocapture >"$log_dir/$name-$encoding.log" 2>&1; then
            echo "PASS $name forced $encoding: $(grep -oE 'encodings \{[0-9, ]*\}' "$log_dir/$name-$encoding.log" | tr '\n' ' ')"
        else
            echo "FAIL $name forced $encoding: see $log_dir/$name-$encoding.log"
            failed=1
        fi
    done
done

# 7-6: the app's split-screen sink (ignored `vnc_e2e_split` test in transitus-app, not part of
# ci/vnc-interop.yml) against TigerVNC given two heads (server-reported screens) and the
# single-framebuffer x11vnc (inferred split). The x11vnc root window gets a pattern first so its
# crops cannot match trivially.
docker exec -e DISPLAY=:0 vnc-e2e-x11vnc xsetroot -mod 7 5 -fg '#cc3311' -bg '#1133cc'
split_cases=(
    "tigervnc none $base"
    "x11vnc vncauth $((base + 1))"
)
cargo test -p transitus-app --locked --no-run >/dev/null 2>&1
for case in "${split_cases[@]}"; do
    read -r server security port <<<"$case"
    name="split-$server-$security"
    if TRANSITUS_VNC_E2E=1 TRANSITUS_VNC_SERVER="$server" TRANSITUS_VNC_HOST=127.0.0.1 \
        TRANSITUS_VNC_PORT="$port" TRANSITUS_VNC_SECURITY="$security" \
        TRANSITUS_VNC_PASSWORD=hunter2 \
        cargo test -p transitus-app --locked -- --ignored vnc_e2e_split --nocapture \
        >"$log_dir/$name.log" 2>&1; then
        echo "PASS $name: $(grep -oE '[A-Za-z]+ split of .*|[0-9]+ screen crops match.*' "$log_dir/$name.log" | tr '\n' ' ')"
    else
        echo "FAIL $name: see $log_dir/$name.log"
        failed=1
    fi
done
exit "$failed"
