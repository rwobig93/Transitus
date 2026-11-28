#!/usr/bin/env bash
# Docker e2e lane of the built-in sysadmin scripts (builtin-scripts/linux/): runs the real task code against real Linux containers
# through a `docker exec` implementation of `Remote` (builtin-scripts/tests/e2e/), so command syntax, quoting and tool behaviour are
# checked on RHEL, Debian, Ubuntu and SUSE userlands. The SDK terminal plumbing is not tested here. Local only: not part of
# `cargo xtask ci`, like scripts/sftp-e2e.sh. The unit tests of the lane code run in scripts/builtin-scripts-tests.sh.
#
# Usage: scripts/builtin-scripts-e2e.sh [options]
#   --list              print the distributions, lanes and image references, then stop
#   --distro <name>     run on this distribution (repeatable; default: all)
#   --lane <name>       run this lane (repeatable; default: readonly, cleanup, users, certs)
#   --keep              leave the containers (and the loop devices of the lvm lane) in place
#   --check-pins        check that every image reference carries @sha256:<digest>, then stop
#   --verbose           print the run log of every script run, not only of failed lanes
#
# The lvm, docker and services lanes need `docker run --privileged` (loop devices, device-mapper, a nested Docker daemon, systemd as PID 1),
# which CI does not grant; the updates lane installs the pending package updates of the image. Run these four once per release.
# Every container is labelled and removed on exit, also after Ctrl-C, unless --keep.
#
# The driver is Python 3.11+. Without one on this host (Windows), it runs inside the CI Python image read from ci/script-examples.yml,
# with the Docker client installed and /var/run/docker.sock mounted.
#   TRANSITUS_PYTHON   interpreter to use on this host (default: python3, then python)
#   --inside           internal: the form that runs inside the CI Python image
set -euo pipefail
cd "$(dirname "$0")/.."

# Distribution name and image reference. Every reference MUST end in @sha256:<digest> of the multi-platform index (--check-pins and
# builtin-scripts/tests/e2e/test_pins.py enforce it). Resolve a new digest with `docker buildx imagetools inspect <name>:<tag>`.
IMAGES=(
    "rocky9=quay.io/rockylinux/rockylinux:9@sha256:8101994123cf3d0a8fee517bee7f39e555c7d92bd2d9eb3303cc988a0eeed00f"
    "fedora=public.ecr.aws/docker/library/fedora:44@sha256:43b29f65a41eb9c35e1cd5323e3bdf3b655c2357a9f4f1ff2f9c2798e5045d80"
    "debian12=public.ecr.aws/docker/library/debian:12@sha256:854dd8ab51d62866dbd8f5431d15ce77b12983a2a4a1e1fe43a2395dc7ef9f61"
    "ubuntu2404=public.ecr.aws/docker/library/ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac"
    "leap=registry.opensuse.org/opensuse/leap:15.6@sha256:e4d84bbc5e0fa0df64381e95ad7ea8e3867cc34f3b1d174e9948d0f559d223e2"
)
LANES=(readonly cleanup users certs updates services lvm docker)
DEFAULT_LANES=(readonly cleanup users certs)
LABEL="transitus-e2e"
CLEANUP_FILE="/run/transitus-e2e-cleanup.sh"

keep=0
inside=0
driver_args=()

image_names() {
    local entry
    for entry in "${IMAGES[@]}"; do
        printf '%s\n' "${entry%%=*}"
    done
}

contains() {
    local needle="$1" item
    shift
    for item in "$@"; do
        [ "$item" = "$needle" ] && return 0
    done
    return 1
}

check_pins() {
    local entry bad=0
    for entry in "${IMAGES[@]}"; do
        if ! [[ "${entry#*=}" =~ @sha256:[0-9a-f]{64}$ ]]; then
            echo "$0: image ${entry%%=*} is not pinned by digest: ${entry#*=}" >&2
            bad=1
        fi
    done
    return $bad
}

list_all() {
    local entry
    echo "distros: $(image_names | tr '\n' ' ' | sed 's/ $//')"
    echo "lanes: ${LANES[*]}"
    echo "default lanes: ${DEFAULT_LANES[*]}"
    for entry in "${IMAGES[@]}"; do
        echo "image ${entry%%=*} ${entry#*=}"
    done
}

while [ $# -gt 0 ]; do
    case "$1" in
        --list)
            list_all
            exit 0
            ;;
        --check-pins)
            check_pins
            echo "image pins: ok"
            exit 0
            ;;
        --distro)
            [ $# -ge 2 ] || { echo "$0: --distro needs a name" >&2; exit 2; }
            image_names | grep -qx -- "$2" || { echo "$0: unknown distro $2 (see --list)" >&2; exit 2; }
            driver_args+=(--distro "$2")
            shift
            ;;
        --lane)
            [ $# -ge 2 ] || { echo "$0: --lane needs a name" >&2; exit 2; }
            contains "$2" "${LANES[@]}" || { echo "$0: unknown lane $2 (see --list)" >&2; exit 2; }
            driver_args+=(--lane "$2")
            shift
            ;;
        --keep)
            keep=1
            driver_args+=(--keep)
            ;;
        --verbose) driver_args+=(--verbose) ;;
        --inside) inside=1 ;;
        *)
            echo "$0: unknown argument: $1" >&2
            exit 2
            ;;
    esac
    shift
done
check_pins

run_id="${TRANSITUS_E2E_RUN_ID:-$$-$(date +%s)}"

# Removes this run's containers; a privileged container first runs the cleanup file its lane wrote (loop devices and device-mapper
# volumes belong to the host kernel and outlive the container).
cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if [ "$keep" = 0 ] && command -v docker >/dev/null 2>&1; then
        local id
        for id in $(docker ps -aq --filter "label=${LABEL}=${run_id}" 2>/dev/null); do
            docker exec "$id" sh -c "[ -f ${CLEANUP_FILE} ] && sh ${CLEANUP_FILE}" >/dev/null 2>&1 || true
            docker rm -f -v "$id" >/dev/null 2>&1 || true
        done
    fi
    exit $status
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "$inside" = 1 ]; then
    if ! command -v docker >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq >/dev/null
        apt-get install -y -qq --no-install-recommends docker-cli >/dev/null
    fi
    cd builtin-scripts
    python -m tests.e2e.run_lane --run-id "$run_id" ${driver_args[@]+"${driver_args[@]}"}
    exit $?
fi

python="${TRANSITUS_PYTHON:-}"
if [ -z "$python" ]; then
    for candidate in python3 python; do
        if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
            python="$candidate"
            break
        fi
    done
fi

if [ -n "$python" ]; then
    cd builtin-scripts
    PYTHONDONTWRITEBYTECODE=1 "$python" -m tests.e2e.run_lane --run-id "$run_id" ${driver_args[@]+"${driver_args[@]}"}
    exit $?
fi

# No Python on this host: the driver runs in the CI Python image and talks to this host's Docker through the socket.
image="$(sed -n 's/^  CI_PYTHON_IMAGE: "\(.*\)"$/\1/p' ci/script-examples.yml)"
if [ -z "$image" ]; then
    echo "$0: CI_PYTHON_IMAGE not found in ci/script-examples.yml" >&2
    exit 2
fi
source_dir="$(pwd -W 2>/dev/null || pwd)"
# Git Bash rewrites container paths (/src) unless told not to. The repository is mounted read-only.
MSYS_NO_PATHCONV=1 docker run --rm -u 0 \
    -e PYTHONDONTWRITEBYTECODE=1 -e "TRANSITUS_E2E_RUN_ID=${run_id}" \
    -v "${source_dir}:/src:ro" \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -w /src \
    "$image" \
    bash scripts/builtin-scripts-e2e.sh --inside ${driver_args[@]+"${driver_args[@]}"}
