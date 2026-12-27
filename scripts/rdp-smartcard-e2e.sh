#!/usr/bin/env bash
# Smart card redirection interop test (crates/transitus-rdp/tests/rdp_smartcard_e2e.rs).
#
# Builds the xrdp test image (ci/rdp-xrdp.Dockerfile) and runs it, then runs the test on Linux
# in the CI Rust image sharing the server container's network: pcscd with vsmartcard's vpcd
# driver (two virtual readers) and vicc emulating an ISO 7816 card with PIN 1234 in the first.
# vsmartcard is GPLv3 and only ever installed from Debian packages inside this throwaway test
# container; nothing of it is linked into or shipped with Transitus. The xrdp session lists
# the readers it sees and connects to the card through the redirected reader (see the
# Dockerfile's `.xsession`, and the test for why xrdp 0.9.24 cannot verify the PIN). Both
# containers are removed afterwards; on failure xrdp's channel server log is printed.
#
# Usage: scripts/rdp-smartcard-e2e.sh
#   RDP_E2E_IMAGE                  xrdp image tag to build and run (default transitus-rdp-xrdp:local)
#   TRANSITUS_LINUX_IMAGE          client image (default RUST_IMAGE in scripts/lib/docker.sh, the CI toolchain)
#   TRANSITUS_LINUX_TARGET_VOLUME  named volume holding target/ (default transitus-linux-target-<hash>, one per checkout
#                                  path as in scripts/linux-check.sh); "<name>-cargo" caches downloaded crates, by default
#                                  the shared transitus-linux-target-cargo
set -euo pipefail
# shellcheck source=scripts/lib/docker.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/docker.sh"

image="${RDP_E2E_IMAGE:-transitus-rdp-xrdp:local}"
client_image="${TRANSITUS_LINUX_IMAGE:-$RUST_IMAGE}"
container="transitus-rdp-scard-e2e-$$"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_dir="$DOCKER_SOURCE_DIR"
# shellcheck source=scripts/linux-volume.sh
source "${repo_root}/scripts/linux-volume.sh"
resolve_linux_volumes "$source_dir"

docker build --load --file "${repo_root}/ci/rdp-xrdp.Dockerfile" --tag "${image}" "${repo_root}/ci"
docker run --detach --rm --name "${container}" "${image}" >/dev/null
trap 'docker rm --force "${container}" >/dev/null 2>&1 || true' EXIT

# Debian installs the vicc modules one directory too deep and without the `Crypto` name the
# modules import; PYTHONPATH and a link fix both for the test container only.
# Test-only account baked into the xrdp image; it protects nothing.
MSYS_NO_PATHCONV=1 docker run --rm --network "container:${container}" \
    -v "${source_dir}:/src:ro" \
    -v "${volume}:/target" \
    -v "${cargo_volume}:/usr/local/cargo/registry" \
    -e CARGO_TARGET_DIR=/target \
    -e TRANSITUS_RDP_E2E=1 \
    -e TRANSITUS_RDP_HOST=127.0.0.1 \
    -e TRANSITUS_RDP_TLS_PORT=3389 \
    -e TRANSITUS_RDP_USERNAME=tester \
    -e TRANSITUS_RDP_PASSWORD=hunter2 \
    -e "TRANSITUS_RDP_SMARTCARD_READER=Virtual PCD 00 00" \
    -e "TRANSITUS_RDP_SMARTCARD_OTHER_READER=Virtual PCD 00 01" \
    -w /src \
    "${client_image}" \
    bash -c 'set -euo pipefail
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends libpcsclite-dev libudev-dev libasound2-dev pkg-config pcscd \
            vsmartcard-vpcd vsmartcard-vpicc python3-virtualsmartcard python3-pycryptodome \
            >/dev/null
        pcscd --foreground >/tmp/pcscd.log 2>&1 &
        mkdir -p /tmp/pyshim
        ln -sf /usr/lib/python3/dist-packages/Cryptodome /tmp/pyshim/Crypto
        PYTHONPATH=/usr/lib/python3/site-packages/virtualsmartcard:/tmp/pyshim \
            vicc --type iso7816 >/tmp/vicc.log 2>&1 &
        cargo test --locked -p transitus-rdp --test rdp_smartcard_e2e --no-run
        for _ in $(seq 1 60); do
            (exec 3<>/dev/tcp/127.0.0.1/3389) 2>/dev/null && break
            sleep 1
        done
        cargo test --locked -p transitus-rdp --test rdp_smartcard_e2e -- --ignored --nocapture \
            || { tail -n 20 /tmp/vicc.log >&2; exit 1; }' \
    || {
        # The server side of a failure: xrdp's channel server log of the test session.
        docker exec "${container}" bash -c 'tail -n 80 /home/*/.local/share/xrdp/xrdp-chansrv*.log' >&2 || true
        exit 1
    }
echo "rdp smart card e2e: ok"
