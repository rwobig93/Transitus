#!/usr/bin/env bash
# RDP interop test for the RDP client core (crates/transitus-rdp/tests/rdp_e2e.rs).
#
# Builds the test-server image (ci/rdp-xrdp.Dockerfile: xrdp with TLS only on 3389, the FreeRDP
# shadow server with NLA on 3390), runs it with both ports published on loopback only, and runs
# the ignored tests on this host against it: self-signed certificate fails closed, NLA enforced
# against xrdp, TLS-only connect + draw + resize without reconnect, NLA/NTLM connect, wrong
# credentials, and a killed link that reconnects with backoff up to the limit. The container is
# removed afterwards.
#
# Then the channel tests (crates/transitus-rdp/tests/rdp_channels_e2e.rs): a clipboard text
# round trip with xrdp, and a shared folder xrdp sees without anything beside it. The container
# gets /dev/fuse, CAP_SYS_ADMIN and no seccomp/AppArmor profile (Docker's default seccomp profile
# blocks the mount) because xrdp mounts redirected drives with FUSE.
#
# Then the RD Gateway tests (crates/transitus-rdp/tests/gateway_e2e.rs): a whole session
# through an in-process fake gateway (Basic sign-in, WebSocket, MS-TSGU packets) to the same xrdp,
# and a gateway that turns the clipboard off. No real RD Gateway runs here; NTLM and Kerberos
# gateway sign-in stay a manual check.
#
# Then the app's tunnel test (crates/transitus-app/src/rdp_session/tests/tunnel.rs): the same
# xrdp reached through an SSH jump host.
#
# Last, the graphics pipeline tests (crates/transitus-rdp/tests/rdp_graphics_e2e.rs) against a
# second server (ci/rdp-xrdp-gfx.Dockerfile: xrdp 0.10 with the pipeline and H.264), without and
# with Cisco's OpenH264 library, which is downloaded for this computer into target/openh264 and
# checked against its pinned SHA-256 (scripts/lib/openh264.sh).
#
# Usage: scripts/rdp-e2e.sh
#   RDP_E2E_IMAGE      image tag to build and run (default transitus-rdp-xrdp:local)
#   RDP_E2E_GFX_IMAGE  image tag of the graphics pipeline server (default transitus-rdp-xrdp-gfx:local)
#   RDP_E2E_TLS_PORT   host port for xrdp (default 33389)
#   RDP_E2E_NLA_PORT   host port for the shadow server (default 33390)
#   RDP_E2E_GFX_PORT   host port for the graphics pipeline server (default 33391)
#   RDP_E2E_NO_FUSE    1 runs the server without FUSE and skips the shared-folder test
set -euo pipefail

image="${RDP_E2E_IMAGE:-transitus-rdp-xrdp:local}"
gfx_image="${RDP_E2E_GFX_IMAGE:-transitus-rdp-xrdp-gfx:local}"
tls_port="${RDP_E2E_TLS_PORT:-33389}"
nla_port="${RDP_E2E_NLA_PORT:-33390}"
gfx_port="${RDP_E2E_GFX_PORT:-33391}"
container="transitus-rdp-e2e-$$"
gfx_container="transitus-rdp-gfx-e2e-$$"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/lib/openh264.sh
source "${repo_root}/scripts/lib/openh264.sh"
fuse=(--device /dev/fuse --cap-add SYS_ADMIN --security-opt apparmor=unconfined
    --security-opt seccomp=unconfined)
drive_filter=()
if [ "${RDP_E2E_NO_FUSE:-0}" = 1 ]; then
    fuse=()
    drive_filter=(--skip only_the_shared_folder)
fi

docker build --load --file "${repo_root}/ci/rdp-xrdp.Dockerfile" --tag "${image}" "${repo_root}/ci"
docker build --load --file "${repo_root}/ci/rdp-xrdp-gfx.Dockerfile" --tag "${gfx_image}" "${repo_root}/ci"
trap 'docker rm --force "${container}" "${gfx_container}" >/dev/null 2>&1 || true' EXIT
# MSYS_NO_PATHCONV: Git Bash would turn /dev/fuse into a Windows path.
MSYS_NO_PATHCONV=1 docker run --detach --rm --name "${container}" "${fuse[@]}" \
    --publish "127.0.0.1:${tls_port}:3389" --publish "127.0.0.1:${nla_port}:3390" \
    "${image}" >/dev/null
docker run --detach --rm --name "${gfx_container}" --publish "127.0.0.1:${gfx_port}:3389" \
    "${gfx_image}" >/dev/null

# A server is up once it answers an X.224 Connection Request with a TPKT frame. Docker's port proxy
# accepts TCP before the server inside the container listens, so a bare connect is not enough.
rdp_answers() {
    (
        exec 3<>"/dev/tcp/127.0.0.1/$1" || exit 1
        printf '\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00' >&3
        reply=""
        read -r -N 4 -t 1 reply <&3 && [ "${reply:0:1}" = $'\x03' ]
    ) 2>/dev/null
}

for port in "${tls_port}" "${nla_port}" "${gfx_port}"; do
    ready=0
    for _ in $(seq 1 60); do
        if rdp_answers "${port}"; then
            ready=1
            break
        fi
        sleep 1
    done
    [ "${ready}" -eq 1 ] || {
        echo "port ${port} never opened" >&2
        docker logs "${container}" >&2
        docker logs "${gfx_container}" >&2
        exit 1
    }
done

# Test-only account baked into the images; it protects nothing.
export TRANSITUS_RDP_E2E=1 \
    TRANSITUS_RDP_HOST=127.0.0.1 \
    TRANSITUS_RDP_TLS_PORT="${tls_port}" \
    TRANSITUS_RDP_NLA_PORT="${nla_port}" \
    TRANSITUS_RDP_GFX_PORT="${gfx_port}" \
    TRANSITUS_RDP_USERNAME=tester \
    TRANSITUS_RDP_PASSWORD=hunter2

cd "${repo_root}"
cargo test --locked -p transitus-rdp --test rdp_e2e -- --ignored --test-threads=1
if [ "${#drive_filter[@]}" -eq 0 ]; then
    export TRANSITUS_RDP_E2E_DRIVE=1
fi
cargo test --locked -p transitus-rdp --test rdp_channels_e2e -- --ignored --test-threads=1 \
    "${drive_filter[@]}"

# A session through the in-process fake RD Gateway to the published xrdp port: the gateway and the
# server certificate are each asked about once, and the gateway's clipboard limit holds.
cargo test --locked -p transitus-rdp --test gateway_e2e -- --ignored --test-threads=1

# A session through an in-process SSH jump host (a loopback direct-tcpip channel to the
# published xrdp port), certificate pin keyed by the RDP endpoint.
cargo test --locked -p transitus-app --bin transitus rdp_e2e_a_session_connects_and_draws_through_a_jump_host \
    -- --ignored --test-threads=1

# The graphics pipeline with RemoteFX Progressive, then with H.264 through Cisco's library.
TRANSITUS_RDP_OPENH264="$(openh264_fetch "${repo_root}/target/openh264")"
export TRANSITUS_RDP_OPENH264
cargo test --locked -p transitus-rdp --test rdp_graphics_e2e -- --ignored --test-threads=1
echo "rdp e2e: ok"
