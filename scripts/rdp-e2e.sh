#!/usr/bin/env bash
# RDP interop test for the RDP client core (7-2, crates/transitus-rdp/tests/rdp_e2e.rs).
#
# Builds the test-server image (ci/rdp-xrdp.Dockerfile: xrdp with TLS only on 3389, the FreeRDP
# shadow server with NLA on 3390), runs it with both ports published on loopback only, and runs
# the ignored tests on this host against it: self-signed certificate fails closed, NLA enforced
# against xrdp, TLS-only connect + draw + resize without reconnect, NLA/NTLM connect, wrong
# credentials, and a killed link that reconnects with backoff up to the limit. The container is
# removed afterwards.
#
# Usage: scripts/rdp-e2e.sh
#   RDP_E2E_IMAGE      image tag to build and run (default transitus-rdp-xrdp:local)
#   RDP_E2E_TLS_PORT   host port for xrdp (default 33389)
#   RDP_E2E_NLA_PORT   host port for the shadow server (default 33390)
set -euo pipefail

image="${RDP_E2E_IMAGE:-transitus-rdp-xrdp:local}"
tls_port="${RDP_E2E_TLS_PORT:-33389}"
nla_port="${RDP_E2E_NLA_PORT:-33390}"
container="transitus-rdp-e2e-$$"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

docker build --file "${repo_root}/ci/rdp-xrdp.Dockerfile" --tag "${image}" "${repo_root}/ci"
docker run --detach --rm --name "${container}" \
    --publish "127.0.0.1:${tls_port}:3389" --publish "127.0.0.1:${nla_port}:3390" \
    "${image}" >/dev/null
trap 'docker rm --force "${container}" >/dev/null 2>&1 || true' EXIT

# Both servers are up once they accept TCP connections.
for port in "${tls_port}" "${nla_port}"; do
    ready=0
    for _ in $(seq 1 60); do
        if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then
            ready=1
            break
        fi
        sleep 1
    done
    [ "${ready}" -eq 1 ] || { echo "port ${port} never opened" >&2; docker logs "${container}" >&2; exit 1; }
done

# Test-only account baked into the image; it protects nothing.
export TRANSITUS_RDP_E2E=1 \
    TRANSITUS_RDP_HOST=127.0.0.1 \
    TRANSITUS_RDP_TLS_PORT="${tls_port}" \
    TRANSITUS_RDP_NLA_PORT="${nla_port}" \
    TRANSITUS_RDP_USERNAME=tester \
    TRANSITUS_RDP_PASSWORD=hunter2

cd "${repo_root}"
cargo test --locked -p transitus-rdp --test rdp_e2e -- --ignored --test-threads=1
echo "rdp e2e: ok"
