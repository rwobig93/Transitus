#!/usr/bin/env bash
# OpenSSH interop test for the SFTP client (crates/transitus-ssh/tests/sftp_e2e.rs).
#
# Starts a real OpenSSH sshd (with its stock sftp-server) inside a Debian container and runs the
# ignored test against it: upload and download with checksums verified on the server, replacing
# an existing file (also one of another user that is shared with a group), chmod, and a folder
# download whose names a server should not send. Nothing here touches the host: it all lives in
# the container.
#
# Usage:
#   scripts/sftp-e2e.sh            run on a host with Docker (starts the container)
#   scripts/sftp-e2e.sh --inside   run inside a Debian/Ubuntu container as root, with the
#                                  workspace at $SRC (default: the repository root) and a Rust
#                                  toolchain on PATH (this is what the first form runs)
#
# Environment (Docker form):
#   SFTP_E2E_IMAGE   container image, default RUST_IMAGE in scripts/lib/docker.sh
#   SFTP_E2E_TARGET  named Docker volume for cargo's target dir, default transitus-sftp-target
set -euo pipefail
# shellcheck source=scripts/lib/docker.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/docker.sh"
RUST_IMAGE="${SFTP_E2E_IMAGE:-$RUST_IMAGE}"

# shellcheck source=scripts/lib/sshd.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/sshd.sh"

if [[ "${1:-}" != "--inside" ]]; then
    docker_rust_run "${SFTP_E2E_TARGET:-transitus-sftp-target}" sftp-e2e.sh
fi

SRC="${SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

sshd_install_packages
sshd_create_user
# A file of root that the account may change through a group both are in.
shared=/srv/shared
groupadd shared
usermod -a -G shared "${TEST_USER}"
install -d -m 775 -g shared "${shared}"
install -m 664 -g shared /dev/null "${shared}/team.txt"
# openssh-server brings the stock sftp-server.
sshd_start "PubkeyAuthentication no" "Subsystem sftp /usr/lib/openssh/sftp-server"

export TRANSITUS_SFTP_E2E=1 \
    TRANSITUS_SFTP_E2E_HOST=localhost \
    TRANSITUS_SFTP_E2E_PORT="${SSHD_PORT}" \
    TRANSITUS_SFTP_E2E_USER="${TEST_USER}" \
    TRANSITUS_SFTP_E2E_SHARED_FILE="${shared}/team.txt" \
    TRANSITUS_SFTP_E2E_HOST_KEY_FILE=/tmp/e2e_host_key.pub

cd "${SRC}"
cargo test --locked -p transitus-ssh --test sftp_e2e -- --ignored --nocapture
echo "sftp e2e: ok"
