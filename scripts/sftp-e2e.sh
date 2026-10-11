#!/usr/bin/env bash
# OpenSSH interop test for the SFTP client (5-7, crates/transitus-ssh/tests/sftp_e2e.rs).
#
# Starts a real OpenSSH sshd (with its stock sftp-server) inside a Debian container and runs the
# ignored test against it: upload and download with checksums verified on the server, replacing
# an existing file, chmod, and a folder download whose names a server should not send. Nothing
# here touches the host: it all lives in the container.
#
# Usage:
#   scripts/sftp-e2e.sh            run on a host with Docker (starts the container)
#   scripts/sftp-e2e.sh --inside   run inside a Debian/Ubuntu container as root, with the
#                                  workspace at $SRC (default: the repository root) and a Rust
#                                  toolchain on PATH (this is what the first form runs)
#
# Environment (Docker form):
#   SFTP_E2E_IMAGE   container image, default public.ecr.aws/docker/library/rust:1.98.1-bookworm
#   SFTP_E2E_TARGET  named Docker volume for cargo's target dir, default transitus-sftp-target
set -euo pipefail

TEST_USER="tuser"
# The test logs in with the password the fixtures use everywhere (`hunter2`); the account only
# exists inside the throwaway container.
TEST_PASSWORD="hunter2"
SSHD_PORT=2222

run_in_docker() {
    local repo_root
    repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
        repo_root="$(cd "$repo_root" && pwd -W)"
        export MSYS_NO_PATHCONV=1
    fi
    exec docker run --rm \
        -v "${repo_root}:/src:ro" \
        -v "${SFTP_E2E_TARGET:-transitus-sftp-target}:/target" \
        -e CARGO_TARGET_DIR=/target -e SRC=/src \
        -w /src "${SFTP_E2E_IMAGE:-public.ecr.aws/docker/library/rust:1.98.1-bookworm}" \
        bash /src/scripts/sftp-e2e.sh --inside
}

install_packages() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # openssh-server brings sshd and sftp-server; the -dev packages are what building
    # transitus-ssh needs on Linux (FIDO over hidapi, and pcsc-sys through transitus-smartcard).
    apt-get install -y -qq --no-install-recommends \
        openssh-server libudev-dev libpcsclite-dev pkg-config >/dev/null
}

start_sshd() {
    id "${TEST_USER}" >/dev/null 2>&1 || useradd -m -s /bin/bash "${TEST_USER}"
    echo "${TEST_USER}:${TEST_PASSWORD}" | chpasswd

    mkdir -p /run/sshd
    ssh-keygen -q -t ed25519 -N '' -f /tmp/e2e_host_key
    cat >/tmp/e2e_sshd_config <<EOF
Port ${SSHD_PORT}
ListenAddress 127.0.0.1
HostKey /tmp/e2e_host_key
PidFile /tmp/e2e_sshd.pid
UsePAM no
PasswordAuthentication yes
PubkeyAuthentication no
KbdInteractiveAuthentication no
Subsystem sftp /usr/lib/openssh/sftp-server
EOF
    /usr/sbin/sshd -f /tmp/e2e_sshd_config -E /tmp/e2e_sshd.log
}

if [[ "${1:-}" != "--inside" ]]; then
    run_in_docker
fi

SRC="${SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

install_packages
start_sshd

export TRANSITUS_SFTP_E2E=1 \
    TRANSITUS_SFTP_E2E_HOST=localhost \
    TRANSITUS_SFTP_E2E_PORT="${SSHD_PORT}" \
    TRANSITUS_SFTP_E2E_USER="${TEST_USER}" \
    TRANSITUS_SFTP_E2E_HOST_KEY_FILE=/tmp/e2e_host_key.pub

cd "${SRC}"
cargo test --locked -p transitus-ssh --test sftp_e2e -- --ignored --nocapture
echo "sftp e2e: ok"
