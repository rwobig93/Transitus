#!/usr/bin/env bash
# OpenSSH interop test and benchmark for the SCP client (5-12, crates/transitus-ssh/tests/scp_e2e.rs).
#
# Starts a real OpenSSH sshd inside a Debian container (its stock `scp` is the legacy sink and
# source the client talks to) and checks both directions against the real `scp -O` client:
#
#   1. the real `scp -O` client uploads a file; the test downloads it with our client and
#      compares checksums;
#   2. the test uploads files and a tree (with `-p` times) with our client and checks them on the
#      server itself;
#   3. afterwards the real `scp -O -r -p` client downloads what our client uploaded and this script
#      compares checksums, file lists and modification times.
#
# The sshd config has no `Subsystem sftp` line, so the server refuses SFTP like a device without
# it; a second test checks the shell file system there (list, mkdir, rename, chmod, rmdir, rm
# through bash and GNU coreutils, with names that need quoting).
#
# The test also transfers a big file each way and prints `scp-bench:` lines; the script copies
# them to the summary at the end (no pass/fail threshold). Nothing here touches the host: it all
# lives in the container.
#
# Usage:
#   scripts/scp-e2e.sh            run on a host with Docker (starts the container)
#   scripts/scp-e2e.sh --inside   run inside a Debian/Ubuntu container as root, with the
#                                 workspace at $SRC (default: the repository root) and a Rust
#                                 toolchain on PATH (this is what the first form runs)
#
# Environment (Docker form):
#   SCP_E2E_IMAGE      container image, default public.ecr.aws/docker/library/rust:1.98.1-bookworm
#   SCP_E2E_TARGET     named Docker volume for cargo's target dir, default transitus-scp-target
#   SCP_E2E_BENCH_MIB  size of the benchmark transfer in MiB, default 64
set -euo pipefail

TEST_USER="tuser"
# The test logs in with the password the fixtures use everywhere (`hunter2`); the account only
# exists inside the throwaway container. The real scp client uses a key.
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
        -v "${SCP_E2E_TARGET:-transitus-scp-target}:/target" \
        -e CARGO_TARGET_DIR=/target -e SRC=/src \
        -e "SCP_E2E_BENCH_MIB=${SCP_E2E_BENCH_MIB:-64}" \
        -w /src "${SCP_E2E_IMAGE:-public.ecr.aws/docker/library/rust:1.98.1-bookworm}" \
        bash /src/scripts/scp-e2e.sh --inside
}

install_packages() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # openssh-server brings sshd and (through openssh-client) the legacy `scp` binary; the -dev
    # packages are what building transitus-ssh needs on Linux (FIDO over hidapi, and pcsc-sys
    # through transitus-smartcard, which pkg-config must find).
    apt-get install -y -qq --no-install-recommends \
        openssh-server openssh-client libudev-dev libpcsclite-dev pkg-config >/dev/null
}

start_sshd() {
    id "${TEST_USER}" >/dev/null 2>&1 || useradd -m -s /bin/bash "${TEST_USER}"
    echo "${TEST_USER}:${TEST_PASSWORD}" | chpasswd

    # A key for the real scp client, so it needs no password prompt.
    ssh-keygen -q -t ed25519 -N '' -f /tmp/e2e_client_key
    install -d -m 700 -o "${TEST_USER}" -g "${TEST_USER}" "/home/${TEST_USER}/.ssh"
    install -m 600 -o "${TEST_USER}" -g "${TEST_USER}" /tmp/e2e_client_key.pub \
        "/home/${TEST_USER}/.ssh/authorized_keys"

    mkdir -p /run/sshd
    ssh-keygen -q -t ed25519 -N '' -f /tmp/e2e_host_key
    cat >/tmp/e2e_sshd_config <<EOF
Port ${SSHD_PORT}
ListenAddress 127.0.0.1
HostKey /tmp/e2e_host_key
PidFile /tmp/e2e_sshd.pid
UsePAM no
PasswordAuthentication yes
PubkeyAuthentication yes
KbdInteractiveAuthentication no
EOF
    /usr/sbin/sshd -f /tmp/e2e_sshd_config -E /tmp/e2e_sshd.log
}

# The real scp client, forced to the legacy protocol (`-O`), as the user.
real_scp() {
    scp -O -q -P "${SSHD_PORT}" -i /tmp/e2e_client_key \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@"
}

# A tree's listing: kind, path, size (files only) and modification time in seconds.
tree_listing() {
    (cd "$1" && find . \( -type f -printf 'f %p %s %T@\n' \) -o \( -type d -printf 'd %p - %T@\n' \) |
        sed 's/\.[0-9]*$//' | sort)
}

if [[ "${1:-}" != "--inside" ]]; then
    run_in_docker
fi

SRC="${SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

install_packages
start_sshd

home="/home/${TEST_USER}"
work="$(mktemp -d)"

# 1. The real client uploads; the test downloads it.
head -c $((4 * 1024 * 1024 + 123)) /dev/urandom >"${work}/real.bin"
real_scp "${work}/real.bin" "${TEST_USER}@localhost:${home}/real.bin"
real_sha="$(sha256sum "${work}/real.bin" | cut -d' ' -f1)"

export TRANSITUS_SCP_E2E=1 \
    TRANSITUS_SCP_E2E_HOST=localhost \
    TRANSITUS_SCP_E2E_PORT="${SSHD_PORT}" \
    TRANSITUS_SCP_E2E_USER="${TEST_USER}" \
    TRANSITUS_SCP_E2E_HOST_KEY_FILE=/tmp/e2e_host_key.pub \
    TRANSITUS_SCP_E2E_REAL_FILE="${home}/real.bin" \
    TRANSITUS_SCP_E2E_REAL_SHA256="${real_sha}" \
    TRANSITUS_SCP_E2E_BENCH_MIB="${SCP_E2E_BENCH_MIB:-64}"

cd "${SRC}"
cargo test --locked -p transitus-ssh --test scp_e2e -- --ignored --nocapture --test-threads 1 | tee "${work}/test.log"

# 3. The real client downloads what our client uploaded.
real_scp "${TEST_USER}@localhost:${home}/scp-e2e/data.bin" "${work}/data.bin"
real_scp -r -p "${TEST_USER}@localhost:${home}/scp-e2e/tree" "${work}/tree"
real_scp "${TEST_USER}@localhost:${home}/scp-e2e/big.bin" "${work}/big.bin"

server_sha() { su "${TEST_USER}" -c "sha256sum '${home}/scp-e2e/$1'" | cut -d' ' -f1; }
for name in data.bin big.bin; do
    [[ "$(sha256sum "${work}/${name}" | cut -d' ' -f1)" == "$(server_sha "${name}")" ]] || {
        echo "scp e2e: ${name} downloaded by the real scp differs from the server's copy" >&2
        exit 1
    }
done
# The tree the real client got equals the tree on the server (sizes and times).
diff <(tree_listing "${work}/tree") <(tree_listing "${home}/scp-e2e/tree") || {
    echo "scp e2e: the real scp's copy of the tree differs from the server's" >&2
    exit 1
}
# And our client's upload arrived intact: a known byte of the tree.
[[ "$(cat "${work}/tree/a.txt")" == "alpha" ]] || { echo "scp e2e: tree/a.txt wrong" >&2; exit 1; }

echo "---- scp e2e summary"
grep '^scp-bench:' "${work}/test.log" || true
echo "scp e2e: ok"
