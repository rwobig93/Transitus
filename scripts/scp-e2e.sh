#!/usr/bin/env bash
# OpenSSH interop test and benchmark for the SCP client (crates/transitus-ssh/tests/scp_e2e.rs).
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
# A third test replaces files in the shells of two accounts, one with bash, GNU coreutils and
# `noclobber` set and one with BusyBox only: names taken during the upload, a folder and a file
# that cannot be written, a disk too small for two copies (a tmpfs) and a last step that failed.
# The unit tests of these commands run here too, because they need a Unix `sh`.
#
# The test also transfers a big file each way and prints `scp-bench:` lines; the script copies
# them to the summary at the end (no pass/fail threshold). Nothing here touches the host: it all
# lives in the container.
#
# Usage:
#   scripts/scp-e2e.sh            run on a host with Docker (starts the container)
#   scripts/scp-e2e.sh --inside   run inside a Debian/Ubuntu container as root, with the
#                                 workspace at $SRC (default: the repository root), a Rust
#                                 toolchain on PATH and an empty tmpfs of 64 MiB that everyone
#                                 can write to at /small (this is what the first form runs)
#
# Environment (Docker form):
#   SCP_E2E_IMAGE      container image, default RUST_IMAGE in scripts/lib/docker.sh
#   SCP_E2E_TARGET     named Docker volume for cargo's target dir, default transitus-scp-target
#   SCP_E2E_BENCH_MIB  size of the benchmark transfer in MiB, default 64
set -euo pipefail
# shellcheck source=scripts/lib/docker.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/docker.sh"
RUST_IMAGE="${SCP_E2E_IMAGE:-$RUST_IMAGE}"

# shellcheck source=scripts/lib/sshd.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/sshd.sh"

# A key for the real scp client, so it needs no password prompt.
create_client_key() {
    ssh-keygen -q -t ed25519 -N '' -f /tmp/e2e_client_key
    install -d -m 700 -o "${TEST_USER}" -g "${TEST_USER}" "/home/${TEST_USER}/.ssh"
    install -m 600 -o "${TEST_USER}" -g "${TEST_USER}" /tmp/e2e_client_key.pub \
        "/home/${TEST_USER}/.ssh/authorized_keys"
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
    docker_rust_run "${SCP_E2E_TARGET:-transitus-scp-target}" scp-e2e.sh \
        -e "SCP_E2E_BENCH_MIB=${SCP_E2E_BENCH_MIB:-64}" --tmpfs /small:size=64m,mode=1777
fi

SRC="${SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

mountpoint -q /small || { echo "scp e2e: no tmpfs at /small" >&2; exit 1; }

# An account whose shell and programs are BusyBox, plus the `scp` every server needs.
create_busybox_user() {
    install -d "${BUSYBOX_DIR}"
    busybox --install -s "${BUSYBOX_DIR}"
    ln -sf /usr/bin/scp "${BUSYBOX_DIR}/scp"
    TEST_USER="${BUSYBOX_USER}" sshd_create_user
    usermod -s "${BUSYBOX_DIR}/sh" "${BUSYBOX_USER}"
}

BUSYBOX_USER=bbuser
BUSYBOX_DIR=/opt/busybox

# openssh-client brings the legacy `scp` binary.
sshd_install_packages openssh-client busybox
sshd_create_user
# bash reads this file for the commands of an SSH session too.
echo 'set -o noclobber' >"/home/${TEST_USER}/.bashrc"
create_busybox_user
create_client_key
sshd_start "PubkeyAuthentication yes" "Match User ${BUSYBOX_USER}" "SetEnv PATH=${BUSYBOX_DIR}"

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
    TRANSITUS_SCP_E2E_BUSYBOX_USER="${BUSYBOX_USER}" \
    TRANSITUS_SCP_E2E_SMALL_DISK=/small \
    TRANSITUS_SCP_E2E_BENCH_MIB="${SCP_E2E_BENCH_MIB:-64}"

cd "${SRC}"
cargo test --locked -p transitus-ssh --lib scp::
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
