#!/usr/bin/env bash
# FTP and FTPS interop test for the FTP client (21-16, crates/transitus-ftp/tests/ftp_e2e.rs).
#
# Starts real vsftpd and ProFTPD servers inside a Debian/Ubuntu container and runs the ignored
# tests against each server and mode: list, stat, upload and download with checksums, resume,
# conflict policies, mkdir/rename/delete, passive and active mode, and for explicit FTPS the
# certificate prompt and pin handling. Nothing here touches the host: it all lives in the
# container, one server at a time because the Debian packages conflict (both provide
# `ftp-server`). IIS FTP is not covered and stays a manual check.
#
# Cases (server, port, mode, listing the client is expected to use):
#   vsftpd    2121  plain         LIST (vsftpd has no MLSD)
#   proftpd   2122  plain         MLSD
#   vsftpd    2123  explicit FTPS LIST
#   proftpd   2124  explicit FTPS MLSD
#   proftpd   2125  plain         LIST (ProFTPD with FactsAdvertise off, so no MLST in FEAT)
#
# Usage:
#   scripts/ftp-e2e.sh            run on a host with Docker (starts the container)
#   scripts/ftp-e2e.sh --inside   run inside a Debian/Ubuntu container as root, with the
#                                 workspace at $SRC (default: the repository root) and a Rust
#                                 toolchain on PATH (this is what the first form runs, and what
#                                 the `ftp-interop` CI job runs)
#
# Environment (Docker form):
#   FTP_E2E_IMAGE   container image, default public.ecr.aws/docker/library/rust:1.98.1-bookworm
#   FTP_E2E_TARGET  named Docker volume for cargo's target dir, default transitus-ftp-target
set -euo pipefail

TEST_USER="tuser"
# The test logs in with the password the fixtures use everywhere (`hunter2`); the account only
# exists inside the throwaway container.
TEST_PASSWORD="hunter2"
SEED_TEXT=$'seed file for the ftp interop test\n'
WORK_DIR=/tmp/transitus-ftp-e2e
HOST=127.0.0.1

# server:port:tls:listing
CASES=(
    "vsftpd:2121:none:list"
    "proftpd:2122:none:mlsd"
    "vsftpd:2123:explicit:list"
    "proftpd:2124:explicit:mlsd"
    "proftpd:2125:none:list"
)

run_in_docker() {
    local repo_root
    repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
        repo_root="$(cd "$repo_root" && pwd -W)"
        export MSYS_NO_PATHCONV=1
    fi
    exec docker run --rm \
        -v "${repo_root}:/src:ro" \
        -v "${FTP_E2E_TARGET:-transitus-ftp-target}:/target" \
        -e CARGO_TARGET_DIR=/target -e SRC=/src \
        -w /src "${FTP_E2E_IMAGE:-public.ecr.aws/docker/library/rust:1.98.1-bookworm}" \
        bash /src/scripts/ftp-e2e.sh --inside
}

install_build_packages() {
    export DEBIAN_FRONTEND=noninteractive
    # A package that installs a daemon must not start it on port 21 (the servers are started
    # with the configurations below).
    printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
    chmod +x /usr/sbin/policy-rc.d
    apt-get update -qq
    # The -dev packages are what building transitus-ssh (a dependency of transitus-ftp) needs on
    # Linux: FIDO over hidapi, and pcsc-sys through transitus-smartcard.
    apt-get install -y -qq --no-install-recommends \
        openssl libudev-dev libpcsclite-dev pkg-config >/dev/null
}

# vsftpd and ProFTPD conflict (both provide `ftp-server`), so one is installed at a time.
# proftpd-mod-crypto carries mod_tls.
server_packages() {
    case "$1" in
        vsftpd) echo "vsftpd" ;;
        proftpd) echo "proftpd-core proftpd-mod-crypto" ;;
    esac
}

install_server() {
    # shellcheck disable=SC2046
    apt-get install -y -qq --no-install-recommends $(server_packages "$1") >/dev/null
}

remove_server() {
    # shellcheck disable=SC2046
    apt-get purge -y -qq $(server_packages "$1") >/dev/null
}

create_user() {
    id "${TEST_USER}" >/dev/null 2>&1 || useradd -m -s /bin/bash "${TEST_USER}"
    echo "${TEST_USER}:${TEST_PASSWORD}" | chpasswd
    local home
    home="$(getent passwd "${TEST_USER}" | cut -d: -f6)"
    printf '%s' "${SEED_TEXT}" >"${home}/seed.txt"
    mkdir -p "${home}/seed-dir"
    chown -R "${TEST_USER}:" "${home}"
}

make_certificate() {
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=localhost" \
        -addext "subjectAltName=IP:${HOST},DNS:localhost" \
        -keyout "${WORK_DIR}/key.pem" -out "${WORK_DIR}/cert.pem" 2>/dev/null
    local hex
    hex="$(openssl x509 -in "${WORK_DIR}/cert.pem" -noout -fingerprint -sha256 \
        | sed 's/^.*=//; s/://g' | tr 'A-F' 'a-f')"
    CERT_FINGERPRINT="sha256:${hex}"
}

# start_vsftpd <port> <tls: none|explicit> (the listing argument is ignored: vsftpd has no MLSD)
start_vsftpd() {
    local port="$1" tls="$2" conf="${WORK_DIR}/vsftpd-$1.conf"
    cat >"${conf}" <<EOF
listen=YES
listen_ipv6=NO
listen_address=${HOST}
listen_port=${port}
background=NO
anonymous_enable=NO
local_enable=YES
write_enable=YES
local_umask=022
chmod_enable=YES
use_localtime=YES
pam_service_name=vsftpd
seccomp_sandbox=NO
secure_chroot_dir=/var/run/vsftpd/empty
vsftpd_log_file=${WORK_DIR}/vsftpd-${port}.log
xferlog_enable=YES
xferlog_std_format=NO
log_ftp_protocol=YES
pasv_enable=YES
pasv_address=${HOST}
pasv_min_port=$((port + 1000))
pasv_max_port=$((port + 1009))
EOF
    if [[ "${tls}" == explicit ]]; then
        cat >>"${conf}" <<EOF
ssl_enable=YES
force_local_logins_ssl=YES
force_local_data_ssl=YES
rsa_cert_file=${WORK_DIR}/cert.pem
rsa_private_key_file=${WORK_DIR}/key.pem
require_ssl_reuse=NO
ssl_sslv2=NO
ssl_sslv3=NO
EOF
    fi
    mkdir -p /var/run/vsftpd/empty
    /usr/sbin/vsftpd "${conf}" &
    PIDS+=("$!")
}

# start_proftpd <port> <tls: none|explicit> <listing: mlsd|list> (list turns MLST off in FEAT)
start_proftpd() {
    local port="$1" tls="$2" facts=on conf="${WORK_DIR}/proftpd-$1.conf"
    [[ "$3" == mlsd ]] || facts=off
    cat >"${conf}" <<EOF
ServerName "transitus ftp e2e"
ServerType standalone
DefaultServer on
DefaultAddress ${HOST}
Port ${port}
UseIPv6 off
UseReverseDNS off
DelayEngine off
Umask 022
User proftpd
Group nogroup
MaxInstances 30
RequireValidShell off
AuthOrder mod_auth_unix.c
PidFile ${WORK_DIR}/proftpd-${port}.pid
ScoreboardFile ${WORK_DIR}/proftpd-${port}.scoreboard
SystemLog ${WORK_DIR}/proftpd-${port}.log
TransferLog ${WORK_DIR}/proftpd-${port}.xfer
PassivePorts $((port + 1000)) $((port + 1009))
MasqueradeAddress ${HOST}
AllowOverwrite on
AllowStoreRestart on
AllowRetrieveRestart on
FactsAdvertise ${facts}
EOF
    if [[ "${tls}" == explicit ]]; then
        cat >>"${conf}" <<EOF
ModulePath /usr/lib/proftpd
LoadModule mod_tls.c
<IfModule mod_tls.c>
    TLSEngine on
    TLSLog ${WORK_DIR}/proftpd-${port}.tls.log
    TLSProtocol TLSv1.2 TLSv1.3
    TLSRSACertificateFile ${WORK_DIR}/cert.pem
    TLSRSACertificateKeyFile ${WORK_DIR}/key.pem
    TLSRequired on
    TLSVerifyClient off
    TLSOptions NoSessionReuseRequired
</IfModule>
EOF
    fi
    /usr/sbin/proftpd --nodaemon --config "${conf}" >"${WORK_DIR}/proftpd-${port}.out.log" 2>&1 &
    PIDS+=("$!")
}

# Waits until port $1 answers with an FTP greeting.
wait_for_banner() {
    local port="$1"
    for _ in $(seq 1 30); do
        if timeout 3 bash -c 'exec 3<>"/dev/tcp/$0/$1"; head -c 3 <&3' "${HOST}" "${port}" 2>/dev/null \
            | grep -q 220; then
            return 0
        fi
        sleep 1
    done
    echo "ftp e2e: ${HOST}:${port} never answered with a 220 greeting" >&2
    return 1
}

stop_servers() {
    for pid in "${PIDS[@]}"; do
        kill "${pid}" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    PIDS=()
}

cleanup() {
    local status=$?
    stop_servers
    rm -f /usr/sbin/policy-rc.d
    if [[ "${status}" != 0 ]]; then
        local log
        for log in "${WORK_DIR}"/*.log; do
            [[ -f "${log}" ]] || continue
            echo "--- ${log} (last 15 lines) ---" >&2
            tail -n 15 "${log}" >&2
        done
    fi
}

run_case() {
    local server="$1" port="$2" tls="$3" listing="$4"
    echo "==> ${server} on port ${port}: tls=${tls} listing=${listing}"
    TRANSITUS_FTP_E2E=1 \
        TRANSITUS_FTP_E2E_SERVER="${server}" \
        TRANSITUS_FTP_E2E_HOST="${HOST}" \
        TRANSITUS_FTP_E2E_PORT="${port}" \
        TRANSITUS_FTP_E2E_USER="${TEST_USER}" \
        TRANSITUS_FTP_E2E_TLS="${tls}" \
        TRANSITUS_FTP_E2E_LISTING="${listing}" \
        TRANSITUS_FTP_E2E_CERT_FINGERPRINT="${CERT_FINGERPRINT}" \
        cargo test --locked -p transitus-ftp --test ftp_e2e -- --ignored --nocapture --test-threads=1
}

if [[ "${1:-}" != "--inside" ]]; then
    run_in_docker
fi

if [[ "$(id -u)" != 0 ]]; then
    echo "ftp e2e: --inside installs packages and creates a user, so it needs root (use a container)" >&2
    exit 1
fi

SRC="${SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
PIDS=()
CERT_FINGERPRINT=""
trap cleanup EXIT

install_build_packages
mkdir -p "${WORK_DIR}"
create_user
make_certificate

cd "${SRC}"
cargo test --locked -p transitus-ftp --test ftp_e2e --no-run
for server in vsftpd proftpd; do
    install_server "${server}"
    for spec in "${CASES[@]}"; do
        IFS=: read -r name port tls listing <<<"${spec}"
        [[ "${name}" == "${server}" ]] || continue
        "start_${server}" "${port}" "${tls}" "${listing}"
    done
    for spec in "${CASES[@]}"; do
        IFS=: read -r name port _ _ <<<"${spec}"
        if [[ "${name}" == "${server}" ]]; then wait_for_banner "${port}"; fi
    done
    for spec in "${CASES[@]}"; do
        IFS=: read -r name port tls listing <<<"${spec}"
        if [[ "${name}" == "${server}" ]]; then run_case "${name}" "${port}" "${tls}" "${listing}"; fi
    done
    stop_servers
    remove_server "${server}"
done
echo "ftp e2e: ok"
