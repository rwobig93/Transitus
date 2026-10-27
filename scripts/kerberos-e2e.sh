#!/usr/bin/env bash
# Real-KDC gssapi-with-mic end-to-end test for 5-10 (crates/transitus-ssh/tests/kerberos_e2e.rs).
#
# Builds a throwaway MIT krb5 KDC and an OpenSSH server with GSSAPI inside a Debian container,
# gets a ticket for a test user and runs the ignored test against it. Nothing here touches the
# host: it all lives in the container.
#
# Usage:
#   scripts/kerberos-e2e.sh            run on a host with Docker (starts the container)
#   scripts/kerberos-e2e.sh --inside   run inside a Debian/Ubuntu container as root, with the
#                                      workspace at $SRC (default: the repository root) and a
#                                      Rust toolchain on PATH (this is what the first form runs)
#
# Environment (Docker form):
#   KRB5_E2E_IMAGE   container image, default public.ecr.aws/docker/library/rust:1.98.1-bookworm
#   KRB5_E2E_TARGET  named Docker volume for cargo's target dir, default transitus-krb5-target
set -euo pipefail

REALM="TRANSITUS.TEST"
TEST_USER="tuser"
TEST_PASSWORD="tuser-pass"
SSHD_PORT=2222

if [[ "${1:-}" != "--inside" ]]; then
    repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
        repo_root="$(cd "$repo_root" && pwd -W)"
        export MSYS_NO_PATHCONV=1
    fi
    exec docker run --rm \
        -v "${repo_root}:/src:ro" \
        -v "${KRB5_E2E_TARGET:-transitus-krb5-target}:/target" \
        -e CARGO_TARGET_DIR=/target -e SRC=/src \
        -w /src "${KRB5_E2E_IMAGE:-public.ecr.aws/docker/library/rust:1.98.1-bookworm}" \
        bash /src/scripts/kerberos-e2e.sh --inside
fi

SRC="${SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    krb5-kdc krb5-admin-server krb5-user libgssapi-krb5-2 openssh-server \
    libpcsclite-dev libudev-dev pkg-config >/dev/null

cat >/etc/krb5.conf <<EOF
[libdefaults]
    default_realm = ${REALM}
    dns_canonicalize_hostname = false
    rdns = false
    dns_lookup_kdc = false
    dns_lookup_realm = false

[realms]
    ${REALM} = {
        kdc = 127.0.0.1
        admin_server = 127.0.0.1
    }

[domain_realm]
    localhost = ${REALM}
    .localhost = ${REALM}
EOF
mkdir -p /etc/krb5kdc
printf '*/admin@%s *\n' "${REALM}" >/etc/krb5kdc/kadm5.acl

kdb5_util create -s -P kdc-master-pass >/dev/null
kadmin.local -q "addprinc -pw ${TEST_PASSWORD} ${TEST_USER}@${REALM}" >/dev/null
kadmin.local -q "addprinc -randkey host/localhost@${REALM}" >/dev/null
kadmin.local -q "ktadd -k /etc/krb5.keytab host/localhost@${REALM}" >/dev/null
krb5kdc

id "${TEST_USER}" >/dev/null 2>&1 || useradd -m -s /bin/bash "${TEST_USER}"
usermod -p '*' "${TEST_USER}" # unlock the account for sshd without giving it a password

# A throwaway user key for the test that falls through from a failed GSSAPI exchange to publickey.
ssh-keygen -q -t ed25519 -N '' -f /tmp/e2e_user_key
user_home="$(getent passwd "${TEST_USER}" | cut -d: -f6)"
install -d -m 700 -o "${TEST_USER}" -g "${TEST_USER}" "${user_home}/.ssh"
install -m 600 -o "${TEST_USER}" -g "${TEST_USER}" /tmp/e2e_user_key.pub "${user_home}/.ssh/authorized_keys"

mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f /tmp/e2e_host_key
cat >/tmp/e2e_sshd_config <<EOF
Port ${SSHD_PORT}
ListenAddress 127.0.0.1
HostKey /tmp/e2e_host_key
PidFile /tmp/e2e_sshd.pid
UsePAM no
GSSAPIAuthentication yes
GSSAPIStrictAcceptorCheck no
PasswordAuthentication no
PubkeyAuthentication yes
KbdInteractiveAuthentication no
AuthorizedKeysFile .ssh/authorized_keys
EOF
/usr/sbin/sshd -f /tmp/e2e_sshd_config -E /tmp/e2e_sshd.log

export KRB5CCNAME=FILE:/tmp/e2e_krb5cc
printf '%s\n' "${TEST_PASSWORD}" | kinit "${TEST_USER}@${REALM}" >/dev/null
klist

# The test authenticates with the default KerberosConfig, i.e. delegation off.
export TRANSITUS_KRB5_E2E=1 \
    TRANSITUS_KRB5_E2E_HOST=localhost \
    TRANSITUS_KRB5_E2E_PORT="${SSHD_PORT}" \
    TRANSITUS_KRB5_E2E_USER="${TEST_USER}" \
    TRANSITUS_KRB5_E2E_HOST_KEY_FILE=/tmp/e2e_host_key.pub \
    TRANSITUS_KRB5_E2E_USER_KEY_FILE=/tmp/e2e_user_key

cd "${SRC}"
cargo test --locked -p transitus-ssh --test kerberos_e2e -- --ignored --nocapture
echo "kerberos e2e: ok"
