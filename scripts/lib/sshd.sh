# OpenSSH server helpers for the e2e scripts that run inside a Debian/Ubuntu container as root
# (sourced, not run).
#
#   TEST_USER      the account the tests log in as, default tuser
#   TEST_PASSWORD  its password, the one the fixtures use everywhere (`hunter2`); the account only
#                  exists inside the throwaway container
#   SSHD_PORT      the port sshd listens on (127.0.0.1), default 2222
#
# sshd_install_packages [package...]  installs sshd and what building transitus-ssh needs on Linux
#                                     (FIDO over hidapi, and pcsc-sys through transitus-smartcard),
#                                     plus the extra packages
# sshd_create_user                    creates TEST_USER with TEST_PASSWORD
# sshd_start [config line...]         writes the host key /tmp/e2e_host_key and the config
#                                     /tmp/e2e_sshd_config (password sign-in, the extra lines
#                                     appended) and starts sshd, logging to /tmp/e2e_sshd.log

TEST_USER="${TEST_USER:-tuser}"
TEST_PASSWORD="${TEST_PASSWORD:-hunter2}"
SSHD_PORT="${SSHD_PORT:-2222}"

sshd_install_packages() {
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        openssh-server libudev-dev libpcsclite-dev pkg-config "$@" >/dev/null
}

sshd_create_user() {
    id "${TEST_USER}" >/dev/null 2>&1 || useradd -m -s /bin/bash "${TEST_USER}"
    echo "${TEST_USER}:${TEST_PASSWORD}" | chpasswd
}

sshd_start() {
    mkdir -p /run/sshd
    ssh-keygen -q -t ed25519 -N '' -f /tmp/e2e_host_key
    {
        cat <<EOF
Port ${SSHD_PORT}
ListenAddress 127.0.0.1
HostKey /tmp/e2e_host_key
PidFile /tmp/e2e_sshd.pid
UsePAM no
PasswordAuthentication yes
KbdInteractiveAuthentication no
EOF
        (($# == 0)) || printf '%s\n' "$@"
    } >/tmp/e2e_sshd_config
    /usr/sbin/sshd -f /tmp/e2e_sshd_config -E /tmp/e2e_sshd.log
}
