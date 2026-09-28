#!/usr/bin/env bash
# Shared helpers for the release scripts in scripts/release/ (sourced, not executed).
#
# Every release script is a thin, locally runnable wrapper around git/minisign/curl/glab
# steps that cannot live in xtask without putting a secret in scope of Rust compilation
# (see docs/dev/release-process.md). Keep logic here generic: logging, failing closed and
# checking required environment variables without ever printing their values.

# Name used as the log prefix; each script sets RELEASE_SCRIPT before sourcing.
: "${RELEASE_SCRIPT:=release}"

release_log() {
    printf '%s: %s\n' "$RELEASE_SCRIPT" "$*"
}

release_fail() {
    printf '%s: error: %s\n' "$RELEASE_SCRIPT" "$*" >&2
    exit 1
}

# Fails closed unless every named variable is set and non-empty. Only the variable names
# are ever printed, never their values.
release_require_env() {
    local name
    for name in "$@"; do
        if [ -z "${!name:-}" ]; then
            release_fail "required variable ${name} is missing or empty"
        fi
    done
}

# Fails unless every named command is on PATH.
release_require_cmd() {
    local cmd
    for cmd in "$@"; do
        command -v "$cmd" >/dev/null 2>&1 || release_fail "required command '${cmd}' is not on PATH"
    done
}

# Strict release version: MAJOR.MINOR.PATCH, matching the v* tag rule in ci/release.yml.
release_is_version() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
}
