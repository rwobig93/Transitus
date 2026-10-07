#!/usr/bin/env bash
# Signs the release manifest with the protected minisign key (ci/release.yml `sign-manifest`).
#
# Usage: scripts/release/sign-manifest.sh [manifest-path]
#   manifest-path  defaults to target/release/release-manifest.json
#
# Environment:
#   MINISIGN_SECRET_KEY_B64  required - the minisign secret key file, base64-encoded to one
#                            line (protected+masked CI/CD variable)
#   MINISIGN_KEY_PASSWORD    required - the secret key's password (protected+masked)
#   MINISIGN_PUBLIC_KEY      optional - public key the signature must verify against after
#                            signing; defaults to packaging/keys/transitus.pub
#   CI_COMMIT_TAG            optional - recorded in the signature's trusted comment; when set
#                            (a tag pipeline) the manifest must carry non-empty release notes
#
# Produces <manifest-path>.minisig next to the manifest. The whole file is signed, so its
# `release_notes` (embedded by `xtask release-manifest --notes-file`) are covered too. In a tag
# pipeline a manifest without them is refused before any secret is touched: the update client
# shows only signed notes, so a release must never go out without them.
#
# Secret handling, in order of what could go wrong:
# - Never traced: `set +x` is forced below; do not add `set -x` or `bash -x` anywhere.
# - Fails closed before touching anything if either secret is missing or empty.
# - The key is decoded into a private (0700) directory, preferring /dev/shm (tmpfs, never
#   written to disk) and never inside the project directory (which the Docker executor
#   keeps on a volume). The directory is removed by an EXIT trap that also fires on
#   INT/TERM/HUP; ci/release.yml's after_script removes the same mktemp pattern again in
#   case the shell is killed outright.
# - The password reaches minisign only through a stdin pipe from the `printf` builtin, so
#   it is never an argument of any process. minisign itself runs with both secrets removed
#   from its environment.
# - Nothing prints either secret or the decoded key; minisign's own output is only its
#   password prompt and progress line.
set +x
set -euo pipefail

RELEASE_SCRIPT="sign-manifest"
# shellcheck source=scripts/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

manifest="${1:-target/release/release-manifest.json}"
public_key="${MINISIGN_PUBLIC_KEY:-packaging/keys/transitus.pub}"

[ -f "$manifest" ] || release_fail "manifest '${manifest}' does not exist"
# xtask writes pretty JSON with `release_notes` as a top-level string; a value starting with
# anything but the closing quote is non-empty.
if [ -n "${CI_COMMIT_TAG:-}" ] && ! grep -Eq '^  "release_notes": "[^"]' "$manifest"; then
    release_fail "${manifest} has no release_notes; run xtask release-manifest with --notes-file"
fi

release_require_env MINISIGN_SECRET_KEY_B64 MINISIGN_KEY_PASSWORD
release_require_cmd minisign base64 mktemp
[ -f "$public_key" ] || release_fail "public key '${public_key}' does not exist"

key_dir=""
cleanup() {
    if [ -n "$key_dir" ] && [ -d "$key_dir" ]; then
        rm -rf -- "$key_dir"
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

umask 077
tmp_root="${TMPDIR:-/tmp}"
if [ -d /dev/shm ] && [ -w /dev/shm ]; then
    tmp_root=/dev/shm
fi
key_dir="$(mktemp -d "${tmp_root}/transitus-sign.XXXXXXXX")"
chmod 700 "$key_dir"
key_file="${key_dir}/transitus.key"

if ! printf '%s' "$MINISIGN_SECRET_KEY_B64" | base64 -d >"$key_file" 2>/dev/null; then
    release_fail "MINISIGN_SECRET_KEY_B64 is not valid base64"
fi
chmod 600 "$key_file"
unset MINISIGN_SECRET_KEY_B64

# Sanity-check the decoded file's shape without printing any of it.
first_line="$(head -n 1 "$key_file" | tr -d '\r')"
if [ "${first_line#untrusted comment:}" = "$first_line" ]; then
    release_fail "decoded MINISIGN_SECRET_KEY_B64 is not a minisign secret key file"
fi
unset first_line

trusted_comment="timestamp:$(date -u +%s) file:$(basename "$manifest") tag:${CI_COMMIT_TAG:-local}"

release_log "signing ${manifest}"
if ! printf '%s' "$MINISIGN_KEY_PASSWORD" |
    env -u MINISIGN_KEY_PASSWORD -u MINISIGN_SECRET_KEY_B64 \
        minisign -S -s "$key_file" -m "$manifest" -t "$trusted_comment"; then
    release_fail "minisign could not sign ${manifest} (wrong password or corrupt key?)"
fi
unset MINISIGN_KEY_PASSWORD

# The key is no longer needed; remove it now rather than waiting for the trap.
cleanup
key_dir=""

# Refuse to hand on a signature the committed public key cannot verify (catches a CI
# variable holding a different key than packaging/keys/transitus.pub).
if ! minisign -V -p "$public_key" -m "$manifest"; then
    release_fail "signature does not verify against ${public_key}"
fi
release_log "wrote ${manifest}.minisig (verified against ${public_key})"
