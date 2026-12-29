#!/usr/bin/env bash
# Installs or unpacks one Linux package in a clean environment and checks the shipped CLI
# reports the stamped version (ci/package.yml smoke:deb, smoke:appimage, smoke:tarball).
#
# Usage: scripts/ci/smoke-linux.sh <deb|appimage|tarball> <package-file> [expected-version]
#   deb        apt-get install the file (resolving dependencies), run transitus-cli from PATH,
#              then remove the package and require /usr/bin/transitus-cli to be gone
#   appimage   extract it (no FUSE needed), run usr/bin/transitus-cli from the extracted tree,
#              and run the AppImage itself with --appimage-extract-and-run --version, which
#              reaches the GUI binary through AppRun
#   tarball    extract it, run the transitus-cli inside, import native modules with the bundled
#              python3 and start it through its python and pip names
# The expected version defaults to CI_COMMIT_TAG without its v, else 0.0.0-dev (the stamp the
# package build used). `transitus-cli --version` must print exactly `transitus <version>`.
#
# deb mode installs with apt-get, so it needs root and a package index; run it in a disposable
# container. The other modes only write below a temporary directory.
# Exit: 0 on success, 1 on a failed check, 2 on a bad argument.
set +x
set -euo pipefail

log() { printf 'smoke-linux: %s\n' "$*"; }
fail() { printf 'smoke-linux: error: %s\n' "$*" >&2; exit "${2:-1}"; }

[ $# -eq 2 ] || [ $# -eq 3 ] || fail "usage: smoke-linux.sh <deb|appimage|tarball> <package-file> [expected-version]" 2
mode="$1"
package="$2"
version="${3:-${CI_COMMIT_TAG:-}}"
version="${version#v}"
version="${version:-0.0.0-dev}"
[ -f "$package" ] || fail "no such package: $package" 2
package="$(cd "$(dirname "$package")" && pwd)/$(basename "$package")"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Fails unless `<cli> --version` prints exactly `transitus <version>`.
check_version() {
    local cli="$1" output
    [ -x "$cli" ] || fail "$cli is missing or not executable"
    output="$("$cli" --version)" || fail "$cli --version exited with status $?"
    [ "$output" = "transitus ${version}" ] ||
        fail "$cli --version printed '${output}', expected 'transitus ${version}'"
    log "$cli reports: ${output}"
}

case "$mode" in
deb)
    [ "$(id -u)" -eq 0 ] || fail "deb mode installs with apt-get and must run as root" 2
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends "$package"
    check_version /usr/bin/transitus-cli
    apt-get remove -y -qq transitus
    [ ! -e /usr/bin/transitus-cli ] || fail "/usr/bin/transitus-cli is still there after removing the package"
    ;;
appimage)
    cp "$package" "$work/transitus.AppImage"
    chmod +x "$work/transitus.AppImage"
    (cd "$work" && ./transitus.AppImage --appimage-extract >/dev/null)
    check_version "$work/squashfs-root/usr/bin/transitus-cli"
    output="$("$work/transitus.AppImage" --appimage-extract-and-run --version)" ||
        fail "the AppImage --version exited with status $?"
    [ "$output" = "transitus ${version}" ] ||
        fail "the AppImage --version printed '${output}', expected 'transitus ${version}'"
    log "the AppImage reports: ${output}"
    ;;
tarball)
    tar -xzf "$package" -C "$work"
    cli="$(find "$work" -type f -name transitus-cli | head -n 1)"
    [ -n "$cli" ] || fail "the tarball holds no transitus-cli"
    check_version "$cli"
    bin="$(dirname "$cli")/python-runtime/bin"
    "$bin/python3" -I -c 'import ssl, sqlite3, ctypes' || fail "the bundled python3 does not work"
    "$bin/python" -V || fail "the bundled python does not start"
    "$bin/pip" --version || fail "the bundled pip does not start"
    ;;
*) fail "unknown mode '$mode'" 2 ;;
esac
log "${mode} smoke test passed"
