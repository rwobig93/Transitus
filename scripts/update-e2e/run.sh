#!/usr/bin/env bash
# End-to-end update test between two real builds: Linux (tarball, AppImage, deb) and, in
# Git Bash, the Windows portable zip. `scripts/update-e2e/run.ps1` runs the Windows side on top of
# this script and adds the optional per-user MSI case.
#
# Builds an OLD (default 0.90.0) and a NEW (0.91.0) e2e-hooks package of each kind, publishes the
# NEW ones as a locally signed release on a loopback mock release server (GitHub shape, GitLab shape as fallback)
# (crates/transitus-update/src/bin/update-e2e-server.rs), installs the OLD one and updates it to
# the NEW one through the real updater code:
#   tarball   extract, `transitus --e2e-update install`, restart, rollback copy, data/ intact
#   zip       the same on Windows (`transitus.exe`)
#   appimage  copy, the same, rollback copy is `<file>.previous`
#   deb       installed with apt in a container (or the CI job container), the update is a
#             verified download (`manual_install`), which apt then installs
#   msi       only built and published here; run.ps1 -Msi installs and updates it
# plus the cases on the portable archive (tampered asset, rogue key, older release, the GitHub
# release unavailable so the GitLab fallback answers, a download cut half way and resumed, a new
# version that never starts and `--rollback-update`), two running copies installing at once and a
# portable swap cut off halfway. The NEW release carries Markdown notes, which only the NEW build
# embeds. The two-copies and swap cases are skipped when --old-dist holds 1.8.0 or older, which
# has neither feature. --window runs none of this: it hands the install to a tester.
#
# The hooks builds only talk to the loopback server and trust only the key it generated for this
# run (see crates/transitus-update/src/e2e.rs); nothing here touches packaging/keys or a real
# install. Everything lives in one temp dir that is removed at exit (and, for the deb, in a
# container that is removed too).
#
# Usage: scripts/update-e2e/run.sh [options]
#   --kinds LIST        comma separated subset of tarball,appimage,deb,zip,msi (default on Linux:
#                       tarball,appimage,deb; in Git Bash: zip)
#   --window            manual check of the windows instead of all cases, on the tarball (Linux)
#                       or zip (Git Bash) only: starts the installed app with a window and waits
#                       for Enter, twice. Needs a desktop
#   --markdown-notes-file FILE
#                       Markdown notes of the NEW release, embedded in the NEW build; its last
#                       line has to be unique, the NEW program is searched for it. Default: a
#                       sample with a marker. Required with --new-dist: the file those packages
#                       were built with
#   --old VERSION       default 0.90.0
#   --new VERSION       default 0.91.0
#   --deb-mode MODE     docker (default: a throwaway container), local (install with apt on THIS
#                       machine - only for a disposable CI container, root required) or skip
#   --deb-image IMAGE   container image for --deb-mode docker (default public.ecr.aws/docker/library/debian:bookworm-slim)
#   --old-dist DIR      reuse the OLD packages already built in DIR (skips building them)
#   --new-dist DIR      reuse the NEW packages (and their SHA256SUMS.<kind>) already built in DIR
#   --work-dir DIR      use (and keep) this empty or new dir instead of a temp dir; run.ps1 uses
#                       it to find the packages, the release and the server of this run
#   --log-dir DIR       keep the logs here (command log, server request logs); default: in the
#                       work dir
#   --with-tests        first run the hooks unit tests and the release guard test of transitus-app
#   --keep              keep the work dir
# Environment:
#   UPDATE_E2E_THIRD_START  1 runs the third failed start of the rollback case, which asks the
#                           rollback question: with no dialog possible (Linux without DISPLAY, a
#                           Windows service session) the command is printed; on a desktop the
#                           question is a native dialog nobody answers. Default: 1 on Linux, 0 in
#                           Git Bash on Windows (the CI job sets 1).
# The packages are built with `cargo xtask package <kind> --e2e-update-hooks` into
# target/package/dist (the copies of this run are removed from there again).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script_path="${repo_root}/scripts/update-e2e/run.sh"
# Without FUSE (containers, CI) an AppImage runs by extracting itself; the runtime still sets
# APPIMAGE and APPDIR then, which the updater needs to recognise it.
export APPIMAGE_EXTRACT_AND_RUN=1

WINDOWS=0
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*)
        WINDOWS=1
        # The Windows `find`, `sort` and `tar` must not shadow the ones this script means.
        export PATH="/usr/bin:${PATH}"
        ;;
esac

OLD_VERSION="0.90.0"
NEW_VERSION="0.91.0"
KINDS="tarball,appimage,deb"
PORTABLE_KIND="tarball"
THIRD_START="${UPDATE_E2E_THIRD_START:-1}"
if [ "${WINDOWS}" -eq 1 ]; then
    KINDS="zip"
    PORTABLE_KIND="zip"
    THIRD_START="${UPDATE_E2E_THIRD_START:-0}"
fi
WORK_DIR=""
DEB_MODE="docker"
DEB_IMAGE="${UPDATE_E2E_DEB_IMAGE:-public.ecr.aws/docker/library/debian:bookworm-slim}"
OLD_DIST=""
NEW_DIST=""
LOG_DIR=""
WITH_TESTS=0
KEEP=0
INNER_DEB=0
WINDOW=0
KINDS_GIVEN=0
NOTES_FILE=""
# The last line of the notes, which only a build that embeds them holds.
NOTES_MARKER=""
# The newest release without the two-copies lock and the swap recovery.
LAST_WITHOUT_RECOVERY="1.8.0"

# Set up by main (or passed into the deb container by path).
WORK=""
SERVER_BIN=""
RELEASE_DIST=""
RELEASE_MANIFEST=""
OLD_DIST_DIR=""
NEW_DIST_DIR=""
INSTALL_DIR=""
EXE=""
PORTABLE_TREE=""
PASSED=()
FAILED=()
SERVER_PID=""
SERVER_LOG=""
SERVER_COUNT=0
CASE_SLUG="main"
E2E_URL=""
E2E_FALLBACK_URL=""
E2E_PUBKEY=""
OUT=""
RC=0

usage() {
    sed -n '2,/^set -euo/p' "${script_path}" | sed -e '$d' -e 's/^# \{0,1\}//'
}

log() { printf '== %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }

# ---- assertions (each failure ends the running case; see run_case) -------------------------------

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    return 1
}

assert_eq() { # actual expected description
    if [ "$1" != "$2" ]; then
        fail "$3: expected '$2', got '$1'"
    fi
}

assert_contains() { # text needle description
    case "$1" in
        *"$2"*) ;;
        *) fail "$3: '$2' not found" ;;
    esac
}

assert_file() { # path description
    [ -e "$1" ] || fail "$2: $1 does not exist"
}

assert_no_file() { # path description
    [ ! -e "$1" ] || fail "$2: $1 exists"
}

# ---- JSON lines of the headless commands (one compact serde_json line, no nesting needed) -------

json_str() { # json key -> string value ("" for null)
    sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p" <<<"$1" | head -n 1
}

json_raw() { # json key -> raw value up to the next , or }
    sed -n "s/.*\"$2\":\\([^,}]*\\).*/\\1/p" <<<"$1" | head -n 1
}

# ---- running the app under test ----------------------------------------------------------------

# Runs `$@` (an installed Transitus) with a private home, the loopback release server and its test
# key, no display (so a rollback question has no dialog), a time limit. Sets OUT (stdout), RC and
# keeps stderr in $WORK/last.err (or ERR_FILE); everything goes to the command log.
run_app() {
    local err="${ERR_FILE:-${WORK}/last.err}"
    set +e
    OUT="$(timeout 600 env -u DISPLAY -u WAYLAND_DISPLAY \
        HOME="${WORK}/home" XDG_DATA_HOME="${WORK}/home/data" XDG_CONFIG_HOME="${WORK}/home/config" \
        APPIMAGE_EXTRACT_AND_RUN=1 \
        TRANSITUS_E2E_UPDATE_URL="${E2E_URL}" TRANSITUS_E2E_UPDATE_FALLBACK_URL="${E2E_FALLBACK_URL}" \
        TRANSITUS_E2E_UPDATE_PUBKEY="${E2E_PUBKEY}" \
        "$@" 2>"${err}")"
    RC=$?
    set -e
    {
        printf '$ %s\nexit %s\n' "$*" "${RC}"
        printf 'stdout: %s\n' "${OUT}"
        sed 's/^/stderr: /' "${err}"
    } >>"${LOG_DIR}/commands.log"
}

# ---- the release server -------------------------------------------------------------------------

# start_server [--fault MODE]... : serves the NEW release; sets E2E_URL, E2E_FALLBACK_URL, E2E_PUBKEY, SERVER_LOG.
start_server() {
    SERVER_COUNT=$((SERVER_COUNT + 1))
    # A case runs in a subshell, so the counter restarts in each: the case name keeps names unique.
    SERVER_LOG="${LOG_DIR}/server-${CASE_SLUG}-${SERVER_COUNT}.log"
    local ready="${SERVER_LOG}.ready"
    : >"${ready}"
    "${SERVER_BIN}" --dist "${RELEASE_DIST}" --manifest "${RELEASE_MANIFEST}" \
        --version "${NEW_VERSION}" --port 0 --key-dir "${WORK}/keys-${CASE_SLUG}-${SERVER_COUNT}" \
        --max-seconds 3000 "$@" >"${ready}" 2>"${SERVER_LOG}" &
    SERVER_PID=$!
    echo "${SERVER_PID}" >>"${WORK}/server.pids"
    local waited=0
    until grep -q '^ready ' "${ready}" 2>/dev/null; do
        kill -0 "${SERVER_PID}" 2>/dev/null || fail "the release server exited: $(cat "${SERVER_LOG}")"
        waited=$((waited + 1))
        [ "${waited}" -lt 150 ] || fail "the release server never became ready"
        sleep 0.2
    done
    E2E_URL="$(sed -n 's/^ready .* url=\([^ ]*\) .*/\1/p' "${ready}")"
    E2E_FALLBACK_URL="$(sed -n 's/^ready .* gitlab_url=\([^ ]*\) .*/\1/p' "${ready}")"
    E2E_PUBKEY="$(sed -n 's/^ready .* pubkey=\([^ ]*\) .*/\1/p' "${ready}")"
    note "release server: ${E2E_URL} (log ${SERVER_LOG})"
}

stop_server() {
    if [ -n "${SERVER_PID}" ]; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
        SERVER_PID=""
    fi
}

# ---- installs under test ------------------------------------------------------------------------

extract_zip() { # zip dest
    if command -v unzip >/dev/null 2>&1; then
        unzip -q "$1" -d "$2"
    else
        # Windows 10+ ships a bsdtar that reads zip archives.
        "${SYSTEMROOT:-/c/Windows}/System32/tar.exe" -xf "$1" -C "$2"
    fi
}

# prepare_install KIND CASE : puts the OLD package of KIND into a fresh dir; sets INSTALL_DIR and EXE.
prepare_install() {
    local kind="$1" name="$2"
    INSTALL_DIR="${WORK}/cases/${name}"
    rm -rf "${INSTALL_DIR}"
    mkdir -p "${INSTALL_DIR}" "${WORK}/home"
    case "${kind}" in
        tarball | zip)
            if [ "${kind}" = zip ]; then
                extract_zip "${OLD_DIST_DIR}"/transitus-"${OLD_VERSION}"-windows-*.zip "${INSTALL_DIR}"
                EXE="${INSTALL_DIR}/transitus.exe"
            else
                tar -xzf "${OLD_DIST_DIR}"/transitus-"${OLD_VERSION}"-linux-*.tar.gz -C "${INSTALL_DIR}"
                EXE="${INSTALL_DIR}/transitus"
            fi
            mkdir -p "${INSTALL_DIR}/data"
            printf 'keep me\n' >"${INSTALL_DIR}/data/sentinel.txt"
            ;;
        appimage)
            cp "${OLD_DIST_DIR}"/transitus-"${OLD_VERSION}"-linux-*.AppImage "${INSTALL_DIR}/Transitus.AppImage"
            chmod +x "${INSTALL_DIR}/Transitus.AppImage"
            EXE="${INSTALL_DIR}/Transitus.AppImage"
            ;;
        *) fail "no install for kind ${kind}" ;;
    esac
}

# The files an update must not change when it does not happen: everything but data/ and the
# updater's working directory (an AppImage is the one file).
tree_hash() { # portable | appimage
    case "$1" in
        portable)
            # Every file's path and size, and the content of the files at the top (the program,
            # the marker, the licence): hashing the thousands of bundled Python files is slow
            # on Windows, and an update only ever replaces them with their folder.
            (cd "${INSTALL_DIR}" && {
                find . -path ./data -prune -o -path ./.transitus-update -prune \
                    -o -type f -printf '%p %s\n' | sort
                find . -maxdepth 1 -type f -print0 | sort -z | xargs -0 sha256sum
            } | sha256sum | cut -d' ' -f1)
            ;;
        appimage) sha256sum "${EXE}" | cut -d' ' -f1 ;;
    esac
}

# Used inside "$(...)", where a failure cannot end the case: it prints nothing then, which the
# comparison of the caller reports.
version_of() { # -> the version `--version` prints, e.g. 0.91.0
    run_app "${EXE}" --version
    [ "${RC}" -eq 0 ] && printf '%s' "${OUT#transitus }"
}

# ---- release notes ------------------------------------------------------------------------------

# A path as a native program reads it.
native_path() {
    if [ "${WINDOWS}" -eq 1 ]; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

# NOTES_FILE (absolute, a sample without --markdown-notes-file) and NOTES_MARKER.
prepare_notes() {
    if [ -z "${NOTES_FILE}" ]; then
        NOTES_FILE="${WORK}/release-notes.app.md"
        cat >"${NOTES_FILE}" <<NOTES
## New features

- **update:** The first start after an update draws these notes
- **update:** The [release page](https://github.com/rwobig93/Transitus/releases/tag/v${NEW_VERSION}) is a link

## Fixes

- **build:** Marker of this run: transitus-e2e-notes-$(date +%s)-$$
NOTES
    fi
    NOTES_MARKER="$(tr -d '\r' <"${NOTES_FILE}" | grep -v '^[[:space:]]*$' | tail -n 1)"
    [ -n "${NOTES_MARKER}" ] || fail "no text in ${NOTES_FILE}"
}

has_notes() { grep -aqF -- "${NOTES_MARKER}" "$1"; } # program

# Whether the old packages predate the two-copies lock and the swap recovery.
old_without_recovery() {
    [ -n "${OLD_DIST}" ] &&
        [ "$(printf '%s\n' "${OLD_VERSION}" "${LAST_WITHOUT_RECOVERY}" | sort -V | tail -n 1)" = "${LAST_WITHOUT_RECOVERY}" ]
}

# ---- cases --------------------------------------------------------------------------------------

# check-only command: --check-for-updates --json
assert_check() { # expected-exit expected-status
    run_app "${EXE}" --check-for-updates --json
    assert_eq "${RC}" "$1" "--check-for-updates exit code"
    assert_eq "$(json_str "${OUT}" status)" "$2" "--check-for-updates status"
}

# Updates KIND (tarball, zip or appimage) from OLD to NEW and checks the result.
case_update() {
    local kind="$1" install_word="portable" rollback
    [ "${kind}" = appimage ] && install_word="appimage"
    prepare_install "${kind}" "update-${kind}"
    trap stop_server EXIT
    start_server

    assert_eq "$(version_of)" "${OLD_VERSION}" "installed version before"
    assert_check 10 available
    assert_eq "$(json_str "${OUT}" latest_version)" "${NEW_VERSION}" "latest version offered"
    if [ "${kind}" != appimage ] && has_notes "${EXE}"; then
        fail "the old program already holds the notes of the new release"
    fi

    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 0 "--e2e-update install exit code"
    assert_eq "$(json_str "${OUT}" outcome)" restart_required "install outcome"
    assert_eq "$(json_str "${OUT}" install_kind)" "${install_word}" "install kind (APPIMAGE/APPDIR set by the runtime?)"
    assert_eq "$(json_str "${OUT}" latest_version)" "${NEW_VERSION}" "installed version"
    note "install: ${OUT}"

    # "Restart": a new process of the same install runs the new version.
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version after the restart"
    if [ "${kind}" = tarball ]; then
        # Also covers the file modes the updater writes.
        "${INSTALL_DIR}/python-runtime/bin/python3" -V >/dev/null || fail "the updated python3 does not start"
        "${INSTALL_DIR}/python-runtime/bin/pip" --version >/dev/null || fail "the updated pip does not start"
        assert_eq "$(find "${INSTALL_DIR}/python-runtime" -type l)" "" "links in the updated Python runtime"
    fi
    if [ "${kind}" = appimage ]; then
        rollback="${EXE}.previous"
        assert_file "${rollback}" "AppImage rollback copy"
        assert_eq "$("${rollback}" --version | sed 's/^transitus //')" "${OLD_VERSION}" "the kept .previous AppImage"
    else
        rollback="${INSTALL_DIR}/.transitus-update/rollback-${OLD_VERSION}"
        assert_file "${rollback}/${EXE##*/}" "portable rollback copy"
        assert_eq "$("${rollback}/${EXE##*/}" --version | sed 's/^transitus //')" "${OLD_VERSION}" "the rolled-back-to copy"
        assert_eq "$(cat "${INSTALL_DIR}/data/sentinel.txt")" "keep me" "data/ untouched"
        has_notes "${EXE}" || fail "the new program does not hold the release notes"
    fi

    run_app "${EXE}" --e2e-update status
    assert_eq "$(json_str "${OUT}" running_version)" "${NEW_VERSION}" "running version in status"
    assert_contains "${OUT}" '"pending_update":{"from":"'"${OLD_VERSION}"'","to":"'"${NEW_VERSION}"'","attempts":0' "pending update marker"
    assert_check 0 up_to_date
    stop_server
}

# An OLD-version install of the portable archive of this host (PORTABLE_KIND) and PORTABLE_TREE,
# the hash of its files.
fresh_portable() { # case-name
    prepare_install "${PORTABLE_KIND}" "$1"
    PORTABLE_TREE="$(tree_hash portable)"
}

assert_old_install_unchanged() {
    assert_eq "$(version_of)" "${OLD_VERSION}" "installed version"
    assert_eq "$(tree_hash portable)" "${PORTABLE_TREE}" "install files"
    assert_no_file "${INSTALL_DIR}/.transitus-update/rollback-${OLD_VERSION}" "rollback copy of an update that did not happen"
    assert_eq "$(cat "${INSTALL_DIR}/data/sentinel.txt")" "keep me" "data/ untouched"
}

case_tampered_asset() {
    fresh_portable tampered-asset
    trap stop_server EXIT
    start_server --fault tamper-asset
    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 1 "install exit code"
    assert_eq "$(json_str "${OUT}" outcome)" failed "install outcome"
    assert_contains "$(cat "${SERVER_LOG}")" "tampered" "the package was served tampered"
    assert_old_install_unchanged
}

case_rogue_key() {
    fresh_portable rogue-key
    trap stop_server EXIT
    start_server --fault rogue-key
    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 1 "install exit code"
    assert_eq "$(json_str "${OUT}" outcome)" failed "install outcome"
    if grep -q '/dl/transitus-' "${SERVER_LOG}"; then
        fail "a package was downloaded although the manifest signature is untrusted"
    fi
    assert_check 12 failed
    assert_old_install_unchanged
}

case_older_version() {
    fresh_portable older-version
    trap stop_server EXIT
    start_server --fault older-version
    assert_check 0 up_to_date
    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 1 "install exit code (nothing to install)"
    assert_eq "$(json_str "${OUT}" outcome)" up_to_date "install outcome"
    if grep -q '/dl/transitus-' "${SERVER_LOG}"; then
        fail "a package was downloaded for an older release"
    fi
    assert_old_install_unchanged
}

# The GitHub release answers 500: the update is found and installed through the GitLab fallback.
case_github_unavailable() {
    fresh_portable github-unavailable
    trap stop_server EXIT
    start_server --fault github-unavailable
    assert_check 10 available
    assert_eq "$(json_str "${OUT}" latest_version)" "${NEW_VERSION}" "latest version offered by the fallback"
    grep -Eq 'releases/latest range=[^ ]* -> 500' "${SERVER_LOG}" || fail "the GitHub release did not answer 500"
    grep -Eq 'releases/permalink/latest range=[^ ]* -> 200' "${SERVER_LOG}" || fail "the GitLab fallback was not asked"

    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 0 "install exit code"
    assert_eq "$(json_str "${OUT}" outcome)" restart_required "install outcome"
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version after the fallback update"
}

# $1 case name, remaining: server faults. The first download is cut; the second one resumes.
case_dropped_download() {
    local name="$1"
    shift
    fresh_portable "${name}"
    trap stop_server EXIT
    start_server --fault drop-mid-download "$@"
    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 1 "first install exit code (connection dropped)"
    assert_eq "$(json_str "${OUT}" outcome)" failed "first install outcome"
    assert_contains "$(cat "${SERVER_LOG}")" "dropped-mid-body" "the download was cut"
    assert_old_install_unchanged

    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 0 "second install exit code"
    assert_eq "$(json_str "${OUT}" outcome)" restart_required "second install outcome"
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version after the retry"
    if [ "${name}" = dropped-download ]; then
        grep -Eq 'range=bytes=[0-9]+- -> 206' "${SERVER_LOG}" || fail "the retry did not resume with a Range request"
    else
        grep -Eq 'range=bytes=[0-9]+- -> 200' "${SERVER_LOG}" || fail "the retry did not fall back to a full download"
    fi
}

# A new version that never starts: it stays in place, the rollback command is printed after the
# attempt limit, and `--rollback-update` restores the old version.
case_failed_start() {
    fresh_portable failed-start
    trap stop_server EXIT
    start_server
    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 0 "install exit code"
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version"

    # The third start is the one that asks the rollback question (health.rs ASK_AT_START).
    local start starts=2
    [ "${THIRD_START}" = 1 ] && starts=3
    for start in $(seq 1 "${starts}"); do
        run_app "${EXE}" --e2e-crash-on-start
        assert_eq "${RC}" 3 "start ${start} exit code (crash on start)"
    done
    if [ "${starts}" -eq 3 ]; then
        assert_contains "$(cat "${WORK}/last.err")" "--rollback-update" "the rollback command after the attempt limit"
    else
        note "third start not run (UPDATE_E2E_THIRD_START=0): on a desktop it shows the native rollback question"
    fi
    assert_eq "$(version_of)" "${NEW_VERSION}" "nothing is reverted without an answer"
    run_app "${EXE}" --e2e-update status
    assert_contains "${OUT}" "\"attempts\":${starts}" "failed starts counted"

    run_app "${EXE}" --rollback-update
    assert_eq "${RC}" 0 "--rollback-update exit code"
    assert_eq "$(version_of)" "${OLD_VERSION}" "version after the rollback"
    assert_eq "$(tree_hash portable)" "${PORTABLE_TREE}" "install files after the rollback"
    assert_eq "$(cat "${INSTALL_DIR}/data/sentinel.txt")" "keep me" "data/ untouched"
    run_app "${EXE}" --e2e-update status
    assert_contains "${OUT}" '"pending_update":null' "the marker is gone after the rollback"
}

# Two processes of one install update at once: one installs, the other leaves the files alone.
case_two_copies() {
    fresh_portable two-copies
    trap stop_server EXIT
    start_server
    # Verified beforehand, so the two do not write one .part file together.
    mkdir -p "${INSTALL_DIR}/data/updates"
    local extension=tar.gz os=linux n pids=() installed=0 outcome
    [ "${PORTABLE_KIND}" = zip ] && extension=zip && os=windows
    cp "${RELEASE_DIST}"/transitus-"${NEW_VERSION}"-"${os}"-*."${extension}" "${INSTALL_DIR}/data/updates/"

    for n in 1 2; do
        (
            ERR_FILE="${WORK}/two-copies-${n}.err"
            run_app "${EXE}" --e2e-update install
            printf '%s' "${OUT}" >"${WORK}/two-copies-${n}.out"
        ) &
        pids+=("$!")
    done
    # Only these: the release server is a background job of this shell too.
    wait "${pids[@]}"

    for n in 1 2; do
        outcome="$(json_str "$(cat "${WORK}/two-copies-${n}.out")" outcome)"
        note "copy ${n}: ${outcome}"
        case "${outcome}" in
            restart_required) installed=$((installed + 1)) ;;
            failed | up_to_date) ;;
            *) fail "copy ${n}: outcome '${outcome}'" ;;
        esac
    done
    assert_eq "${installed}" 1 "copies that installed"
    local rollback="${INSTALL_DIR}/.transitus-update/rollback-${OLD_VERSION}/${EXE##*/}"
    assert_file "${rollback}" "portable rollback copy"
    assert_eq "$("${rollback}" --version | sed 's/^transitus //')" "${OLD_VERSION}" "the rolled-back-to copy"
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version"
    assert_eq "$(cat "${INSTALL_DIR}/data/sentinel.txt")" "keep me" "data/ untouched"
}

# A swap a crash cut off, laid out by hand as the updater leaves it: the next start puts the old
# files back, and the update then works.
case_interrupted_swap() {
    fresh_portable interrupted-swap
    trap stop_server EXIT
    start_server
    local work="${INSTALL_DIR}/.transitus-update" exe="${EXE##*/}" rollback
    rollback="${work}/rollback-${OLD_VERSION}"
    mkdir -p "${rollback}"
    mv "${INSTALL_DIR}/LICENSE" "${INSTALL_DIR}/python-client" "${rollback}/"
    printf 'of the new version\n' >"${INSTALL_DIR}/LICENSE"
    mkdir -p "${INSTALL_DIR}/python-client"
    printf 'of the new version\n' >"${INSTALL_DIR}/python-client/new.txt"
    printf 'added by the new version\n' >"${INSTALL_DIR}/e2e-added.txt"
    # The saved executable, cut off while it was copied.
    head -c 4096 "${EXE}" >"${rollback}/${exe}"
    printf '{"from":"%s","to":"%s","entries":[{"name":"LICENSE","existed":true},{"name":"python-client","existed":true},{"name":"e2e-added.txt","existed":false},{"name":"%s","existed":true}]}' \
        "${OLD_VERSION}" "${NEW_VERSION}" "${exe}" >"${work}/applying.json"

    # A start of the app; `--e2e-update` returns before the recovery.
    run_app "${EXE}" --e2e-crash-on-start
    assert_eq "${RC}" 3 "exit code (crash on start)"
    assert_eq "$(tree_hash portable)" "${PORTABLE_TREE}" "install files after the recovery"
    assert_no_file "${work}/applying.json" "the swap record"
    assert_no_file "${rollback}/${exe}" "the cut-off copy"
    assert_eq "$(version_of)" "${OLD_VERSION}" "installed version after the recovery"

    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 0 "install exit code"
    assert_eq "$(json_str "${OUT}" outcome)" restart_required "install outcome"
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version after the update"
    assert_eq "$(cat "${INSTALL_DIR}/data/sentinel.txt")" "keep me" "data/ untouched"
}

# ---- the windows, checked by hand ---------------------------------------------------------------

# Starts the installed app with its window, on this desktop and against the release server.
launch_window() {
    env HOME="${WORK}/home" XDG_DATA_HOME="${WORK}/home/data" XDG_CONFIG_HOME="${WORK}/home/config" \
        XAUTHORITY="${XAUTHORITY:-${HOME}/.Xauthority}" \
        TRANSITUS_E2E_UPDATE_URL="${E2E_URL}" TRANSITUS_E2E_UPDATE_FALLBACK_URL="${E2E_FALLBACK_URL}" \
        TRANSITUS_E2E_UPDATE_PUBKEY="${E2E_PUBKEY}" \
        "${EXE}" >>"${LOG_DIR}/window.log" 2>&1 &
}

wait_for_enter() {
    note "press Enter when Transitus is closed"
    read -r _ || fail "no terminal to read Enter from"
}

# No --e2e-update command runs here: the first one to start the new version's update service would
# use up the notice the tester is to see.
case_window() {
    fresh_portable window
    trap stop_server EXIT
    start_server
    assert_eq "$(version_of)" "${OLD_VERSION}" "installed version before"
    launch_window
    note "look at, and close the app at the end (every window title says TEST BUILD):"
    note "1. the status bar offers ${NEW_VERSION}; its window shows the notes, formatted (1.7.0: plain, without markup)"
    note "2. install from that window and let the app restart; the restarted title still says TEST BUILD"
    note "3. the pill reads 'Update ${NEW_VERSION} installed'; its window names ${OLD_VERSION} and ${NEW_VERSION}"
    note "   and draws the notes, down to: ${NOTES_MARKER}"
    wait_for_enter
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version after the update"
    assert_eq "$(cat "${INSTALL_DIR}/data/sentinel.txt")" "keep me" "data/ untouched"

    launch_window
    note "look at: no second 'installed' pill; then close the app"
    wait_for_enter
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version at the end"
    assert_eq "$(cat "${INSTALL_DIR}/data/sentinel.txt")" "keep me" "data/ untouched"
    stop_server
    rm -rf "${INSTALL_DIR}"
}

# ---- deb ----------------------------------------------------------------------------------------

# Installs the OLD deb with apt, updates it (a verified download), installs that with apt. Runs as
# root in a container (docker mode: this same function through `run.sh --inner-deb`).
case_deb() {
    local old_deb new_deb package expected
    old_deb="$(ls "${OLD_DIST_DIR}"/transitus-"${OLD_VERSION}"-linux-*.deb)"
    new_deb="$(ls "${RELEASE_DIST}"/transitus-"${NEW_VERSION}"-linux-*.deb)"
    [ "$(id -u)" = 0 ] || fail "the deb case installs with apt and needs root (use --deb-mode docker)"
    mkdir -p "${WORK}/home"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends "${old_deb}" >/dev/null
    trap 'stop_server; apt-get remove -y -qq transitus >/dev/null 2>&1 || true' EXIT
    EXE=/usr/bin/transitus
    start_server

    assert_eq "$(version_of)" "${OLD_VERSION}" "installed version before"
    assert_check 10 available
    run_app "${EXE}" --e2e-update install
    assert_eq "${RC}" 0 "install exit code"
    assert_eq "$(json_str "${OUT}" outcome)" manual_install "install outcome (a deb is download only)"
    assert_eq "$(json_str "${OUT}" install_kind)" deb "install kind"
    package="$(json_str "${OUT}" package)"
    assert_file "${package}" "the verified package"
    expected="$(sha256sum "${new_deb}" | cut -d' ' -f1)"
    assert_eq "$(sha256sum "${package}" | cut -d' ' -f1)" "${expected}" "the verified package is the published one"
    assert_eq "$(version_of)" "${OLD_VERSION}" "nothing is installed by the updater itself"

    apt-get install -y -qq --no-install-recommends "${package}" >/dev/null
    assert_eq "$(version_of)" "${NEW_VERSION}" "installed version after apt"
    assert_contains "$(dpkg-query -W -f='${Version}' transitus)" "${NEW_VERSION}" "dpkg version"
    assert_check 0 up_to_date
}

run_deb_in_docker() {
    local name="transitus-update-e2e-$$"
    docker rm -f "${name}" >/dev/null 2>&1 || true
    # The temp dir is mounted at the same path, so every path in the environment stays valid.
    MSYS_NO_PATHCONV=1 docker run --rm --name "${name}" \
        -v "${WORK}:${WORK}" -v "${script_path}:/run.sh:ro" \
        -e UPDATE_E2E_WORK="${WORK}" -e UPDATE_E2E_OLD_DIST="${OLD_DIST_DIR}" \
        -e UPDATE_E2E_RELEASE_DIST="${RELEASE_DIST}" -e UPDATE_E2E_MANIFEST="${RELEASE_MANIFEST}" \
        -e UPDATE_E2E_SERVER="${SERVER_BIN}" -e UPDATE_E2E_LOG_DIR="${LOG_DIR}" \
        "${DEB_IMAGE}" bash /run.sh --inner-deb --old "${OLD_VERSION}" --new "${NEW_VERSION}"
}

# ---- driver -------------------------------------------------------------------------------------

# run_case NAME FUNCTION [ARGS...] : the case runs in a subshell with errexit, so its first
# failed assertion ends it; the others still run.
run_case() {
    local name="$1" rc
    shift
    log "case: ${name}"
    set +e
    ( CASE_SLUG="${name//[^A-Za-z0-9]/-}"; set -e; "$@" )
    rc=$?
    set -e
    if [ "${rc}" -eq 0 ]; then
        PASSED+=("${name}")
    else
        FAILED+=("${name}")
    fi
}

cleanup() {
    local pid
    if [ -n "${WORK}" ] && [ -f "${WORK}/server.pids" ]; then
        while read -r pid; do
            kill "${pid}" 2>/dev/null || true
        done <"${WORK}/server.pids"
    fi
    if [ "${INNER_DEB}" -eq 0 ] && [ -n "${WORK}" ] && [ "${KEEP}" -eq 0 ]; then
        rm -rf "${WORK}"
    elif [ "${INNER_DEB}" -eq 0 ] && [ -n "${WORK}" ]; then
        note "kept ${WORK}"
    fi
}

xtask() { bash "${repo_root}/scripts/xtask.sh" "$@"; }

want_kind() { case ",${KINDS}," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

# Copies the artifacts of VERSION out of target/package/dist into DEST and removes them there.
collect_dist() { # version dest
    local dist="${repo_root}/target/package/dist" file
    mkdir -p "$2"
    for file in "${dist}"/transitus-"$1"-* "${dist}"/SHA256SUMS.*; do
        [ -e "${file}" ] || continue
        mv -f "${file}" "$2/"
    done
}

build_packages() {
    local version kind dest sums="${repo_root}/target/package/dist/SHA256SUMS" had_sums=0
    [ -f "${sums}" ] && had_sums=1
    for version in "${OLD_VERSION}" "${NEW_VERSION}"; do
        dest="${WORK}/dist-${version}"
        if [ "${version}" = "${OLD_VERSION}" ] && [ -n "${OLD_DIST}" ]; then
            continue
        fi
        if [ "${version}" = "${NEW_VERSION}" ] && [ -n "${NEW_DIST}" ]; then
            continue
        fi
        if [ "${version}" = "${NEW_VERSION}" ]; then
            TRANSITUS_RELEASE_NOTES_FILE="$(native_path "${NOTES_FILE}")"
            export TRANSITUS_RELEASE_NOTES_FILE
        else
            unset TRANSITUS_RELEASE_NOTES_FILE
        fi
        for kind in ${KINDS//,/ }; do
            log "package ${kind} ${version} (e2e hooks)"
            xtask package "${kind}" --version "${version}" --e2e-update-hooks
        done
        collect_dist "${version}" "${dest}"
    done
    unset TRANSITUS_RELEASE_NOTES_FILE
    if [ "${had_sums}" -eq 0 ]; then
        rm -f "${sums}"
    fi
}

# The release the server publishes: the NEW packages plus placeholders for the kinds this host
# does not build (the manifest needs every kind; the client only downloads its own), described by
# the real `xtask release-manifest`.
make_release() {
    local kind spec os ext name arch
    RELEASE_DIST="${WORK}/release-dist"
    mkdir -p "${RELEASE_DIST}" "${WORK}/release"
    cp -f "${NEW_DIST_DIR}"/* "${RELEASE_DIST}/"
    arch="$(uname -m)"
    for spec in msi:windows:msi zip:windows:zip deb:linux:deb appimage:linux:AppImage tarball:linux:tar.gz flatpak:linux:flatpak; do
        IFS=: read -r kind os ext <<<"${spec}"
        name="transitus-${NEW_VERSION}-${os}-${arch}.${ext}"
        if [ ! -e "${RELEASE_DIST}/${name}" ]; then
            printf 'placeholder for the %s package (not built in this run)\n' "${kind}" >"${RELEASE_DIST}/${name}"
            (cd "${RELEASE_DIST}" && sha256sum "${name}" >"SHA256SUMS.${kind}")
        fi
    done
    printf 'End-to-end update test release %s\nPlain notes, the second line\n' "${NEW_VERSION}" >"${WORK}/notes.txt"
    xtask release-manifest --dist "${RELEASE_DIST}" --version "${NEW_VERSION}" \
        --output-dir "${WORK}/release" --notes-file "${WORK}/notes.txt" \
        --markdown-notes-file "$(native_path "${NOTES_FILE}")"
    RELEASE_MANIFEST="${WORK}/release/release-manifest.json"
    grep -q '"release_notes_markdown"' "${RELEASE_MANIFEST}" || fail "the manifest has no Markdown notes"
}

build_server() {
    log "building update-e2e-server"
    (cd "${repo_root}" && cargo build --locked -p transitus-update --features e2e-test-hooks --bin update-e2e-server)
    local exe="update-e2e-server"
    [ "${WINDOWS}" -eq 1 ] && exe="update-e2e-server.exe"
    mkdir -p "${WORK}/bin"
    cp -f "${CARGO_TARGET_DIR:-${repo_root}/target}/debug/${exe}" "${WORK}/bin/${exe}"
    SERVER_BIN="${WORK}/bin/${exe}"
}

summary() {
    local name
    log "summary"
    for name in "${PASSED[@]+"${PASSED[@]}"}"; do printf 'PASS %s\n' "${name}"; done
    for name in "${FAILED[@]+"${FAILED[@]}"}"; do printf 'FAIL %s\n' "${name}"; done
    printf 'update e2e: %d passed, %d failed (logs: %s)\n' "${#PASSED[@]}" "${#FAILED[@]}" "${LOG_DIR}"
    [ "${#FAILED[@]}" -eq 0 ]
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --kinds) KINDS="$2"; KINDS_GIVEN=1; shift 2 ;;
            --window) WINDOW=1; shift ;;
            --markdown-notes-file) NOTES_FILE="$2"; shift 2 ;;
            --old) OLD_VERSION="$2"; shift 2 ;;
            --new) NEW_VERSION="$2"; shift 2 ;;
            --deb-mode) DEB_MODE="$2"; shift 2 ;;
            --deb-image) DEB_IMAGE="$2"; shift 2 ;;
            --old-dist) OLD_DIST="$2"; shift 2 ;;
            --new-dist) NEW_DIST="$2"; shift 2 ;;
            --log-dir) LOG_DIR="$2"; shift 2 ;;
            --work-dir) WORK_DIR="$2"; KEEP=1; shift 2 ;;
            --with-tests) WITH_TESTS=1; shift ;;
            --keep) KEEP=1; shift ;;
            --inner-deb) INNER_DEB=1; shift ;;
            -h | --help) usage; exit 0 ;;
            *) printf 'unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
        esac
    done
    case "${DEB_MODE}" in docker | local | skip) ;; *) echo "bad --deb-mode: ${DEB_MODE}" >&2; exit 2 ;; esac
    local kind
    for kind in ${KINDS//,/ }; do
        case "${kind}" in tarball | appimage | deb | zip | msi) ;; *) echo "bad kind: ${kind}" >&2; exit 2 ;; esac
    done
    if [ "${WINDOW}" -eq 1 ]; then
        [ "${KINDS_GIVEN}" -eq 1 ] || KINDS="${PORTABLE_KIND}"
        [ "${KINDS}" = "${PORTABLE_KIND}" ] || { echo "--window takes --kinds ${PORTABLE_KIND} only" >&2; exit 2; }
    fi
    if [ -n "${NOTES_FILE}" ]; then
        [ -f "${NOTES_FILE}" ] || { echo "no such file: ${NOTES_FILE}" >&2; exit 2; }
        # Absolute: the build and xtask run from other folders.
        NOTES_FILE="$(cd "$(dirname "${NOTES_FILE}")" && pwd)/$(basename "${NOTES_FILE}")"
    elif [ -n "${NEW_DIST}" ]; then
        echo "--new-dist needs --markdown-notes-file, the notes those packages were built with" >&2
        exit 2
    fi
}

main() {
    parse_args "$@"
    if [ "${INNER_DEB}" -eq 1 ]; then
        # Inside the container: everything arrives by path.
        WORK="${UPDATE_E2E_WORK}"
        OLD_DIST_DIR="${UPDATE_E2E_OLD_DIST}"
        RELEASE_DIST="${UPDATE_E2E_RELEASE_DIST}"
        RELEASE_MANIFEST="${UPDATE_E2E_MANIFEST}"
        SERVER_BIN="${UPDATE_E2E_SERVER}"
        LOG_DIR="${UPDATE_E2E_LOG_DIR}"
        trap cleanup EXIT
        run_case "deb" case_deb
        summary
        return
    fi

    cd "${repo_root}"
    if [ -n "${WORK_DIR}" ]; then
        mkdir -p "${WORK_DIR}"
        WORK="$(cd "${WORK_DIR}" && pwd)"
    else
        WORK="$(mktemp -d "${TMPDIR:-/tmp}/transitus-update-e2e.XXXXXX")"
    fi
    trap cleanup EXIT
    [ -n "${LOG_DIR}" ] || LOG_DIR="${WORK}/logs"
    mkdir -p "${LOG_DIR}"
    LOG_DIR="$(cd "${LOG_DIR}" && pwd)"
    log "work dir ${WORK}; old ${OLD_VERSION}, new ${NEW_VERSION}, kinds ${KINDS}"

    if [ "${WITH_TESTS}" -eq 1 ]; then
        log "hooks unit tests and the release guard"
        cargo test --locked -p transitus-app --features e2e-update-hooks --bin transitus updates::
        cargo test --locked -p transitus-app --features e2e-update-hooks --test update_hooks_release_guard
    fi

    prepare_notes
    build_server
    build_packages
    OLD_DIST_DIR="${OLD_DIST:-${WORK}/dist-${OLD_VERSION}}"
    NEW_DIST_DIR="${NEW_DIST:-${WORK}/dist-${NEW_VERSION}}"
    make_release

    if [ "${WINDOW}" -eq 1 ]; then
        run_case "window (by hand)" case_window
        summary
        return
    fi

    local kind
    for kind in ${KINDS//,/ }; do
        case "${kind}" in
            tarball | zip | appimage) run_case "update ${kind}" case_update "${kind}" ;;
            msi) note "msi is built and published here; scripts/update-e2e/run.ps1 -Msi installs and updates it" ;;
            deb)
                case "${DEB_MODE}" in
                    docker) run_case "update deb (container ${DEB_IMAGE})" run_deb_in_docker ;;
                    local) run_case "update deb (this machine)" case_deb ;;
                    skip) note "deb skipped (--deb-mode skip)" ;;
                esac
                ;;
        esac
    done
    if want_kind "${PORTABLE_KIND}"; then
        run_case "negative: tampered asset" case_tampered_asset
        run_case "negative: rogue signing key" case_rogue_key
        run_case "negative: older release" case_older_version
        run_case "fallback: GitHub unavailable, GitLab answers" case_github_unavailable
        run_case "negative: download dropped, resumed" case_dropped_download dropped-download
        run_case "negative: download dropped, no Range support" case_dropped_download dropped-no-range --fault no-range
        run_case "negative: new version fails to start, rollback" case_failed_start
        if old_without_recovery; then
            note "two running copies and interrupted swap skipped: ${OLD_VERSION} has neither feature" 
        else
            run_case "two running copies" case_two_copies
            run_case "interrupted portable swap" case_interrupted_swap
        fi
    else
        note "negative cases skipped (they run on the ${PORTABLE_KIND} package)"
    fi
    summary
}

main "$@"
