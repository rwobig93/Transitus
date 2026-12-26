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

# JSON string escaping as serde_json writes it for cleaned notes, which hold no control
# characters other than tab and newline: backslash, quote, tab, newline.
release_json_escape() {
    local s="$1" bs='\' q='"'
    s="${s//"$bs"/"$bs$bs"}"
    s="${s//"$q"/"$bs$q"}"
    s="${s//$'\t'/"${bs}t"}"
    s="${s//$'\n'/"${bs}n"}"
    printf '%s' "$s"
}

# Integrity gates shared by every publish script. Usage:
#   release_verify_inputs <version> <dist_dir> <sums> <manifest> <notes> <public_key> <app_notes>
# Every asset in dist_dir matches the canonical SHA256SUMS, the manifest carries a valid
# signature from the committed release key and is for <version>, SHA256SUMS and the manifest list
# the same files and hashes, and the signed
# `release_notes` (the manifest's last line, as xtask writes it) are notes exactly, or its
# first 16 KiB followed by a `...` line. <notes> is the plain file. The signed
# `release_notes_markdown` line must equal <app_notes> exactly, as it is never cut after
# generation. RELEASE_SBOM_OPTIONAL=1 skips the SBOM entry check, for releases that predate the
# SBOM, and RELEASE_APP_NOTES_OPTIONAL=1 the Markdown comparison, for releases that predate the
# field (both set by backfill-github.sh only). Notes that needed cleaning (CR, control characters)
# fail here: compare, do not guess.
release_verify_inputs() {
    local version="$1" dist_dir="$2" sums="$3" manifest="$4" notes="$5" public_key="$6" app_notes="$7"
    local f manifest_assets signed_notes published_notes cut_notes signed_app_notes
    for f in "$sums" "$manifest" "${manifest}.minisig" "$notes"; do
        [ -s "$f" ] || release_fail "missing or empty input '${f}'"
    done

    (cd "$dist_dir" && sha256sum --check --strict --quiet "${OLDPWD}/${sums}") ||
        release_fail "an asset in ${dist_dir} does not match ${sums}"
    [ "${RELEASE_SBOM_OPTIONAL:-0}" = 1 ] || grep -q "^[0-9a-f]\{64\}  transitus-${version}\.cdx\.json\$" "$sums" ||
        release_fail "${sums} does not list the SBOM transitus-${version}.cdx.json"
    minisign -V -p "$public_key" -m "$manifest" >/dev/null ||
        release_fail "${manifest}.minisig does not verify against ${public_key}"
    grep -q "\"version\": \"${version}\"" "$manifest" ||
        release_fail "${manifest} is not for version ${version}"

    # The signature covers the manifest, not the sums, so both must name the same files and hashes.
    # The asset entries are the only lines of the pretty JSON indented by six spaces.
    manifest_assets="$(awk -F'"' '/^      "name": "/ { name = $4 } /^      "sha256": "/ { print $4 "  " name }' "$manifest" | LC_ALL=C sort -k2)"
    [ -n "$manifest_assets" ] || release_fail "no assets found in ${manifest}"
    [ "$manifest_assets" = "$(LC_ALL=C sort -k2 "$sums")" ] ||
        release_fail "${manifest} and ${sums} list different assets"

    signed_notes="$(sed -n 's/^  "release_notes": "\(.*\)"$/\1/p' "$manifest")"
    [ -n "$signed_notes" ] || release_fail "${manifest} carries no release_notes"
    published_notes="$(release_json_escape "$(cat "$notes")")"
    if [ "$signed_notes" != "$published_notes" ]; then
        cut_notes="${signed_notes%\\n...}"
        if [ "$cut_notes" = "$signed_notes" ] || [[ "$published_notes" != "$cut_notes"* ]]; then
            release_fail "the release_notes in ${manifest} differ from ${notes}"
        fi
        release_log "the signed release notes are the first part of ${notes} (cut at 16 KiB)"
    fi

    [ "${RELEASE_APP_NOTES_OPTIONAL:-0}" = 1 ] && return 0
    [ -s "$app_notes" ] || release_fail "missing or empty input '${app_notes}'"
    signed_app_notes="$(sed -n 's/^  "release_notes_markdown": "\(.*\)",$/\1/p' "$manifest")"
    [ -n "$signed_app_notes" ] || release_fail "${manifest} carries no release_notes_markdown"
    [ "$signed_app_notes" = "$(release_json_escape "$(cat "$app_notes")")" ] ||
        release_fail "the release_notes_markdown in ${manifest} differs from ${app_notes}"
}

# Prints the asset paths to publish, one per line: every asset named in SHA256SUMS (under
# dist_dir), then the sums, the manifest and its signature. Usage:
#   release_upload_list <dist_dir> <sums> <manifest>
release_upload_list() {
    local dist_dir="$1" sums="$2" manifest="$3" hash name count=0
    while read -r hash name || [ -n "$hash" ]; do
        [[ "$name" =~ ^[A-Za-z0-9._+-]+$ ]] || release_fail "unexpected asset name in ${sums}: '${name}'"
        printf '%s\n' "${dist_dir}/${name}"
        count=$((count + 1))
    done <"$sums"
    [ "$count" -gt 0 ] || release_fail "${sums} names no assets"
    printf '%s\n' "$sums" "$manifest" "${manifest}.minisig"
}
