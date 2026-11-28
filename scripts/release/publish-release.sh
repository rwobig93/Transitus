#!/usr/bin/env bash
# Uploads the release assets to the Generic Package Registry and creates the GitLab Release
# (ci/release.yml `publish-release`).
#
# Usage: scripts/release/publish-release.sh
#
# Inputs (artifacts of earlier jobs in the tag pipeline):
#   target/package/dist/<assets>             package:* jobs
#   target/release/SHA256SUMS                merge-sha256sums (canonical, names every asset)
#   target/release/release-manifest.json     merge-sha256sums
#   target/release/release-manifest.json.minisig  sign-manifest
#   target/release/release-notes.md          release-notes
#
# Environment (GitLab predefined): CI_COMMIT_TAG, CI_JOB_TOKEN, CI_API_V4_URL,
# CI_PROJECT_ID, CI_PROJECT_PATH. Optional: MINISIGN_PUBLIC_KEY (defaults to
# packaging/keys/transitus.pub), RELEASE_DRY_RUN=1 to verify and print the plan without
# uploading or creating anything.
#
# Fails closed before any upload if an asset does not match SHA256SUMS, the manifest
# signature does not verify against the committed public key, or the signed `release_notes`
# in the manifest differ from release-notes.md. The update client shows only the signed
# notes; the same text is still published as the GitLab release description for people
# reading the release page (notes cut to 16 KiB in the manifest must be a prefix of it).
# Before the first upload it fails when the package already holds a file of the same name.
# Uploads use CI_JOB_TOKEN (JOB-TOKEN header, accepted by the Packages API); the release is
# created by glab with CI
# auto-login, which sends CI_JOB_TOKEN as JOB-TOKEN to the Releases API. `--no-update`
# makes a re-run fail instead of silently rewriting a published release.
set +x
set -euo pipefail

RELEASE_SCRIPT="publish-release"
# shellcheck source=scripts/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

dist_dir="target/package/dist"
release_dir="target/release"
public_key="${MINISIGN_PUBLIC_KEY:-packaging/keys/transitus.pub}"
package_name="transitus"
dry_run="${RELEASE_DRY_RUN:-0}"

release_require_env CI_COMMIT_TAG CI_API_V4_URL CI_PROJECT_ID CI_PROJECT_PATH
if [ "$dry_run" != 1 ]; then
    release_require_env CI_JOB_TOKEN
    release_require_cmd curl glab
fi
release_require_cmd minisign sha256sum

version="${CI_COMMIT_TAG#v}"
release_is_version "$version" || release_fail "'${CI_COMMIT_TAG}' is not a vMAJOR.MINOR.PATCH tag"

sums="${release_dir}/SHA256SUMS"
manifest="${release_dir}/release-manifest.json"
signature="${manifest}.minisig"
notes="${release_dir}/release-notes.md"
for f in "$sums" "$manifest" "$signature" "$notes"; do
    [ -s "$f" ] || release_fail "missing or empty input '${f}'"
done

# Integrity gates: every asset matches the canonical SHA256SUMS, and the manifest carries a
# valid signature from the committed release key.
(cd "$dist_dir" && sha256sum --check --strict --quiet "${OLDPWD}/${sums}") ||
    release_fail "an asset in ${dist_dir} does not match ${sums}"
grep -q "^[0-9a-f]\{64\}  transitus-${version}\.cdx\.json\$" "$sums" ||
    release_fail "${sums} does not list the SBOM transitus-${version}.cdx.json"
minisign -V -p "$public_key" -m "$manifest" >/dev/null ||
    release_fail "${signature} does not verify against ${public_key}"
grep -q "\"version\": \"${version}\"" "$manifest" ||
    release_fail "${manifest} is not for version ${version}"

# JSON string escaping as serde_json writes it for cleaned notes, which hold no control
# characters other than tab and newline: backslash, quote, tab, newline.
json_escape() {
    local s="$1" bs='\' q='"'
    s="${s//"$bs"/"$bs$bs"}"
    s="${s//"$q"/"$bs$q"}"
    s="${s//$'\t'/"${bs}t"}"
    s="${s//$'\n'/"${bs}n"}"
    printf '%s' "$s"
}

# Release-notes gate: the signed `release_notes` (the manifest's last line, as xtask writes
# it) must be release-notes.md exactly, or its first 16 KiB followed by a `...` line. Notes
# that needed cleaning (CR, control characters) fail here: compare, do not guess.
signed_notes="$(sed -n 's/^  "release_notes": "\(.*\)"$/\1/p' "$manifest")"
[ -n "$signed_notes" ] || release_fail "${manifest} carries no release_notes"
published_notes="$(json_escape "$(cat "$notes")")"
if [ "$signed_notes" != "$published_notes" ]; then
    cut_notes="${signed_notes%\\n...}"
    if [ "$cut_notes" = "$signed_notes" ] || [[ "$published_notes" != "$cut_notes"* ]]; then
        release_fail "the release_notes in ${manifest} differ from ${notes}"
    fi
    release_log "the signed release notes are the first part of ${notes} (cut at 16 KiB)"
fi

# Upload list: every asset named in SHA256SUMS, then the integrity files themselves.
uploads=()
while read -r _hash name; do
    [[ "$name" =~ ^[A-Za-z0-9._+-]+$ ]] || release_fail "unexpected asset name in ${sums}: '${name}'"
    uploads+=("${dist_dir}/${name}")
done <"$sums"
uploads+=("$sums" "$manifest" "$signature")

registry="${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/packages/generic/${package_name}/${version}"

links="["
separator=""
for path in "${uploads[@]}"; do
    name="$(basename "$path")"
    case "$name" in
    SHA256SUMS | *.json | *.minisig) link_type=other ;;
    *) link_type=package ;;
    esac
    links+="${separator}{\"name\":\"${name}\",\"url\":\"${registry}/${name}\",\"link_type\":\"${link_type}\",\"direct_asset_path\":\"/${name}\"}"
    separator=","
done
links+="]"

if [ "$dry_run" = 1 ]; then
    release_log "dry run: would upload ${#uploads[@]} file(s) to ${registry}/"
    printf '  %s\n' "${uploads[@]}"
    release_log "dry run: would run glab release create ${CI_COMMIT_TAG} with assets-links:"
    printf '%s\n' "$links"
    exit 0
fi

# A generic package accepts a second upload under an existing name unless the group refuses
# duplicates, and the download link then serves a file nobody reviewed. Anything but a plain
# "not found" (a file exists, or the registry cannot be asked) stops the release before the
# first upload. --max-filesize 1 keeps curl from downloading an existing asset.
for path in "${uploads[@]}"; do
    name="$(basename "$path")"
    status="$(curl --silent --output /dev/null --max-filesize 1 --write-out '%{http_code}' \
        --header "JOB-TOKEN: ${CI_JOB_TOKEN}" "${registry}/${name}" || true)"
    [ "$status" = 404 ] ||
        release_fail "package ${package_name} ${version} already has a file named ${name} or cannot be checked (HTTP ${status:-none}); delete the package version before a re-run"
done

for path in "${uploads[@]}"; do
    name="$(basename "$path")"
    release_log "uploading ${name}"
    curl --fail-with-body --silent --show-error --location --retry 3 \
        --header "JOB-TOKEN: ${CI_JOB_TOKEN}" \
        --upload-file "$path" \
        "${registry}/${name}"
    echo
done

release_log "creating GitLab release ${CI_COMMIT_TAG}"
GLAB_ENABLE_CI_AUTOLOGIN=true glab release create "$CI_COMMIT_TAG" \
    --repo "$CI_PROJECT_PATH" \
    --name "Transitus ${CI_COMMIT_TAG}" \
    --notes-file "$notes" \
    --assets-links "$links" \
    --no-update
release_log "published ${CI_COMMIT_TAG}"
