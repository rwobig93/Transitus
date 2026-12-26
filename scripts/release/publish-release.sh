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
#   target/release/release-notes.md          release-notes (the release description)
#   target/release/release-notes.txt         release-notes (signed as `release_notes`)
#   target/release/release-notes.app.md      release-notes (signed as `release_notes_markdown`)
#
# Environment (GitLab predefined): CI_COMMIT_TAG, CI_JOB_TOKEN, CI_API_V4_URL,
# CI_PROJECT_ID, CI_PROJECT_PATH. Optional: MINISIGN_PUBLIC_KEY (defaults to
# packaging/keys/transitus.pub), RELEASE_DRY_RUN=1 to verify and print the plan without
# uploading or creating anything.
#
# Fails closed before any upload if an asset does not match SHA256SUMS, the manifest
# signature does not verify against the committed public key, SHA256SUMS and the manifest list
# different assets, the signed notes differ from
# release-notes.txt and release-notes.app.md, or release-notes.md is missing or empty. The
# update client shows only the signed notes (plain notes cut to 16 KiB in the manifest must be a
# prefix of the file); release-notes.md is the GitLab release description for people reading
# the release page.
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
page="${release_dir}/release-notes.md"
notes="${release_dir}/release-notes.txt"
app_notes="${release_dir}/release-notes.app.md"

[ -s "$page" ] || release_fail "missing or empty input '${page}'"
# Integrity gates (scripts/release/lib.sh): assets, manifest signature, version, release notes.
release_verify_inputs "$version" "$dist_dir" "$sums" "$manifest" "$notes" "$public_key" "$app_notes"

# Assigned first: a failure inside a process substitution would not stop the script.
upload_list="$(release_upload_list "$dist_dir" "$sums" "$manifest")"
mapfile -t uploads <<<"$upload_list"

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
    --notes-file "$page" \
    --assets-links "$links" \
    --no-update
release_log "published ${CI_COMMIT_TAG}"
