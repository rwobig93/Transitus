#!/usr/bin/env bash
# Copies every GitLab release of this project to the GitHub mirror, oldest first, with its
# assets and release notes, by running publish-github.sh on each one.
#
# Usage: scripts/release/backfill-github.sh [--dry-run] [--only <tag>] [--from <tag>]
#
# Needs glab (authenticated), curl, jq, minisign and sha256sum on PATH, and
# WT_GITHUB_MIRROR_TOKEN (not needed with --dry-run). Optional: GITLAB_PROJECT (default
# applications/transitus), TRANSITUS_PYTHON (passed to publish-github.sh).
#
# Per release the script downloads every asset link into a fresh directory laid out like a
# pipeline's (target/package/dist, target/release), writes the GitLab description as
# release-notes.md and the signed notes of the manifest as release-notes.txt and, where the
# manifest has them, release-notes.app.md, and runs publish-github.sh against the commit GitLab recorded for the tag.
# That script applies the integrity gates and refuses any asset that contradicts SHA256SUMS.
# Releases from before the SBOM existed have no transitus-<version>.cdx.json link; they are
# published without it and reported as such. Only the newest GitLab release becomes the
# GitHub `latest`. A release already on GitHub with matching assets is left alone, so the
# script can be re-run after a failure. A failed release does not stop the run; the exit
# status is non-zero when any release failed.
# Optional environment: RELEASE_SBOM_OPTIONAL and RELEASE_APP_NOTES_OPTIONAL are set per release
# by this script; do not set them. A release without `release_notes_markdown` in its manifest
# gets the second one. --dry-run needs python3 (or TRANSITUS_PYTHON) too.
set +x
set -euo pipefail

RELEASE_SCRIPT="backfill-github"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/release/lib.sh
source "${script_dir}/lib.sh"

dry_run=0
only=""
from=""
while [ "$#" -gt 0 ]; do
    case "$1" in
    --dry-run) dry_run=1 ;;
    --only | --from)
        [ "$#" -ge 2 ] || release_fail "$1 needs a tag"
        [[ "$2" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || release_fail "'$2' is not a vMAJOR.MINOR.PATCH tag"
        if [ "$1" = --only ]; then only="$2"; else from="$2"; fi
        shift
        ;;
    *) release_fail "unknown argument '$1' (usage: [--dry-run] [--only <tag>] [--from <tag>])" ;;
    esac
    shift
done

release_require_cmd glab curl jq minisign sha256sum

# jq builds for Windows end every output line with CRLF; drop the CR so tags, URLs and notes stay exact.
jq() {
    command jq "$@" | tr -d '\r'
}
if [ "$dry_run" != 1 ]; then
    release_require_env WT_GITHUB_MIRROR_TOKEN
fi

project="${GITLAB_PROJECT:-applications/transitus}"
project_path="${project//\//%2F}"
public_key="${MINISIGN_PUBLIC_KEY:-${script_dir}/../../packaging/keys/transitus.pub}"
public_key="$(cd "$(dirname "$public_key")" && pwd)/$(basename "$public_key")"

work_dir=""
cleanup() {
    if [ -n "$work_dir" ] && [ -d "$work_dir" ]; then
        rm -rf -- "$work_dir"
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

releases="$(glab api "projects/${project_path}/releases?per_page=100")"
[ "$(jq length <<<"$releases")" -lt 100 ] || release_fail "more than 99 releases; add pagination"
# Oldest first. The newest release is the only one that may become `latest`.
releases="$(jq 'sort_by(.released_at)' <<<"$releases")"
newest="$(jq -r '.[-1].tag_name' <<<"$releases")"
mapfile -t tags < <(jq -r '.[].tag_name' <<<"$releases")
release_log "found ${#tags[@]} GitLab release(s), newest ${newest}"

published=()
present=()
failed=()
no_sbom=()
started=0
[ -n "$from" ] || started=1

# `backfill_one <tag>`: downloads and publishes one release; runs in a subshell.
backfill_one() {
    trap cleanup EXIT
    local tag="$1" version="${1#v}" release commit name url dest sbom_optional=0 app_notes_optional=0
    local manifest
    release="$(jq --arg t "$tag" '.[] | select(.tag_name == $t)' <<<"$releases")"
    commit="$(jq -r '.commit.id' <<<"$release")"
    [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || release_fail "GitLab has no commit for ${tag}"

    work_dir="$(mktemp -d "${TMPDIR:-/tmp}/transitus-backfill.XXXXXXXX")"
    mkdir -p "${work_dir}/target/package/dist" "${work_dir}/target/release"
    jq -r '.description' <<<"$release" >"${work_dir}/target/release/release-notes.md"

    while IFS=$'\t' read -r name url; do
        [[ "$name" =~ ^[A-Za-z0-9._+-]+$ ]] || release_fail "unexpected asset name '${name}'"
        case "$name" in
        SHA256SUMS | release-manifest.json | release-manifest.json.minisig) dest="${work_dir}/target/release/${name}" ;;
        *) dest="${work_dir}/target/package/dist/${name}" ;;
        esac
        release_log "${tag}: downloading ${name}"
        curl --silent --show-error --fail --location --retry 3 --output "$dest" "$url" ||
            release_fail "${tag}: download of ${name} failed"
    done < <(jq -r '.assets.links[] | [.name, .direct_asset_url] | @tsv' <<<"$release")

    [ -e "${work_dir}/target/package/dist/transitus-${version}.cdx.json" ] || sbom_optional=1
    # publish-github.sh verifies the signature of the manifest these come from before anything is sent.
    manifest="${work_dir}/target/release/release-manifest.json"
    jq -r '.release_notes' "$manifest" >"${work_dir}/target/release/release-notes.txt" ||
        release_fail "${tag}: the manifest cannot be read"
    if jq -e 'has("release_notes_markdown")' "$manifest" >/dev/null; then
        jq -r '.release_notes_markdown' "$manifest" >"${work_dir}/target/release/release-notes.app.md" ||
            release_fail "${tag}: the manifest cannot be read"
    else
        app_notes_optional=1
    fi
    (
        cd "$work_dir"
        CI_COMMIT_TAG="$tag" CI_COMMIT_SHA="$commit" MINISIGN_PUBLIC_KEY="$public_key" \
            RELEASE_GITHUB_LATEST="$([ "$tag" = "$newest" ] && echo true || echo false)" \
            RELEASE_SBOM_OPTIONAL="$sbom_optional" RELEASE_DRY_RUN="$dry_run" \
            RELEASE_APP_NOTES_OPTIONAL="$app_notes_optional" \
            bash "${script_dir}/publish-github.sh"
    )
}

for tag in "${tags[@]}"; do
    [ "$started" = 1 ] || { [ "$tag" = "$from" ] && started=1; }
    [ "$started" = 1 ] || continue
    [ -z "$only" ] || [ "$tag" = "$only" ] || continue

    log="$(mktemp "${TMPDIR:-/tmp}/transitus-backfill-log.XXXXXXXX")"
    if (backfill_one "$tag") 2>&1 | tee "$log"; then
        if grep -q 'is already published with matching assets' "$log"; then
            present+=("$tag")
        else
            published+=("$tag")
        fi
    else
        failed+=("${tag}: $(grep -m1 'error:' "$log" | sed -E 's/^[^:]*: error: //' || true)")
    fi
    if jq -e --arg t "$tag" --arg n "transitus-${tag#v}.cdx.json" \
        '.[] | select(.tag_name == $t) | [.assets.links[].name] | index($n) | not' <<<"$releases" >/dev/null; then
        no_sbom+=("$tag")
    fi
    rm -f -- "$log"
done

release_log "summary (dry run: ${dry_run})"
release_log "published/planned: ${#published[@]} ${published[*]:-}"
release_log "already present: ${#present[@]} ${present[*]:-}"
release_log "without SBOM: ${#no_sbom[@]} ${no_sbom[*]:-}"
release_log "failed: ${#failed[@]}"
for entry in "${failed[@]:-}"; do
    [ -z "$entry" ] || release_log "  ${entry}"
done
[ "${#failed[@]}" -eq 0 ]
