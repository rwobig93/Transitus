#!/usr/bin/env bash
# Publishes the verified release assets as a GitHub release of the public mirror
# (ci/release.yml `publish-github`).
#
# Usage: scripts/release/publish-github.sh
#
# Inputs: the same artifacts and the same integrity gates as publish-release.sh
# (target/package/dist/<assets>, target/release/{SHA256SUMS,release-manifest.json,
# release-manifest.json.minisig,release-notes.md,release-notes.txt,release-notes.app.md};
# scripts/release/lib.sh
# `release_verify_inputs`). The assets published are every file named in SHA256SUMS plus
# SHA256SUMS, release-manifest.json and its .minisig.
#
# Environment: CI_COMMIT_TAG, CI_COMMIT_SHA, WT_GITHUB_MIRROR_TOKEN (a GitHub token with
# contents write on the mirror repository; scoped to the GitLab environment `release-github`).
# Optional: MINISIGN_PUBLIC_KEY (defaults to packaging/keys/transitus.pub), RELEASE_GITHUB_LATEST
# (true by default; false publishes without becoming the repository's latest release), RELEASE_DRY_RUN=1
# to verify and print the planned GitHub calls and the draft request body without a token and
# without any request. The description is release-notes.md with its links to GitLab commits and
# files rewritten to the mirror.
#
# Flow, using the GitHub REST API with curl and python3 for JSON (the CI image has no gh or jq):
#   1. wait up to 10 minutes for the tag to reach the mirror and require it to name
#      CI_COMMIT_SHA (annotated tags are followed to their commit)
#   2. a published release for the tag: require its assets to match the files and exit 0;
#      a leftover draft is deleted
#   3. create a draft release, upload every asset, require the draft's assets to match, then
#      publish it, so `latest` never shows a half-populated release
# A failed run therefore leaves at most a draft, which the next run replaces.
#
# The token reaches curl only through a private (0600) config file that an EXIT trap removes;
# it is never an argument, never printed and never traced.
set +x
set -euo pipefail

RELEASE_SCRIPT="publish-github"
# shellcheck source=scripts/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

dist_dir="target/package/dist"
release_dir="target/release"
public_key="${MINISIGN_PUBLIC_KEY:-packaging/keys/transitus.pub}"
dry_run="${RELEASE_DRY_RUN:-0}"
make_latest="${RELEASE_GITHUB_LATEST:-true}"
github_repo="rwobig93/Transitus"
api="https://api.github.com/repos/${github_repo}"
uploads_api="https://uploads.github.com/repos/${github_repo}"
tag_wait_seconds=600
tag_poll_seconds=15

release_require_env CI_COMMIT_TAG CI_COMMIT_SHA
[ "$make_latest" = true ] || [ "$make_latest" = false ] || release_fail "RELEASE_GITHUB_LATEST must be true or false"
if [ "$dry_run" != 1 ]; then
    release_require_env WT_GITHUB_MIRROR_TOKEN
    [[ "$WT_GITHUB_MIRROR_TOKEN" =~ ^[A-Za-z0-9_]+$ ]] ||
        release_fail "WT_GITHUB_MIRROR_TOKEN is not a GitHub token"
    release_require_cmd curl
fi
release_require_cmd minisign sha256sum

version="${CI_COMMIT_TAG#v}"
release_is_version "$version" || release_fail "'${CI_COMMIT_TAG}' is not a vMAJOR.MINOR.PATCH tag"
[[ "$CI_COMMIT_SHA" =~ ^[0-9a-f]{40}$ ]] || release_fail "CI_COMMIT_SHA is not a full commit hash"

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
release_name="Transitus ${CI_COMMIT_TAG}"

release_require_cmd "${TRANSITUS_PYTHON:-python3}"
python="${TRANSITUS_PYTHON:-python3}"

# JSON helper: `json_tool <command> [args]` reads GitHub JSON on stdin. Commands: `field <a.b>`
# prints one value; `count` prints the list length; `release <tag>` prints "<id> <draft>" of
# the release for the tag in a list of releases; `assets <expected-file>` fails unless the
# asset list holds exactly the "<name> <size> <sha256>" lines of the file; `create <tag> <name>
# <notes-file>` prints the draft release request body, its GitLab links pointed at the mirror.
json_tool() {
    "$python" -I -c '
import json, sys
cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "create":
    notes = open(args[2], encoding="utf-8").read()
    gitlab = "https://gitlab.wobig.tech/applications/transitus/-/"
    mirror = "https://github.com/rwobig93/Transitus/"
    for part in ("commit/", "blob/"):
        notes = notes.replace(gitlab + part, mirror + part)
    json.dump({"tag_name": args[0], "name": args[1], "body": notes, "draft": True}, sys.stdout)
    sys.exit(0)
data = json.load(sys.stdin)
if cmd == "field":
    for key in args[0].split("."):
        data = data[key]
    print(data)
elif cmd == "count":
    print(len(data))
elif cmd == "release":
    for r in data:
        if r["tag_name"] == args[0]:
            print(r["id"], "true" if r["draft"] else "false")
            break
elif cmd == "assets":
    expected = {}
    for line in open(args[0], encoding="utf-8"):
        name, size, digest = line.split()
        expected[name] = (int(size), digest)
    found = {}
    for a in data:
        if a["state"] != "uploaded":
            sys.exit("asset %s is in state %s" % (a["name"], a["state"]))
        digest = (a.get("digest") or "sha256:").removeprefix("sha256:")
        found[a["name"]] = (a["size"], digest)
    for name in sorted(set(expected) | set(found)):
        want, have = expected.get(name), found.get(name)
        if want is None or have is None or want[0] != have[0] or (have[1] and have[1] != want[1]):
            sys.exit("asset %s differs from the local file or is missing/unexpected" % name)
' "$@"
}
create_body="$(json_tool create "$CI_COMMIT_TAG" "$release_name" "$page")"

if [ "$dry_run" = 1 ]; then
    release_log "dry run: would wait up to ${tag_wait_seconds}s for GET ${api}/git/ref/tags/${CI_COMMIT_TAG} to name ${CI_COMMIT_SHA}"
    release_log "dry run: would delete a draft release for ${CI_COMMIT_TAG}, or verify and stop at a published one"
    release_log "dry run: would POST ${api}/releases with this body (from ${page}):"
    printf '%s\n' "$create_body"
    release_log "dry run: would upload ${#uploads[@]} file(s) to ${uploads_api}/releases/<id>/assets?name=<file>"
    printf '  %s\n' "${uploads[@]}"
    release_log "dry run: would verify the draft's assets, then PATCH ${api}/releases/<id> with draft false"
    exit 0
fi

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

umask 077
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/transitus-github.XXXXXXXX")"
auth_config="${work_dir}/curl.conf"
response="${work_dir}/response.json"
printf 'header = "Authorization: Bearer %s"\n' "$WT_GITHUB_MIRROR_TOKEN" >"$auth_config"
unset WT_GITHUB_MIRROR_TOKEN

# `gh_call <method> <url> [curl args]` sets `status` (HTTP code) and leaves the body in
# ${response}. Never fails on an HTTP error: the caller decides.
status=""
gh_call() {
    local method="$1" url="$2"
    shift 2
    status="$(curl --silent --show-error --output "$response" --write-out '%{http_code}' \
        --config "$auth_config" \
        --header 'Accept: application/vnd.github+json' \
        --header 'X-GitHub-Api-Version: 2022-11-28' \
        --request "$method" "$@" "$url")" || release_fail "${method} ${url} failed without a response"
}

# Fails with the status and GitHub's own message (never request headers) unless the last
# call returned one of the given codes.
gh_expect() {
    local code
    for code in "$@"; do
        [ "$status" = "$code" ] && return 0
    done
    release_fail "GitHub answered HTTP ${status}: $(json_tool field message <"$response" 2>/dev/null || echo 'no message')"
}

# 1. The tag must have reached the mirror and name the commit this pipeline built.
release_log "waiting for tag ${CI_COMMIT_TAG} on ${github_repo}"
deadline=$((SECONDS + tag_wait_seconds))
tag_commit=""
while :; do
    gh_call GET "${api}/git/ref/tags/${CI_COMMIT_TAG}"
    if [ "$status" = 200 ]; then
        tag_commit="$(json_tool field object.sha <"$response")"
        if [ "$(json_tool field object.type <"$response")" = tag ]; then
            gh_call GET "${api}/git/tags/${tag_commit}"
            gh_expect 200
            tag_commit="$(json_tool field object.sha <"$response")"
        fi
        break
    fi
    gh_expect 404
    [ "$SECONDS" -lt "$deadline" ] || release_fail "tag ${CI_COMMIT_TAG} did not reach ${github_repo} within ${tag_wait_seconds}s; check the mirror and re-run"
    sleep "$tag_poll_seconds"
done
[ "$tag_commit" = "$CI_COMMIT_SHA" ] ||
    release_fail "tag ${CI_COMMIT_TAG} on ${github_repo} names ${tag_commit}, not ${CI_COMMIT_SHA}"

# Expected asset list for the comparison: "<name> <size> <sha256>".
expected="${work_dir}/expected.txt"
: >"$expected"
for path in "${uploads[@]}"; do
    printf '%s %s %s\n' "$(basename "$path")" "$(wc -c <"$path" | tr -d '[:space:]')" \
        "$(sha256sum "$path" | cut -d' ' -f1)" >>"$expected"
done

# `verify_assets <release id>`: the release holds exactly the expected files.
verify_assets() {
    gh_call GET "${api}/releases/${1}/assets?per_page=100"
    gh_expect 200
    json_tool assets "$expected" <"$response" || release_fail "the assets of release ${1} do not match the verified files"
}

# 2. An existing release: a published one is checked and left alone, a draft is a leftover.
release_id=""
for page in 1 2 3 4 5 6 7 8 9 10; do
    gh_call GET "${api}/releases?per_page=100&page=${page}"
    gh_expect 200
    [ "$(json_tool count <"$response")" -gt 0 ] || break
    found="$(json_tool release "$CI_COMMIT_TAG" <"$response")"
    if [ -n "$found" ]; then
        release_id="${found% *}"
        release_is_draft="${found#* }"
        break
    fi
done
if [ -n "$release_id" ]; then
    if [ "$release_is_draft" = false ]; then
        verify_assets "$release_id"
        release_log "release ${CI_COMMIT_TAG} is already published with matching assets"
        exit 0
    fi
    release_log "deleting leftover draft release ${release_id}"
    gh_call DELETE "${api}/releases/${release_id}"
    gh_expect 204
fi

# 3. Draft, upload, verify, publish.
release_log "creating draft release ${CI_COMMIT_TAG}"
printf '%s' "$create_body" >"${work_dir}/create.json"
gh_call POST "${api}/releases" --header 'Content-Type: application/json' --data-binary "@${work_dir}/create.json"
gh_expect 201
release_id="$(json_tool field id <"$response")"

for path in "${uploads[@]}"; do
    name="$(basename "$path")"
    release_log "uploading ${name}"
    gh_call POST "${uploads_api}/releases/${release_id}/assets?name=${name}" \
        --header 'Content-Type: application/octet-stream' --data-binary "@${path}"
    gh_expect 201
done

verify_assets "$release_id"
release_log "publishing ${CI_COMMIT_TAG}"
gh_call PATCH "${api}/releases/${release_id}" --header 'Content-Type: application/json' \
    --data-binary "{\"draft\":false,\"make_latest\":\"${make_latest}\"}"
gh_expect 200
release_log "published ${CI_COMMIT_TAG} on ${github_repo}"
