#!/usr/bin/env bash
# Creates and pushes the next release tag on the default branch (ci/release.yml
# `tag-release`).
#
# Usage: scripts/release/tag-release.sh [next-version-file]
#   next-version-file  output of `xtask version next` captured by the `plan-release` job;
#                      defaults to target/release/next-version.txt
#
# Environment:
#   RELEASE_TOKEN       required only when a tag will be pushed - project access token with
#                       write_repository (protected+masked); CI_JOB_TOKEN cannot push tags
#   CI_COMMIT_SHA       commit to tag; defaults to HEAD
#   CI_DEFAULT_BRANCH   branch whose tip the commit must still be; defaults to main
#   CI_PROJECT_URL      used to build the push URL (https://release-tagger@<host>/<path>.git)
#   RELEASE_PUSH_URL    optional push URL override (local simulation against a bare repo)
#   CI_COMMIT_TAG       must be empty - this script refuses to run in a tag pipeline
#
# Decision (each branch logs why):
#   `<v> (no release)`         -> exit 0, nothing pushed
#   tag already on the remote  -> exit 0 (pipeline retry, or a newer pipeline got there)
#   commit is no longer the tip of the default branch -> exit 0 (the newer pipeline tags)
#   otherwise                  -> one annotated tag v<version> on the commit, pushed
set +x
set -euo pipefail

RELEASE_SCRIPT="tag-release"
# shellcheck source=scripts/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

next_file="${1:-target/release/next-version.txt}"

# Loop guard: a tag pipeline must never create another tag.
if [ -n "${CI_COMMIT_TAG:-}" ]; then
    release_fail "refusing to run in a tag pipeline (CI_COMMIT_TAG=${CI_COMMIT_TAG})"
fi

[ -f "$next_file" ] || release_fail "'${next_file}' does not exist (did plan-release run?)"
next="$(tr -d '\r' <"$next_file" | head -n 1)"

case "$next" in
*" (no release)")
    release_log "no releasable commits since v${next% (no release)} (only docs/chore/ci/test/build/style or none) - not tagging"
    exit 0
    ;;
esac
release_is_version "$next" || release_fail "unexpected 'xtask version next' output: '${next}'"

tag="v${next}"
commit="${CI_COMMIT_SHA:-$(git rev-parse HEAD)}"
branch="${CI_DEFAULT_BRANCH:-main}"
push_url="${RELEASE_PUSH_URL:-}"
if [ -z "$push_url" ]; then
    release_require_env CI_PROJECT_URL
    # A non-secret username in the URL keeps it from matching any runner-injected
    # `url.<job-token-url>.insteadOf <CI_SERVER_URL>` rewrite, which would otherwise swap
    # in CI_JOB_TOKEN credentials that cannot push tags.
    push_url="${CI_PROJECT_URL/:\/\//://release-tagger@}.git"
fi
release_require_env RELEASE_TOKEN
export RELEASE_TOKEN
export GIT_TERMINAL_PROMPT=0

# Runs git against the push URL authenticated as the release token. `credential.helper=`
# first clears any helper the runner configured (which would supply CI_JOB_TOKEN); the
# helper then reads RELEASE_TOKEN from the environment at call time, so the token is never
# part of a URL, an argument or the git config on disk.
remote_git() {
    # shellcheck disable=SC2016 # expanded by git's helper shell, not here
    git -c credential.helper= \
        -c 'credential.helper=!f() { test "$1" = get || exit 0; echo username=release-tagger; echo "password=${RELEASE_TOKEN}"; }; f' \
        "$@"
}

if remote_git ls-remote --exit-code --tags "$push_url" "refs/tags/${tag}" >/dev/null; then
    release_log "${tag} already exists on the remote - nothing to do"
    exit 0
fi

tip="$(remote_git ls-remote --exit-code --heads "$push_url" "refs/heads/${branch}" | cut -f 1)" ||
    release_fail "could not read the tip of ${branch} from the remote"
if [ "$tip" != "$commit" ]; then
    release_log "${commit} is no longer the tip of ${branch} (${tip}) - leaving ${tag} to the newer pipeline"
    exit 0
fi

git -c user.name="Transitus release" -c user.email="release-tagger@noreply.invalid" \
    tag -a "$tag" -m "Release ${tag}" "$commit"
release_log "pushing annotated tag ${tag} -> ${commit}"
remote_git push "$push_url" "refs/tags/${tag}:refs/tags/${tag}"
release_log "pushed ${tag}; its tag pipeline builds, signs and publishes the release"
