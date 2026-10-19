#!/usr/bin/env bash
# Waits for the latest pipeline of a GitLab merge request and reports the failed jobs. Resolves
# the MR from the current branch when no iid is given, polls the MR's pipelines through `glab api`
# (so glab must be logged in for the project of the current checkout), prints a line for every
# state change, and on a failed pipeline prints each failed job's name and web URL. Read-only.
#
# Usage: scripts/mr-pipeline-watch.sh [<mr-iid>]
#   WATCH_INTERVAL   seconds between polls (default 30)
#   WATCH_TIMEOUT    seconds to wait for a finished pipeline (default 3600)
# Exit status: 0 the pipeline passed, 1 it failed, was cancelled, skipped or needs a manual
# action, 2 a missing tool, an API error, an unknown pipeline state or the timeout.
set -euo pipefail

interval="${WATCH_INTERVAL:-30}"
timeout="${WATCH_TIMEOUT:-3600}"

# Prints the message on stderr and exits with the given status.
fail() {
    local code="$1"
    shift
    echo "mr-pipeline-watch: $*" >&2
    exit "$code"
}

case "${1:-}" in
    -h | --help)
        sed -n '/^# Usage:/,/^# Exit status/p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
esac
[ "$#" -le 1 ] || fail 2 "usage: $0 [<mr-iid>]"
case "$interval$timeout" in
    *[!0-9]* | "") fail 2 "WATCH_INTERVAL and WATCH_TIMEOUT must be whole seconds" ;;
esac

command -v glab > /dev/null 2>&1 || fail 2 "glab is required (https://gitlab.com/gitlab-org/cli) and was not found on PATH"

# Prints the first value of a numeric JSON key in the input.
first_number() {
    grep -o "\"$1\":[0-9]*" | head -n 1 | grep -o '[0-9]*$' || true
}

# Prints the first value of a string JSON key in the input.
first_string() {
    grep -o "\"$1\":\"[^\"]*\"" | head -n 1 | sed "s/^\"$1\":\"//; s/\"\$//" || true
}

iid="${1:-}"
iid="${iid#!}"
if [ -z "$iid" ]; then
    command -v git > /dev/null 2>&1 || fail 2 "git is required to find the MR of the current branch"
    branch="$(git symbolic-ref --short -q HEAD)" || fail 2 "no current branch (detached HEAD or not a git checkout): pass the MR iid"
    encoded="$(printf '%s' "$branch" | sed 's/%/%25/g; s/+/%2B/g; s/&/%26/g; s/#/%23/g')"
    response="$(glab api "projects/:id/merge_requests?source_branch=$encoded&state=opened&order_by=updated_at")" ||
        fail 2 "glab api failed while looking up the MR of $branch"
    iid="$(printf '%s' "$response" | first_number iid)"
    [ -n "$iid" ] || fail 2 "no open MR found for branch $branch"
fi
case "$iid" in
    *[!0-9]*) fail 2 "not a merge request iid: $iid" ;;
esac
echo "watching MR !$iid (every ${interval}s, up to ${timeout}s)"

# Prints the name and web URL of every failed job of the pipeline.
report_failed_jobs() {
    local pipeline="$1" url="$2" jobs lines
    jobs="$(glab api "projects/:id/pipelines/$pipeline/jobs?scope=failed&per_page=100")" ||
        fail 2 "glab api failed while listing the jobs of pipeline $pipeline"
    # One line per job object: each starts with its id and status, and its own web_url is the
    # one that points at /-/jobs/ (the nested pipeline, commit and user URLs do not).
    lines="$(printf '%s' "$jobs" | sed 's/{"id":\([0-9]*\),"status":"failed"/\n{"id":\1,"status":"failed"/g' | grep '^{"id":' || true)"
    if [ -z "$lines" ]; then
        echo "no failed job listed; see $url"
        return
    fi
    printf '%s\n' "$lines" | while IFS= read -r line; do
        local name job_url note=""
        name="$(printf '%s' "$line" | sed -n 's/^{"id":[0-9]*,"status":"failed","stage":"[^"]*","name":"\([^"]*\)".*/\1/p')"
        job_url="$(printf '%s' "$line" | grep -o '"web_url":"[^"]*/-/jobs/[0-9]*"' | head -n 1 | sed 's/^"web_url":"//; s/"$//' || true)"
        if printf '%s' "$line" | grep -q '"allow_failure":true'; then
            note=" (allowed to fail)"
        fi
        echo "  failed: ${name:-unknown job}${note} ${job_url}"
    done
}

last=""
while :; do
    response="$(glab api "projects/:id/merge_requests/$iid/pipelines")" ||
        fail 2 "glab api failed while reading the pipelines of MR !$iid"
    pipeline="$(printf '%s' "$response" | first_number id)"
    status="$(printf '%s' "$response" | first_string status)"
    url="$(printf '%s' "$response" | first_string web_url)"
    state="${pipeline:-none}:${status:-none}"
    if [ "$state" != "$last" ]; then
        echo "$(date +%H:%M:%S) pipeline ${pipeline:-none}: ${status:-none} ${url}"
        last="$state"
    fi
    case "$status" in
        success)
            exit 0
            ;;
        failed)
            report_failed_jobs "$pipeline" "$url"
            exit 1
            ;;
        canceled | skipped | manual)
            exit 1
            ;;
        "" | created | waiting_for_resource | preparing | pending | running | scheduled | canceling) ;;
        *)
            fail 2 "unknown pipeline status: $status"
            ;;
    esac
    [ "$SECONDS" -lt "$timeout" ] || fail 2 "timed out after ${timeout}s waiting for MR !$iid"
    sleep "$interval"
done
